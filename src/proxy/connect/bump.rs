use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use rustls::{
    crypto::aws_lc_rs, pki_types::ServerName, server::ServerConfig, sign::SingleCertAndKey,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::warn;

use crate::io_util::PrefixedIo;
use crate::proxy::{
    AppContext,
    http::handle_decrypted_https,
    http2::{self, PrimedHttp2Upstream},
    request::RequestFlowContext,
    upstream,
};

use super::{resolve::ResolvedTarget, splice::send_connect_established, target::ConnectTarget};

pub struct BumpStats {
    pub handshake_bytes: u64,
}

pub async fn handle_bump<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    prefetched: Vec<u8>,
    target: &ConnectTarget,
    resolved: ResolvedTarget,
    app: &AppContext,
    peer: SocketAddr,
    flow_context: RequestFlowContext,
) -> Result<BumpStats> {
    let mut stream = PrefixedIo::new(stream, prefetched);
    let tunnel_idle_timeout = app.settings.connect_tunnel_idle_timeout();
    let handshake_bytes = send_connect_established(&mut stream, tunnel_idle_timeout).await?;

    let probe = match probe_upstream_http2(&resolved, app).await {
        Ok(outcome) => outcome,
        Err(err) => {
            warn!(
                peer = %peer,
                host = %target.host,
                error = %err,
                "failed to probe upstream for HTTP/2 support; preferring HTTP/1.1"
            );
            UpstreamProbe::Http1
        }
    };

    let (supports_h2, primed) = match probe {
        UpstreamProbe::Http2 { stream, peer } => (
            true,
            Some(PrimedHttp2Upstream {
                stream: *stream,
                peer,
                host: target.host.clone(),
                port: target.port,
            }),
        ),
        UpstreamProbe::Http1 => (false, None),
    };

    let server_config = timeout(
        app.settings.tls_handshake_timeout(),
        build_server_config(app, &target.host, supports_h2),
    )
    .await
    .map_err(|_| anyhow!("leaf certificate mint timed out"))??;
    let acceptor = TlsAcceptor::from(server_config);
    let tls_stream = timeout(
        app.settings.tls_handshake_timeout(),
        acceptor.accept(stream),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake with client timed out"))?
    .context("failed to complete TLS handshake with client during CONNECT bump")?;
    let negotiated = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|proto| proto.to_vec());
    let _bump_guard = crate::metrics::track_tls_bump_session();

    let serve = async {
        if supports_h2 && negotiated.as_deref() == Some(b"h2") {
            http2::serve_bumped_http2(
                tls_stream,
                peer,
                app.clone(),
                resolved.clone(),
                primed,
                flow_context.clone(),
            )
            .await
        } else {
            drop(primed);
            handle_decrypted_https(
                tls_stream,
                peer,
                app.clone(),
                Some(resolved),
                Some(flow_context.clone()),
            )
            .await
        }
    };

    if let Some(limit) = app.settings.connect_tunnel_max_lifetime() {
        tokio::pin!(serve);
        match timeout(limit, &mut serve).await {
            Ok(result) => result?,
            Err(_) => {
                if let Some(session) = &flow_context.client_session {
                    session.mark_closing(crate::authentication::ConnectionCloseReason::MaxLifetime);
                }
                return Err(anyhow!("CONNECT tunnel max lifetime exceeded"));
            }
        }
    } else {
        serve.await?;
    }

    Ok(BumpStats { handshake_bytes })
}

async fn build_server_config(
    app: &AppContext,
    host: &str,
    supports_h2: bool,
) -> Result<Arc<ServerConfig>> {
    let certified = app.tls.issuer.issue(&[host]).await?;
    let provider = aws_lc_rs::default_provider();
    let builder = ServerConfig::builder_with_provider(provider.into());
    let builder = builder.with_safe_default_protocol_versions()?;
    let resolver = SingleCertAndKey::from(certified.clone());
    let mut config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = downstream_alpn_protocols(supports_h2);
    Ok(Arc::new(config))
}

fn downstream_alpn_protocols(supports_h2: bool) -> Vec<Vec<u8>> {
    if supports_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    }
}

/// Attempts to determine if the upstream server supports HTTP/2.
///
/// This is critical because if the proxy negotiates H2 with the client but the
/// upstream only supports H1.1, the proxy would have to perform expensive
/// protocol translation. Probing prevents us from advertising H2 downstream
/// unless the origin selected it; live requests use the downstream-selected
/// version upstream and fail rather than translating if it is unavailable.
async fn probe_upstream_http2(
    resolved: &ResolvedTarget,
    app: &AppContext,
) -> Result<UpstreamProbe> {
    let connect_timeout = app.settings.upstream_connect_timeout();
    let (tcp, peer) = upstream::connect_to_addrs(resolved.addresses(), connect_timeout).await?;

    let server_name = match ServerName::try_from(resolved.host()) {
        Ok(name) => name.to_owned(),
        Err(_) => return Ok(UpstreamProbe::Http1),
    };

    let connector = TlsConnector::from(app.tls.client_http2.clone());
    let tls_stream = match timeout(
        app.settings.tls_handshake_timeout(),
        connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            if is_no_alpn_error(&err) {
                return Ok(UpstreamProbe::Http1);
            }
            return Err(err.into());
        }
        Err(_) => return Err(anyhow!("probing upstream for HTTP/2 support timed out")),
    };

    let negotiated = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|proto| proto.to_vec());

    if negotiated.as_deref() == Some(b"h2") {
        let peer_addr = tls_stream.get_ref().0.peer_addr().unwrap_or(peer);
        Ok(UpstreamProbe::Http2 {
            stream: Box::new(tls_stream),
            peer: peer_addr,
        })
    } else {
        let mut tls_stream = tls_stream;
        let _ = tls_stream.shutdown().await;
        Ok(UpstreamProbe::Http1)
    }
}

fn is_no_alpn_error(err: &std::io::Error) -> bool {
    if let Some(inner) = err.get_ref()
        && inner.to_string().contains("NoApplicationProtocol")
    {
        return true;
    }
    err.to_string().contains("NoApplicationProtocol")
}

enum UpstreamProbe {
    Http2 {
        stream: Box<tokio_rustls::client::TlsStream<TcpStream>>,
        peer: SocketAddr,
    },
    Http1,
}

#[cfg(test)]
mod tests {
    use super::downstream_alpn_protocols;

    #[test]
    fn downstream_alpn_matches_live_forwarding_path() {
        assert_eq!(downstream_alpn_protocols(false), vec![b"http/1.1".to_vec()]);
        assert_eq!(
            downstream_alpn_protocols(true),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }
}
