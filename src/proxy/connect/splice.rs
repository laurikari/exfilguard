use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Error, Result};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{
    io_util::write_all_with_timeout,
    proxy::{AppContext, relay::relay_counted, upstream},
    util::timeout_with_context,
};

use super::resolve::ResolvedTarget;
use super::target::ConnectTarget;

pub struct SpliceStats {
    pub client_stream_bytes: u64,
    pub upstream_stream_bytes: u64,
    pub handshake_bytes: u64,
    pub upstream_addr: SocketAddr,
}

#[derive(Debug, Error)]
#[error("CONNECT tunnel max lifetime exceeded")]
pub struct ConnectTunnelTimeout;

#[derive(Debug, Error)]
#[error("CONNECT tunnel failed after the downstream response was committed: {source}")]
pub struct ConnectTunnelCommittedError {
    pub handshake_bytes: u64,
    pub upstream_addr: SocketAddr,
    pub error_reason: &'static str,
    #[source]
    pub source: Error,
}

impl ConnectTunnelCommittedError {
    fn new(
        handshake_bytes: u64,
        upstream_addr: SocketAddr,
        error_reason: &'static str,
        source: Error,
    ) -> Self {
        Self {
            handshake_bytes,
            upstream_addr,
            error_reason,
            source,
        }
    }
}

pub async fn handle_splice<S: AsyncRead + AsyncWrite + Unpin + Send>(
    client_stream: &mut S,
    prefetched: &[u8],
    target: &ConnectTarget,
    resolved: &ResolvedTarget,
    app: &AppContext,
) -> Result<SpliceStats> {
    debug_assert_eq!(resolved.port(), target.port);
    let connect_timeout = app.settings.upstream_connect_timeout();
    let (mut upstream_stream, upstream_addr) =
        upstream::connect_to_addrs(resolved.addresses(), connect_timeout).await?;
    let tunnel_idle_timeout = app.settings.connect_tunnel_idle_timeout();
    let tunnel_max_lifetime = app.settings.connect_tunnel_max_lifetime();

    let handshake_bytes = send_connect_established(client_stream, tunnel_idle_timeout)
        .await
        .map_err(|source| {
            ConnectTunnelCommittedError::new(0, upstream_addr, "tunnel_establish_failed", source)
        })?;
    let _tunnel_guard = crate::metrics::track_connect_tunnel();

    if !prefetched.is_empty() {
        write_all_with_timeout(
            &mut upstream_stream,
            prefetched,
            tunnel_idle_timeout,
            "forwarding prefetched CONNECT payload upstream",
        )
        .await
        .map_err(|source| {
            ConnectTunnelCommittedError::new(
                handshake_bytes,
                upstream_addr,
                "tunnel_relay_failed",
                source,
            )
        })?;
    }

    let mut counts = (0, 0);
    let relay = relay_counted(
        client_stream,
        &mut upstream_stream,
        tunnel_idle_timeout,
        &mut counts,
    );
    let relay_result = if let Some(limit) = tunnel_max_lifetime {
        match tokio::time::timeout(limit, relay).await {
            Ok(result) => result,
            Err(_) => Err(ConnectTunnelTimeout.into()),
        }
    } else {
        relay.await
    };
    relay_result
        .context("CONNECT splice relay failed")
        .map_err(|source| {
            let error_reason = if source.downcast_ref::<ConnectTunnelTimeout>().is_some() {
                "tunnel_max_lifetime"
            } else {
                "tunnel_relay_failed"
            };
            ConnectTunnelCommittedError::new(handshake_bytes, upstream_addr, error_reason, source)
        })?;
    let (relayed_client_bytes, upstream_stream_bytes) = counts;
    let client_stream_bytes = (prefetched.len() as u64).saturating_add(relayed_client_bytes);

    timeout_with_context(
        tunnel_idle_timeout,
        client_stream.shutdown(),
        "closing client stream after CONNECT",
    )
    .await
    .map_err(|source| {
        ConnectTunnelCommittedError::new(
            handshake_bytes,
            upstream_addr,
            "tunnel_shutdown_failed",
            source,
        )
    })?;
    timeout_with_context(
        tunnel_idle_timeout,
        upstream_stream.shutdown(),
        "closing upstream stream after CONNECT",
    )
    .await
    .map_err(|source| {
        ConnectTunnelCommittedError::new(
            handshake_bytes,
            upstream_addr,
            "tunnel_shutdown_failed",
            source,
        )
    })?;
    Ok(SpliceStats {
        client_stream_bytes,
        upstream_stream_bytes,
        handshake_bytes,
        upstream_addr,
    })
}

pub async fn send_connect_established<S>(stream: &mut S, write_timeout: Duration) -> Result<u64>
where
    S: AsyncWrite + Unpin,
{
    let established = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: exfilguard\r\n\r\n";
    write_all_with_timeout(
        stream,
        established,
        write_timeout,
        "writing CONNECT response",
    )
    .await?;
    timeout_with_context(write_timeout, stream.flush(), "flushing CONNECT response").await?;
    Ok(established.len() as u64)
}
