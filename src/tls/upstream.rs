mod key_share;

use std::sync::Arc;

use rustls::{
    ClientConfig, NamedGroup, RootCertStore,
    client::{
        ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls12ClientSessionValue,
        Tls13ClientSessionValue,
    },
    crypto::aws_lc_rs::{self, kx_group},
    pki_types::ServerName,
};

pub(crate) struct UpstreamTlsConfigs {
    pub(crate) http1: Arc<ClientConfig>,
    pub(crate) http2: Arc<ClientConfig>,
}

impl UpstreamTlsConfigs {
    pub(crate) fn new(roots: RootCertStore) -> Result<Self, rustls::Error> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            key_share::INITIAL_GROUP,
            kx_group::SECP256R1MLKEM768,
            kx_group::MLKEM1024,
            kx_group::MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ];
        let mut http1 = ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Match the capacity used by rustls's default Resumption.
        http1.resumption = Resumption::store(Arc::new(UpstreamSessions(
            ClientSessionMemoryCache::new(256),
        )));
        http1.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut http2 = http1.clone();
        http2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            http1: Arc::new(http1),
            http2: Arc::new(http2),
        })
    }
}

/// Keep session tickets, but always start with the configured hybrid key share.
/// A name can resolve to backends (or serve ports) with different TLS capabilities.
#[derive(Debug)]
struct UpstreamSessions(ClientSessionMemoryCache);

impl ClientSessionStore for UpstreamSessions {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, name: ServerName<'static>, session: Tls12ClientSessionValue) {
        self.0.set_tls12_session(name, session);
    }

    fn tls12_session(&self, name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.0.tls12_session(name)
    }

    fn remove_tls12_session(&self, name: &ServerName<'static>) {
        self.0.remove_tls12_session(name);
    }

    fn insert_tls13_ticket(&self, name: ServerName<'static>, ticket: Tls13ClientSessionValue) {
        self.0.insert_tls13_ticket(name, ticket);
    }

    fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.0.take_tls13_ticket(name)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Result;
    use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
    use rustls::{
        HandshakeKind, ServerConfig, SupportedProtocolVersion,
        crypto::SupportedKxGroup,
        pki_types::PrivatePkcs8KeyDer,
        version::{TLS12, TLS13},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    fn peers() -> Result<(UpstreamTlsConfigs, CertifiedKey<KeyPair>)> {
        let cert = generate_simple_self_signed(vec!["localhost".into()])?;
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        Ok((UpstreamTlsConfigs::new(roots)?, cert))
    }

    fn origin(
        cert: &CertifiedKey<KeyPair>,
        version: &'static SupportedProtocolVersion,
        groups: &[&'static dyn SupportedKxGroup],
    ) -> Result<Arc<ServerConfig>> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups.to_vec();
        let mut server = ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[version])?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )?;
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(server))
    }

    impl UpstreamTlsConfigs {
        fn with_expected_alpn(&self) -> [(&Arc<ClientConfig>, &'static [u8]); 2] {
            [(&self.http1, b"http/1.1"), (&self.http2, b"h2")]
        }
    }

    async fn check_handshake(
        client: &Arc<ClientConfig>,
        expected_alpn: &[u8],
        origin: &Arc<ServerConfig>,
        expected_group: Option<NamedGroup>,
        expected_kind: HandshakeKind,
    ) -> Result<()> {
        let connector = TlsConnector::from(client.clone());
        let acceptor = TlsAcceptor::from(origin.clone());
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        timeout(Duration::from_secs(5), async {
            let (mut client_tls, mut server_tls) = tokio::try_join!(
                connector.connect(ServerName::try_from("localhost")?, client_io),
                acceptor.accept(server_io),
            )?;
            // Read past the post-handshake tickets so the next connection can resume.
            server_tls.write_u8(1).await?;
            server_tls.flush().await?;
            assert_eq!(client_tls.read_u8().await?, 1);
            let conn = client_tls.get_ref().1;
            assert_eq!(conn.alpn_protocol(), Some(expected_alpn));
            assert_eq!(conn.handshake_kind(), Some(expected_kind));
            assert_eq!(
                conn.negotiated_key_exchange_group().map(|g| g.name()),
                expected_group
            );
            assert_eq!(
                server_tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                expected_group
            );
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn prefers_x25519_hybrid_even_after_classical_fallback() -> Result<()> {
        let (clients, cert) = peers()?;
        let classical = origin(&cert, &TLS13, &[kx_group::X25519])?;
        let mixed = origin(&cert, &TLS13, aws_lc_rs::DEFAULT_KX_GROUPS)?;
        for (client, alpn) in clients.with_expected_alpn() {
            check_handshake(
                client,
                alpn,
                &classical,
                Some(NamedGroup::X25519),
                HandshakeKind::FullWithHelloRetryRequest,
            )
            .await?;
            // With a cached classical hint, a rustls server requests a second ClientHello
            // and servers that avoid retries can accept the classical share.
            check_handshake(
                client,
                alpn,
                &mixed,
                Some(NamedGroup::X25519MLKEM768),
                HandshakeKind::Full,
            )
            .await?;
            check_handshake(
                client,
                alpn,
                &mixed,
                Some(NamedGroup::X25519MLKEM768),
                HandshakeKind::Resumed,
            )
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn supports_hybrid_only_and_mixed_origins() -> Result<()> {
        let (clients, cert) = peers()?;
        let x25519 = origin(&cert, &TLS13, &[kx_group::X25519MLKEM768])?;
        let p256 = origin(&cert, &TLS13, &[kx_group::SECP256R1MLKEM768])?;
        let mixed = origin(
            &cert,
            &TLS13,
            &[
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP256R1MLKEM768,
            ],
        )?;
        for (client, alpn) in clients.with_expected_alpn() {
            check_handshake(
                client,
                alpn,
                &x25519,
                Some(NamedGroup::X25519MLKEM768),
                HandshakeKind::Full,
            )
            .await?;
            for server in [&p256, &mixed] {
                check_handshake(
                    client,
                    alpn,
                    server,
                    Some(NamedGroup::secp256r1MLKEM768),
                    HandshakeKind::FullWithHelloRetryRequest,
                )
                .await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn prefers_standalone_ml_kem_when_the_origin_has_no_hybrid() -> Result<()> {
        let (clients, cert) = peers()?;
        for (client, alpn) in clients.with_expected_alpn() {
            for pq in [kx_group::MLKEM1024, kx_group::MLKEM768] {
                let server = origin(&cert, &TLS13, &[kx_group::X25519, pq])?;
                check_handshake(
                    client,
                    alpn,
                    &server,
                    Some(pq.name()),
                    HandshakeKind::FullWithHelloRetryRequest,
                )
                .await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn supports_classical_tls12_and_session_resumption() -> Result<()> {
        let (clients, cert) = peers()?;
        for (client, alpn) in clients.with_expected_alpn() {
            let server = origin(&cert, &TLS12, &[kx_group::X25519])?;
            check_handshake(
                client,
                alpn,
                &server,
                Some(NamedGroup::X25519),
                HandshakeKind::Full,
            )
            .await?;
            // TLS 1.2 reuses the master secret on resumption.
            check_handshake(client, alpn, &server, None, HandshakeKind::Resumed).await?;
        }
        Ok(())
    }
}
