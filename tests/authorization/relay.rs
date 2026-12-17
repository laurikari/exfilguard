use std::fs;
use std::os::unix::fs::PermissionsExt;

use exfilguard::settings::RelaySettings;
use rustls::pki_types::{PrivateKeyDer, ServerName, pem::PemObject};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::*;

struct Relay {
    settings: RelaySettings,
    connector: TlsConnector,
    roots: RootCertStore,
    _dir: TempDir,
}

impl Relay {
    fn new() -> Result<Self> {
        let dir = TempDir::new()?;
        let identity = make_service_tls(&dir)?;
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let cert = dir.path().join("relay.pem");
        let key = dir.path().join("relay.key");
        fs::write(&cert, server.cert.pem())?;
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o644))?;
        fs::write(&key, server.signing_key.serialize_pem())?;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
        let mut roots = RootCertStore::empty();
        roots.add(server.cert.der().clone())?;
        let client = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(&fs::read(
                identity.client_cert_path,
            )?)?],
            PrivateKeyDer::from_pem_slice(&fs::read(identity.client_key_path)?)?,
        )?;
        let settings = RelaySettings {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, support::find_free_port()?)),
            cert,
            key,
            client_ca_cert: identity.ca_path,
        };
        Ok(Self {
            settings,
            connector: TlsConnector::from(Arc::new(client)),
            roots,
            _dir: dir,
        })
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>> {
        let socket = TcpStream::connect(self.settings.listen).await?;
        Ok(self
            .connector
            .connect(ServerName::try_from("localhost")?, socket)
            .await?)
    }

    async fn bind(&self, token: &str) -> Result<TlsStream<TcpStream>> {
        let mut stream = self.connect().await?;
        stream.write_u16(token.len().try_into()?).await?;
        stream.write_all(token.as_bytes()).await?;
        Ok(stream)
    }
}

#[derive(Default)]
struct RecordingResolver(std::sync::Mutex<Vec<String>>);

#[async_trait::async_trait]
impl exfilguard::proxy::UpstreamResolver for RecordingResolver {
    async fn resolve_filtered(
        &self,
        host: &str,
        port: u16,
        _: Duration,
        _: &'static str,
    ) -> Result<exfilguard::proxy::FilteredAddresses> {
        self.0.lock().unwrap().push(host.to_owned());
        Ok(exfilguard::proxy::FilteredAddresses {
            allowed: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))],
            filtered_private: 0,
        })
    }
}

#[tokio::test]
async fn disconnected_relay_does_not_dispatch_after_token_mode_approval() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let scope = format!("http://{}/**", origin.addr);
    let services = AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW"}])).await?;
    let authorization = services.settings();
    let (clients, policies) = delegated_config(&scope);
    let relay = Relay::new()?;
    let settings = relay.settings.clone();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |config| {
            config.authorization = Some(authorization);
            config.relay = Some(settings);
        })
        .spawn()
        .await?;
    let mut client = relay.bind(DELAYED_TOKEN).await?;
    client
        .write_all(proxy_get(&origin.addr.to_string(), "/download", None).as_bytes())
        .await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while services.policy_calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    drop(client);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn expired_grant_does_not_start_credentialed_upload() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let scope = format!("http://{}/**", origin.addr);
    let services =
        AuthorizationFixture::spawn_with_body_access(scope.clone(), BodyAccess::BoundedPayload)
            .await?;
    let authorization = services.settings();
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["local"])
        .policy(PolicySpec::new("local").rule(RuleSpec::allow(&["POST"], &scope)))
        .render();
    let clients = with_delegated_authorization(clients, &scope, BodyAccess::BoundedPayload);
    let relay = Relay::new()?;
    let settings = relay.settings.clone();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |config| {
            config.authorization = Some(authorization);
            config.relay = Some(settings);
        })
        .spawn()
        .await?;
    let mut client = relay.bind(EXPIRING_TOKEN).await?;
    client
        .write_all(
            format!(
                "POST http://{}/upload HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\n\r\n",
                origin.addr, origin.addr,
            )
            .as_bytes(),
        )
        .await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while services.policy_calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    client.write_all(b"body").await?;
    let response = read_http_response_with_length(&mut client).await?;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn destination_policy_isolates_hosts_leases_and_redirects_before_dns() -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let resolver = Arc::new(RecordingResolver::default());
    let services = AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW"}])).await?;
    let mut authorization = services.settings();
    authorization.services[0].policy_mode = PolicyMode::Destination;
    let (clients, policies) = delegated_config(&format!("http://*:{port}/**"));
    let relay = Relay::new()?;
    let settings = relay.settings.clone();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_resolver(resolver.clone())
        .with_settings(move |config| {
            config.authorization = Some(authorization);
            config.relay = Some(settings);
        })
        .spawn()
        .await?;
    let a = format!("A.Example.:{port}");
    let b = format!("b.example:{port}");
    let location = format!("http://{b}/download?x=%2F&x=2");
    for token in [AUTHORIZATION_TOKEN, "second-lease"] {
        let mut client = relay.bind(token).await?;
        client
            .write_all(proxy_get(&a, "/download", None).as_bytes())
            .await?;
        let (mut origin, _) =
            tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
        let head = read_until_double_crlf(&mut origin).await?;
        assert!(head.starts_with("GET /download HTTP/1.1"));
        assert!(!head.contains(token));
        origin
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npart")
            .await?;
        assert!(
            read_until_double_crlf(&mut client)
                .await?
                .starts_with("HTTP/1.1 200")
        );
        let mut bytes = [0; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut bytes)).await??;
        assert_eq!(&bytes, b"part");
        origin.write_all(b"rest").await?;
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"rest");

        client
            .write_all(proxy_get(&a, "/redirect", None).as_bytes())
            .await?;
        assert!(
            read_until_double_crlf(&mut origin)
                .await?
                .starts_with("GET /redirect ")
        );
        origin
            .write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let redirect = read_http_response_with_length(&mut client).await?;
        assert!(redirect.starts_with("HTTP/1.1 302"));
        assert!(redirect.contains(&location));

        let mut follow = relay.bind(token).await?;
        follow
            .write_all(proxy_get(&b, "/download?x=%2F&x=2", None).as_bytes())
            .await?;
        assert!(
            read_http_response_with_length(&mut follow)
                .await?
                .starts_with("HTTP/1.1 403")
        );
        client
            .write_all(proxy_get(&b, "/other", None).as_bytes())
            .await?;
        assert!(
            read_http_response_with_length(&mut client)
                .await?
                .starts_with("HTTP/1.1 403")
        );
    }
    assert_eq!(*resolver.0.lock().unwrap(), ["a.example", "a.example"]);
    {
        let requests = services.policy_requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        for (pair, token) in requests
            .as_chunks::<2>()
            .0
            .iter()
            .zip([AUTHORIZATION_TOKEN, "second-lease"])
        {
            for (call, host) in pair.iter().zip(["a.example", "b.example"]) {
                assert_eq!(call["authorization_token"], token);
                assert_eq!(call["source_ip"], "127.0.0.1");
                assert_eq!(
                    call["context"],
                    json!({"kind":"http","host":host,"port":port})
                );
            }
        }
    }
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn relay_requires_mtls_and_a_single_valid_lease_even_with_anonymous_access() -> Result<()> {
    let capture = LogCapture::new("info").await;
    let origin = Http1Origin::spawn().await?;
    let services = AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW"}])).await?;
    let mut authorization = services.settings();
    authorization.services[0].policy_mode = PolicyMode::Destination;
    let relay = Relay::new()?;
    let settings = relay.settings.clone();
    let (_, policies) = delegated_config(&format!("http://{}/**", origin.addr));
    let anonymous = "[[client]]\nname='node'\nfallback=true\npolicies=['local']\n";
    let clients = format!(
        "{anonymous}\n[[client]]\nname='lease'\ncidr='127.0.0.0/8'\npolicies=['local']\nauthorization_service='{AUTHORIZATION_SERVICE}'"
    );
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |config| {
            config.authorization = Some(authorization);
            config.relay = Some(settings);
            config.request_header_timeout = 1;
        })
        .spawn()
        .await?;
    let authority = origin.addr.to_string();
    let request = proxy_get(&authority, "/proxy-secret-path", None);
    let mut frame = (AUTHORIZATION_TOKEN.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(AUTHORIZATION_TOKEN.as_bytes());
    frame.extend_from_slice(request.as_bytes());
    let unauthenticated = TlsConnector::from(support::build_client_tls(relay.roots.clone())?);
    if let Ok(mut tls) = unauthenticated
        .connect(
            ServerName::try_from("localhost")?,
            TcpStream::connect(relay.settings.listen).await?,
        )
        .await
    {
        let _ = tls.write_all(&frame).await;
        assert_closed(&mut tls).await?;
    }
    for bytes in [
        &[][..],
        &[0, 0],
        &[0xff, 0xff],
        &[0, 3, b'a'],
        &[0, 1, 0xff],
        &[0, 3, b'a', b' ', b'b'],
        request.as_bytes(),
    ] {
        let mut tls = relay.connect().await?;
        tls.write_all(bytes).await?;
        if bytes.is_empty() || bytes == [0, 3, b'a'] {
            tls.shutdown().await?;
        }
        assert_closed(&mut tls).await?;
    }
    let mut incomplete = relay.connect().await?;
    incomplete.write_u8(0).await?;
    assert_closed(&mut incomplete).await?;
    for token in [AUTHORIZATION_TOKEN, "other"] {
        let mut tls = relay.bind(AUTHORIZATION_TOKEN).await?;
        tls.write_all(proxy_get(&authority, "/attempt", Some(token)).as_bytes())
            .await?;
        let denied = read_http_response_with_length(&mut tls).await?;
        assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
        assert!(!denied.contains("Proxy-Authenticate"));
    }
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 0);
    let mut malformed = relay.bind(AUTHORIZATION_TOKEN).await?;
    malformed
        .write_all(b"GET /download HTTP/1.1\r\nHost: invalid.example/?host-secret=marker\r\n\r\n")
        .await?;
    let malformed_response = read_http_response_with_length(&mut malformed).await?;
    assert!(
        malformed_response.starts_with("HTTP/1.1 400"),
        "{malformed_response}"
    );
    let mut invalid = relay.bind("inactive-lease").await?;
    invalid.write_all(request.as_bytes()).await?;
    let denial = read_http_response_with_length(&mut invalid).await?;
    assert!(denial.starts_with("HTTP/1.1 403"), "{denial}");
    assert!(!denial.contains("inactive-lease"));
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);

    let mut tls = relay.connect().await?;
    tls.write_all(&frame).await?;
    let response = read_http_response_with_length(&mut tls).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("proxy-authorization=<missing>"));
    assert!(!response.contains(AUTHORIZATION_TOKEN));
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 2);
    let logs = capture.text();
    assert!(
        !logs.contains(AUTHORIZATION_TOKEN)
            && !logs.contains("inactive-lease")
            && !logs.contains("host-secret=marker")
            && !logs.contains("proxy-secret-path"),
        "{logs}"
    );

    let mut ordinary = harness.connect().await?;
    ordinary
        .write_all(proxy_get(&authority, "/normal", Some(AUTHORIZATION_TOKEN)).as_bytes())
        .await?;
    assert!(
        read_http_response_with_length(&mut ordinary)
            .await?
            .starts_with("HTTP/1.1 200")
    );
    harness.reload(anonymous, &policies)?;
    assert_closed(&mut tls).await?;
    let mut unmapped = relay.bind(AUTHORIZATION_TOKEN).await?;
    unmapped.write_all(request.as_bytes()).await?;
    assert_closed(&mut unmapped).await?;
    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    harness.shutdown().await;
    Ok(())
}

async fn assert_closed(tls: &mut TlsStream<TcpStream>) -> Result<()> {
    let result = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut [0u8; 1])).await?;
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "unexpected response {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn inactive_relay_lease_takes_precedence_over_connect_policy_denial() -> Result<()> {
    let services = AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW"}])).await?;
    let authorization = services.settings();
    let relay = Relay::new()?;
    let settings = relay.settings.clone();
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["local"])
        .policy(
            PolicySpec::new("local").rule(
                RuleSpec::deny(&["ANY"], "https://blocked.test/**")
                    .status(470)
                    .body("local denial"),
            ),
        )
        .render();
    let clients = format!("{clients}\nauthorization_service = \"{AUTHORIZATION_SERVICE}\"\n");
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |config| {
            config.authorization = Some(authorization);
            config.relay = Some(settings);
        })
        .spawn()
        .await?;

    for (token, status) in [("inactive-lease", 403), (AUTHORIZATION_TOKEN, 470)] {
        let mut client = relay.bind(token).await?;
        client
            .write_all(b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
            .await?;
        let response = read_http_response_with_length(&mut client).await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        assert_eq!(response.contains("local denial"), status == 470);
        assert!(
            !response
                .to_ascii_lowercase()
                .contains("proxy-authenticate:")
        );
    }
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn relay_connect_uses_one_destination_lookup_and_rejects_inner_credentials() -> Result<()> {
    let dirs = TestDirs::new()?;
    let ca = CertificateAuthority::load_builtin(&dirs.ca_dir)?;
    let origin = H2Origin::spawn(&ca).await?;
    let port = origin.addr.port();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.root_certificate_der().to_vec()))?;
    let services =
        AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW","methods":["GET"]}]))
            .await?;
    let mut authorization = services.settings();
    authorization.services[0].policy_mode = PolicyMode::Destination;
    let relay = Relay::new()?;
    let settings = relay.settings.clone();
    let (clients, policies) = delegated_config(&format!("https://*:{port}/**"));
    let resolver = Arc::new(RecordingResolver::default());
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_proxy_root_store(roots)
        .with_resolver(resolver.clone())
        .with_settings(move |config| {
            config.authorization = Some(authorization);
            config.relay = Some(settings);
        })
        .spawn()
        .await?;
    let tls = harness
        .connect_bumped_tls(
            relay.bind(AUTHORIZATION_TOKEN).await?,
            "localhost",
            port,
            ClientProtocols::Http2Only,
            "",
        )
        .await?;
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);
    for supplied in [false, true] {
        let mut request = http::Request::get(format!("https://localhost:{port}/download"));
        if supplied {
            request = request.header(
                http::header::PROXY_AUTHORIZATION,
                format!("ExfilGuard {AUTHORIZATION_TOKEN}"),
            );
        }
        let (response, _) = sender.send_request(request.body(())?, true)?;
        let response = response.await?;
        if supplied {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(
                !response
                    .headers()
                    .contains_key(http::header::PROXY_AUTHENTICATE)
            );
        } else {
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                read_h2_body(response.into_body())
                    .await?
                    .contains("authorization=<missing>")
            );
        }
    }
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    let mut denied = relay.bind(AUTHORIZATION_TOKEN).await?;
    denied
        .write_all(
            format!("CONNECT b.example:{port} HTTP/1.1\r\nHost: b.example:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    assert!(
        read_http_response_with_length(&mut denied)
            .await?
            .starts_with("HTTP/1.1 403")
    );
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        services.policy_requests.lock().unwrap()[1]["context"],
        json!({"host":"b.example","kind":"connect","port":port})
    );
    assert_eq!(*resolver.0.lock().unwrap(), ["localhost"]);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    task.abort();
    harness.shutdown().await;
    Ok(())
}
