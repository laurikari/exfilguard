mod authorization;
#[path = "authorization/relay.rs"]
mod relay;
mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use exfilguard::config::BodyAccess;
use exfilguard::settings::{AuthorizationClientCertificateSettings, PolicyMode, ProxyProtocolMode};
use exfilguard::tls::ca::CertificateAuthority;
use futures::future::poll_fn;
use h2::server::SendResponse;
use http::{Method, StatusCode, Uri};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use authorization::{
    AUTHORIZATION_SERVICE, AUTHORIZATION_TOKEN, AuthorizationFixture, CREDENTIAL_REFERENCE,
    DELAYED_TOKEN, EARLY_H2_BODY_SIZE, EXPIRING_TOKEN, PROTECTED_VALUE, REFLECTED_TOKEN,
    finalized_fingerprint, json_bytes, make_service_tls, proxy_authorization,
    with_delegated_authorization,
};
use support::{
    ClientProtocols, LogCapture, PolicySpec, ProxyHarnessBuilder, RuleSpec, TestConfigBuilder,
    TestDirs, build_upstream_h2_tls_config, read_http_response_with_length, read_until_double_crlf,
};

#[tokio::test]
async fn anonymous_password_and_lease_clients_share_one_source() -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let origin = Http1Origin::spawn().await?;
    let scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let services = AuthorizationFixture::spawn(scope.clone()).await?;
    let base = format!("http://127.0.0.1:{}", origin.addr.port());
    let (_, policies) = TestConfigBuilder::new()
        .policy(
            PolicySpec::new("node").rule(RuleSpec::allow(&["GET"], format!("{base}/ubuntu/**"))),
        )
        .policy(PolicySpec::new("workload").rule(RuleSpec::allow(&["GET"], format!("{base}/**"))))
        .policy(
            PolicySpec::new("password")
                .rule(RuleSpec::allow(&["GET"], format!("{base}/password/**"))),
        )
        .render();
    let lease = with_delegated_authorization(
        "[[client]]\nname='lease'\ncidr='127.0.0.0/8'\npolicies=['workload']\n".into(),
        &scope,
        BodyAccess::None,
    );
    let clients = format!(
        "{lease}\n[[client]]\nname='node'\nfallback=true\npolicies=['node']\n\n[[client]]\nname='agent'\ncidr='127.0.0.0/8'\npolicies=['password']\npassword_hash='$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie'\n"
    );
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .with_tls_proxy()
        .spawn()
        .await?;
    let password = format!(
        "Proxy-Authorization: Basic {}\r\n",
        STANDARD.encode("agent:correctbatteryhorsestapler")
    );
    let token = format!("Proxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\n");
    for (path, header, status) in [
        ("/ubuntu/package", "", "200"),
        ("/credential", "", "407"),
        ("/password/api", password.as_str(), "200"),
        ("/credential", token.as_str(), "200"),
        (
            "/ubuntu/package",
            "Proxy-Authorization: ExfilGuard invalid-token\r\n",
            "407",
        ),
        ("/ubuntu/package", password.as_str(), "403"),
    ] {
        let mut stream = harness.connect_tls().await?;
        stream.write_all(format!("GET {base}{path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{header}Connection: close\r\n\r\n", origin.addr.port()).as_bytes()).await?;
        let response = read_http_response_with_length(&mut stream).await?;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{path}: {response}"
        );
        if path == "/credential" && header.is_empty() {
            assert!(
                response.contains(
                    "Proxy-Authenticate: Basic realm=\"exfilguard\", charset=\"UTF-8\"\r\n"
                )
            );
            assert!(response.contains("Proxy-Authenticate: ExfilGuard\r\n"));
        }
        if status == "200" {
            assert!(response.contains("proxy-authorization=<missing>"));
        }
        if header == token {
            assert!(response.contains(PROTECTED_VALUE));
        }
    }
    harness.shutdown().await;
    Ok(())
}

struct H2Origin {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl H2Origin {
    async fn spawn(ca: &CertificateAuthority) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let tls = build_upstream_h2_tls_config(ca, "localhost")?;
        let accepts = Arc::new(AtomicUsize::new(0));
        let accept_counter = accepts.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accept_counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = TlsAcceptor::from(tls.clone());
                tokio::spawn(async move {
                    if let Err(error) = serve_h2_origin(stream, acceptor).await {
                        tracing::debug!(%error, "H2 origin fixture connection ended");
                    }
                });
            }
        });
        Ok(Self {
            addr,
            accepts,
            task,
        })
    }
}

impl Drop for H2Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Http1Origin {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Http1Origin {
    async fn spawn() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let requests = Arc::new(AtomicUsize::new(0));
        let request_counter = requests.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let request_counter = request_counter.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve_http1_origin(&mut stream, request_counter).await {
                        tracing::debug!(%error, "HTTP/1 origin fixture connection ended");
                    }
                });
            }
        });
        Ok(Self {
            addr,
            requests,
            task,
        })
    }
}

impl Drop for Http1Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorization_service_enforces_literal_queries_and_presence() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let base = format!("http://127.0.0.1:{}", origin.addr.port());
    let services = AuthorizationFixture::spawn_with_rules(json!([
        {"action": "ALLOW", "methods": ["GET"], "url_pattern": format!("{base}/download?file=allowed.md")},
        {"action": "ALLOW", "methods": ["GET"], "url_pattern": format!("{base}/empty?")},
        {"action": "ALLOW", "methods": ["GET"], "url_pattern": format!("{base}/absent"), "query_present": false},
        {"action": "ALLOW", "methods": ["GET"], "url_pattern": format!("{base}/present"), "query_present": true}
    ]))
    .await?;
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["queries"])
        .policy(PolicySpec::new("queries").rule(RuleSpec::allow(&["GET"], format!("{base}/**"))))
        .render();
    let clients = format!("{clients}authorization_service = \"{AUTHORIZATION_SERVICE}\"\n");
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .spawn()
        .await?;
    let mut forwarded = 0;
    for absolute in [false, true] {
        for (path, allowed) in [
            ("/download?file=allowed.md", true),
            ("/download?file=private.md", false),
            ("/download?file=allowed.md&extra=yes", false),
            ("/download?file=%61llowed.md", false),
            ("/download", false),
            ("/empty?", true),
            ("/empty", false),
            ("/absent", true),
            ("/absent?", false),
            ("/present?", true),
            ("/present?anything", true),
            ("/present", false),
        ] {
            let target = if absolute {
                format!("{base}{path}")
            } else {
                path.to_string()
            };
            let mut client = TcpStream::connect(harness.addr).await?;
            client.write_all(format!(
                "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
                origin.addr.port(),
            ).as_bytes()).await?;
            let response = read_http_response_with_length(&mut client).await?;
            let expected = if allowed { "200" } else { "403" };
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "{target}: {response}"
            );
            if allowed {
                forwarded += 1;
                assert!(response.contains(&format!("path={path}\n")), "{response}");
            }
            assert_eq!(origin.requests.load(Ordering::SeqCst), forwarded);
        }
    }
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credential_limits_enforce_queries_before_preparing_credentials() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let services = AuthorizationFixture::spawn(scope.clone()).await?;
    let mut forwarded = 0;
    for (suffix, presence) in [("?file=allowed.md", true), ("", false), ("", true)] {
        let (clients, policies) = TestConfigBuilder::new()
            .default_client(&["queries"])
            .policy(PolicySpec::new("queries").rule(RuleSpec::allow(&["GET"], &scope)))
            .render();
        let clients =
            with_delegated_authorization(clients, &format!("{scope}{suffix}"), BodyAccess::None);
        let clients = format!("{clients}query_present = {presence}\n");
        let authorization = services.settings();
        let harness = ProxyHarnessBuilder::new(&clients, &policies)?
            .with_settings(move |settings| settings.authorization = Some(authorization))
            .spawn()
            .await?;
        for query in [
            "",
            "?",
            "?file=private.md",
            "?file=allowed.md&extra=yes",
            "?file=allowed.md",
        ] {
            let allowed = if suffix.is_empty() {
                presence != query.is_empty()
            } else {
                query == suffix
            };
            let mut client = TcpStream::connect(harness.addr).await?;
            client.write_all(format!(
                "GET {scope}{query} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
                origin.addr.port(),
            ).as_bytes()).await?;
            let response = read_http_response_with_length(&mut client).await?;
            let expected = if allowed { "200" } else { "403" };
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "scope={scope}{suffix}, presence={presence}, query={query}: {response}"
            );
            if allowed {
                forwarded += 1;
                assert!(response.contains(&format!("path=/credential{query}\n")));
                assert!(response.contains(PROTECTED_VALUE));
            }
            assert_eq!(services.credential_calls.load(Ordering::SeqCst), forwarded);
            assert_eq!(origin.requests.load(Ordering::SeqCst), forwarded);
        }
        harness.shutdown().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credential_trace_is_denied_before_credential_retrieval_and_forwarding() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let base = format!("http://127.0.0.1:{}", origin.addr.port());
    let scope = format!("{base}/credential");
    for methods in [None, Some(json!(["ANY"])), Some(json!(["GET", "TRACE"]))] {
        let mut rules = json!([
            {
                "action": "ALLOW",
                "url_pattern": scope,
                "credential": {
                    "credential_reference": CREDENTIAL_REFERENCE,
                    "protected_headers": ["authorization"],
                    "body_access": "none"
                }
            },
            {"action": "ALLOW", "url_pattern": format!("{base}/plain")}
        ]);
        let mut method_setting = String::new();
        if let Some(methods) = methods {
            method_setting = format!("methods = {methods}\n");
            for rule in rules.as_array_mut().unwrap() {
                rule["methods"] = methods.clone();
            }
        }
        let services = AuthorizationFixture::spawn_with_rules(rules).await?;
        let clients = with_delegated_authorization(
            "[[client]]\nname='delegated'\nfallback=true\npolicies=['trace']\n".into(),
            &scope,
            BodyAccess::None,
        );
        let policies = format!(
            "[[policy]]\nname='trace'\n[[policy.rule]]\naction='ALLOW'\n{method_setting}url_pattern='{base}/**'\n"
        );
        let authorization = services.settings();
        let harness = ProxyHarnessBuilder::new(&clients, &policies)?
            .with_settings(move |settings| settings.authorization = Some(authorization))
            .spawn()
            .await?;
        let forwarded_before = origin.requests.load(Ordering::SeqCst);
        for method in ["TRACE", "trace", "TrAcE"] {
            let mut client = harness.connect().await?;
            client.write_all(format!(
                "{method} {scope} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
                origin.addr.port(),
            ).as_bytes()).await?;
            let response = read_http_response_with_length(&mut client).await?;
            assert!(response.starts_with("HTTP/1.1 403"), "{response}");
            assert!(!response.contains(PROTECTED_VALUE), "{response}");
            assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
            assert_eq!(origin.requests.load(Ordering::SeqCst), forwarded_before);
        }
        // The same grant still permits ordinary credential use and credential-free TRACE.
        for (method, path, expected_authorization) in [
            ("GET", "credential", PROTECTED_VALUE),
            ("TRACE", "plain", "<missing>"),
        ] {
            let mut client = harness.connect().await?;
            client.write_all(format!(
                "{method} {base}/{path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
                origin.addr.port(),
            ).as_bytes()).await?;
            let response = read_http_response_with_length(&mut client).await?;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.contains(&format!("authorization={expected_authorization}\n")));
        }
        assert_eq!(services.credential_calls.load(Ordering::SeqCst), 1);
        assert_eq!(origin.requests.load(Ordering::SeqCst), forwarded_before + 2);
        harness.shutdown().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alternate_ipv6_spelling_is_denied_before_credential_retrieval() -> Result<()> {
    // Rejection must happen before any upstream connection, so no IPv6 listener is needed.
    let scope = "http://[2001:db8::1]:8443/**";
    let services = AuthorizationFixture::spawn(scope.to_string()).await?;
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["ipv6"])
        .policy(PolicySpec::new("ipv6").rule(RuleSpec::allow(&["GET"], scope)))
        .render();
    let clients = with_delegated_authorization(clients, scope, BodyAccess::None);
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .spawn()
        .await?;
    for authority in [
        "[2001:DB8::1]:8443",
        "[2001:0db8::1]:8443",
        "[2001:db8:0:0:0:0:0:1]:8443",
    ] {
        for absolute in [false, true] {
            let target = if absolute {
                format!("http://{authority}/credential")
            } else {
                "/credential".to_string()
            };
            let mut client = harness.connect().await?;
            client.write_all(format!(
                "GET {target} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
            ).as_bytes()).await?;
            let response = read_http_response_with_length(&mut client).await?;
            assert!(response.starts_with("HTTP/1.1 403"), "{response}");
            assert!(
                response.contains("request blocked by credential policy"),
                "{response}"
            );
            assert!(!response.contains(PROTECTED_VALUE), "{response}");
            assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
        }
    }
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorization_service_rejects_an_untrusted_server_certificate() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let services = AuthorizationFixture::spawn(credential_scope.clone()).await?;
    let unrelated_ca_dir = TempDir::new()?;
    let unrelated_tls = make_service_tls(&unrelated_ca_dir)?;
    let mut authorization = services.settings();
    authorization.services[0].server_ca_cert = unrelated_tls.ca_path;

    let policy_name = "allow-untrusted-service-origin";
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(PolicySpec::new(policy_name).rule(RuleSpec::allow(
            &["GET"],
            format!("http://127.0.0.1:{}/**", origin.addr.port()),
        )))
        .render();
    let clients = with_delegated_authorization(clients, &credential_scope, BodyAccess::None);
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .with_tls_proxy()
        .spawn()
        .await?;

    let mut downstream = harness.connect_tls().await?;
    downstream
        .write_all(
            format!(
                "GET {credential_scope} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
                origin.addr.port(),
            )
            .as_bytes(),
        )
        .await?;
    let response = read_http_response_with_length(&mut downstream).await?;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(
        response.contains("authorization service failed"),
        "{response}"
    );
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 0);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_proxy_binds_token_applies_credentials_and_bypasses_cache() -> Result<()> {
    let log_capture = LogCapture::new("info").await;
    let mut dirs = TestDirs::new()?;
    dirs.enable_cache_dir()?;
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let services = AuthorizationFixture::spawn(credential_scope.clone()).await?;

    let policy_name = "allow-http-integration-origin";
    let policy = PolicySpec::new(policy_name).rule(
        RuleSpec::allow(
            &["GET"],
            format!("http://127.0.0.1:{}/**", origin.addr.port()),
        )
        .cache_enabled(),
    );
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients = with_delegated_authorization(clients, &credential_scope, BodyAccess::None);
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .spawn()
        .await?;

    for (token_header, expected_status) in [
        (String::new(), "HTTP/1.1 407"),
        (
            format!("Proxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\n"),
            "HTTP/1.1 501",
        ),
    ] {
        let mut client = TcpStream::connect(harness.addr).await?;
        client.write_all(format!(
            "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{token_header}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            origin.addr.port(), origin.addr.port(),
        ).as_bytes()).await?;
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            read_http_response_with_length(&mut client),
        )
        .await??;
        assert!(response.starts_with(expected_status), "{response}");
        assert_eq!(services.policy_calls.load(Ordering::SeqCst), 0);
        assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
        assert_eq!(origin.requests.load(Ordering::SeqCst), 0);
    }

    let mut downstream = TcpStream::connect(harness.addr).await?;
    let first = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: keep-alive\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    downstream.write_all(first.as_bytes()).await?;
    downstream.flush().await?;
    let first_response = read_http_response_with_length(&mut downstream).await?;
    assert!(
        first_response.starts_with("HTTP/1.1 200"),
        "{first_response}"
    );
    assert!(
        first_response.contains(&format!("authorization={PROTECTED_VALUE}")),
        "{first_response}"
    );
    assert!(first_response.contains("proxy-authorization=<missing>"));

    // The token is bound to the downstream connection, so the client need not repeat the header.
    let second = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    downstream.write_all(second.as_bytes()).await?;
    downstream.flush().await?;
    let second_response = read_http_response_with_length(&mut downstream).await?;
    assert!(
        second_response.starts_with("HTTP/1.1 200"),
        "{second_response}"
    );
    assert!(
        second_response.contains(&format!("authorization={PROTECTED_VALUE}")),
        "{second_response}"
    );

    let mut rejected = TcpStream::connect(harness.addr).await?;
    let request = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nAuthorization: Bearer client-value\r\nConnection: close\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    rejected.write_all(request.as_bytes()).await?;
    rejected.flush().await?;
    let rejected_response = read_http_response_with_length(&mut rejected).await?;
    assert!(
        rejected_response.starts_with("HTTP/1.1 403"),
        "{rejected_response}"
    );
    assert!(
        rejected_response.contains("request blocked by credential policy"),
        "{rejected_response}"
    );

    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        services.policy_requests.lock().unwrap()[0],
        json!({
            "authorization_token": AUTHORIZATION_TOKEN,
            "audience": "integration-audience",
            "source_ip": "127.0.0.1"
        })
    );
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        2,
        "credential-bearing responses must not be served from the shared cache"
    );
    let logs = log_capture.text();
    assert!(!logs.contains(AUTHORIZATION_TOKEN), "{logs}");
    assert!(!logs.contains(PROTECTED_VALUE), "{logs}");

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vault_issued_client_certificate_authenticates_to_authorization_service() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let mut services = AuthorizationFixture::spawn(credential_scope.clone()).await?;
    let (vault, vault_task) = services.spawn_vault_signer().await?;

    let policy_name = "allow-vault-client-certificate-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["GET"],
        format!("http://127.0.0.1:{}/**", origin.addr.port()),
    ));
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients = with_delegated_authorization(clients, &credential_scope, BodyAccess::None);
    let mut authorization = services.settings();
    authorization.services[0].client_certificate = AuthorizationClientCertificateSettings::Vault {
        role: "authorization-client".to_string(),
        common_name: "exfilguard-integration".to_string(),
    };
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| {
            settings.vault = Some(vault);
            settings.authorization = Some(authorization);
        })
        .with_tls_proxy()
        .spawn()
        .await?;
    vault_task.await??;

    let mut downstream = harness.connect_tls().await?;
    let request = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    downstream.write_all(request.as_bytes()).await?;
    downstream.flush().await?;
    let response = read_http_response_with_length(&mut downstream).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains(&format!("authorization={PROTECTED_VALUE}")));
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 1);

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn static_and_delegated_clients_share_one_listener() -> Result<()> {
    let dirs = TestDirs::new()?;
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let services = AuthorizationFixture::spawn(credential_scope.clone()).await?;
    let policy_name = "allow-mixed-client-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["GET"],
        format!("http://127.0.0.1:{}/**", origin.addr.port()),
    ));
    let (_, policies) = TestConfigBuilder::new().policy(policy).render();
    let clients = format!(
        r#"[[client]]
name = "delegated"
cidr = "192.0.2.0/24"
policies = ["{policy_name}"]
authorization_service = "{AUTHORIZATION_SERVICE}"

[[client.credential_limit]]
credential_reference = "{CREDENTIAL_REFERENCE}"
origin_scope = "{credential_scope}"
protected_headers = ["authorization"]

[[client]]
name = "static"
policies = ["{policy_name}"]
fallback = true
"#
    );
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_settings(move |settings| {
            settings.authorization = Some(authorization);
            settings.proxy_protocol = ProxyProtocolMode::Required;
            settings.proxy_protocol_allowed_cidrs = Some(vec!["127.0.0.0/8".parse().unwrap()]);
        })
        .with_tls_proxy()
        .spawn()
        .await?;

    let request = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );

    let mut static_client = harness
        .connect_tls_with_proxy_header(b"PROXY TCP4 198.51.100.10 192.0.2.1 5555 3128\r\n")
        .await?;
    static_client.write_all(request.as_bytes()).await?;
    let response = read_http_response_with_length(&mut static_client).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("authorization=<missing>"), "{response}");
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 0);

    let mut missing_token = harness
        .connect_tls_with_proxy_header(b"PROXY TCP4 192.0.2.10 192.0.2.1 5555 3128\r\n")
        .await?;
    missing_token.write_all(request.as_bytes()).await?;
    let response = read_http_response_with_length(&mut missing_token).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("authorization=<missing>"), "{response}");
    assert!(!response.contains("Proxy-Authenticate"), "{response}");
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 0);

    let mut delegated_client = harness
        .connect_tls_with_proxy_header(b"PROXY TCP4 192.0.2.10 192.0.2.1 5555 3128\r\n")
        .await?;
    let delegated_request = request.replacen(
        "Connection: close",
        &format!("Proxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close"),
        1,
    );
    delegated_client
        .write_all(delegated_request.as_bytes())
        .await?;
    let response = read_http_response_with_length(&mut delegated_client).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains(&format!("authorization={PROTECTED_VALUE}")),
        "{response}"
    );
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 1);

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_are_routed_to_their_named_authorization_services() -> Result<()> {
    let dirs = TestDirs::new()?;
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/credential", origin.addr.port());
    let first_service = AuthorizationFixture::spawn(credential_scope.clone()).await?;
    let second_service = AuthorizationFixture::spawn(credential_scope.clone()).await?;
    let policy_name = "allow-named-service-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["GET"],
        format!("http://127.0.0.1:{}/**", origin.addr.port()),
    ));
    let (_, policies) = TestConfigBuilder::new().policy(policy).render();
    let clients = format!(
        r#"[[client]]
name = "first"
cidr = "192.0.2.0/24"
policies = ["{policy_name}"]
authorization_service = "first"

[[client.credential_limit]]
credential_reference = "{CREDENTIAL_REFERENCE}"
origin_scope = "{credential_scope}"
protected_headers = ["authorization"]

[[client]]
name = "second"
policies = ["{policy_name}"]
fallback = true
authorization_service = "second"

[[client.credential_limit]]
credential_reference = "{CREDENTIAL_REFERENCE}"
origin_scope = "{credential_scope}"
protected_headers = ["authorization"]
"#
    );
    let mut authorization = first_service.settings();
    authorization.services[0].name = "first".to_string();
    let mut second_settings = second_service.settings();
    second_settings.services[0].name = "second".to_string();
    authorization.services.extend(second_settings.services);
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_settings(move |settings| {
            settings.authorization = Some(authorization);
            settings.proxy_protocol = ProxyProtocolMode::Required;
            settings.proxy_protocol_allowed_cidrs = Some(vec!["127.0.0.0/8".parse().unwrap()]);
        })
        .with_tls_proxy()
        .spawn()
        .await?;

    let request = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nConnection: close\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    for source in ["192.0.2.10", "198.51.100.10"] {
        let mut client = harness
            .connect_tls_with_proxy_header(
                format!("PROXY TCP4 {source} 192.0.2.1 5555 3128\r\n").as_bytes(),
            )
            .await?;
        client.write_all(request.as_bytes()).await?;
        let response = read_http_response_with_length(&mut client).await?;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    assert_eq!(first_service.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(first_service.credential_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_service.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_service.credential_calls.load(Ordering::SeqCst), 1);

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_policy_response_does_not_log_the_token() -> Result<()> {
    let log_capture = LogCapture::new("info").await;
    let dirs = TestDirs::new()?;
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/**", origin.addr.port());
    let services = AuthorizationFixture::spawn(credential_scope.clone()).await?;

    let policy_name = "allow-invalid-policy-response";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["GET"],
        format!("http://127.0.0.1:{}/**", origin.addr.port()),
    ));
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients = with_delegated_authorization(clients, &credential_scope, BodyAccess::None);
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .with_tls_proxy()
        .spawn()
        .await?;

    let mut downstream = harness.connect_tls().await?;
    let request = format!(
        "GET http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {REFLECTED_TOKEN}\r\nConnection: close\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    downstream.write_all(request.as_bytes()).await?;
    downstream.flush().await?;
    let response = read_http_response_with_length(&mut downstream).await?;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(!response.contains("Proxy-Authenticate"), "{response}");
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);

    let logs = log_capture
        .wait_for("error_reason=\"authorization_service_failed\"")
        .await?;
    assert!(logs.contains("invalid_policy_response"), "{logs}");
    assert!(logs.contains("authorization_service_failed"), "{logs}");
    assert!(!logs.contains(REFLECTED_TOKEN), "{logs}");

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunked_body_is_finalized_for_signing_and_forwarded_with_credentials() -> Result<()> {
    let dirs = TestDirs::new()?;
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/**", origin.addr.port());
    let services = AuthorizationFixture::spawn_with_body_access(
        credential_scope.clone(),
        BodyAccess::BoundedPayload,
    )
    .await?;

    let policy_name = "allow-body-integration-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["POST"],
        format!("http://127.0.0.1:{}/**", origin.addr.port()),
    ));
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients =
        with_delegated_authorization(clients, &credential_scope, BodyAccess::BoundedPayload);
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_settings(move |settings| {
            settings.authorization = Some(authorization);
            settings.max_request_body_size = 64;
        })
        .with_tls_proxy()
        .spawn()
        .await?;

    let mut downstream = harness.connect_tls().await?;
    let request = format!(
        "POST http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nsigned\r\n8\r\n payload\r\n0\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    downstream.write_all(request.as_bytes()).await?;
    downstream.flush().await?;
    let response = read_http_response_with_length(&mut downstream).await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains(&format!("authorization={PROTECTED_VALUE}")),
        "{response}"
    );
    assert!(response.contains("payload=signed payload"), "{response}");
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 1);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 1);

    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn body_limit_and_credential_failure_deny_before_origin_request() -> Result<()> {
    let log_capture = LogCapture::new("info").await;
    let dirs = TestDirs::new()?;
    let origin = Http1Origin::spawn().await?;
    let credential_scope = format!("http://127.0.0.1:{}/**", origin.addr.port());
    let services = AuthorizationFixture::spawn_with_body_access(
        credential_scope.clone(),
        BodyAccess::BoundedPayload,
    )
    .await?;

    let policy_name = "allow-failure-integration-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["POST"],
        format!("http://127.0.0.1:{}/**", origin.addr.port()),
    ));
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients =
        with_delegated_authorization(clients, &credential_scope, BodyAccess::BoundedPayload);
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_settings(move |settings| {
            settings.authorization = Some(authorization);
            settings.max_request_body_size = 8;
        })
        .with_tls_proxy()
        .spawn()
        .await?;

    let mut oversized = harness.connect_tls().await?;
    let request = format!(
        "POST http://127.0.0.1:{}/credential HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\ne\r\nsigned payload\r\n0\r\n\r\n",
        origin.addr.port(),
        origin.addr.port(),
    );
    oversized.write_all(request.as_bytes()).await?;
    oversized.flush().await?;
    let response = read_http_response_with_length(&mut oversized).await?;
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);

    let mut credential_failure = harness.connect_tls().await?;
    let request = format!(
        "POST http://127.0.0.1:{}/credential-failure HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsigned",
        origin.addr.port(),
        origin.addr.port(),
    );
    let expected_bytes_in = request.len();
    credential_failure.write_all(request.as_bytes()).await?;
    credential_failure.flush().await?;
    let response = read_http_response_with_length(&mut credential_failure).await?;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(
        response.contains("credential preparation failed"),
        "{response}"
    );
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 1);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 0);

    let logs = log_capture
        .wait_for("error_reason=\"credential_preparation_failed\"")
        .await?;
    harness.shutdown().await;
    let access_log = logs
        .lines()
        .find(|line| {
            line.contains("target=\"access_log\"")
                && line.contains("path=\"/credential-failure\"")
                && line.contains("error_reason=\"credential_preparation_failed\"")
        })
        .with_context(|| format!("credential failure access log missing: {logs}"))?;
    assert!(
        access_log.contains(&format!("bytes_in={expected_bytes_in}")),
        "buffered request body missing from access log: {access_log}"
    );
    Ok(())
}

async fn h2_credential_fixture() -> Result<(support::ProxyHarness, H2Origin, AuthorizationFixture)>
{
    let dirs = TestDirs::new()?;
    let interception_ca = Arc::new(CertificateAuthority::load_builtin(&dirs.ca_dir)?);
    let origin = H2Origin::spawn(&interception_ca).await?;
    let credential_scope = format!("https://*:{}/credential/**", origin.addr.port());
    let services = AuthorizationFixture::spawn_with_rules(json!([
        {
            "action": "ALLOW",
            "methods": ["GET", "POST", "TRACE"],
            "url_pattern": credential_scope,
            "credential": {
                "credential_reference": CREDENTIAL_REFERENCE,
                "protected_headers": ["authorization"],
                "body_access": "bounded_payload"
            }
        },
        {"action": "ALLOW", "methods": ["GET", "POST", "TRACE"]}
    ]))
    .await?;

    let policy_name = "allow-integration-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["GET", "POST", "TRACE"],
        format!("https://*:{}/**", origin.addr.port()),
    ));
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients =
        with_delegated_authorization(clients, &credential_scope, BodyAccess::BoundedPayload);
    let mut proxy_roots = RootCertStore::empty();
    proxy_roots.add(CertificateDer::from(
        interception_ca.root_certificate_der().to_vec(),
    ))?;
    let mut authorization = services.settings();
    authorization.services[0].policy_mode = PolicyMode::Request;
    authorization.max_buffered_body_size = EARLY_H2_BODY_SIZE;
    authorization.max_buffered_body_capacity = 1024 * 1024;
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_proxy_root_store(proxy_roots)
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .spawn()
        .await?;

    Ok((harness, origin, services))
}

#[tokio::test]
async fn expired_h2_upload_is_denied_without_interrupting_an_active_stream() -> Result<()> {
    let (harness, origin, services) = h2_credential_fixture().await?;
    let port = origin.addr.port();
    let tls = harness
        .connect_bumped_tls(
            harness.connect().await?,
            "localhost",
            port,
            ClientProtocols::Http2Only,
            &format!("Proxy-Authorization: ExfilGuard {EXPIRING_TOKEN}\r\n"),
        )
        .await?;
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);

    // Keep an unrelated response open until we finish sending its request body.
    let control = http::Request::post(format!("https://localhost:{port}/stream")).body(())?;
    let (response, mut control_body) = sender.send_request(control, false)?;
    let response = response.await?;
    assert_eq!(response.status(), StatusCode::OK);

    let request =
        http::Request::post(format!("https://localhost:{port}/credential/upload")).body(())?;
    let (denied, mut upload) = sender.send_request(request, false)?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while services.policy_calls.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    upload.send_data(Bytes::from_static(b"body"), true)?;
    let denied = denied.await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_h2_body(denied.into_body()).await?,
        "authorization expired"
    );
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);

    control_body.send_data(Bytes::new(), true)?;
    assert!(
        read_h2_body(response.into_body())
            .await?
            .contains("path=/stream")
    );
    assert_eq!(origin.accepts.load(Ordering::SeqCst), 2);
    task.abort();
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn h2_proxy_credentials_in_trailers_fail_only_the_upload() -> Result<()> {
    let (harness, origin, _services) = h2_credential_fixture().await?;
    let port = origin.addr.port();
    let tls = harness
        .connect_bumped_tls(
            harness.connect().await?,
            "localhost",
            port,
            ClientProtocols::Http2Only,
            &proxy_authorization(),
        )
        .await?;
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let task = tokio::spawn(connection);

    let control = http::Request::post(format!("https://localhost:{port}/stream")).body(())?;
    let (response, mut control_body) = sender.send_request(control, false)?;
    let response = response.await?;
    assert_eq!(response.status(), StatusCode::OK);

    let request = http::Request::post(format!("https://localhost:{port}/upload")).body(())?;
    let (rejected, mut upload) = sender.send_request(request, false)?;
    upload.send_data(Bytes::from_static(b"body"), false)?;
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::PROXY_AUTHORIZATION,
        http::HeaderValue::from_static("Basic abc"),
    );
    upload.send_trailers(trailers)?;
    assert_eq!(rejected.await?.status(), StatusCode::BAD_REQUEST);

    control_body.send_data(Bytes::new(), true)?;
    assert!(
        read_h2_body(response.into_body())
            .await?
            .contains("path=/stream")
    );
    task.abort();
    harness.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inspected_h2_applies_credentials_on_shared_token_connection() -> Result<()> {
    let (harness, origin, services) = h2_credential_fixture().await?;
    let tls = harness
        .connect_bumped_tls(
            TcpStream::connect(harness.addr).await?,
            "localhost",
            origin.addr.port(),
            ClientProtocols::Http2Only,
            &proxy_authorization(),
        )
        .await?;
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let denied = http::Request::get(format!(
        "https://localhost:{}/deny-inner",
        origin.addr.port()
    ))
    .body(())?;
    let (response, _) = sender.send_request(denied, true)?;
    assert_eq!(
        response.await?.status(),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED
    );
    {
        let calls = services.policy_requests.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0]["context"],
            json!({"kind":"connect", "host":"localhost", "port": origin.addr.port()})
        );
        assert_eq!(
            calls[1]["context"],
            json!({"kind":"http", "host":"localhost", "port": origin.addr.port(), "scheme":"https", "method":"GET", "path":"/deny-inner"})
        );
    }
    let credential_uri: Uri = format!(
        "https://localhost:{}/credential/success",
        origin.addr.port()
    )
    .parse()?;
    let trace_request = http::Request::builder()
        .method(Method::TRACE)
        .uri(credential_uri.clone())
        .body(())?;
    let (trace_response, _) = sender.send_request(trace_request, true)?;
    let trace_response = trace_response.await?;
    assert_eq!(trace_response.status(), StatusCode::FORBIDDEN);
    assert!(
        !read_h2_body(trace_response.into_body())
            .await?
            .contains(PROTECTED_VALUE)
    );
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        origin.accepts.load(Ordering::SeqCst),
        1,
        "only CONNECT preflight should have contacted the origin"
    );

    let credential_request = http::Request::builder()
        .method(Method::GET)
        .uri(credential_uri.clone())
        .body(())?;
    let (credential_response, _) = sender.send_request(credential_request, true)?;
    let credential_body = read_h2_body(credential_response.await?.into_body()).await?;
    assert_eq!(
        origin.accepts.load(Ordering::SeqCst),
        2,
        "the first approved request should open a fresh connection"
    );
    let authority = format!("localhost:{}", origin.addr.port());
    assert_eq!(
        credential_body,
        format!(
            "path=/credential/success\nauthorization={PROTECTED_VALUE}\nauthority={authority}\nhost-present=false"
        )
    );

    let early_request = http::Request::builder()
        .method(Method::POST)
        .uri(credential_uri)
        .body(())?;
    let (early_response, mut upload) = sender.send_request(early_request, false)?;
    send_h2_body(&mut upload, vec![b'x'; EARLY_H2_BODY_SIZE]).await?;
    let early_response = tokio::time::timeout(Duration::from_secs(2), early_response)
        .await
        .context("timed out waiting for early finalized HTTP/2 response")??;
    let early_body = read_h2_body(early_response.into_body()).await?;
    assert_eq!(
        early_body,
        format!(
            "path=/credential/success\nauthorization={PROTECTED_VALUE}\nauthority={authority}\nhost-present=false"
        )
    );

    let misdirected_uri: Uri = format!(
        "https://127.0.0.1:{}/credential/success",
        origin.addr.port()
    )
    .parse()?;
    let misdirected_request = http::Request::builder()
        .method(Method::GET)
        .uri(misdirected_uri)
        .body(())?;
    let (misdirected_response, _) = sender.send_request(misdirected_request, true)?;
    let misdirected_response = misdirected_response.await?;
    assert_eq!(
        misdirected_response.status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        read_h2_body(misdirected_response.into_body()).await?,
        "misdirected request"
    );
    assert_eq!(
        services.credential_calls.load(Ordering::SeqCst),
        2,
        "misdirected request must be rejected before credential preparation"
    );

    let shadowing_request = http::Request::builder()
        .method(Method::GET)
        .uri(format!(
            "https://localhost:{}/credential/success",
            origin.addr.port()
        ))
        .header(http::header::AUTHORIZATION, "Bearer client-value")
        .body(())?;
    let (shadowing_response, _) = sender.send_request(shadowing_request, true)?;
    let shadowing_response = shadowing_response.await?;
    assert_eq!(shadowing_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_h2_body(shadowing_response.into_body()).await?,
        "request blocked by credential policy"
    );
    assert_eq!(
        services.credential_calls.load(Ordering::SeqCst),
        2,
        "client protected header must be rejected before credential preparation"
    );

    let failure_uri: Uri = format!(
        "https://localhost:{}/credential/credential-failure",
        origin.addr.port()
    )
    .parse()?;
    let failure_request = http::Request::builder()
        .method(Method::GET)
        .uri(failure_uri)
        .body(())?;
    let (failure_response, _) = sender.send_request(failure_request, true)?;
    let failure_response = failure_response.await?;
    assert_eq!(failure_response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        read_h2_body(failure_response.into_body()).await?,
        "credential preparation failed"
    );

    let plain_uri: Uri = format!("https://localhost:{}/plain", origin.addr.port()).parse()?;
    let plain_request = http::Request::builder()
        .method(Method::GET)
        .uri(plain_uri)
        .body(())?;
    let (plain_response, _) = sender.send_request(plain_request, true)?;
    let plain_body = read_h2_body(plain_response.await?.into_body()).await?;
    assert_eq!(
        plain_body,
        format!("path=/plain\nauthorization=<missing>\nauthority={authority}\nhost-present=false")
    );
    let plain_trace = http::Request::builder()
        .method(Method::TRACE)
        .uri(format!("https://localhost:{}/plain", origin.addr.port()))
        .body(())?;
    let (plain_trace_response, _) = sender.send_request(plain_trace, true)?;
    let plain_trace_response = plain_trace_response.await?;
    assert_eq!(plain_trace_response.status(), StatusCode::OK);
    assert_eq!(
        read_h2_body(plain_trace_response.into_body()).await?,
        plain_body
    );

    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 8);
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 3);
    {
        let requests = services.credential_requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        for request in requests.iter() {
            let finalized = &request["finalized_request"];
            assert_eq!(finalized["authority"], authority);
            assert!(
                finalized["headers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|header| header["name"] != "host")
            );
            assert_eq!(
                finalized_fingerprint(request)?,
                json_bytes(&request["request_fingerprint"])?
            );
        }
    }
    assert_eq!(
        origin.accepts.load(Ordering::SeqCst),
        2,
        "approved streams should share one fresh connection after the CONNECT preflight"
    );

    connection_task.abort();
    let _ = connection_task.await;
    harness.shutdown().await;
    Ok(())
}

async fn serve_h2_origin(stream: TcpStream, acceptor: TlsAcceptor) -> Result<()> {
    let tls = acceptor.accept(stream).await?;
    let mut connection = h2::server::handshake(tls).await?;
    while let Some(request) = connection.accept().await {
        let (request, respond) = request?;
        tokio::spawn(serve_h2_origin_request(request, respond));
    }
    Ok(())
}

async fn serve_h2_origin_request(
    request: http::Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> Result<()> {
    let path = request.uri().path().to_string();
    let authorization = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("<missing>")
        .to_string();
    let authority = request
        .uri()
        .authority()
        .map_or("<missing>", |a| a.as_str());
    let host_present = request.headers().contains_key(http::header::HOST);
    let body = format!(
        "path={path}\nauthorization={authorization}\nauthority={authority}\nhost-present={host_present}"
    );
    let response = http::Response::builder().status(StatusCode::OK).body(())?;
    // Wait for the upload to finish so an early response cannot race trailer validation.
    if path == "/upload" {
        read_h2_body(request.into_body()).await?;
        respond.send_response(response, true)?;
        return Ok(());
    }
    let mut send = respond.send_response(response, false)?;
    if path == "/stream" {
        read_h2_body(request.into_body()).await?;
    }
    send.send_data(Bytes::from(body), true)?;
    Ok(())
}

async fn serve_http1_origin(stream: &mut TcpStream, requests: Arc<AtomicUsize>) -> Result<()> {
    let request = read_until_double_crlf(stream).await?;
    requests.fetch_add(1, Ordering::SeqCst);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("<missing>");
    let header = |name: &str| {
        request.lines().find_map(|line| {
            let (candidate, value) = line.split_once(':')?;
            candidate.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    };
    let content_length = header("content-length")
        .map(str::parse::<usize>)
        .transpose()?
        .unwrap_or(0);
    let mut request_body = vec![0; content_length];
    stream.read_exact(&mut request_body).await?;
    let body = format!(
        "path={path}\nauthorization={}\nproxy-authorization={}\npayload={}",
        header("authorization").unwrap_or("<missing>"),
        header("proxy-authorization").unwrap_or("<missing>"),
        String::from_utf8_lossy(&request_body),
    );
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nConnection: keep-alive\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_h2_body(mut body: h2::RecvStream) -> Result<String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        bytes.extend_from_slice(&chunk?);
    }
    Ok(String::from_utf8(bytes)?)
}

async fn send_h2_body(stream: &mut h2::SendStream<Bytes>, body: Vec<u8>) -> Result<()> {
    let mut body = Bytes::from(body);
    stream.reserve_capacity(body.len());
    while !body.is_empty() {
        let capacity = poll_fn(|context| stream.poll_capacity(context))
            .await
            .context("HTTP/2 upload stream closed")??;
        if capacity == 0 {
            continue;
        }
        let chunk = body.split_to(capacity.min(body.len()));
        stream.send_data(chunk, false)?;
    }
    stream.send_data(Bytes::new(), true)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_rejects_changed_malformed_and_duplicate_proxy_tokens() -> Result<()> {
    let dirs = TestDirs::new()?;
    let interception_ca = Arc::new(CertificateAuthority::load_builtin(&dirs.ca_dir)?);
    let origin = H2Origin::spawn(&interception_ca).await?;
    let credential_scope = format!("https://*:{}/credential/**", origin.addr.port());
    let services = AuthorizationFixture::spawn_with_body_access(
        credential_scope.clone(),
        BodyAccess::BoundedPayload,
    )
    .await?;
    let policy_name = "allow-integration-origin";
    let policy = PolicySpec::new(policy_name).rule(RuleSpec::allow(
        &["GET"],
        format!("https://*:{}/**", origin.addr.port()),
    ));
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&[policy_name])
        .policy(policy)
        .render();
    let clients =
        with_delegated_authorization(clients, &credential_scope, BodyAccess::BoundedPayload);
    let mut proxy_roots = RootCertStore::empty();
    proxy_roots.add(CertificateDer::from(
        interception_ca.root_certificate_der().to_vec(),
    ))?;
    let authorization = services.settings();
    let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
        .with_proxy_root_store(proxy_roots)
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .with_tls_proxy()
        .spawn()
        .await?;
    let tls = harness
        .connect_bumped_tls(
            harness.connect_tls().await?,
            "localhost",
            origin.addr.port(),
            ClientProtocols::Http2Only,
            &proxy_authorization(),
        )
        .await?;
    let (mut sender, connection) = h2::client::handshake(tls).await?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    for supplied in ["ExfilGuard changed-token", "malformed"] {
        let request = http::Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://localhost:{}/credential/success",
                origin.addr.port()
            ))
            .header(http::header::PROXY_AUTHORIZATION, supplied)
            .body(())?;
        let (response, _) = sender.send_request(request, true)?;
        let response = response.await?;
        assert_eq!(
            response.status(),
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "{supplied:?}"
        );
        let _ = read_h2_body(response.into_body()).await?;
    }
    let request = http::Request::builder()
        .method(Method::GET)
        .uri(format!(
            "https://localhost:{}/credential/success",
            origin.addr.port()
        ))
        .header(
            http::header::PROXY_AUTHORIZATION,
            "ExfilGuard changed-token",
        )
        .header(http::header::PROXY_AUTHORIZATION, "malformed")
        .body(())?;
    let (response, _) = sender.send_request(request, true)?;
    let response = response.await?;
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let _ = read_h2_body(response.into_body()).await?;
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 0);
    // Rejected streams must not change or close the authenticated session.
    let authority = format!("localhost:{}", origin.addr.port());
    for token in [None, Some(format!("ExfilGuard {AUTHORIZATION_TOKEN}"))] {
        let mut request = http::Request::builder().method(Method::GET).uri(format!(
            "https://localhost:{}/credential/success",
            origin.addr.port()
        ));
        if let Some(token) = token {
            request = request.header(http::header::PROXY_AUTHORIZATION, token);
        }
        let (response, _) = sender.send_request(request.body(())?, true)?;
        let response = response.await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            read_h2_body(response.into_body()).await?,
            format!(
                "path=/credential/success\nauthorization={PROTECTED_VALUE}\nauthority={authority}\nhost-present=false"
            )
        );
    }
    assert_eq!(services.credential_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        origin.accepts.load(Ordering::SeqCst),
        1,
        "token mode should still reuse the preflight connection"
    );
    connection_task.abort();
    let _ = connection_task.await;
    harness.shutdown().await;
    Ok(())
}

fn delegated_config(url: &str) -> (String, String) {
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["local"])
        .policy(PolicySpec::new("local").rule(RuleSpec::allow(&["GET"], url)))
        .render();
    (
        format!("{clients}\nauthorization_service = \"{AUTHORIZATION_SERVICE}\"\n"),
        policies,
    )
}

fn proxy_get(authority: &str, path: &str, token: Option<&str>) -> String {
    let header = token
        .map(|token| format!("Proxy-Authorization: ExfilGuard {token}\r\n"))
        .unwrap_or_default();
    format!("GET http://{authority}{path} HTTP/1.1\r\nHost: {authority}\r\n{header}\r\n")
}

#[tokio::test]
async fn request_policy_preserves_exact_target_without_logging_it() -> Result<()> {
    let capture = LogCapture::new("info").await;
    let origin = Http1Origin::spawn().await?;
    let services = AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW"}])).await?;
    let mut authorization = services.settings();
    authorization.services[0].policy_mode = PolicyMode::Request;
    authorization.services[0].policy_include_query = true;
    let (clients, policies) = delegated_config(&format!("http://{}/**", origin.addr));
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| {
            settings.authorization = Some(authorization);
            settings.log_queries = true;
        })
        .spawn()
        .await?;
    let path = "/sensitive-path/%2f";
    for query in [
        "",
        "?",
        "?x=1&x=2&key=secret-query",
        "?x=2&x=1&key=secret-query",
        "?",
    ] {
        let mut client = harness.connect().await?;
        let target = format!("{path}{query}");
        client
            .write_all(
                proxy_get(&origin.addr.to_string(), &target, Some(AUTHORIZATION_TOKEN)).as_bytes(),
            )
            .await?;
        let response = read_http_response_with_length(&mut client).await?;
        assert!(response.contains(&format!("path={target}\n")), "{response}");
    }
    {
        let calls = services.policy_requests.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert!(calls[0]["context"].get("query").is_none());
        assert_eq!(calls[1]["context"]["query"], "");
        assert_eq!(calls[2]["context"]["query"], "x=1&x=2&key=secret-query");
        assert_eq!(calls[3]["context"]["query"], "x=2&x=1&key=secret-query");
        assert_eq!(calls[2]["context"]["path"], path);
    }
    let logs = capture.wait_for("policy allow decision").await?;
    assert!(
        !logs.contains("sensitive-path") && !logs.contains("secret-query"),
        "{logs}"
    );
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn stalled_approval_does_not_block_credentials_or_replay() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let scope = format!("http://{}/credential", origin.addr);
    let services = AuthorizationFixture::spawn(scope.clone()).await?;
    let mut authorization = services.settings();
    let service = &mut authorization.services[0];
    service.policy_mode = PolicyMode::Request;
    service.policy_timeout = Some(1);
    service.max_concurrency = 1;
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["local"])
        .policy(PolicySpec::new("local").rule(RuleSpec::allow(
            &["GET"],
            format!("http://{}/**", origin.addr),
        )))
        .render();
    let clients = with_delegated_authorization(clients, &scope, BodyAccess::None);
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .spawn()
        .await?;
    let send = |path| {
        let request = proxy_get(&origin.addr.to_string(), path, Some(AUTHORIZATION_TOKEN));
        let harness = &harness;
        async move {
            let mut client = harness.connect().await?;
            client.write_all(request.as_bytes()).await?;
            Ok::<_, anyhow::Error>(client)
        }
    };
    let mut warm = send("/credential").await?;
    assert!(
        read_http_response_with_length(&mut warm)
            .await?
            .contains(PROTECTED_VALUE)
    );
    let mut pending = send("/pending").await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while services.policy_calls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let mut ready = send("/credential").await?;
    let result = tokio::time::timeout(
        Duration::from_millis(700),
        read_http_response_with_length(&mut ready),
    )
    .await??;
    assert!(result.contains(PROTECTED_VALUE));
    assert!(
        read_http_response_with_length(&mut pending)
            .await?
            .starts_with("HTTP/1.1 502")
    );
    assert_eq!(services.policy_calls.load(Ordering::SeqCst), 2);
    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    harness.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn request_approval_can_outlast_credential_timeout_without_disclosing_query() -> Result<()> {
    let origin = Http1Origin::spawn().await?;
    let services = AuthorizationFixture::spawn_with_rules(json!([{"action":"ALLOW"}])).await?;
    let mut authorization = services.settings();
    let service = &mut authorization.services[0];
    service.policy_mode = PolicyMode::Request;
    service.timeout = 1;
    service.policy_timeout = Some(5);
    let (clients, policies) = delegated_config(&format!("http://{}/**", origin.addr));
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |settings| settings.authorization = Some(authorization))
        .spawn()
        .await?;
    for target in ["/delayed?key=private", "/delayed?other"] {
        let mut client = harness.connect().await?;
        let request = proxy_get(&origin.addr.to_string(), target, Some(AUTHORIZATION_TOKEN));
        client.write_all(request.as_bytes()).await?;
        let response = read_http_response_with_length(&mut client).await?;
        assert!(response.contains(&format!("path={target}\n")), "{response}");
    }
    {
        let calls = services.policy_requests.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0]["context"],
            json!({
                "kind":"http", "host":"127.0.0.1", "port":origin.addr.port(),
                "scheme":"http", "method":"GET", "path":"/delayed"
            })
        );
    }
    harness.shutdown().await;
    Ok(())
}
