#[allow(dead_code)]
mod authorization;
mod support;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use exfilguard::{config::BodyAccess, tls::ca::CertificateAuthority};
use rustls::RootCertStore;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, client::TlsStream};

use Auth::{Delegated, Local};
use authorization::{
    AuthorizationFixture, CREDENTIAL_REFERENCE, PROTECTED_VALUE, proxy_authorization,
    with_delegated_authorization,
};
use support::{
    ClientProtocols, LogCapture, PolicySpec, ProxyHarness, ProxyHarnessBuilder, RuleSpec,
    TestConfigBuilder, TestDirs, build_upstream_tls_config, log_field_value, read_tunnel_tail,
    read_until_double_crlf,
};

type Client = TlsStream<TlsStream<TcpStream>>;

#[derive(Clone, Copy)]
enum Auth {
    Local,
    Delegated,
}

const PING: &[u8; 6] = b"\x89\x80\x01\x02\x03\x04";
const PONG: &[u8; 2] = b"\x8a\x00";

/// A deterministic RFC 6455 origin. The first server frame shares the 101 write.
async fn serve_origin(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    requests: Arc<Mutex<Vec<String>>>,
    warmup_closed: Arc<Notify>,
) -> Result<()> {
    let mut tls = acceptor.accept(stream).await?;
    let head = read_until_double_crlf(&mut tls).await?;
    if head.is_empty() {
        return Ok(()); // TLS preflight
    }
    requests.lock().unwrap().push(head.clone());
    if head.starts_with("GET /warmup ") {
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await?;
        tls.flush().await?;
        let _ = tls.read_u8().await;
        warmup_closed.notify_one();
        return Ok(());
    }
    if head.starts_with("GET /opening/slow ") {
        tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9\r\n\r\nno ")
            .await?;
        tls.flush().await?;
        sleep(Duration::from_secs(121)).await;
        tls.write_all(b"access").await?;
        tls.shutdown().await?;
        return Ok(());
    }
    if head.starts_with("GET /opening/") {
        tls.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n").await?;
        tls.flush().await?;
        sleep(Duration::from_secs(121)).await;
    }
    let accept = if head.starts_with("GET /invalid ") {
        "wrong"
    } else {
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    };
    let mut opening = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: api\r\n\r\n"
    )
    .into_bytes();
    opening.extend_from_slice(b"\x81\x05ready");
    tls.write_all(&opening).await?;
    loop {
        let mut frame = [0; PING.len()];
        tls.read_exact(&mut frame).await?;
        ensure!(&frame == PING);
        tls.write_all(PONG).await?;
    }
}

struct Fixture {
    harness: ProxyHarness,
    port: u16,
    clients: String,
    policies: String,
    requests: Arc<Mutex<Vec<String>>>,
    warmup_closed: Arc<Notify>,
    services: AuthorizationFixture,
    task: JoinHandle<()>,
}

impl Fixture {
    async fn new(request_total_timeout: u64) -> Result<Self> {
        let dirs = TestDirs::new()?;
        let ca = CertificateAuthority::load_builtin(&dirs.ca_dir)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let authority = format!("localhost:{port}");
        let acceptor = TlsAcceptor::from(build_upstream_tls_config(&ca, "localhost")?);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let warmup_closed = Arc::new(Notify::new());
        let closed = warmup_closed.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_origin(
                    stream,
                    acceptor.clone(),
                    captured.clone(),
                    closed.clone(),
                ));
            }
        });
        let base = format!("wss://{authority}");
        let scope = format!("{base}/credential");
        let services = AuthorizationFixture::spawn_with_rules(json!([
            {
                "action": "ALLOW", "url_pattern": format!("{base}/credential*"),
                "credential": {
                    "credential_reference": CREDENTIAL_REFERENCE,
                    "protected_headers": ["authorization"],
                    "body_access": "none"
                }
            },
            {"action": "ALLOW", "url_pattern": format!("{base}/opening/**")},
            {"action": "ALLOW"}
        ]))
        .await?;
        let policy = PolicySpec::new("api")
            .rule(RuleSpec::deny(&["GET"], format!("{base}/blocked")).status(403))
            .rule(RuleSpec::allow_all_destinations(&["GET"]))
            .rule(RuleSpec::allow_any(format!("https://{authority}/**")))
            .rule(RuleSpec::allow_any(format!("{base}/credential*")).query_present(false))
            .rule(RuleSpec::allow_any(format!("{base}/v1/responses")))
            .rule(RuleSpec::allow_any(format!("{base}/opening/**")))
            .rule(RuleSpec::allow_any(format!("{base}/invalid")))
            .rule(RuleSpec::allow_any(format!("{base}/blocked")));
        let (_, policies) = TestConfigBuilder::new().policy(policy).render();
        let mut clients = with_delegated_authorization(
            "[[client]]\nname='lease'\ncidr='127.0.0.0/8'\npolicies=['api']\n".into(),
            &scope,
            BodyAccess::None,
        );
        clients.push_str("\n[[client]]\nname='local'\nfallback=true\npolicies=['api']\n");
        let authorization = services.settings();
        let mut roots = RootCertStore::empty();
        roots.add(ca.root_certificate_der())?;
        let harness = ProxyHarnessBuilder::with_dirs(dirs, &clients, &policies)
            .with_proxy_root_store(roots)
            .with_tls_proxy()
            .with_settings(move |s| {
                s.authorization = Some(authorization);
                s.connect_tunnel_idle_timeout = 150;
                s.connect_tunnel_max_lifetime = 180;
                s.client_keepalive_idle_timeout = 240;
                s.response_header_timeout = 240;
                s.response_body_idle_timeout = 240;
                s.request_total_timeout = request_total_timeout;
            })
            .spawn()
            .await?;
        Ok(Self {
            harness,
            port,
            clients,
            policies,
            requests,
            warmup_closed,
            services,
            task,
        })
    }

    fn authority(&self) -> String {
        format!("localhost:{}", self.port)
    }

    async fn connect(&self, auth: Auth) -> Result<Client> {
        let headers = match auth {
            Local => String::new(),
            Delegated => proxy_authorization(),
        };
        self.harness
            .connect_bumped_tls(
                self.harness.connect_tls().await?,
                "localhost",
                self.port,
                ClientProtocols::Http1,
                &headers,
            )
            .await
    }

    async fn offer(&self, auth: Auth, path: &str) -> Result<Client> {
        let mut tls = self.connect(auth).await?;
        send_offer(&mut tls, &self.authority(), auth, path).await?;
        Ok(tls)
    }

    async fn shutdown(self) {
        self.harness.shutdown().await;
        self.task.abort();
    }
}

async fn send_offer(tls: &mut Client, host: &str, auth: Auth, path: &str) -> Result<()> {
    let bearer = match auth {
        Local => "Authorization: Bearer client-key\r\n",
        Delegated => "",
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: api\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\
         Content-Length: 0\r\n{bearer}\r\n"
    );
    tls.write_all(request.as_bytes()).await?;
    tls.flush().await?;
    Ok(())
}

async fn expect_status(tls: &mut Client, status: u16) -> Result<String> {
    let head = timeout(Duration::from_secs(2), read_until_double_crlf(tls)).await??;
    assert!(
        head.starts_with(&format!("HTTP/1.1 {status} ")),
        "expected {status}, got {head}"
    );
    Ok(head)
}

async fn read_switch(tls: &mut Client) -> Result<()> {
    let response = expect_status(tls, 101).await?;
    assert!(
        response
            .to_ascii_lowercase()
            .contains("sec-websocket-protocol: api")
    );
    let mut ready = [0; 7];
    timeout(Duration::from_secs(2), tls.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"\x81\x05ready");
    Ok(())
}

async fn ping(tls: &mut Client) -> Result<()> {
    tls.write_all(PING).await?;
    let mut reply = [0; PONG.len()];
    timeout(Duration::from_secs(2), tls.read_exact(&mut reply)).await??;
    assert_eq!(&reply, PONG);
    Ok(())
}

fn check_origin_offer(head: &str, credential: &str) {
    assert!(head.contains(credential));
    let wire = head.to_ascii_lowercase();
    assert!(!wire.contains("sec-websocket-extensions"));
    for field in [
        "connection: upgrade",
        "upgrade: websocket",
        "content-length: 0",
    ] {
        assert_eq!(
            wire.lines().filter(|line| *line == field).count(),
            1,
            "{field}"
        );
    }
}

async fn advance_clock(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn websocket_handshake_enforces_both_policies_and_credential_limits() -> Result<()> {
    let fixture = Fixture::new(0).await?;
    let invalid = fixture
        .clients
        .replace("[\"authorization\"]", "[\"Sec-WebSocket-Key\"]");
    let err = fixture
        .harness
        .reload(&invalid, &fixture.policies)
        .unwrap_err();
    assert!(
        err.to_string().contains("forbidden protected header"),
        "{err}"
    );
    // The fallback client gets an authentication challenge on a local denial.
    for path in ["/unknown", "/blocked"] {
        expect_status(&mut fixture.offer(Local, path).await?, 407).await?;
    }
    for path in [
        "/credential?extra", // Local query restriction.
        "/credential-other", // Outside the local credential scope.
        "/v1/responses",     // No explicit WSS allow from the service.
    ] {
        expect_status(&mut fixture.offer(Delegated, path).await?, 403).await?;
    }
    let mut tls = fixture.connect(Delegated).await?;
    send_offer(&mut tls, "localhost:1", Delegated, "/credential").await?;
    expect_status(&mut tls, 421).await?;
    assert!(fixture.requests.lock().unwrap().is_empty());
    assert_eq!(fixture.services.credential_calls.load(Ordering::SeqCst), 0);

    expect_status(&mut fixture.offer(Local, "/invalid").await?, 502).await?;
    fixture.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn websocket_keeps_its_delegated_grant_across_policy_reload_until_expiry() -> Result<()> {
    let logs = LogCapture::new("info").await;
    let fixture = Fixture::new(0).await?;
    let reload = || fixture.harness.reload(&fixture.clients, &fixture.policies);
    let outer = reload()?;
    let mut tls = fixture.connect(Delegated).await?;
    let inner = reload()?;
    send_offer(&mut tls, &fixture.authority(), Delegated, "/credential").await?;
    read_switch(&mut tls).await?;
    check_origin_offer(&fixture.requests.lock().unwrap()[0], PROTECTED_VALUE);
    assert_eq!(
        fixture.services.credential_requests.lock().unwrap()[0]["finalized_request"]["scheme"],
        "wss"
    );

    let restricted = fixture.policies.replace("/credential*", "/other");
    fixture.harness.reload(&fixture.clients, &restricted)?;
    expect_status(&mut fixture.offer(Delegated, "/credential").await?, 403).await?;
    assert_eq!(fixture.services.credential_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    ping(&mut tls).await?;
    assert!(
        outer.upgrade().is_none(),
        "CONNECT retained its policy snapshot"
    );
    assert!(
        inner.upgrade().is_none(),
        "the upgrade retained its policy snapshot"
    );
    // The policy cache and credential expire after 30 seconds. The grant lasts 120.
    advance_clock(31).await;
    ping(&mut tls).await?;
    advance_clock(90).await;
    assert!(read_tunnel_tail(&mut tls).await?.is_empty());

    let opening = logs
        .wait_for_line(&["status=101", "path=\"/credential\""])
        .await?;
    assert_eq!(
        log_field_value(&opening, "authority"),
        Some(fixture.authority())
    );
    let id = log_field_value(&opening, "request_id").context("missing request id")?;
    let closing = logs
        .wait_for_line(&["close_reason=\"authorization_expired\""])
        .await?;
    assert_eq!(log_field_value(&closing, "request_id"), Some(id));
    assert!(
        closing.contains("bytes_in=12 ") && closing.contains("bytes_out=11 "),
        "{closing}"
    );
    assert!(!logs.text().contains(PROTECTED_VALUE));
    fixture.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn websocket_preserves_the_request_target_and_obeys_connection_limits() -> Result<()> {
    let logs = LogCapture::new("info").await;
    let fixture = Fixture::new(0).await?;
    let authority = fixture.authority();
    let target = "/v1/%72esponses?model=test";
    let mut tls = fixture.offer(Local, target).await?;
    read_switch(&mut tls).await?;
    let head = fixture.requests.lock().unwrap()[0].clone();
    assert!(head.starts_with(&format!("GET {target} HTTP/1.1")));
    check_origin_offer(&head, "Bearer client-key");
    advance_clock(151).await;
    assert!(read_tunnel_tail(&mut tls).await?.is_empty());
    let report = logs.wait_for("close_reason=\"idle_timeout\"").await?;
    assert!(!report.contains("client-key") && !report.contains("model=test"));

    // The lifetime starts at TLS setup. The switch also retires the idle HTTP pool.
    let mut tls = fixture.connect(Local).await?;
    tls.write_all(format!("GET /warmup HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await?;
    tls.flush().await?;
    expect_status(&mut tls, 200).await?;
    advance_clock(130).await;
    send_offer(&mut tls, &authority, Local, "/v1/responses").await?;
    read_switch(&mut tls).await?;
    timeout(Duration::from_secs(2), fixture.warmup_closed.notified()).await?;
    advance_clock(51).await;
    assert!(read_tunnel_tail(&mut tls).await?.is_empty());
    let report = logs.wait_for("close_reason=\"max_lifetime\"").await?;
    let warmup = logs
        .wait_for_line(&["status=200", "path=\"/warmup\""])
        .await?;
    assert_eq!(
        log_field_value(&warmup, "authority").as_deref(),
        Some(authority.as_str())
    );
    assert!(
        !report
            .lines()
            .any(|line| line.contains("status=502") && line.contains(&authority)),
        "{report}"
    );

    let mut tls = fixture.offer(Local, "/v1/responses").await?;
    read_switch(&mut tls).await?;
    let revoked = fixture
        .clients
        .replace("name='local'", "name='replacement'");
    fixture.harness.reload(&revoked, &fixture.policies)?;
    assert!(read_tunnel_tail(&mut tls).await?.is_empty());
    fixture.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn websocket_expiry_denies_a_late_switch_but_allows_http_to_finish() -> Result<()> {
    let logs = LogCapture::new("info").await;
    let fixture = Fixture::new(0).await?;
    let mut tls = fixture.offer(Delegated, "/opening/late").await?;
    let hints = expect_status(&mut tls, 103).await?;
    advance_clock(122).await;
    let denial = expect_status(&mut tls, 403).await?;
    let body = read_tunnel_tail(&mut tls).await?;
    let record = logs
        .wait_for_line(&["status=403", "error_reason=\"authorization_expired\""])
        .await?;
    assert_eq!(
        log_field_value(&record, "bytes_out"),
        Some((hints.len() + denial.len() + body.len()).to_string())
    );

    let mut tls = fixture.offer(Delegated, "/opening/slow").await?;
    let head = expect_status(&mut tls, 401).await?;
    let mut body = [0; 9];
    timeout(Duration::from_secs(2), tls.read_exact(&mut body[..3])).await??;
    advance_clock(122).await;
    timeout(Duration::from_secs(2), tls.read_exact(&mut body[3..])).await??;
    assert_eq!(&body, b"no access");
    assert!(read_tunnel_tail(&mut tls).await?.is_empty());
    let record = logs
        .wait_for_line(&["status=401", "decision=\"ALLOW\""])
        .await?;
    assert_eq!(
        log_field_value(&record, "bytes_out"),
        Some((head.len() + body.len()).to_string())
    );
    fixture.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn websocket_handshake_keeps_http_deadline_across_policy_reload() -> Result<()> {
    let fixture = Fixture::new(10).await?;
    let mut tls = fixture.offer(Local, "/opening/hints").await?;
    expect_status(&mut tls, 103).await?;
    let restricted = fixture.policies.replace("/opening/**", "/other");
    fixture.harness.reload(&fixture.clients, &restricted)?;
    advance_clock(11).await;
    expect_status(&mut tls, 504).await?;
    fixture.shutdown().await;
    Ok(())
}
