mod support;

use std::time::Duration;

use anyhow::Result;
use exfilguard::settings::RequestAuditSettings;
use http::{Method, Request, StatusCode};
use serde_json::Value;
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

use support::*;

struct AuditSink {
    settings: RequestAuditSettings,
    listener: UnixListener,
    _directory: TempDir,
}

impl AuditSink {
    fn new() -> Result<Self> {
        let directory = TempDir::new()?;
        let socket = directory.path().join("audit.sock");
        let listener = UnixListener::bind(&socket)?;
        Ok(Self {
            settings: RequestAuditSettings {
                socket,
                peer_uid: nix::unistd::geteuid().as_raw(),
            },
            listener,
            _directory: directory,
        })
    }

    async fn receive(&self) -> Result<(Value, UnixStream)> {
        timeout(Duration::from_secs(3), async {
            let (socket, _) = self.listener.accept().await?;
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            Ok((serde_json::from_str(&line)?, reader.into_inner()))
        })
        .await?
    }

    async fn acknowledge(record: &Value, mut socket: UnixStream) -> Result<()> {
        let request_id = record["request_id"].as_str().expect("audit request ID");
        socket
            .write_all(format!("COMMITTED {request_id}\n").as_bytes())
            .await?;
        Ok(())
    }
}

fn inspect_policy() -> PolicySpec {
    PolicySpec::new("inspect").rule(RuleSpec::allow(&["GET"], "https://localhost/**"))
}

#[tokio::test]
async fn inspected_http1_requires_a_matching_durable_acknowledgement() -> Result<()> {
    let sink = AuditSink::new()?;
    let settings = sink.settings.clone();
    let mut fixture = BumpedTlsFixture::new(
        BumpedTlsOptions::new("localhost", "inspect", inspect_policy())
            .upstream_mode(UpstreamMode::Http1Inspect)
            .with_settings(move |proxy| proxy.request_audit = Some(settings)),
    )
    .await?;
    let authority = format!("LOCALHOST:{}", fixture.upstream_addr().port());
    let path = "/raw%2f?";
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nCookie: private\r\n\r\n");
    fixture.http1_client().send(&request).await?;
    let (record, socket) = sink.receive().await?;
    assert_eq!(record["client"], "default");
    assert_eq!(record["scheme"], "https");
    assert_eq!(record["authority"], authority);
    assert_eq!(record["method"], "GET");
    assert_eq!(record["raw_path_and_query"], path);
    assert_eq!(record.as_object().unwrap().len(), 6, "{record}");
    assert_eq!(fixture.request_count(), 0);
    AuditSink::acknowledge(&record, socket).await?;
    let response = fixture.http1_client().read_response_with_length().await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(fixture.request_count(), 1);

    fixture.http1_client().send(&request).await?;
    let (_, mut socket) = sink.receive().await?;
    socket
        .write_all(b"COMMITTED 00000000-0000-0000-0000-000000000000\n")
        .await?;
    let response = fixture.http1_client().read_response_with_length().await?;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert_eq!(fixture.request_count(), 1);
    fixture.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn inspected_http2_audit_failure_leaves_the_session_usable() -> Result<()> {
    let sink = AuditSink::new()?;
    let settings = sink.settings.clone();
    let mut fixture = BumpedTlsFixture::new(
        BumpedTlsOptions::new("localhost", "inspect", inspect_policy())
            .upstream_mode(UpstreamMode::Http2Inspect)
            .client_protocols(ClientProtocols::Http2Preferred)
            .with_settings(move |proxy| proxy.request_audit = Some(settings)),
    )
    .await?;
    let authority = format!("localhost:{}", fixture.upstream_addr().port());
    let url = format!("https://{authority}/events?");
    let mut client = fixture.h2_client().await?;
    for (acknowledge, expected) in [
        (false, StatusCode::SERVICE_UNAVAILABLE),
        (true, StatusCode::OK),
    ] {
        let uri = Request::builder().method(Method::GET).uri(&url).body(())?;
        let (response, receipt) = tokio::join!(client.request_text(uri), async {
            let (record, socket) = sink.receive().await?;
            assert_eq!(record["authority"], authority);
            assert_eq!(record["raw_path_and_query"], "/events?");
            if acknowledge {
                AuditSink::acknowledge(&record, socket).await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        receipt?;
        assert_eq!(response?.0, expected);
    }
    client.shutdown().await;
    fixture.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn audited_listener_refuses_a_raw_connect_tunnel() -> Result<()> {
    let sink = AuditSink::new()?;
    let settings = sink.settings.clone();
    let origin = TestUpstream::echo().await?;
    let authority = origin.addr();
    let (clients, policies) = TestConfigBuilder::new()
        .default_client(&["tunnel"])
        .policy(PolicySpec::new("tunnel").rule(
            RuleSpec::allow(&["CONNECT"], format!("https://{authority}/**")).https_mode("tunnel"),
        ))
        .render();
    let harness = ProxyHarnessBuilder::new(&clients, &policies)?
        .with_settings(move |proxy| proxy.request_audit = Some(settings))
        .spawn()
        .await?;
    let mut client = ProxyClient::connect(harness.addr).await?;
    client
        .send(format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
        ))
        .await?;
    let response = client.read_response().await?;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert_eq!(origin.accept_count(), 0);
    harness.shutdown().await;
    Ok(())
}
