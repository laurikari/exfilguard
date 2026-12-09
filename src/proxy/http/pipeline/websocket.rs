use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderName, HeaderValue, StatusCode, header};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use crate::authorization::{FinalizedProtocol, FinalizedRequestV1};
use crate::io_util::write_all_with_timeout;
use crate::proxy::{
    connect::splice::{ConnectTunnelIdleTimeout, relay_counted},
    forward_error::{credential_finalization_failed, credential_preparation_failed},
    policy_eval::{AllowDecision, RequestLogContext},
};
use crate::util::timeout_with_context;

use super::super::{
    codec::{ConnectionOverride, Http1HeaderAccumulator, Http1HeaderLine, Http1ResponseHead},
    forward::{ForwardTimeouts, ResponseBodyPlan, determine_response_body_plan, response},
    upstream::UpstreamConnection,
};
use super::{ClientDisposition, handler::Http1RequestHandler};

fn values<'a>(
    headers: impl Iterator<Item = &'a Http1HeaderLine>,
    name: &'static str,
) -> impl Iterator<Item = &'a str> {
    headers
        .filter(move |h| h.lower_name() == name)
        .map(Http1HeaderLine::value_text)
}

fn single<'a>(mut values: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn protocols(headers: &Http1HeaderAccumulator) -> impl Iterator<Item = &str> {
    values(headers.forward_headers(), "sec-websocket-protocol")
        .flat_map(|value| value.split(',').map(|s| s.trim_matches([' ', '\t'])))
}

pub(in crate::proxy::http) fn valid_websocket_headers(headers: &Http1HeaderAccumulator) -> bool {
    if !headers.websocket_upgrade()
        || headers.is_chunked()
        || headers.content_length().unwrap_or(0) != 0
        || headers.has_header("expect")
        || headers.has_header("trailer")
    {
        return false;
    }
    let field = |name| single(values(headers.forward_headers(), name));
    let mut seen = HashSet::new();
    field("sec-websocket-version") == Some("13")
        && field("sec-websocket-key")
            .is_some_and(|key| STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 16))
        && protocols(headers)
            .all(|p| HeaderName::from_bytes(p.as_bytes()).is_ok() && seen.insert(p))
}

fn switching_response(head: &Http1ResponseHead, offer: &Http1HeaderAccumulator) -> Result<Vec<u8>> {
    let fields = |name| values(head.headers.iter(), name);
    let key =
        single(values(offer.forward_headers(), "sec-websocket-key")).expect("validated handshake");
    let challenge = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, challenge.as_bytes()));
    let mut upgrade = false;
    for value in fields("connection") {
        for token in value.split(',').map(|s| s.trim_matches([' ', '\t'])) {
            if token.eq_ignore_ascii_case("upgrade") {
                upgrade = true;
            } else {
                ensure!(
                    token.eq_ignore_ascii_case("keep-alive"),
                    "invalid WebSocket Connection token"
                );
            }
        }
    }
    ensure!(
        head.status_line.starts_with(b"HTTP/1.1 ")
            && upgrade
            && single(fields("upgrade")).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
            && single(fields("sec-websocket-accept")) == Some(&accept)
            && fields("sec-websocket-extensions").next().is_none()
            && head.content_length.is_none()
            && !head.transfer_encoding_present,
        "invalid upstream WebSocket handshake"
    );
    if fields("sec-websocket-protocol").next().is_some() {
        ensure!(
            single(fields("sec-websocket-protocol"))
                .is_some_and(|p| protocols(offer).any(|offered| offered == p)),
            "invalid WebSocket subprotocol"
        );
    }
    let mut encoded = head.encode(ResponseBodyPlan::Empty, None);
    encoded.truncate(encoded.len() - 2);
    encoded.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    Ok(encoded)
}

async fn opening_request<S: AsyncRead + AsyncWrite + Unpin + Send>(
    handler: &mut Http1RequestHandler<'_, S>,
    decision: &AllowDecision,
) -> Result<Zeroizing<Vec<u8>>> {
    let Some(credential) = decision
        .authorization
        .as_ref()
        .and_then(|a| a.credential.as_deref())
    else {
        return Ok(Zeroizing::new(
            super::super::forward::build_upstream_request(
                handler.parsed,
                &handler.headers,
                false,
                &handler.body_plan,
                false,
            ),
        ));
    };
    let negotiation = [
        (header::CONNECTION, HeaderValue::from_static("Upgrade")),
        (header::UPGRADE, HeaderValue::from_static("websocket")),
    ];
    let fields = handler
        .headers
        .forward_headers()
        .filter(|h| h.lower_name() != "sec-websocket-extensions")
        .map(|h| (h.header_name().clone(), h.header_value().clone()))
        .chain(negotiation);
    let budget = handler.app.settings.max_request_header_size;
    let mut finalized = FinalizedRequestV1::new(
        handler.parsed,
        fields,
        handler.headers.content_length(),
        None,
        credential.protected_headers.clone(),
        FinalizedProtocol::Http1,
        budget,
    )
    .map_err(credential_finalization_failed)?;
    handler
        .app
        .authorization
        .as_ref()
        .expect("delegated credential decision")
        .prepare_headers(credential, &mut finalized, handler.peer, budget)
        .await
        .map_err(credential_preparation_failed)?;
    Ok(Zeroizing::new(finalized.encode_http1_head()))
}

async fn wait_limit(limit: Option<Duration>) {
    match limit {
        Some(duration) => tokio::time::sleep(duration).await,
        None => std::future::pending().await,
    }
}

struct SessionLog<'a> {
    request_id: &'a str,
    start: Instant,
    bytes: (u64, u64),
    reason: &'static str,
}

impl Drop for SessionLog<'_> {
    fn drop(&mut self) {
        tracing::info!(target: "access_log", request_id = self.request_id, transport = "websocket",
            elapsed_ms = self.start.elapsed().as_millis() as u64, bytes_in = self.bytes.0,
            bytes_out = self.bytes.1, close_reason = self.reason, "WebSocket session closed");
    }
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
    handler: &mut Http1RequestHandler<'_, S>,
    decision: &AllowDecision,
    log: &RequestLogContext<'_>,
) -> Result<Option<(UpstreamConnection, Vec<u8>)>> {
    let settings = &handler.app.settings;
    let progress = handler.response_progress.clone();
    let deadline = handler.request_deadline;
    let timeouts = ForwardTimeouts {
        connect: settings.upstream_connect_timeout(),
        request_io: handler.request_body_timeout,
        response_header: handler.response_header_timeout,
        response_io: handler.response_body_timeout,
    };
    let bytes = opening_request(handler, decision).await?;
    let mut connection = UpstreamConnection::connect(
        handler.parsed,
        handler.app,
        timeouts.connect,
        handler.connect_binding,
    )
    .await?;
    let mut reader = BufReader::new(&mut connection.stream);
    write_all_with_timeout(
        &mut reader,
        &bytes,
        timeouts.request_io,
        "sending WebSocket handshake",
    )
    .await?;
    drop(bytes);
    let max = settings.max_response_header_size;
    let (head, informational) = response::read_response_head(
        &mut reader,
        handler.reader.get_mut(),
        &timeouts,
        connection.peer,
        max,
        true,
    )
    .await?;
    let switching = head.status == StatusCode::SWITCHING_PROTOCOLS;
    let plan = determine_response_body_plan(&handler.parsed.method, head.status, &head);
    let wire = if switching {
        switching_response(&head, &handler.headers)?
    } else {
        head.encode(plan, Some(ConnectionOverride::Close))
    };
    progress.mark_started(head.status, informational);
    write_all_with_timeout(
        handler.reader.get_mut(),
        &wire,
        timeouts.response_io,
        "writing WebSocket response",
    )
    .await?;
    progress.add_bytes(wire.len() as u64);
    let body_bytes = if switching {
        0
    } else {
        response::relay_body(
            &mut reader,
            handler.reader.get_mut(),
            None,
            plan,
            &timeouts,
            connection.peer,
            deadline.instant(),
            max,
        )
        .await?
        .bytes
    };
    timeout_with_context(
        timeouts.response_io,
        handler.reader.get_mut().flush(),
        "flushing WebSocket response",
    )
    .await?;
    progress.mark_complete();
    crate::proxy::allow_log::log_allow_success(
        log.clone(),
        decision,
        handler.log_tracker.build_allow_log_stats(
            head.status,
            informational + wire.len() as u64 + body_bytes,
            connection.peer,
            false,
        ),
        None,
        None,
    );
    let prefetched = reader.buffer().to_vec();
    Ok(switching.then_some((connection, prefetched)))
}

pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(
    handler: &mut Http1RequestHandler<'_, S>,
    decision: &AllowDecision,
    log: &RequestLogContext<'_>,
) -> Result<ClientDisposition> {
    let settings = &handler.app.settings;
    let mut policies = handler.app.policies.subscribe();
    ensure!(
        policies
            .borrow_and_update()
            .same_generation(handler.snapshot),
        "policy reloaded before upgrade"
    );
    let expires_in = decision
        .authorization
        .as_ref()
        .map(|auth| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
            Duration::from_secs(auth.policy.expires_at)
                .checked_sub(now)
                .ok_or_else(|| anyhow::anyhow!("WebSocket authorization expired"))
        })
        .transpose()?;
    let expiry = wait_limit(expires_in);
    tokio::pin!(expiry);
    let revoked = async {
        if policies.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(revoked);
    let deadline = handler.request_deadline;
    let progress = handler.response_progress.clone();
    let switched = deadline.run(&progress, async {
        tokio::select! { biased;
            _ = &mut revoked => anyhow::bail!("policy reloaded during WebSocket handshake"),
            _ = &mut expiry => anyhow::bail!("authorization expired during WebSocket handshake"),
            result = handshake(handler, decision, log) => result,
        }
    }).await?;
    if let Some((mut connection, prefetched)) = switched {
        let mut reader = crate::io_util::PrefixedIo::new(&mut connection.stream, prefetched);
        let mut session = SessionLog {
            request_id: log.request_id(),
            start: Instant::now(),
            bytes: (0, 0),
            reason: "connection_cancelled",
        };
        session.reason = tokio::select! { biased;
            _ = &mut revoked => "policy_reload",
            _ = &mut expiry => "authorization_expired",
            _ = wait_limit(settings.connect_tunnel_max_lifetime()) => "max_lifetime",
            result = relay_counted(handler.reader, &mut reader, settings.connect_tunnel_idle_timeout(), &mut session.bytes) => match result {
                Ok(()) => "eof",
                Err(err) if err.is::<ConnectTunnelIdleTimeout>() => "idle_timeout",
                Err(_) => "relay_error",
            }
        };
    }
    Ok(ClientDisposition::Close)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_requires_one_bodyless_websocket_offer() -> Result<()> {
        let base = [
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ];
        for (extra, valid) in [
            ("Sec-WebSocket-Protocol: api, events", true),
            ("Sec-WebSocket-Protocol: api, api", false),
            ("Sec-WebSocket-Protocol: api events", false),
            ("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", false),
            ("Sec-WebSocket-Version: 13", false),
            ("Upgrade: websocket", false),
            ("Content-Length: 1", false),
            ("Transfer-Encoding: chunked", false),
            ("Expect: 100-continue", false),
        ] {
            let mut headers = Http1HeaderAccumulator::new(2048);
            for line in base.into_iter().chain([extra]) {
                headers.push_line(&format!("{line}\r\n"))?;
            }
            assert_eq!(valid_websocket_headers(&headers), valid, "{extra}");
        }
        Ok(())
    }
    #[tokio::test]
    async fn switch_requires_matching_accept_and_negotiation() -> Result<()> {
        let mut offer = Http1HeaderAccumulator::new(2048);
        offer.push_line("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")?;
        offer.push_line("Sec-WebSocket-Protocol: api, events\r\n")?;
        let accept = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
        for (fields, valid) in [
            (accept.to_owned(), true),
            (format!("{accept}Sec-WebSocket-Protocol: api\r\n"), true),
            (format!("{accept}Sec-WebSocket-Protocol: API\r\n"), false),
            (
                format!("{accept}Sec-WebSocket-Protocol: api, events\r\n"),
                false,
            ),
            (
                format!("{accept}Sec-WebSocket-Extensions: permessage-deflate\r\n"),
                false,
            ),
            (format!("{accept}Content-Length: 0\r\n"), false),
            (format!("{accept}{accept}"), false),
            (String::new(), false),
        ] {
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{fields}\r\n"
            );
            let head = crate::proxy::http::codec::read_http1_response_head(
                &mut BufReader::new(response.as_bytes()),
                Duration::from_secs(1),
                "127.0.0.1:443".parse()?,
                2048,
            )
            .await?;
            assert_eq!(switching_response(&head, &offer).is_ok(), valid, "{fields}");
        }
        Ok(())
    }
}
