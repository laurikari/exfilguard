use std::{collections::HashSet, time::Instant};

use anyhow::{Result, ensure};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, StatusCode, header::HeaderName};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::watch,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::{
    io_util::write_all_with_timeout,
    logging::AccessLogBuilder,
    policy::matcher::PolicySnapshot,
    proxy::{
        AppContext,
        connect::{ResolvedTarget, relay_with_idle_timeout},
        forward_error::RequestTimeout,
        policy_eval::{AllowDecision, RequestLogContext},
        request::ParsedRequest,
    },
};

use super::{ClientDisposition, handler::Http1RequestHandler, respond_with_access_log};
use crate::proxy::http::{
    body::BodyPlan,
    codec::{
        ConnectionOverride, Http1HeaderAccumulator, read_http1_response_head, websocket_connection,
    },
    forward::{ResponseBodyPlan, build_websocket_request},
    upstream::UpstreamConnection,
};

const KEY: &str = "sec-websocket-key";
const VERSION: &str = "sec-websocket-version";
const PROTOCOL: &str = "sec-websocket-protocol";
const ACCEPT: &str = "sec-websocket-accept";
const EXTENSIONS: &str = "sec-websocket-extensions";

fn single_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().map(|value| value.to_str()).transpose()?;
    ensure!(values.next().is_none(), "multiple WebSocket header values");
    Ok(value)
}

struct Handshake {
    accept: String,
    protocols: HashSet<String>,
}

impl Handshake {
    fn parse(headers: &HeaderMap) -> Result<Self> {
        ensure!(single_header(headers, VERSION)? == Some("13"));
        let key = single_header(headers, KEY)?.unwrap_or_default();
        ensure!(key.len() == 24 && STANDARD.decode(key)?.len() == 16);
        ensure!(!headers.contains_key(ACCEPT) && !headers.contains_key("trailer"));
        let mut protocols = HashSet::new();
        for value in headers.get_all(PROTOCOL) {
            for protocol in value.to_str()?.split(',') {
                let protocol = protocol.trim_matches([' ', '\t']);
                ensure!(HeaderName::from_bytes(protocol.as_bytes()).is_ok());
                ensure!(protocols.insert(protocol.to_owned()));
            }
        }

        // RFC 6455 uses SHA-1 for handshake correlation, not for TLS authentication.
        let input = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes()));
        Ok(Self { accept, protocols })
    }

    fn validate_response(&self, headers: &HeaderMap) -> Result<()> {
        ensure!(single_header(headers, "connection")?.is_some_and(websocket_connection));
        ensure!(
            single_header(headers, "upgrade")?
                .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
        );
        ensure!(single_header(headers, ACCEPT)? == Some(self.accept.as_str()));
        ensure!(!headers.contains_key(EXTENSIONS) && !headers.contains_key("trailer"));
        if let Some(selected) = single_header(headers, PROTOCOL)? {
            ensure!(self.protocols.contains(selected));
        }
        Ok(())
    }
}

pub(super) async fn forward<S>(
    handler: &mut Http1RequestHandler<'_, S>,
    decision: AllowDecision,
    context: RequestLogContext<'_>,
    mut policies: watch::Receiver<PolicySnapshot>,
) -> Result<ClientDisposition>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let log = context
        .access_log_builder()
        .client(decision.client.as_ref())
        .policy(decision.policy.as_ref())
        .rule(decision.rule.as_ref());
    let Some(binding) = handler.connect_binding.filter(|_| decision.allow_websocket) else {
        return reject(
            handler,
            log,
            StatusCode::NOT_IMPLEMENTED,
            "upgrade_unsupported",
            b"HTTP/1.1 Upgrade is not supported by ExfilGuard\r\n",
        )
        .await;
    };

    let handshake = Handshake::parse(&handler.headers.forward_header_map()).ok();
    let Some(handshake) = handshake.filter(|_| {
        matches!(handler.body_plan, BodyPlan::Empty)
            && !handler.expect_continue
            && handler.reader.buffer().is_empty()
    }) else {
        return reject(
            handler,
            log,
            StatusCode::BAD_REQUEST,
            "websocket_invalid_handshake",
            b"invalid WebSocket handshake\r\n",
        )
        .await;
    };

    let progress = handler.response_progress.clone();
    let opened = tokio::select! {
        biased;
        _ = policies.changed() => {
            return reject(
                handler, log, StatusCode::SERVICE_UNAVAILABLE, "websocket_policy_changed",
                b"policy changed during WebSocket handshake\r\n",
            ).await;
        }
        opened = handler.request_deadline.run(
            &progress, open(handler.app, handler.parsed, &handler.headers, binding, handshake)
        ) => opened,
    };
    let (mut connection, head, prefetched) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            let (status, reason) = if error.is::<RequestTimeout>() {
                (StatusCode::GATEWAY_TIMEOUT, "websocket_handshake_timeout")
            } else {
                (StatusCode::BAD_GATEWAY, "websocket_upstream_handshake")
            };
            return reject(
                handler,
                log,
                status,
                reason,
                b"WebSocket handshake failed\r\n",
            )
            .await;
        }
    };

    handler.upstream_pool.discard_idle();
    let client = &mut *handler.reader;
    let relay = async {
        handler
            .request_deadline
            .run(&progress, async {
                write_all_with_timeout(
                    client.get_mut(),
                    &head,
                    handler.response_body_timeout,
                    "writing WebSocket response",
                )
                .await?;
                timeout(handler.response_body_timeout, client.get_mut().flush()).await??;
                Ok(())
            })
            .await?;
        log.decision("ALLOW")
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .upstream_addr(connection.peer.to_string())
            .bytes(handler.log_tracker.base_bytes(), head.len() as u64)
            .elapsed(handler.log_tracker.elapsed())
            .log();

        let mut origin = crate::io_util::PrefixedIo::new(&mut connection.stream, prefetched);
        relay_with_idle_timeout(
            client,
            &mut origin,
            handler.app.settings.connect_tunnel_idle_timeout(),
        )
        .await
    };
    // Both legs close on cancellation or any post-handshake error. Never write another HTTP response.
    let started = Instant::now();
    let (reason, counts) = tokio::select! {
        biased;
        _ = policies.changed() => ("policy_reload", None),
        result = relay => match result {
            Ok(counts) => ("eof", Some(counts)),
            Err(_) => ("relay_error", None),
        },
    };
    tracing::info!(
        request_id = context.request_id(),
        relay = "websocket_opaque",
        reason,
        elapsed_ms = started.elapsed().as_millis() as u64,
        bytes_to_origin = counts.map(|(sent, _)| sent),
        bytes_to_client = counts.map(|(_, received)| received),
        "WebSocket connection closed"
    );
    Ok(ClientDisposition::Close)
}

async fn open(
    app: &AppContext,
    parsed: &ParsedRequest,
    headers: &Http1HeaderAccumulator,
    binding: &ResolvedTarget,
    handshake: Handshake,
) -> Result<(UpstreamConnection, Vec<u8>, Vec<u8>)> {
    let mut connection = UpstreamConnection::connect(
        parsed,
        app,
        app.settings.upstream_connect_timeout(),
        Some(binding),
    )
    .await?;
    let request = Zeroizing::new(build_websocket_request(parsed, headers));
    let request_timeout = app.settings.request_body_idle_timeout();
    write_all_with_timeout(
        &mut connection.stream,
        &request,
        request_timeout,
        "writing upstream WebSocket request",
    )
    .await?;
    timeout(request_timeout, connection.stream.flush()).await??;
    drop(request);

    let mut upstream = BufReader::new(&mut connection.stream);
    let response_header_timeout = app.settings.response_header_timeout();
    let head = timeout(
        response_header_timeout,
        read_http1_response_head(
            &mut upstream,
            response_header_timeout,
            connection.peer,
            app.settings.max_response_header_size,
        ),
    )
    .await
    .map_err(|_| RequestTimeout)??;
    ensure!(head.status == StatusCode::SWITCHING_PROTOCOLS);
    ensure!(head.content_length.is_none() && !head.transfer_encoding_present);
    handshake.validate_response(&head.header_map())?;
    let response = head.encode(ResponseBodyPlan::Empty, Some(ConnectionOverride::WebSocket));
    let prefetched = upstream.buffer().to_vec();
    Ok((connection, response, prefetched))
}

async fn reject<S: AsyncRead + AsyncWrite + Unpin + Send>(
    handler: &mut Http1RequestHandler<'_, S>,
    log: AccessLogBuilder,
    status: StatusCode,
    reason: &str,
    body: &[u8],
) -> Result<ClientDisposition> {
    respond_with_access_log(
        handler.reader.get_mut(),
        status,
        None,
        body,
        None,
        handler.response_body_timeout,
        handler.log_tracker.base_bytes(),
        handler.log_tracker.elapsed(),
        log.decision("ERROR").error_reason(reason),
    )
    .await?;
    Ok(ClientDisposition::Close)
}
