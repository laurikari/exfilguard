use anyhow::{Result, anyhow};
use http::StatusCode;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::warn;

use crate::logging::AccessLogBuilder;
use crate::proxy::{
    AppContext,
    forward_error::MisdirectedRequest,
    forward_limits::AllowLogTracker,
    policy_eval::PolicyLogConfig,
    request::{RequestFlowContext, parse_http1_request, request_target_for_log, scheme_name},
    request_pipeline,
};

use super::handler::Http1RequestHandler;
use super::respond::respond_with_access_log;
use super::{ClientDisposition, RequestContext, RequestTransport};

use super::super::body::BodyPlan;
use super::super::upstream::UpstreamPool;

pub(in crate::proxy::http) async fn handle_non_connect<S>(
    reader: &mut BufReader<S>,
    peer: SocketAddr,
    app: &AppContext,
    upstream_pool: &mut UpstreamPool,
    ctx: RequestContext<'_>,
    flow_context: Option<&RequestFlowContext>,
) -> Result<ClientDisposition>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let total_request_bytes = ctx.total_request_bytes();
    let RequestContext {
        transport,
        method,
        target,
        headers,
        request_line_bytes: _,
        header_bytes: _,
        start,
        fallback_scheme,
        snapshot,
        authorization_token,
        client_name,
    } = ctx;
    let request_body_timeout = app.settings.request_body_idle_timeout();
    let response_header_timeout = app.settings.response_header_timeout();
    let response_body_timeout = app.settings.response_body_idle_timeout();
    let request_deadline = crate::proxy::forward_limits::RequestDeadline::new(
        start,
        app.settings.request_total_timeout(),
    );
    let logged_target = request_target_for_log(&target, app.settings.log_queries);
    let content_length = headers.content_length();

    let expect_continue = match headers.expect_continue() {
        Ok(value) => value,
        Err(err) => {
            warn!(peer = %peer, error = %err, "unsupported Expect header");
            respond_with_access_log(
                reader.get_mut(),
                StatusCode::EXPECTATION_FAILED,
                None,
                b"expectation failed\r\n",
                None,
                response_body_timeout,
                total_request_bytes,
                start.elapsed(),
                AccessLogBuilder::new(peer)
                    .method(method.as_str())
                    .scheme(scheme_name(fallback_scheme))
                    .host(headers.host().unwrap_or(""))
                    .path(logged_target.clone())
                    .decision("ERROR"),
            )
            .await?;
            return Ok(ClientDisposition::Close);
        }
    };

    if !headers.is_chunked()
        && let Some(length) = content_length
        && let Some(limit) = app.settings.max_request_body_size_limit()
        && length > limit
    {
        warn!(
            peer = %peer,
            length,
            max = limit,
            "request body exceeds limit"
        );
        respond_with_access_log(
            reader.get_mut(),
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
            b"request body exceeds configured limit\r\n",
            None,
            response_body_timeout,
            total_request_bytes,
            start.elapsed(),
            AccessLogBuilder::new(peer)
                .method(method.as_str())
                .scheme(scheme_name(fallback_scheme))
                .host(headers.host().unwrap_or(""))
                .path(logged_target.clone())
                .decision("DENY"),
        )
        .await?;
        return Ok(ClientDisposition::Close);
    }

    let body_plan = if headers.is_chunked() {
        BodyPlan::Chunked
    } else {
        match content_length {
            Some(length) if length > 0 => BodyPlan::Fixed(length),
            _ => BodyPlan::Empty,
        }
    };
    let parsed_result =
        parse_http1_request(method.clone(), &target, headers.host(), fallback_scheme).and_then(
            |parsed| {
                if let Some(binding) = transport.binding() {
                    let host = headers
                        .host()
                        .ok_or_else(|| anyhow!("request missing Host header"))?;
                    parsed.validate_host_header(host)?;
                    binding.validate_request(&parsed)?;
                }
                Ok(parsed)
            },
        );
    let mut parsed = match parsed_result {
        Ok(parsed) => parsed,
        Err(err) => {
            let (status, body, reason) = if err.is::<MisdirectedRequest>() {
                (
                    StatusCode::MISDIRECTED_REQUEST,
                    b"misdirected request\r\n".as_slice(),
                    "misdirected_request",
                )
            } else {
                (
                    StatusCode::BAD_REQUEST,
                    b"invalid request target\r\n".as_slice(),
                    "invalid_request_target",
                )
            };
            warn!(
                peer = %peer,
                target = %logged_target,
                error = ?err,
                "failed to parse HTTP request target"
            );
            respond_with_access_log(
                reader.get_mut(),
                status,
                None,
                body,
                None,
                response_body_timeout,
                total_request_bytes,
                start.elapsed(),
                AccessLogBuilder::new(peer)
                    .method(method.as_str())
                    .scheme(scheme_name(fallback_scheme))
                    .host(headers.host().unwrap_or(""))
                    .path(logged_target)
                    .apply_flow_context(flow_context, method.as_str())
                    .decision("ERROR")
                    .error_reason(reason),
            )
            .await?;
            return Ok(ClientDisposition::Close);
        }
    };
    if let Some(flow_context) = flow_context {
        parsed.set_flow_context(flow_context.clone());
    }
    if matches!(transport, RequestTransport::WebSocket { .. }) {
        parsed.scheme = crate::config::Scheme::Wss;
    }
    parsed.client_name = client_name;
    let policy_authorization_token = authorization_token.clone();
    let log_tracker = AllowLogTracker::new(total_request_bytes, start);
    let mut handler = Http1RequestHandler {
        transport: &transport,
        reader,
        upstream_pool,
        app,
        headers,
        body_plan,
        log_tracker,
        peer,
        request_body_timeout,
        response_header_timeout,
        response_body_timeout,
        request_deadline,
        response_progress: Default::default(),
        snapshot: &snapshot,
        parsed: &parsed,
        expect_continue,
    };
    request_pipeline::process_request(
        peer,
        &parsed,
        &snapshot,
        app.authorization
            .as_deref()
            .map(|authorization| (authorization, policy_authorization_token.as_ref())),
        request_deadline.instant(),
        app.settings.log_queries,
        PolicyLogConfig::http1(),
        &mut handler,
    )
    .await
}
