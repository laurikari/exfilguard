use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::proxy::{
    allow_log::AllowLogStats,
    policy_eval::{AllowDecision, RequestLogContext},
    policy_response::{self, ForwardErrorSpec},
};

use super::ClientDisposition;
use super::handler::Http1RequestHandler;
use super::respond::respond_with_access_log;

use super::super::forward::{ForwardRequest, ForwardResult, ForwardTimeouts, forward_to_upstream};

pub(super) async fn forward_request<S>(
    handler: &mut Http1RequestHandler<'_, S>,
    decision: &AllowDecision,
    request_id: &str,
) -> Result<ForwardResult>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    forward_to_upstream(
        handler.reader,
        handler.upstream_pool,
        ForwardRequest {
            request: handler.parsed,
            request_id,
            headers: &handler.headers,
            body_plan: handler.body_plan,
            transport: handler.transport,
            timeouts: &ForwardTimeouts {
                connect: handler.app.settings.upstream_connect_timeout(),
                request_io: handler.app.settings.request_body_idle_timeout(),
                response_header: handler.app.settings.response_header_timeout(),
                response_io: handler.response_body_timeout,
            },
            request_deadline: handler.request_deadline,
            response_progress: &handler.response_progress,
            expect_continue: handler.expect_continue,
            decision,
            peer: handler.peer,
            app: handler.app,
        },
        &mut handler.log_tracker,
    )
    .await
}

pub(super) fn build_allow_log_stats<S>(
    handler: &mut Http1RequestHandler<'_, S>,
    success: &ForwardResult,
) -> AllowLogStats
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    handler
        .log_tracker
        .record_client_body_bytes(success.stats.client_body_bytes);
    handler.log_tracker.build_allow_log_stats(
        success.stats.status,
        handler.response_progress.bytes_to_client(),
        success.upstream_addr,
        success.reused_existing,
    )
}

pub(super) async fn respond_forward_error<S>(
    handler: &mut Http1RequestHandler<'_, S>,
    spec: ForwardErrorSpec,
    log: RequestLogContext<'_>,
    decision: AllowDecision,
    error_detail: &str,
) -> Result<ClientDisposition>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if spec.extra_client_bytes > 0 {
        handler
            .log_tracker
            .record_client_body_bytes(spec.extra_client_bytes);
    }
    respond_with_access_log(
        handler.reader.get_mut(),
        spec.status,
        None,
        spec.body_http1,
        None,
        handler.response_body_timeout,
        handler.log_tracker.current_bytes(),
        handler.log_tracker.elapsed(),
        policy_response::forward_error_log_builder(
            log.access_log_builder()
                .add_bytes_out(handler.response_progress.bytes_to_client()),
            &decision,
            &spec,
            error_detail,
        ),
    )
    .await?;
    Ok(ClientDisposition::Close)
}
