use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{Level, warn};
use uuid::Uuid;

use crate::{
    logging::AccessLogBuilder,
    proxy::{
        AppContext,
        forward_error::{classify_forward_error, log_forward_error},
        http::respond_with_access_log,
        policy_eval::{AllowDecision, DenyDecision, RequestLogContext},
        policy_response::{self, ForwardErrorSpec, ForwardOutcome},
        request::{EffectiveMode, RequestFlowContext},
    },
};

use super::{
    bump::handle_bump,
    resolve::{ResolvedTarget, resolve_connect_target},
    splice::{ConnectTunnelCommittedError, handle_splice},
    target::ConnectTarget,
};

/// Manages the state and lifecycle of a CONNECT tunnel.
///
/// A session is responsible for:
/// 1. Resolving the upstream target (with DNS and private-IP checks).
/// 2. Executing the "Decision Path":
///    - Tunnel mode: Raw byte streaming for explicit CONNECT tunnel rules.
///    - Bump mode: TLS interception after a transport-only preflight.
pub struct ConnectSession {
    peer: SocketAddr,
    parsed: ConnectTarget,
    target: String,
    session_id: Arc<str>,
    bytes_in: u64,
    start: Instant,
    response_timeout: Duration,
    client_session: Arc<crate::authentication::ConnectionSession>,
}

impl ConnectSession {
    pub(crate) fn new(
        peer: SocketAddr,
        target: String,
        parsed: ConnectTarget,
        bytes_in: u64,
        start: Instant,
        response_timeout: Duration,
        client_session: Arc<crate::authentication::ConnectionSession>,
    ) -> Self {
        Self {
            peer,
            parsed,
            target,
            session_id: Arc::<str>::from(Uuid::new_v4().to_string()),
            bytes_in,
            start,
            response_timeout,
            client_session,
        }
    }

    pub fn parsed(&self) -> &ConnectTarget {
        &self.parsed
    }

    pub fn original_target(&self) -> &str {
        &self.target
    }

    pub fn request_bytes(&self) -> u64 {
        self.bytes_in
    }

    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    pub fn bump_flow_context(&self) -> RequestFlowContext {
        RequestFlowContext {
            session_id: self.session_id.clone(),
            outer_method: Arc::<str>::from("CONNECT"),
            effective_mode: EffectiveMode::Bump,
            authorization_token: self.client_session.authorization_token(),
            client_session: Some(self.client_session.clone()),
        }
    }

    pub async fn process_tunnel_allow<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        mut stream: S,
        prefetched: Vec<u8>,
        allow: AllowDecision,
        log: RequestLogContext<'_>,
        app: &AppContext,
    ) -> Result<()> {
        if app.request_audit.is_some() {
            return self
                .respond_with_builder(
                    &mut stream,
                    StatusCode::FORBIDDEN,
                    None,
                    b"request auditing requires HTTPS inspection\r\n",
                    "DENY",
                    |builder| {
                        builder
                            .client(allow.client.as_ref())
                            .policy(allow.policy.as_ref())
                            .rule(allow.rule.as_ref())
                            .request_id(log.request_id())
                            .effective_mode("tunnel")
                            .error_reason("request_audit_requires_inspection")
                    },
                )
                .await;
        }
        let resolve_timeout = app.settings.dns_resolve_timeout();
        let resolved =
            match resolve_connect_target(&self.parsed, resolve_timeout, app.upstream_resolver())
                .await
            {
                Ok(resolved) => resolved,
                Err(err) => {
                    let mut stream = stream;
                    self.respond_resolution_error(&mut stream, err, &log, |builder| {
                        builder
                            .client(allow.client.as_ref())
                            .policy(allow.policy.as_ref())
                            .rule(allow.rule.as_ref())
                            .effective_mode("tunnel")
                    })
                    .await?;
                    return Ok(());
                }
            };

        self.handle_splice_path(stream, prefetched, allow, log, resolved, app)
            .await
    }

    pub async fn process_tls_bump_preflight<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        stream: S,
        prefetched: Vec<u8>,
        client: Arc<str>,
        log: RequestLogContext<'_>,
        app: &AppContext,
    ) -> Result<()> {
        let resolve_timeout = app.settings.dns_resolve_timeout();
        let resolved =
            match resolve_connect_target(&self.parsed, resolve_timeout, app.upstream_resolver())
                .await
            {
                Ok(resolved) => resolved,
                Err(err) => {
                    let mut stream = stream;
                    self.respond_resolution_error(&mut stream, err, &log, |builder| {
                        builder
                            .client(client.as_ref())
                            .effective_mode("bump")
                            .transport("tls_bump_preflight")
                    })
                    .await?;
                    return Ok(());
                }
            };

        self.handle_bump_preflight_path(stream, prefetched, client, log, resolved, app)
            .await
    }

    pub async fn respond_policy_deny<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: &mut S,
        deny: &DenyDecision,
        log: &RequestLogContext<'_>,
        mode: EffectiveMode,
    ) -> Result<()> {
        let spec = policy_response::policy_deny_spec(deny);
        self.respond_with_builder(
            stream,
            spec.status,
            spec.reason,
            spec.body_http1,
            "DENY",
            |builder| {
                let builder = builder
                    .request_id(log.request_id())
                    .effective_mode(mode.as_str());
                let builder = if mode == EffectiveMode::Bump {
                    builder.transport("tls_bump_preflight")
                } else {
                    builder
                };
                policy_response::decorate_policy_deny_log(builder, deny)
            },
        )
        .await
    }

    pub async fn respond_default_denial<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: &mut S,
        log: &RequestLogContext<'_>,
    ) -> Result<()> {
        warn!(
            peer = %self.peer,
            request_id = log.request_id(),
            method = log.method(),
            host = %self.parsed.host,
            path = log.logged_path(),
            port = self.parsed.port,
            "no matching CONNECT tunnel policy or TLS bump preflight; default deny"
        );
        let spec = policy_response::default_deny_spec();
        self.respond_with_builder(
            stream,
            spec.status,
            spec.reason,
            spec.body_http1,
            "DENY",
            |builder| {
                policy_response::decorate_default_deny_log(builder.request_id(log.request_id()))
            },
        )
        .await
    }

    async fn run_splice<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        stream: &mut S,
        prefetched: &[u8],
        resolved: &ResolvedTarget,
        allow: &AllowDecision,
        log: &RequestLogContext<'_>,
        app: &AppContext,
    ) -> Result<()> {
        let stats = handle_splice(stream, prefetched, &self.parsed, resolved, app).await?;
        self.bytes_in = self.bytes_in.saturating_add(stats.client_stream_bytes);
        self.access_log_builder()
            .request_id(log.request_id())
            .status(StatusCode::OK)
            .decision("ALLOW")
            .client(allow.client.as_ref())
            .policy(allow.policy.as_ref())
            .rule(allow.rule.as_ref())
            .effective_mode("tunnel")
            .bytes(
                self.bytes_in,
                stats.handshake_bytes + stats.upstream_stream_bytes,
            )
            .elapsed(self.start.elapsed())
            .upstream_addr(stats.upstream_addr.to_string())
            .upstream_reused(false)
            .log();
        Ok(())
    }

    async fn run_bump<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        stream: S,
        prefetched: Vec<u8>,
        resolved: ResolvedTarget,
        client: &str,
        app: &AppContext,
        log: &RequestLogContext<'_>,
    ) -> Result<()> {
        let bump_stats = handle_bump(
            stream,
            prefetched,
            &self.parsed,
            resolved,
            app,
            self.peer,
            self.bump_flow_context(),
        )
        .await?;
        self.access_log_builder()
            .request_id(log.request_id())
            .status(StatusCode::OK)
            .decision("ALLOW")
            .client(client)
            .effective_mode("bump")
            .transport("tls_bump_preflight")
            .bytes(self.bytes_in, bump_stats.handshake_bytes)
            .elapsed(self.start.elapsed())
            .log_with_level(Level::DEBUG);
        Ok(())
    }

    async fn handle_splice_path<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        stream: S,
        prefetched: Vec<u8>,
        allow: AllowDecision,
        log: RequestLogContext<'_>,
        resolved: ResolvedTarget,
        app: &AppContext,
    ) -> Result<()> {
        let mut stream_holder = Some(stream);
        let splice_result = self
            .run_splice(
                stream_holder.as_mut().expect("CONNECT stream present"),
                &prefetched,
                &resolved,
                &allow,
                &log,
                app,
            )
            .await;
        if let Err(err) = splice_result.as_ref()
            && let Some(committed) = err.downcast_ref::<ConnectTunnelCommittedError>()
        {
            crate::metrics::record_upstream_error("other");
            warn!(
                peer = %self.peer,
                request_id = log.request_id(),
                method = log.method(),
                host = %self.parsed.host,
                path = log.logged_path(),
                port = self.parsed.port,
                upstream_addr = %committed.upstream_addr,
                error_reason = committed.error_reason,
                error = %committed.source,
                "CONNECT tunnel failed after the 200 response was committed"
            );
            self.access_log_builder()
                .request_id(log.request_id())
                .status(StatusCode::OK)
                .decision("ERROR")
                .client(allow.client.as_ref())
                .policy(allow.policy.as_ref())
                .rule(allow.rule.as_ref())
                .effective_mode("tunnel")
                .error_reason(committed.error_reason)
                .error_detail(committed.source.to_string())
                .bytes(self.bytes_in, committed.handshake_bytes)
                .elapsed(self.start.elapsed())
                .upstream_addr(committed.upstream_addr.to_string())
                .upstream_reused(false)
                .log();
            // The downstream stream may now contain arbitrary tunneled bytes.
            // Dropping it is the only protocol-safe response to a later error.
            drop(stream_holder.take());
            return Ok(());
        }
        let stream_for_error = stream_holder;
        match policy_response::handle_forward_result(&allow, log, splice_result).await? {
            ForwardOutcome::Completed(()) => Ok(()),
            ForwardOutcome::Responded(ctx) => {
                if let Some(mut stream) = stream_for_error {
                    self.respond_forward_error(
                        &mut stream,
                        ctx.spec,
                        ctx.log,
                        ctx.decision,
                        &ctx.error_detail,
                    )
                    .await?;
                }
                Ok(())
            }
        }
    }

    async fn handle_bump_preflight_path<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        stream: S,
        prefetched: Vec<u8>,
        client: Arc<str>,
        log: RequestLogContext<'_>,
        resolved: ResolvedTarget,
        app: &AppContext,
    ) -> Result<()> {
        let bump_result = self
            .run_bump(stream, prefetched, resolved, client.as_ref(), app, &log)
            .await;
        match bump_result {
            Ok(()) => Ok(()),
            Err(err) => {
                let kind = classify_forward_error(&err);
                crate::metrics::record_upstream_error(kind.as_metric_label());
                log_forward_error(&kind, &log, &err);
                self.log_bump_preflight_error(
                    policy_response::forward_error_spec(&kind),
                    client.as_ref(),
                    &err.to_string(),
                    &log,
                )
                .await
            }
        }
    }

    async fn respond_forward_error<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &mut self,
        stream: &mut S,
        spec: ForwardErrorSpec,
        log: RequestLogContext<'_>,
        allow: AllowDecision,
        error_detail: &str,
    ) -> Result<()> {
        if spec.extra_client_bytes > 0 {
            self.bytes_in = self.bytes_in.saturating_add(spec.extra_client_bytes);
        }
        respond_with_access_log(
            stream,
            spec.status,
            None,
            spec.body_http1,
            None,
            self.response_timeout,
            self.bytes_in,
            self.start.elapsed(),
            policy_response::forward_error_log_builder(
                log.access_log_builder(),
                &allow,
                &spec,
                error_detail,
            ),
        )
        .await
    }

    async fn log_bump_preflight_error(
        &mut self,
        spec: ForwardErrorSpec,
        client: &str,
        error_detail: &str,
        log: &RequestLogContext<'_>,
    ) -> Result<()> {
        if spec.extra_client_bytes > 0 {
            self.bytes_in = self.bytes_in.saturating_add(spec.extra_client_bytes);
        }
        self.access_log_builder()
            .request_id(log.request_id())
            .status(spec.status)
            .decision(spec.decision)
            .client(client)
            .effective_mode("bump")
            .transport("tls_bump_preflight")
            .error_reason(spec.log_reason)
            .error_detail(error_detail)
            .bytes(self.bytes_in, 0)
            .elapsed(self.start.elapsed())
            .log_with_level(Level::DEBUG);
        Ok(())
    }

    async fn respond_resolution_error<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, F>(
        &self,
        stream: &mut S,
        err: anyhow::Error,
        log: &RequestLogContext<'_>,
        build: F,
    ) -> Result<()>
    where
        F: FnOnce(AccessLogBuilder) -> AccessLogBuilder,
    {
        if err
            .downcast_ref::<crate::proxy::resolver::PrivateAddressError>()
            .is_some()
        {
            warn!(
                peer = %self.peer,
                request_id = log.request_id(),
                method = log.method(),
                host = %self.parsed.host,
                path = log.logged_path(),
                port = self.parsed.port,
                "CONNECT target resolved to private network; blocking"
            );
            self.respond_with_builder(
                stream,
                StatusCode::FORBIDDEN,
                None,
                b"upstream address blocked (private_address)\r\n",
                "DENY",
                |builder| {
                    build(
                        builder
                            .request_id(log.request_id())
                            .error_reason("private_address")
                            .error_detail(err.to_string()),
                    )
                },
            )
            .await
        } else {
            warn!(
                peer = %self.peer,
                request_id = log.request_id(),
                method = log.method(),
                host = %self.parsed.host,
                path = log.logged_path(),
                port = self.parsed.port,
                error = %err,
                "failed to resolve CONNECT target"
            );
            self.respond_with_builder(
                stream,
                StatusCode::BAD_GATEWAY,
                None,
                b"failed to resolve CONNECT target\r\n",
                "ERROR",
                |builder| build(builder.request_id(log.request_id())),
            )
            .await
        }
    }

    fn access_log_builder(&self) -> AccessLogBuilder {
        AccessLogBuilder::for_connect(self.peer, self.parsed.host.clone(), self.target.clone())
            .session_id(self.session_id.as_ref())
    }

    async fn respond_with_builder<S: AsyncRead + AsyncWrite + Unpin + Send + 'static, F>(
        &self,
        stream: &mut S,
        status: StatusCode,
        reason: Option<&str>,
        body: &[u8],
        decision: &str,
        build: F,
    ) -> Result<()>
    where
        F: FnOnce(AccessLogBuilder) -> AccessLogBuilder,
    {
        respond_with_access_log(
            stream,
            status,
            reason,
            body,
            None,
            self.response_timeout,
            self.bytes_in,
            self.start.elapsed(),
            build(self.access_log_builder()).decision(decision),
        )
        .await
    }
}
