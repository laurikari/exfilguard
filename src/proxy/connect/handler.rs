use std::{net::SocketAddr, time::Instant};

use anyhow::Result;
use http::{Method, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::warn;

use crate::{
    config::Scheme,
    logging::AccessLogBuilder,
    policy::matcher::PolicySnapshot,
    proxy::{
        AppContext,
        http::respond_with_access_log,
        policy_eval::{self, PolicyLogConfig},
        request::{EffectiveMode, ParsedRequest},
        request_pipeline::{self, RequestHandler},
    },
};
use async_trait::async_trait;

use super::{session::ConnectSession, target::parse_connect_target};

pub(crate) struct ConnectRequest<S> {
    pub stream: BufReader<S>,
    pub peer: SocketAddr,
    pub target: String,
    pub request_bytes: usize,
    pub start: Instant,
    pub snapshot: PolicySnapshot,
    pub client_session: std::sync::Arc<crate::authentication::ConnectionSession>,
}

pub(crate) async fn handle_connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    request: ConnectRequest<S>,
    app: &AppContext,
) -> Result<()> {
    let ConnectRequest {
        mut stream,
        peer,
        target,
        snapshot,
        request_bytes,
        start,
        client_session,
    } = request;
    let response_timeout = app.settings.response_body_idle_timeout();
    let parsed_target = match parse_connect_target(&target) {
        Ok(parsed) => parsed,
        Err(_) => {
            warn!(peer = %peer, "invalid CONNECT target");
            respond_invalid_connect_target(
                &mut stream,
                peer,
                response_timeout,
                request_bytes as u64,
                start,
            )
            .await?;
            return Ok(());
        }
    };

    let mut session = ConnectSession::new(
        peer,
        target,
        parsed_target,
        request_bytes as u64,
        start,
        response_timeout,
        client_session.clone(),
    );

    let parsed_request = ParsedRequest {
        method: Method::CONNECT,
        scheme: Scheme::Https,
        authority: session.original_target().to_string(),
        host: session.parsed().host.clone(),
        port: Some(session.parsed().port),
        path: session.original_target().to_string(),
        policy_path: session.original_target().to_string(),
        flow: None,
        client_name: client_session.client_name(),
    };

    let authorization_token = client_session.authorization_token();
    let action = request_pipeline::process_request(
        peer,
        &parsed_request,
        &snapshot,
        app.authorization
            .as_deref()
            .map(|services| (services, authorization_token.as_ref())),
        None,
        client_session.target_log(app),
        PolicyLogConfig::connect_tunnel(),
        &mut ConnectRequestHandler {
            session: &session,
            stream: &mut stream,
            app,
            peer,
            snapshot: &snapshot,
            parsed_request: &parsed_request,
        },
    )
    .await?;
    // The transport can outlive many policy generations.
    drop(snapshot);
    // Keep pipelined TLS bytes while releasing the HTTP reader's allocation.
    let prefix = stream.buffer().to_vec();
    let stream = crate::io_util::PrefixedIo::new(stream.into_inner(), prefix);
    match action {
        ConnectAction::Tunnel(outcome) => {
            session
                .process_tunnel_allow(stream, outcome.decision, outcome.log, app)
                .await
        }
        ConnectAction::Inspect(outcome) => {
            session
                .process_tls_bump_preflight(stream, outcome.client, outcome.log, app)
                .await
        }
        ConnectAction::Responded => Ok(()),
    }
}

enum ConnectAction<'req> {
    Tunnel(policy_eval::AllowOutcome<'req>),
    Inspect(policy_eval::TlsBumpPreflightOutcome<'req>),
    Responded,
}

struct ConnectRequestHandler<'a, S> {
    session: &'a ConnectSession,
    stream: &'a mut BufReader<S>,
    app: &'a AppContext,
    peer: SocketAddr,
    snapshot: &'a PolicySnapshot,
    parsed_request: &'a ParsedRequest,
}

#[async_trait]
impl<'req, S: AsyncRead + AsyncWrite + Unpin + Send + 'static> RequestHandler<'req>
    for ConnectRequestHandler<'_, S>
{
    type Output = ConnectAction<'req>;

    async fn wait_for_disconnect(&mut self) {
        request_pipeline::wait_for_http1_disconnect(self.stream).await;
    }

    async fn on_allow(&mut self, outcome: policy_eval::AllowOutcome<'req>) -> Result<Self::Output> {
        Ok(ConnectAction::Tunnel(outcome))
    }

    async fn on_deny(&mut self, outcome: policy_eval::DenyOutcome<'req>) -> Result<Self::Output> {
        self.session
            .respond_policy_deny(
                self.stream,
                &outcome.decision,
                &outcome.log,
                EffectiveMode::Tunnel,
            )
            .await?;
        Ok(ConnectAction::Responded)
    }

    async fn on_default_deny(
        &mut self,
        outcome: policy_eval::DefaultDenyOutcome<'req>,
    ) -> Result<Self::Output> {
        let request = self.parsed_request.as_policy_request();
        if self
            .snapshot
            .request_client(self.peer.ip(), self.parsed_request.client_name.as_deref())
            .is_some_and(|client| client.authorization_service.is_some())
        {
            return self.respond_preflight_denial(outcome.log).await;
        }
        if let Some(preflight) = self.snapshot.evaluate_tls_bump_preflight(
            self.peer.ip(),
            self.parsed_request.client_name.as_deref(),
            &request,
        ) {
            return Ok(ConnectAction::Inspect(
                policy_eval::TlsBumpPreflightOutcome {
                    client: preflight.client,
                    log: outcome.log,
                },
            ));
        }
        if self.snapshot.authentication_available(self.peer.ip())
            && self
                .snapshot
                .request_client(self.peer.ip(), self.parsed_request.client_name.as_deref())
                .is_some_and(|client| {
                    client.password_hash.is_none() && client.authorization_service.is_none()
                })
        {
            return self.respond_auth_deny(outcome.log).await;
        }
        self.respond_preflight_denial(outcome.log).await
    }

    async fn on_tls_bump_preflight(
        &mut self,
        outcome: policy_eval::TlsBumpPreflightOutcome<'req>,
    ) -> Result<Self::Output> {
        Ok(ConnectAction::Inspect(outcome))
    }

    async fn on_auth_deny(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
    ) -> Result<Self::Output> {
        self.respond_auth_deny(log).await
    }

    async fn on_authorization_service_error(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
    ) -> Result<Self::Output> {
        respond_with_access_log(
            self.stream,
            StatusCode::BAD_GATEWAY,
            None,
            b"authorization service failed\r\n",
            None,
            self.app.settings.response_body_idle_timeout(),
            self.session.request_bytes(),
            self.session.elapsed(),
            log.access_log_builder()
                .status(StatusCode::BAD_GATEWAY)
                .decision("ERROR")
                .error_reason("authorization_service_failed"),
        )
        .await?;
        Ok(ConnectAction::Responded)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ConnectRequestHandler<'_, S> {
    async fn respond_preflight_denial<'req>(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
    ) -> Result<ConnectAction<'req>> {
        if let Some(deny) =
            policy_eval::tls_bump_denial_response(self.snapshot, self.peer, self.parsed_request)
        {
            crate::metrics::record_rule_hit(deny.rule.as_ref());
            self.session
                .respond_policy_deny(self.stream, &deny, &log, EffectiveMode::Bump)
                .await?;
        } else {
            self.session
                .respond_default_denial(self.stream, &log)
                .await?;
        }
        Ok(ConnectAction::Responded)
    }

    async fn respond_auth_deny<'req>(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
    ) -> Result<ConnectAction<'req>> {
        let challenges = crate::authentication::challenges(self.snapshot, self.peer.ip());
        respond_with_access_log(
            self.stream,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            None,
            b"proxy authentication required\r\n",
            Some(challenges.as_slice()),
            self.app.settings.response_body_idle_timeout(),
            self.session.request_bytes(),
            self.session.elapsed(),
            log.access_log_builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .decision("DENY")
                .error_reason("proxy_authentication"),
        )
        .await?;
        Ok(ConnectAction::Responded)
    }
}

async fn respond_invalid_connect_target<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
    peer: SocketAddr,
    response_timeout: std::time::Duration,
    bytes_in: u64,
    start: Instant,
) -> Result<()> {
    respond_with_access_log(
        stream,
        StatusCode::BAD_REQUEST,
        None,
        b"invalid CONNECT target\r\n",
        None,
        response_timeout,
        bytes_in,
        start.elapsed(),
        AccessLogBuilder::for_connect(peer, "", "")
            .decision("ERROR")
            .error_reason("invalid_connect_target"),
    )
    .await
}
