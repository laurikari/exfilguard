use std::net::SocketAddr;

use anyhow::Result;
use async_trait::async_trait;
use http::StatusCode;

use crate::authentication::ConnectionSession;
use crate::policy::matcher::PolicySnapshot;
use crate::proxy::policy_eval::{self, PolicyLogConfig, PolicyOutcome};
use crate::proxy::request::{ParsedRequest, TargetLog};

pub(crate) struct AuthDenial {
    pub status: StatusCode,
    pub challenges: Option<Vec<&'static str>>,
    pub body_http1: &'static [u8],
    pub body_http2: &'static str,
}

impl AuthDenial {
    pub(crate) fn challenge(snapshot: &PolicySnapshot, peer: SocketAddr) -> Self {
        Self {
            status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            challenges: Some(crate::authentication::challenges(snapshot, peer.ip())),
            body_http1: b"proxy authentication required\r\n",
            body_http2: "proxy authentication required",
        }
    }

    const FORBIDDEN: Self = Self {
        status: StatusCode::FORBIDDEN,
        challenges: None,
        body_http1: b"proxy authentication failed\r\n",
        body_http2: "proxy authentication failed",
    };
}

/// The core abstraction for request processing.
///
/// This trait allows the proxy to use the same policy evaluation engine for
/// multiple protocols (HTTP/1, H2, CONNECT). Implementations define what
/// happens after a policy decision is made—e.g., establishing a TCP splice
/// for CONNECT or forwarding an HTTP request to an upstream pool.
#[async_trait]
pub(crate) trait RequestHandler<'req> {
    type Output;

    async fn wait_for_disconnect(&mut self);

    async fn on_allow(&mut self, outcome: policy_eval::AllowOutcome<'req>) -> Result<Self::Output>;

    async fn on_deny(&mut self, outcome: policy_eval::DenyOutcome<'req>) -> Result<Self::Output>;

    async fn on_default_deny(
        &mut self,
        outcome: policy_eval::DefaultDenyOutcome<'req>,
    ) -> Result<Self::Output>;

    async fn on_tls_bump_preflight(
        &mut self,
        outcome: policy_eval::TlsBumpPreflightOutcome<'req>,
    ) -> Result<Self::Output>
    where
        Self: Send,
    {
        self.on_default_deny(policy_eval::DefaultDenyOutcome { log: outcome.log })
            .await
    }

    async fn on_auth_deny(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
        denial: AuthDenial,
    ) -> Result<Self::Output>;

    async fn on_authorization_service_error(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
    ) -> Result<Self::Output>;

    async fn on_request_timeout(
        &mut self,
        log: policy_eval::RequestLogContext<'req>,
    ) -> Result<Self::Output>
    where
        Self: Send,
    {
        self.on_default_deny(policy_eval::DefaultDenyOutcome { log })
            .await
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_request<'req, H: RequestHandler<'req> + Send>(
    peer: SocketAddr,
    parsed: &'req ParsedRequest,
    snapshot: &PolicySnapshot,
    session: &ConnectionSession,
    request_deadline: Option<std::time::Instant>,
    target_log: TargetLog,
    log_config: PolicyLogConfig,
    handler: &mut H,
) -> Result<H::Output> {
    let client = snapshot.request_client(peer.ip(), parsed.client_name.as_deref());
    let authorization_service = client.and_then(|client| client.authorization_service.as_ref());
    let lease = session.lease();
    let auth_denial = || {
        if session.is_relay() {
            AuthDenial::FORBIDDEN
        } else {
            AuthDenial::challenge(snapshot, peer)
        }
    };
    if authorization_service != lease.map(|lease| lease.service.name()) {
        tracing::error!(peer = %peer, "policy client and connection authorization disagree");
        return handler
            .on_auth_deny(
                policy_eval::RequestLogContext::new(peer, parsed, target_log),
                auth_denial(),
            )
            .await;
    }
    let policy_outcome = if let Some(lease) = lease {
        let service = &lease.service;
        let token = &lease.token;
        let lookup = service.resolve(token, peer, parsed, request_deadline);
        let result = tokio::select! {
            biased;
            _ = handler.wait_for_disconnect() => {
                anyhow::bail!("downstream disconnected during authorization");
            }
            result = lookup => result,
        };
        let authorization_policy = match result {
            Ok(policy) => policy,
            Err(crate::authorization::AuthorizationError::Timeout) => {
                let log = policy_eval::RequestLogContext::new(peer, parsed, target_log);
                tracing::warn!(
                    peer = %peer,
                    request_id = log.request_id(),
                    authorization_token_id = token.correlation(),
                    "proxy authorization exceeded request deadline"
                );
                return handler.on_request_timeout(log).await;
            }
            Err(crate::authorization::AuthorizationError::Denied) => {
                let log = policy_eval::RequestLogContext::new(peer, parsed, target_log);
                tracing::warn!(
                    peer = %peer,
                    request_id = log.request_id(),
                    authorization_token_id = token.correlation(),
                    "proxy authorization denied"
                );
                return handler.on_auth_deny(log, auth_denial()).await;
            }
            Err(crate::authorization::AuthorizationError::Unavailable) => {
                let log = policy_eval::RequestLogContext::new(peer, parsed, target_log);
                tracing::warn!(
                    peer = %peer,
                    request_id = log.request_id(),
                    authorization_token_id = token.correlation(),
                    "authorization service failed"
                );
                return handler.on_authorization_service_error(log).await;
            }
        };
        policy_eval::evaluate_delegated_request(
            peer,
            parsed,
            snapshot,
            (token.clone(), authorization_policy),
            service.name().clone(),
            target_log,
            log_config,
        )
    } else {
        policy_eval::evaluate_request(peer, parsed, snapshot, target_log, log_config)
    };
    let anonymous = client.is_some_and(|client| {
        client.password_hash.is_none() && client.authorization_service.is_none()
    });
    if anonymous && snapshot.authentication_available(peer.ip()) {
        match policy_outcome {
            PolicyOutcome::Deny(outcome) => {
                return handler.on_auth_deny(outcome.log, auth_denial()).await;
            }
            PolicyOutcome::DefaultDeny(outcome) if parsed.method != http::Method::CONNECT => {
                return handler.on_auth_deny(outcome.log, auth_denial()).await;
            }
            _ => {}
        }
    }
    dispatch_policy_outcome(policy_outcome, handler).await
}

async fn dispatch_policy_outcome<'req, H: RequestHandler<'req> + Send>(
    policy_outcome: PolicyOutcome<'req>,
    handler: &mut H,
) -> Result<H::Output> {
    let inflight_client = match &policy_outcome {
        PolicyOutcome::Allow(outcome) => Some(outcome.decision.client.as_ref()),
        PolicyOutcome::Deny(outcome) => Some(outcome.decision.client.as_ref()),
        PolicyOutcome::TlsBumpPreflight(outcome) => Some(outcome.client.as_ref()),
        PolicyOutcome::DefaultDeny(_) => None,
    };
    crate::metrics::inc_inflight(inflight_client);
    struct InflightGuard(Option<String>);
    impl Drop for InflightGuard {
        fn drop(&mut self) {
            crate::metrics::dec_inflight(self.0.as_deref());
        }
    }
    let _guard = InflightGuard(inflight_client.map(str::to_owned));
    match policy_outcome {
        PolicyOutcome::Allow(outcome) => handler.on_allow(outcome).await,
        PolicyOutcome::Deny(outcome) => handler.on_deny(outcome).await,
        PolicyOutcome::TlsBumpPreflight(outcome) => handler.on_tls_bump_preflight(outcome).await,
        PolicyOutcome::DefaultDeny(outcome) => handler.on_default_deny(outcome).await,
    }
}
