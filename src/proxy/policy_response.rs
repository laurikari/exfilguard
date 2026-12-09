use anyhow::Result;
use http::StatusCode;

use crate::logging::AccessLogBuilder;
use crate::proxy::{
    forward_error::{ForwardErrorKind, classify_forward_error, log_forward_error},
    forward_limits::AllowLogTracker,
    policy_eval::{AllowDecision, DenyDecision, RequestLogContext},
};

#[derive(Clone, Copy)]
pub struct ForwardErrorSpec {
    pub status: StatusCode,
    pub body_http1: &'static [u8],
    pub body_http2: &'static str,
    pub decision: &'static str,
    pub extra_client_bytes: u64,
    pub log_reason: &'static str,
}

pub fn forward_error_spec(kind: &ForwardErrorKind<'_>) -> ForwardErrorSpec {
    match kind {
        ForwardErrorKind::ResponseAlreadyStarted(_) => ForwardErrorSpec {
            status: StatusCode::BAD_GATEWAY,
            body_http1: b"response forwarding failed\r\n",
            body_http2: "response forwarding failed",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "response_body_failed",
        },
        ForwardErrorKind::Http2StreamReset => ForwardErrorSpec {
            status: StatusCode::BAD_GATEWAY,
            body_http1: b"HTTP/2 stream reset\r\n",
            body_http2: "HTTP/2 stream reset",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "http2_stream_reset",
        },
        ForwardErrorKind::RequestTimeout => ForwardErrorSpec {
            status: StatusCode::GATEWAY_TIMEOUT,
            body_http1: b"request timed out\r\n",
            body_http2: "request timed out",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "request_timeout",
        },
        ForwardErrorKind::ClientBodyIdleTimeout => ForwardErrorSpec {
            status: StatusCode::REQUEST_TIMEOUT,
            body_http1: b"request body timed out\r\n",
            body_http2: "request body timed out",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "request_body_timeout",
        },
        ForwardErrorKind::CredentialPreparationFailed => ForwardErrorSpec {
            status: StatusCode::BAD_GATEWAY,
            body_http1: b"credential preparation failed\r\n",
            body_http2: "credential preparation failed",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "credential_preparation_failed",
        },
        ForwardErrorKind::AuditUnavailable => ForwardErrorSpec {
            status: StatusCode::SERVICE_UNAVAILABLE,
            decision: "ERROR",
            log_reason: "request_audit_unavailable",
            body_http1: b"request audit unavailable\r\n",
            body_http2: "request audit unavailable",
            extra_client_bytes: 0,
        },
        ForwardErrorKind::CredentialRequestRejected(rejected) => ForwardErrorSpec {
            status: rejected.status,
            body_http1: if rejected.status == StatusCode::EXPECTATION_FAILED {
                b"expectation failed\r\n"
            } else {
                b"request blocked by credential policy\r\n"
            },
            body_http2: if rejected.status == StatusCode::EXPECTATION_FAILED {
                "expectation failed"
            } else {
                "request blocked by credential policy"
            },
            decision: "DENY",
            extra_client_bytes: 0,
            log_reason: "credential_request_rejected",
        },
        ForwardErrorKind::InvalidRequestBody(body) => ForwardErrorSpec {
            status: StatusCode::BAD_REQUEST,
            body_http1: b"invalid request body\r\n",
            body_http2: "invalid request body",
            decision: "ERROR",
            extra_client_bytes: body.bytes_read,
            log_reason: "invalid_request_body",
        },
        ForwardErrorKind::BodyTooLarge(body) => ForwardErrorSpec {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            body_http1: b"request body exceeds configured limit\r\n",
            body_http2: "request body exceeds configured limit",
            decision: "DENY",
            extra_client_bytes: body.bytes_read,
            log_reason: "body_too_large",
        },
        ForwardErrorKind::PrivateAddress(_) => ForwardErrorSpec {
            status: StatusCode::FORBIDDEN,
            body_http1: b"upstream address blocked (private_address)\r\n",
            body_http2: "upstream address blocked (private_address)",
            decision: "DENY",
            extra_client_bytes: 0,
            log_reason: "private_address",
        },
        ForwardErrorKind::MisdirectedRequest(_) => ForwardErrorSpec {
            status: StatusCode::MISDIRECTED_REQUEST,
            body_http1: b"misdirected request\r\n",
            body_http2: "misdirected request",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "misdirected_request",
        },
        ForwardErrorKind::UpstreamClosed => ForwardErrorSpec {
            status: StatusCode::BAD_GATEWAY,
            body_http1: b"upstream closed connection\r\n",
            body_http2: "upstream closed connection",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "upstream_closed",
        },
        ForwardErrorKind::Other => ForwardErrorSpec {
            status: StatusCode::BAD_GATEWAY,
            body_http1: b"upstream request failed\r\n",
            body_http2: "upstream request failed",
            decision: "ERROR",
            extra_client_bytes: 0,
            log_reason: "upstream_failed",
        },
    }
}

pub fn forward_error_log_builder(
    builder: AccessLogBuilder,
    allow: &AllowDecision,
    spec: &ForwardErrorSpec,
    error_detail: &str,
) -> AccessLogBuilder {
    builder
        .client(allow.client.as_ref())
        .decision(spec.decision)
        .policy(allow.policy.as_ref())
        .rule(allow.rule.as_ref())
        .error_reason(spec.log_reason)
        .error_detail(error_detail)
}

/// Log a forwarding failure without inventing a new downstream response.
pub fn forward_disconnect_log_builder(
    builder: AccessLogBuilder,
    allow: &AllowDecision,
    kind: &ForwardErrorKind<'_>,
    error_detail: &str,
    tracker: &AllowLogTracker,
) -> AccessLogBuilder {
    let spec = forward_error_spec(kind);
    let builder = forward_error_log_builder(builder, allow, &spec, error_detail)
        .bytes(tracker.current_bytes(), 0)
        .elapsed(tracker.elapsed());
    match kind {
        ForwardErrorKind::ResponseAlreadyStarted(started) => builder
            .status(started.status)
            .bytes(tracker.current_bytes(), started.bytes_to_client),
        _ => builder,
    }
}

/// Indicates whether forwarding completed successfully or the protocol already
/// responded to the client following an upstream failure.
pub enum ForwardOutcome<T, E> {
    Completed(T),
    Responded(E),
}

pub struct ForwardErrorContext<'a> {
    pub spec: ForwardErrorSpec,
    pub log: RequestLogContext<'a>,
    pub decision: AllowDecision,
    pub error_detail: String,
}

/// Shared helper for responding to forwarding failures after a policy ALLOW decision.
pub async fn handle_forward_result<'a, T>(
    decision: &AllowDecision,
    log: RequestLogContext<'a>,
    result: anyhow::Result<T>,
) -> Result<ForwardOutcome<T, ForwardErrorContext<'a>>> {
    match result {
        Ok(value) => Ok(ForwardOutcome::Completed(value)),
        Err(err) => {
            let kind = classify_forward_error(&err);
            crate::metrics::record_upstream_error(kind.as_metric_label());
            log_forward_error(&kind, &log, &err);
            let spec = forward_error_spec(&kind);
            Ok(ForwardOutcome::Responded(ForwardErrorContext {
                spec,
                log,
                decision: decision.clone(),
                error_detail: err.to_string(),
            }))
        }
    }
}

pub struct PolicyDenySpec<'a> {
    pub status: StatusCode,
    pub reason: Option<&'a str>,
    pub body_http1: &'a [u8],
    pub body_http2: &'a str,
}

pub fn policy_deny_spec<'a>(decision: &'a DenyDecision) -> PolicyDenySpec<'a> {
    let body = decision.body.as_deref().unwrap_or("");
    PolicyDenySpec {
        status: decision.status,
        reason: decision.reason.as_deref(),
        body_http1: body.as_bytes(),
        body_http2: body,
    }
}

pub fn decorate_policy_deny_log(
    builder: AccessLogBuilder,
    deny: &DenyDecision,
) -> AccessLogBuilder {
    builder
        .client(deny.client.as_ref())
        .decision("DENY")
        .policy(deny.policy.as_ref())
        .rule(deny.rule.as_ref())
}

pub struct PolicyDenyResponse<'a> {
    pub spec: PolicyDenySpec<'a>,
    pub log_builder: AccessLogBuilder,
}

pub fn build_policy_deny_response<'a>(
    log: &RequestLogContext<'a>,
    decision: &'a DenyDecision,
) -> PolicyDenyResponse<'a> {
    PolicyDenyResponse {
        spec: policy_deny_spec(decision),
        log_builder: decorate_policy_deny_log(log.access_log_builder(), decision),
    }
}

pub fn build_default_deny_response<'a>(log: &RequestLogContext<'a>) -> PolicyDenyResponse<'a> {
    PolicyDenyResponse {
        spec: default_deny_spec(),
        log_builder: decorate_default_deny_log(log.access_log_builder()),
    }
}

pub const DEFAULT_DENY_BODY_HTTP1: &[u8] = b"request blocked by policy\r\n";
pub const DEFAULT_DENY_BODY_HTTP2: &str = "request blocked by policy";

pub fn default_deny_spec() -> PolicyDenySpec<'static> {
    PolicyDenySpec {
        status: StatusCode::FORBIDDEN,
        reason: None,
        body_http1: DEFAULT_DENY_BODY_HTTP1,
        body_http2: DEFAULT_DENY_BODY_HTTP2,
    }
}

pub fn decorate_default_deny_log(builder: AccessLogBuilder) -> AccessLogBuilder {
    builder.decision("DENY")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Scheme,
        proxy::{
            forward_error::{ClientBodyIdleTimeout, MisdirectedRequest},
            policy_eval::{AllowDecision, DenyDecision},
            request::ParsedRequest,
        },
    };
    use anyhow::{Result, anyhow};
    use http::Method;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    fn sample_decision() -> AllowDecision {
        AllowDecision {
            client: Arc::<str>::from("client"),
            policy: Arc::<str>::from("policy"),
            rule: Arc::<str>::from("rule"),
            https_mode: crate::config::HttpsMode::Inspect,
            cache: None,
            authorization: None,
        }
    }

    fn sample_deny() -> DenyDecision {
        DenyDecision {
            client: Arc::<str>::from("client"),
            policy: Arc::<str>::from("policy"),
            rule: Arc::<str>::from("rule"),
            status: StatusCode::FORBIDDEN,
            reason: Some(Arc::<str>::from("Policy Blocked")),
            body: Some(Arc::<str>::from("blocked")),
        }
    }

    fn sample_request() -> ParsedRequest {
        ParsedRequest {
            method: Method::GET,
            scheme: Scheme::Https,
            authority: "example.com".to_string(),
            host: "example.com".to_string(),
            port: None,
            path: "/resource".to_string(),
            policy_path: "/resource".to_string(),
            flow: None,
            client_name: None,
        }
    }

    fn sample_log(parsed: &ParsedRequest) -> RequestLogContext<'_> {
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        RequestLogContext::new(peer, parsed, false)
    }

    #[test]
    fn disconnect_log_preserves_committed_response_status_and_bytes() {
        let decision = sample_decision();
        let parsed = sample_request();
        let log = sample_log(&parsed);
        let tracker = AllowLogTracker::new(42, std::time::Instant::now());
        let error = crate::proxy::forward_error::ResponseAlreadyStarted::new(
            StatusCode::PARTIAL_CONTENT,
            123,
            anyhow!("origin reset"),
        )
        .into();
        let event = forward_disconnect_log_builder(
            log.access_log_builder(),
            &decision,
            &classify_forward_error(&error),
            &error.to_string(),
            &tracker,
        )
        .build();

        assert_eq!(event.status, 206);
        assert_eq!(event.bytes_in, 42);
        assert_eq!(event.bytes_out, 123);
        assert_eq!(event.decision, "ERROR");
        assert_eq!(event.error_reason.as_deref(), Some("response_body_failed"));
        assert_eq!(event.client.as_deref(), Some("client"));
        assert_eq!(event.policy.as_deref(), Some("policy"));
        assert_eq!(event.rule.as_deref(), Some("rule"));
        assert!(event.error_detail.unwrap().contains("origin reset"));
    }

    #[test]
    fn disconnect_log_does_not_invent_an_unsent_response_status() {
        let decision = sample_decision();
        let parsed = sample_request();
        let log = sample_log(&parsed);
        let tracker = AllowLogTracker::new(42, std::time::Instant::now());
        let event = forward_disconnect_log_builder(
            log.access_log_builder(),
            &decision,
            &ForwardErrorKind::Http2StreamReset,
            "origin reset",
            &tracker,
        )
        .build();

        assert_eq!(event.status, 0);
        assert_eq!(event.bytes_in, 42);
        assert_eq!(event.bytes_out, 0);
        assert_eq!(event.decision, "ERROR");
        assert_eq!(event.error_reason.as_deref(), Some("http2_stream_reset"));
    }

    #[tokio::test]
    async fn forward_result_passes_success_through() -> Result<()> {
        let decision = sample_decision();
        let parsed = sample_request();
        let log = sample_log(&parsed);
        let outcome = handle_forward_result(&decision, log, Ok::<_, anyhow::Error>(())).await?;

        assert!(matches!(outcome, ForwardOutcome::Completed(())));
        Ok(())
    }

    #[tokio::test]
    async fn forward_result_invokes_responder_on_error() -> Result<()> {
        let decision = sample_decision();
        let parsed = sample_request();
        let log = sample_log(&parsed);

        let outcome = handle_forward_result(&decision, log, Err::<(), _>(anyhow!("boom"))).await?;

        if let ForwardOutcome::Responded(ctx) = outcome {
            assert_eq!(ctx.spec.status, StatusCode::BAD_GATEWAY);
            assert_eq!(ctx.log.logged_path(), "/resource");
            assert_eq!(ctx.decision.rule.as_ref(), "rule");
        } else {
            panic!("expected responded outcome");
        }
        Ok(())
    }

    #[test]
    fn private_address_response_identifies_address_filtering() {
        let error = crate::proxy::resolver::PrivateAddressError::new("internal.test", 443, "test");
        let spec = forward_error_spec(&ForwardErrorKind::PrivateAddress(&error));
        assert_eq!(spec.status, StatusCode::FORBIDDEN);
        assert_eq!(spec.decision, "DENY");
        assert_eq!(spec.log_reason, "private_address");
        assert_eq!(
            spec.body_http1,
            b"upstream address blocked (private_address)\r\n"
        );
        assert_eq!(
            spec.body_http2,
            "upstream address blocked (private_address)"
        );
    }

    #[test]
    fn builds_policy_deny_spec() {
        let deny = sample_deny();
        let spec = policy_deny_spec(&deny);
        assert_eq!(spec.status, StatusCode::FORBIDDEN);
        assert_eq!(spec.reason, Some("Policy Blocked"));
        assert_eq!(spec.body_http2, "blocked");
        assert_eq!(spec.body_http1, b"blocked");
    }

    #[test]
    fn default_deny_spec_uses_constants() {
        let spec = default_deny_spec();
        assert_eq!(spec.status, StatusCode::FORBIDDEN);
        assert!(spec.reason.is_none());
        assert_eq!(spec.body_http2, DEFAULT_DENY_BODY_HTTP2);
        assert_eq!(spec.body_http1, DEFAULT_DENY_BODY_HTTP1);
    }

    #[test]
    fn misdirected_request_maps_to_421() {
        let err = anyhow::Error::new(MisdirectedRequest::new(
            "https",
            "upstream.test".to_string(),
            443,
            "requested.test".to_string(),
            8443,
        ));
        let kind = classify_forward_error(&err);
        let spec = forward_error_spec(&kind);
        assert_eq!(spec.status, StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(spec.body_http2, "misdirected request");
        assert_eq!(spec.body_http1, b"misdirected request\r\n");
    }

    #[test]
    fn client_body_idle_timeout_maps_to_408() {
        let err = anyhow::Error::new(ClientBodyIdleTimeout);
        let kind = classify_forward_error(&err);
        let spec = forward_error_spec(&kind);
        assert_eq!(spec.status, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(spec.body_http2, "request body timed out");
        assert_eq!(spec.body_http1, b"request body timed out\r\n");
        assert_eq!(spec.log_reason, "request_body_timeout");
    }
}
