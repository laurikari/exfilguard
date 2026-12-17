mod cache;
mod connection;
mod request;
mod response;

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use http::Method;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::debug;

use crate::authorization::{BodyAccess, BufferedBody, FinalizedProtocol, FinalizedRequestV1};
use crate::proxy::AppContext;
use crate::proxy::forward_error::{InformationalResponseStarted, UpstreamClosed};
use crate::proxy::forward_limits::{AllowLogTracker, RequestDeadline, ResponseProgress};
use crate::proxy::policy_eval::AllowDecision;
use crate::proxy::request::ParsedRequest;

use super::body::{BodyPlan, BodyTooLarge, buffer_chunked_body, buffer_fixed_body};
use super::codec::Http1HeaderAccumulator;
use super::upstream::{UpstreamConnection, UpstreamKey, UpstreamPool};
use super::{ClientDisposition, Disposition, RequestTransport, WebSocketSession};

pub(crate) use connection::UpstreamIo;
#[cfg(test)]
pub(super) use request::build_upstream_request;
#[cfg(feature = "fuzzing")]
pub(crate) use response::normalize_final_response_framing;
pub(crate) use response::{ResponseBodyPlan, determine_response_body_plan};

pub struct ForwardTimeouts {
    pub connect: Duration,
    pub request_io: Duration,
    pub response_header: Duration,
    pub response_io: Duration,
}

#[derive(Clone, Copy)]
pub enum CacheStoreResult {
    Stored,
    Skipped,
    Bypassed,
}

impl CacheStoreResult {
    pub fn as_str(self) -> &'static str {
        match self {
            CacheStoreResult::Stored => "stored",
            CacheStoreResult::Skipped => "skipped",
            CacheStoreResult::Bypassed => "bypassed",
        }
    }
}

pub struct ForwardStats {
    pub status: http::StatusCode,
    pub client_body_bytes: u64,
    pub cache_store: CacheStoreResult,
}

pub(super) struct ForwardResult {
    pub stats: ForwardStats,
    pub disposition: ClientDisposition,
    pub upstream_addr: SocketAddr,
    pub reused_existing: bool,
}

#[derive(Clone, Copy)]
pub(super) struct ForwardRequest<'a> {
    pub request: &'a ParsedRequest,
    pub request_id: &'a str,
    pub headers: &'a Http1HeaderAccumulator,
    pub body_plan: BodyPlan,
    pub transport: &'a RequestTransport<'a>,
    pub timeouts: &'a ForwardTimeouts,
    pub request_deadline: RequestDeadline,
    pub response_progress: &'a ResponseProgress,
    pub expect_continue: bool,
    pub decision: &'a AllowDecision,
    pub peer: SocketAddr,
    pub app: &'a AppContext,
}

pub(super) async fn forward_to_upstream<S>(
    client: &mut BufReader<S>,
    pool: &mut UpstreamPool,
    req: ForwardRequest<'_>,
    log_tracker: &mut AllowLogTracker,
) -> Result<ForwardResult>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ForwardRequest {
        request,
        decision,
        timeouts,
        app,
        ..
    } = req;
    let authorization = decision.authorization.as_ref();
    let credential = authorization.and_then(|auth| auth.credential.as_deref());
    if let Some(credential) = credential {
        if req.expect_continue {
            return Err(
                crate::proxy::forward_error::CredentialRequestRejected::expectation_failed().into(),
            );
        }
        if credential.body_access == BodyAccess::None && !req.body_plan.is_definitely_empty() {
            return Err(
                crate::proxy::forward_error::CredentialRequestRejected::body_not_allowed().into(),
            );
        }
    }

    // Credentials and protocol upgrades always get a dedicated connection.
    let pool_key = (credential.is_none() && req.transport.offer().is_none())
        .then(|| UpstreamKey::from_request(request, authorization.map(|auth| auth.token.hash())));
    let mut cached = pool_key.as_ref().and_then(|key| pool.take(key));
    if pool_key.is_some() && cached.is_none() {
        crate::metrics::record_pool_miss();
    }
    loop {
        let reused_existing = cached.is_some();
        let (mut connection, finalized) = if let Some(conn) = cached.take() {
            debug!(host = %conn.host, port = conn.port, scheme = ?conn.scheme,
                "reusing upstream connection");
            (conn, None)
        } else {
            // Validate the destination before asking the service for credentials.
            let port = request
                .port
                .unwrap_or_else(|| request.scheme.default_port());
            let addresses = crate::proxy::upstream::resolve_or_use_binding(
                &request.host,
                port,
                req.transport.binding(),
                app.upstream_resolver(),
                app.settings.dns_resolve_timeout(),
            )
            .await?;
            let finalized = match credential {
                Some(credential) => {
                    Some(prepare_credential_request(client, req, credential, log_tracker).await?)
                }
                None => None,
            };
            let conn =
                UpstreamConnection::connect_resolved(request, app, timeouts.connect, &addresses)
                    .await?;
            (conn, finalized)
        };
        crate::metrics::record_pool_reuse(reused_existing);
        let upstream_addr = connection.peer;
        let result =
            connection::forward_with_connection(client, &mut connection, req, finalized).await;
        let (stats, disposition) = match result {
            Ok(response) => response,
            Err(err) => {
                connection.shutdown(timeouts.response_io).await;
                if should_retry_reused_connection(
                    reused_existing,
                    &request.method,
                    authorization.is_some(),
                    req.body_plan,
                    req.response_progress,
                    &err,
                ) {
                    debug!(%upstream_addr, error = %err, "retrying request on a fresh upstream connection after stale keep-alive reuse");
                    continue;
                }
                return Err(err);
            }
        };
        let disposition = match disposition {
            Disposition::Upgrade(prefetched) => {
                ClientDisposition::Upgrade(Box::new(WebSocketSession {
                    connection,
                    prefetched,
                    request_id: req.request_id.to_owned(),
                    expires_at: authorization.map(|auth| auth.policy.expires_at),
                }))
            }
            Disposition::Continue => {
                // Some origins send a body after HEAD, desynchronizing the next response.
                if let Some(key) = pool_key.filter(|_| request.method != Method::HEAD) {
                    pool.put(key, connection, timeouts.response_io);
                } else {
                    connection.shutdown(timeouts.response_io).await;
                }
                ClientDisposition::Continue
            }
            Disposition::Close => {
                connection.shutdown(timeouts.response_io).await;
                ClientDisposition::Close
            }
        };
        return Ok(ForwardResult {
            stats,
            disposition,
            upstream_addr,
            reused_existing,
        });
    }
}

async fn prepare_credential_request<S>(
    client_reader: &mut BufReader<S>,
    req: ForwardRequest<'_>,
    credential: &crate::authorization::policy::CredentialAuthorization,
    log_tracker: &mut AllowLogTracker,
) -> Result<FinalizedRequestV1>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ForwardRequest {
        request,
        headers,
        body_plan,
        timeouts,
        request_deadline,
        peer,
        app,
        ..
    } = req;
    let authorization = app
        .authorization
        .as_ref()
        .expect("credential decision requires authorization services");
    let body_limit = authorization.buffered_body_limit(app.settings.max_request_body_size);
    let buffered_body = match body_plan {
        BodyPlan::Empty | BodyPlan::Fixed(0) => None,
        BodyPlan::Fixed(length) => {
            if length > body_limit {
                return Err(BodyTooLarge { bytes_read: 0 }.into());
            }
            let permit = authorization.reserve_buffered_body(length).await?;
            let (bytes, wire_bytes) = buffer_fixed_body(
                client_reader,
                length,
                timeouts.request_io,
                request_deadline.instant(),
            )
            .await?;
            Some(BufferedBody::new(bytes, wire_bytes, permit))
        }
        BodyPlan::Chunked => {
            let permit = authorization.reserve_buffered_body(body_limit).await?;
            let (bytes, wire_bytes) = buffer_chunked_body(
                client_reader,
                timeouts.request_io,
                request_deadline.instant(),
                peer,
                body_limit,
                app.settings.max_request_header_size,
            )
            .await?;
            Some(BufferedBody::new(bytes, wire_bytes, permit))
        }
    };
    let client_body_bytes = buffered_body.as_ref().map_or(0, BufferedBody::wire_bytes);
    log_tracker.record_client_body_bytes(client_body_bytes);
    let mut finalized = FinalizedRequestV1::new(
        request,
        request::upstream_headers(headers, req.transport.offer())
            .map(|header| (header.header_name().clone(), header.header_value().clone())),
        headers.content_length(),
        buffered_body,
        credential.protected_headers.clone(),
        FinalizedProtocol::Http1,
        app.settings.max_request_header_size,
    )
    .map_err(crate::proxy::forward_error::credential_finalization_failed)?;
    authorization
        .prepare_headers(
            req.decision
                .authorization
                .as_ref()
                .expect("credential decision"),
            &mut finalized,
            peer,
            app.settings.max_request_header_size,
        )
        .await
        .map_err(crate::proxy::forward_error::credential_preparation_failed)?;

    Ok(finalized)
}

fn should_retry_reused_connection(
    reused_existing: bool,
    method: &Method,
    delegated: bool,
    body_plan: BodyPlan,
    response_progress: &ResponseProgress,
    err: &anyhow::Error,
) -> bool {
    if !reused_existing
        || !retryable_method(method, delegated)
        || !body_plan.is_definitely_empty()
        || response_progress.has_started()
        || err.downcast_ref::<InformationalResponseStarted>().is_some()
    {
        return false;
    }

    err.chain().any(|cause| {
        cause.downcast_ref::<UpstreamClosed>().is_some()
            || cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io_err| {
                    matches!(
                        io_err.kind(),
                        ErrorKind::BrokenPipe
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                            | ErrorKind::NotConnected
                            | ErrorKind::UnexpectedEof
                    )
                })
    })
}

fn retryable_method(method: &Method, delegated: bool) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
        || (!delegated
            && matches!(
                *method,
                Method::OPTIONS | Method::TRACE | Method::PUT | Method::DELETE
            ))
}

#[cfg(test)]
mod tests {
    use super::{BodyPlan, should_retry_reused_connection};
    use crate::proxy::forward_error::UpstreamClosed;
    use crate::proxy::forward_limits::ResponseProgress;
    use http::Method;

    #[test]
    fn delegated_transport_retries_only_bodyless_reads() {
        let stale = anyhow::Error::new(UpstreamClosed);
        for method in [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::POST,
            Method::TRACE,
            Method::OPTIONS,
        ] {
            assert_eq!(
                should_retry_reused_connection(
                    true,
                    &method,
                    true,
                    BodyPlan::Empty,
                    &ResponseProgress::default(),
                    &stale
                ),
                matches!(method, Method::GET | Method::HEAD)
            );
        }
    }

    #[test]
    fn retry_standard_idempotent_methods_on_reused_empty_stale_connections() {
        let stale = anyhow::Error::new(UpstreamClosed);

        for method in [
            Method::GET,
            Method::HEAD,
            Method::OPTIONS,
            Method::TRACE,
            Method::PUT,
            Method::DELETE,
        ] {
            assert!(
                should_retry_reused_connection(
                    true,
                    &method,
                    false,
                    BodyPlan::Empty,
                    &ResponseProgress::default(),
                    &stale
                ),
                "expected {method} to be retryable"
            );
        }
    }

    #[test]
    fn do_not_retry_non_idempotent_or_extension_methods() {
        let stale = anyhow::Error::new(UpstreamClosed);

        for method in [
            Method::POST,
            Method::PATCH,
            Method::CONNECT,
            Method::from_bytes(b"CUSTOM").unwrap(),
        ] {
            assert!(
                !should_retry_reused_connection(
                    true,
                    &method,
                    false,
                    BodyPlan::Empty,
                    &ResponseProgress::default(),
                    &stale
                ),
                "expected {method} not to be retryable"
            );
        }
    }

    #[test]
    fn retry_requires_reuse_empty_body_and_stale_connection_error() {
        let stale = anyhow::Error::new(UpstreamClosed);
        assert!(!should_retry_reused_connection(
            false,
            &Method::GET,
            false,
            BodyPlan::Empty,
            &ResponseProgress::default(),
            &stale
        ));
        assert!(!should_retry_reused_connection(
            true,
            &Method::GET,
            false,
            BodyPlan::Fixed(1),
            &ResponseProgress::default(),
            &stale,
        ));

        let unrelated = anyhow::anyhow!("some other upstream failure");
        assert!(!should_retry_reused_connection(
            true,
            &Method::GET,
            false,
            BodyPlan::Empty,
            &ResponseProgress::default(),
            &unrelated,
        ));
    }

    #[test]
    fn do_not_retry_after_final_response_starts() {
        let error = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        let progress = ResponseProgress::default();
        progress.mark_started(http::StatusCode::OK);
        assert!(!should_retry_reused_connection(
            true,
            &Method::GET,
            false,
            BodyPlan::Empty,
            &progress,
            &error,
        ));
    }
}
