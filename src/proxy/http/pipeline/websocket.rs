use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::authentication::{ConnectionCloseReason, ConnectionSession};
use crate::io_util::{CountingWriter, PrefixedIo};
use crate::proxy::{
    allow_log::log_allow_success,
    policy_eval::{AllowDecision, RequestLogContext},
    relay::{RelayIdleTimeout, relay_counted},
};

use super::super::{
    codec::WebSocketOffer,
    forward::{WebSocketRequest, open_websocket},
};
use super::{ClientDisposition, handler::Http1RequestHandler, respond::respond_with_access_log};

#[derive(Clone, Copy)]
enum Revocation {
    PolicyReload,
    AuthorizationExpired,
}

impl Revocation {
    fn reason(self) -> &'static str {
        match self {
            Self::PolicyReload => "policy_reload",
            Self::AuthorizationExpired => "authorization_expired",
        }
    }

    async fn respond<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self,
        handler: &mut Http1RequestHandler<'_, S>,
        log: &RequestLogContext<'_>,
        decision: &AllowDecision,
        bytes_out: u64,
    ) -> Result<ClientDisposition> {
        let (decision_label, status, body): (_, _, &[u8]) = match self {
            Self::PolicyReload => (
                "ERROR",
                StatusCode::SERVICE_UNAVAILABLE,
                b"policy reloaded\r\n",
            ),
            Self::AuthorizationExpired => {
                ("DENY", StatusCode::FORBIDDEN, b"authorization expired\r\n")
            }
        };
        let log = log
            .access_log_builder()
            .client(decision.client.as_ref())
            .policy(decision.policy.as_ref())
            .rule(decision.rule.as_ref())
            .decision(decision_label)
            .error_reason(self.reason());
        let bytes_in = handler.log_tracker.base_bytes();
        let elapsed = handler.log_tracker.elapsed();
        if let Some(status) = handler.response_progress.started_status() {
            log.status(status)
                .bytes(bytes_in, bytes_out)
                .elapsed(elapsed)
                .log();
        } else {
            respond_with_access_log(
                handler.reader.get_mut(),
                status,
                None,
                body,
                None,
                handler.response_body_timeout,
                bytes_in,
                elapsed,
                log,
            )
            .await?;
        }
        Ok(ClientDisposition::Close)
    }
}

// One watch and one expiry cover both the HTTP exchange and the upgraded stream.
async fn wait_for_revocation(
    mut policies: tokio::sync::watch::Receiver<crate::policy::matcher::PolicySnapshot>,
    snapshot: &crate::policy::matcher::PolicySnapshot,
    expires_at: Option<u64>,
) -> Revocation {
    let policy_reload = async {
        if policies.borrow_and_update().same_generation(snapshot)
            && policies.changed().await.is_err()
        {
            std::future::pending::<()>().await;
        }
    };
    let expiry = async {
        let Some(expiry) = expires_at else {
            return std::future::pending::<()>().await;
        };
        if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH)
            && let Some(remaining) = Duration::from_secs(expiry).checked_sub(now)
            && !remaining.is_zero()
        {
            tokio::time::sleep(remaining).await;
        }
    };
    tokio::select! { biased;
        _ = policy_reload => Revocation::PolicyReload,
        _ = expiry => Revocation::AuthorizationExpired,
    }
}

struct SessionLog<'a> {
    request_id: &'a str,
    connection: Option<&'a ConnectionSession>,
    start: Instant,
    bytes: (u64, u64),
    reason: Option<&'static str>,
}

impl Drop for SessionLog<'_> {
    fn drop(&mut self) {
        let reason = self.reason.unwrap_or_else(|| {
            match self.connection.and_then(ConnectionSession::close_reason) {
                Some(ConnectionCloseReason::MaxLifetime) => "max_lifetime",
                Some(ConnectionCloseReason::ClientRevoked) => "client_revoked",
                None => "connection_cancelled",
            }
        });
        tracing::info!(target: "access_log", request_id = self.request_id, transport = "websocket",
            elapsed_ms = self.start.elapsed().as_millis() as u64, bytes_in = self.bytes.0,
            bytes_out = self.bytes.1, close_reason = reason, "WebSocket session closed");
    }
}

pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(
    handler: &mut Http1RequestHandler<'_, S>,
    binding: &crate::proxy::connect::ResolvedTarget,
    offer: &WebSocketOffer,
    decision: &AllowDecision,
    log: &RequestLogContext<'_>,
) -> Result<ClientDisposition> {
    let revocation = wait_for_revocation(
        handler.app.policies.subscribe(),
        handler.snapshot,
        decision
            .authorization
            .as_ref()
            .map(|auth| auth.policy.expires_at),
    );
    tokio::pin!(revocation);
    let deadline = handler.request_deadline;
    let progress = &handler.response_progress;
    let mut bytes_out = 0;
    let opening = {
        let mut client = CountingWriter::new(handler.reader.get_mut(), &mut bytes_out);
        let handshake = open_websocket(
            &mut client,
            WebSocketRequest {
                request: handler.parsed,
                headers: &handler.headers,
                offer,
                binding,
                credential: decision
                    .authorization
                    .as_ref()
                    .and_then(|a| a.credential.as_deref()),
            },
            handler.peer,
            handler.app,
            deadline,
            progress,
        );
        tokio::select! { biased;
            reason = &mut revocation => Err(reason),
            result = deadline.run(progress, handshake) => Ok(result?),
        }
    };
    let opening = match opening {
        Ok(response) => response,
        Err(reason) => return reason.respond(handler, log, decision, bytes_out).await,
    };
    log_allow_success(
        log.clone(),
        decision,
        handler.log_tracker.build_allow_log_stats(
            opening.status,
            bytes_out,
            opening.upstream_peer,
            false,
        ),
        None,
        None,
    );
    if let Some((mut connection, prefetched)) = opening.switched {
        let mut upstream = PrefixedIo::new(&mut connection.stream, prefetched);
        let mut session = SessionLog {
            request_id: log.request_id(),
            connection: handler
                .parsed
                .flow
                .as_ref()
                .and_then(|f| f.client_session.as_deref()),
            start: Instant::now(),
            bytes: (0, 0),
            reason: None,
        };
        let reason = tokio::select! { biased;
            reason = &mut revocation => reason.reason(),
            result = relay_counted(handler.reader, &mut upstream, handler.app.settings.connect_tunnel_idle_timeout(), &mut session.bytes) => match result {
                Ok(()) => "eof",
                Err(err) if err.is::<RelayIdleTimeout>() => "idle_timeout",
                Err(_) => "relay_error",
            }
        };
        session.reason = Some(reason);
    }
    Ok(ClientDisposition::Close)
}
