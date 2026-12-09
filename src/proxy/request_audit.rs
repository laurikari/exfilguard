use std::{net::IpAddr, time::Duration};

use anyhow::{Result, ensure};
use http::Method;
use serde::Serialize;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::Semaphore,
    time::timeout,
};
use zeroize::Zeroizing;

use crate::settings::RequestAuditSettings;

use super::{
    policy_eval::RequestLogContext,
    request::{ParsedRequest, scheme_name},
};

const AUDIT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PENDING: usize = 64;

pub(crate) struct RequestAudit {
    config: RequestAuditSettings,
    pending: Semaphore,
}

#[derive(Debug, Error)]
#[error("request audit acknowledgement unavailable")]
pub(crate) struct AuditUnavailable;

#[derive(Serialize)]
struct Admission<'a> {
    request_id: &'a str,
    client: &'a str,
    client_ip: IpAddr,
    method: &'a str,
    scheme: &'static str,
    authority: &'a str,
    raw_path_and_query: &'a str,
}

impl RequestAudit {
    pub(crate) fn new(config: RequestAuditSettings) -> Self {
        Self {
            config,
            pending: Semaphore::new(MAX_PENDING),
        }
    }

    async fn commit(&self, record: Admission<'_>) -> Result<()> {
        let _pending = self.pending.try_acquire()?;
        timeout(AUDIT_TIMEOUT, async {
            let mut socket = UnixStream::connect(&self.config.socket).await?;
            ensure!(
                socket.peer_cred()?.uid() == self.config.peer_uid,
                "request audit peer UID mismatch"
            );
            let mut line = Zeroizing::new(serde_json::to_vec(&record)?);
            line.push(b'\n');
            socket.write_all(&line).await?;

            let expected = format!("COMMITTED {}\n", record.request_id);
            let mut reply = vec![0; expected.len()];
            socket.read_exact(&mut reply).await?;
            ensure!(
                reply == expected.as_bytes(),
                "invalid request audit acknowledgement"
            );
            Ok(())
        })
        .await?
    }
}

pub(crate) async fn require(
    audit: Option<&RequestAudit>,
    request: &ParsedRequest,
    client: &str,
    log: &RequestLogContext<'_>,
) -> Result<(), AuditUnavailable> {
    let Some(audit) = audit else {
        return Ok(());
    };
    if request.method == Method::CONNECT {
        return Err(AuditUnavailable);
    }
    audit
        .commit(Admission {
            request_id: log.request_id(),
            client,
            client_ip: log.peer().ip(),
            method: request.method.as_str(),
            scheme: scheme_name(request.scheme),
            authority: request.authority_host(),
            raw_path_and_query: &request.path,
        })
        .await
        .map_err(|_| AuditUnavailable)
}
