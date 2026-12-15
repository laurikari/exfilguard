use std::net::SocketAddr;

use anyhow::{Result, bail};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::Scheme;
use crate::proxy::AppContext;
use crate::proxy::connect::{self, ResolvedTarget};
use crate::proxy::request::RequestFlowContext;

use super::dispatch::{self, HttpLoopOptions, LoopOutcome};

pub(crate) async fn handle_http<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    peer: SocketAddr,
    app: AppContext,
    session: std::sync::Arc<crate::authentication::ConnectionSession>,
) -> Result<()> {
    match dispatch::serve_http_loop(
        stream,
        peer,
        &app,
        HttpLoopOptions {
            allow_connect: true,
            fallback_scheme: Scheme::Http,
            connect_binding: None,
            flow_context: None,
            client_session: session,
        },
    )
    .await?
    {
        LoopOutcome::Completed => Ok(()),
        LoopOutcome::Connect(request) => connect::handle_connect(request, &app).await,
    }
}

pub async fn handle_decrypted_https<S>(
    stream: S,
    peer: SocketAddr,
    app: AppContext,
    connect_binding: Option<ResolvedTarget>,
    flow_context: Option<RequestFlowContext>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let client_session = flow_context
        .as_ref()
        .and_then(|flow| flow.client_session.clone())
        .ok_or_else(|| anyhow::anyhow!("inspected connection has no client session"))?;
    match dispatch::serve_http_loop(
        stream,
        peer,
        &app,
        HttpLoopOptions {
            allow_connect: false,
            fallback_scheme: Scheme::Https,
            connect_binding,
            flow_context,
            client_session,
        },
    )
    .await?
    {
        LoopOutcome::Completed => Ok(()),
        LoopOutcome::Connect(_) => bail!("unexpected CONNECT request over bumped HTTPS connection"),
    }
}
