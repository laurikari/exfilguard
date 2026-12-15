use std::net::SocketAddr;

use anyhow::{Result, bail};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::proxy::AppContext;
use crate::proxy::connect::{self, InspectedConnection};

use super::dispatch::{self, HttpConnection, LoopOutcome};

pub(crate) async fn handle_http<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    peer: SocketAddr,
    app: AppContext,
    session: std::sync::Arc<crate::authentication::ConnectionSession>,
) -> Result<()> {
    match dispatch::serve_http_loop(stream, peer, &app, HttpConnection::Proxy(session)).await? {
        LoopOutcome::Completed => Ok(()),
        LoopOutcome::Connect(request) => connect::handle_connect(request, &app).await,
    }
}

pub(crate) async fn handle_decrypted_https<S>(
    stream: S,
    peer: SocketAddr,
    app: AppContext,
    inspected: InspectedConnection,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    match dispatch::serve_http_loop(stream, peer, &app, HttpConnection::Inspected(inspected))
        .await?
    {
        LoopOutcome::Completed => Ok(()),
        LoopOutcome::Connect(_) => bail!("unexpected CONNECT request over bumped HTTPS connection"),
    }
}
