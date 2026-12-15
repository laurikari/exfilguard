use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::io_util::write_all_with_timeout;
use crate::proxy::request::ParsedRequest;
use crate::util::timeout_with_context;

use super::super::body::BodyPlan;
use super::super::codec::{Http1HeaderAccumulator, Http1HeaderLine, WebSocketOffer};

pub(super) fn upstream_headers<'a>(
    headers: &'a Http1HeaderAccumulator,
    offer: Option<&WebSocketOffer>,
) -> impl Iterator<Item = &'a Http1HeaderLine> {
    // Reconstruct hop-by-hop negotiation only for a validated offer.
    static UPGRADE: std::sync::LazyLock<[Http1HeaderLine; 2]> = std::sync::LazyLock::new(|| {
        [
            Http1HeaderLine::new("Connection", "Upgrade").unwrap(),
            Http1HeaderLine::new("Upgrade", "websocket").unwrap(),
        ]
    });
    let websocket = offer.is_some();
    let negotiation = if websocket { UPGRADE.as_slice() } else { &[] };
    headers
        .forward_headers()
        .filter(|h| h.lower_name() != "expect")
        .filter(move |h| !websocket || h.lower_name() != "sec-websocket-extensions")
        .chain(negotiation)
}

pub(crate) fn build_upstream_request(
    request: &ParsedRequest,
    headers: &Http1HeaderAccumulator,
    body_plan: &BodyPlan,
    offer: Option<&WebSocketOffer>,
) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(256);
    buffer.extend_from_slice(request.method.as_str().as_bytes());
    buffer.extend_from_slice(b" ");
    buffer.extend_from_slice(request.path.as_bytes());
    buffer.extend_from_slice(b" HTTP/1.1\r\n");

    buffer.extend_from_slice(b"Host: ");
    buffer.extend_from_slice(request.authority_host().as_bytes());
    buffer.extend_from_slice(b"\r\n");

    for header in upstream_headers(headers, offer) {
        buffer.extend_from_slice(header.name_text().as_bytes());
        buffer.extend_from_slice(b": ");
        buffer.extend_from_slice(header.value_bytes());
        buffer.extend_from_slice(b"\r\n");
    }

    if headers.wants_connection_close() {
        buffer.extend_from_slice(b"Connection: close\r\n");
    }

    match body_plan {
        BodyPlan::Fixed(length) => {
            buffer.extend_from_slice(b"Content-Length: ");
            buffer.extend_from_slice(length.to_string().as_bytes());
            buffer.extend_from_slice(b"\r\n");
        }
        BodyPlan::Chunked => {
            buffer.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        BodyPlan::Empty => {}
    }

    buffer.extend_from_slice(b"\r\n");
    buffer
}

pub(super) async fn send_continue_if_needed<S>(
    client: &mut S,
    expect_continue: bool,
    body_plan: BodyPlan,
    timeout: Duration,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if !expect_continue || body_plan.is_definitely_empty() {
        return Ok(());
    }

    write_all_with_timeout(
        client,
        b"HTTP/1.1 100 Continue\r\n\r\n",
        timeout,
        "sending 100 Continue to client",
    )
    .await?;
    timeout_with_context(timeout, client.flush(), "flushing 100 Continue to client").await
}
