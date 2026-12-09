use std::net::SocketAddr;

use anyhow::Result;
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use crate::authorization::{
    FinalizedProtocol, FinalizedRequestV1, policy::CredentialAuthorization,
};
use crate::io_util::{write_all_and_flush, write_all_with_timeout};
use crate::proxy::{
    AppContext,
    connect::ResolvedTarget,
    forward_error::{credential_finalization_failed, credential_preparation_failed},
    forward_limits::{RequestDeadline, ResponseProgress},
    request::ParsedRequest,
};
use crate::util::timeout_with_context;

use super::super::{
    body::BodyPlan,
    codec::{
        ConnectionOverride, Http1HeaderAccumulator, Http1HeaderLine, Http1ResponseHead,
        WebSocketOffer,
    },
    upstream::UpstreamConnection,
};
use super::{
    ForwardTimeouts, determine_response_body_plan, request::encode_request_head, response,
};

async fn opening_request(
    request: &ParsedRequest,
    headers: &Http1HeaderAccumulator,
    credential: Option<&CredentialAuthorization>,
    peer: SocketAddr,
    app: &AppContext,
) -> Result<Zeroizing<Vec<u8>>> {
    let negotiation = [
        Http1HeaderLine::new("Connection", "Upgrade")?,
        Http1HeaderLine::new("Upgrade", "websocket")?,
    ];
    let fields = headers
        .forward_headers()
        .filter(|h| h.lower_name() != "sec-websocket-extensions")
        .chain(&negotiation);
    let length = headers.content_length();
    let Some(credential) = credential else {
        return Ok(Zeroizing::new(encode_request_head(
            request,
            fields,
            false,
            &length.map_or(BodyPlan::Empty, BodyPlan::Fixed),
        )));
    };

    let budget = app.settings.max_request_header_size;
    let mut finalized = FinalizedRequestV1::new(
        request,
        fields.map(|h| (h.header_name().clone(), h.header_value().clone())),
        length,
        None,
        credential.protected_headers.clone(),
        FinalizedProtocol::Http1,
        budget,
    )
    .map_err(credential_finalization_failed)?;
    app.authorization
        .as_ref()
        .expect("delegated credential decision")
        .prepare_headers(credential, &mut finalized, peer, budget)
        .await
        .map_err(credential_preparation_failed)?;
    Ok(Zeroizing::new(finalized.encode_http1_head()))
}

pub(in crate::proxy::http) struct OpeningResponse {
    pub status: StatusCode,
    pub upstream_peer: SocketAddr,
    pub switched: Option<(UpstreamConnection, Vec<u8>)>,
}

pub(in crate::proxy::http) struct WebSocketRequest<'a> {
    pub request: &'a ParsedRequest,
    pub headers: &'a Http1HeaderAccumulator,
    pub offer: &'a WebSocketOffer,
    pub binding: &'a ResolvedTarget,
    pub credential: Option<&'a CredentialAuthorization>,
}

pub(in crate::proxy::http) async fn open_websocket(
    client: &mut (impl AsyncWrite + Unpin),
    opening: WebSocketRequest<'_>,
    peer: SocketAddr,
    app: &AppContext,
    deadline: RequestDeadline,
    progress: &ResponseProgress,
) -> Result<OpeningResponse> {
    let WebSocketRequest {
        request,
        headers,
        offer,
        binding,
        credential,
    } = opening;
    let settings = &app.settings;
    let timeouts = ForwardTimeouts {
        connect: settings.upstream_connect_timeout(),
        request_io: settings.request_body_idle_timeout(),
        response_header: settings.response_header_timeout(),
        response_io: settings.response_body_idle_timeout(),
    };
    let bytes = opening_request(request, headers, credential, peer, app).await?;
    let mut connection =
        UpstreamConnection::connect(request, app, timeouts.connect, Some(binding)).await?;
    let upstream_peer = connection.peer;
    let mut reader = BufReader::new(&mut connection.stream);
    let max = settings.max_response_header_size;
    let (head, informational) = exchange_heads(
        &mut reader,
        client,
        bytes,
        &timeouts,
        upstream_peer,
        max,
        progress,
    )
    .await?;
    let switching = head.status == StatusCode::SWITCHING_PROTOCOLS;
    let plan = determine_response_body_plan(&request.method, head.status, &head);
    let wire = if switching {
        offer.switching_response(&head)?
    } else {
        head.encode(plan, Some(ConnectionOverride::Close))
    };
    progress.mark_started(head.status, informational);
    write_all_with_timeout(
        client,
        &wire,
        timeouts.response_io,
        "writing WebSocket response",
    )
    .await?;
    progress.add_bytes(wire.len() as u64);
    if !switching {
        let body = response::relay_body(
            &mut reader,
            client,
            None,
            plan,
            &timeouts,
            upstream_peer,
            deadline.instant(),
            max,
        )
        .await?;
        progress.add_bytes(body.bytes);
    }
    timeout_with_context(
        timeouts.response_io,
        client.flush(),
        "flushing WebSocket response",
    )
    .await?;
    progress.mark_complete();
    let prefetched = reader.buffer().to_vec();
    Ok(OpeningResponse {
        status: head.status,
        upstream_peer,
        switched: switching.then_some((connection, prefetched)),
    })
}

async fn exchange_heads<S: AsyncRead + AsyncWrite + Unpin>(
    upstream: &mut BufReader<S>,
    client: &mut (impl AsyncWrite + Unpin),
    opening: Zeroizing<Vec<u8>>,
    timeouts: &ForwardTimeouts,
    upstream_peer: SocketAddr,
    max_header_size: usize,
    progress: &ResponseProgress,
) -> Result<(Http1ResponseHead, u64)> {
    write_all_and_flush(
        upstream,
        &opening,
        timeouts.request_io,
        "sending WebSocket handshake",
    )
    .await?;
    drop(opening);
    response::read_response_head(
        upstream,
        client,
        timeouts,
        upstream_peer,
        max_header_size,
        response::ResponseMode::WebSocket(progress),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, BufStream, duplex, sink};

    #[tokio::test(start_paused = true)]
    async fn opening_reaches_buffered_origin_before_waiting_for_its_reply() -> Result<()> {
        let (proxy, mut origin) = duplex(8);
        const HEAD: &[u8] = b"GET /events HTTP/1.1\r\nHost: origin\r\n\r\n";
        let server = async {
            let mut received = [0; HEAD.len()];
            origin.read_exact(&mut received).await?;
            assert_eq!(&received, HEAD);
            origin
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await
        };
        let duration = Duration::from_secs(1);
        let timeouts = ForwardTimeouts {
            connect: duration,
            request_io: duration,
            response_header: duration,
            response_io: duration,
        };
        let mut reader = BufReader::new(BufStream::new(proxy));
        let progress = ResponseProgress::default();
        let mut client = sink();
        let exchange = exchange_heads(
            &mut reader,
            &mut client,
            Zeroizing::new(HEAD.to_vec()),
            &timeouts,
            "127.0.0.1:443".parse()?,
            4096,
            &progress,
        );
        let (response, served) =
            tokio::time::timeout(duration * 3, async { tokio::join!(exchange, server) }).await?;
        served?;
        assert_eq!(response?.0.status, StatusCode::UNAUTHORIZED);
        Ok(())
    }
}
