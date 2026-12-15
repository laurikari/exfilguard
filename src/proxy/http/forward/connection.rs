use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{Instant, SystemTime};

use anyhow::Result;
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::authorization::FinalizedRequestV1;
use crate::io_util::{CountingWriter, write_all_with_timeout};
use crate::proxy::forward_error::{AuthorizationExpired, ResponseAlreadyStarted};
use crate::util::timeout_with_context;

use super::cache::{CacheResponse, prepare_cache_write};
use super::request::{build_upstream_request, send_continue_if_needed};
use super::response::{ResponseBodyPlan, determine_response_body_plan, read_final_response_head};
use super::{Disposition, ForwardRequest, ForwardStats};
use crate::proxy::http::body::{BodyPlan, stream_chunked_body, stream_fixed_body};
use crate::proxy::http::codec::ConnectionOverride;
use crate::proxy::http::upstream::UpstreamConnection;

pub(crate) enum UpstreamIo {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Unpin for UpstreamIo {}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            UpstreamIo::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamIo::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            UpstreamIo::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(stream) => Pin::new(stream).poll_flush(cx),
            UpstreamIo::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            UpstreamIo::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(super) async fn forward_with_connection<S>(
    client_reader: &mut BufReader<S>,
    connection: &mut UpstreamConnection,
    req: ForwardRequest<'_>,
    finalized: Option<FinalizedRequestV1>,
) -> Result<(ForwardStats, Disposition<Vec<u8>>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ForwardRequest {
        request,
        headers,
        body_plan,
        transport,
        timeouts,
        request_deadline,
        response_progress,
        expect_continue,
        decision,
        peer,
        app,
        ..
    } = req;
    let offer = transport.offer();
    let max_response_header_bytes = app.settings.max_response_header_size;
    let request_deadline = request_deadline.instant();
    let request_bytes = Zeroizing::new(match finalized.as_ref() {
        Some(finalized) => finalized.encode_http1_head(),
        None => build_upstream_request(request, headers, &body_plan, offer),
    });
    let upstream_request_instant = Instant::now();
    write_all_with_timeout(
        &mut connection.stream,
        &request_bytes,
        timeouts.request_io,
        "sending request headers to upstream",
    )
    .await?;
    drop(request_bytes);

    let client_body_bytes = if let Some(finalized) = finalized.as_ref() {
        if let Some(body) = finalized.body() {
            write_all_with_timeout(
                &mut connection.stream,
                body,
                timeouts.request_io,
                "sending finalized request body to upstream",
            )
            .await?;
        }
        finalized.client_body_wire_bytes()
    } else {
        send_continue_if_needed(
            client_reader.get_mut(),
            expect_continue,
            body_plan,
            timeouts.request_io,
        )
        .await?;

        match body_plan {
            BodyPlan::Empty | BodyPlan::Fixed(0) => 0,
            BodyPlan::Fixed(length) => {
                stream_fixed_body(
                    client_reader,
                    &mut connection.stream,
                    length,
                    timeouts.request_io,
                    timeouts.request_io,
                    request_deadline,
                )
                .await?
            }
            BodyPlan::Chunked => {
                stream_chunked_body(
                    client_reader,
                    &mut connection.stream,
                    timeouts.request_io,
                    timeouts.request_io,
                    request_deadline,
                    peer,
                    app.settings.max_request_body_size,
                    app.settings.max_request_header_size,
                )
                .await?
            }
        }
    };

    drop(finalized);
    timeout_with_context(
        timeouts.request_io,
        connection.stream.flush(),
        "flushing upstream stream",
    )
    .await?;

    let mut upstream_reader = BufReader::new(&mut connection.stream);
    let (mut head, informational_bytes) = read_final_response_head(
        &mut upstream_reader,
        client_reader.get_mut(),
        timeouts,
        connection.peer,
        max_response_header_bytes,
        offer,
    )
    .await?;
    let response_instant = Instant::now();
    let response_time = SystemTime::now();
    head.normalize_date(response_time);
    let response_delay = response_instant.saturating_duration_since(upstream_request_instant);
    let response_body_plan = determine_response_body_plan(&request.method, head.status, &head);

    let disposition = if head.status == StatusCode::SWITCHING_PROTOCOLS {
        // The reader can already contain the first bytes of the upgraded stream.
        Disposition::Upgrade(upstream_reader.buffer().to_vec())
    } else if offer.is_some()
        || headers.wants_connection_close()
        || head.connection_close
        || matches!(response_body_plan, ResponseBodyPlan::UntilClose)
        || (head.status == StatusCode::RESET_CONTENT && head.content_length.is_none())
    {
        Disposition::Close
    } else {
        Disposition::Continue
    };

    let cache_state = prepare_cache_write(
        decision,
        app,
        request,
        headers,
        body_plan,
        CacheResponse {
            head: &head,
            timing: crate::proxy::cache::CacheResponseTiming {
                response_time,
                response_delay,
            },
        },
        peer,
    )
    .await;

    let override_connection = match disposition {
        Disposition::Upgrade(_) => {
            if decision
                .authorization
                .as_ref()
                .is_some_and(|auth| tokio::time::Instant::now() >= auth.policy.expires_at)
            {
                return Err(AuthorizationExpired.into());
            }
            Some(ConnectionOverride::WebSocket)
        }
        Disposition::Close => Some(ConnectionOverride::Close),
        Disposition::Continue => None,
    };

    let encoded_head = head.encode(response_body_plan, override_connection);
    response_progress.mark_started(
        head.status,
        informational_bytes.saturating_add(encoded_head.len() as u64),
    );
    {
        let client_stream = client_reader.get_mut();
        write_all_with_timeout(
            client_stream,
            &encoded_head,
            timeouts.response_io,
            "writing response head to client",
        )
        .await?;
    }
    let mut bytes_to_client = informational_bytes.saturating_add(encoded_head.len() as u64);

    let mut relayed_bytes = 0;
    let relay_result = {
        let mut response_body_writer =
            CountingWriter::new(client_reader.get_mut(), &mut relayed_bytes);
        cache_state
            .relay_body(
                &mut upstream_reader,
                &mut response_body_writer,
                response_body_plan,
                timeouts,
                connection.peer,
                request_deadline,
                max_response_header_bytes,
                peer,
                request,
            )
            .await
    };
    let (body_bytes, cache_store) = match relay_result {
        Ok(result) => result,
        Err(source) => {
            return Err(ResponseAlreadyStarted::new(
                head.status,
                bytes_to_client.saturating_add(relayed_bytes),
                source,
            )
            .into());
        }
    };
    bytes_to_client = bytes_to_client.saturating_add(body_bytes);
    response_progress.add_bytes(body_bytes);

    if let Err(source) = timeout_with_context(
        timeouts.response_io,
        client_reader.get_mut().flush(),
        "flushing client stream",
    )
    .await
    {
        return Err(ResponseAlreadyStarted::new(head.status, bytes_to_client, source).into());
    }

    response_progress.mark_complete();

    Ok((
        ForwardStats {
            bytes_to_client,
            status: head.status,
            client_body_bytes,
            cache_store,
        },
        disposition,
    ))
}
