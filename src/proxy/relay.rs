use std::time::Duration;

use anyhow::{Context, Result};
use thiserror::Error;
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use crate::{
    io_util::{CountingWriter, write_all_and_flush},
    util::timeout_with_context,
};

#[derive(Debug, Error)]
#[error("relay idle timeout exceeded")]
pub(crate) struct RelayIdleTimeout;

pub(crate) async fn relay_counted<C, U>(
    client_stream: &mut C,
    upstream_stream: &mut U,
    idle_timeout: Duration,
    counts: &mut (u64, u64),
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_reader, mut client_writer) = io::split(client_stream);
    let (mut upstream_reader, mut upstream_writer) = io::split(upstream_stream);
    let (activity_tx, activity_rx) = watch::channel(Instant::now());

    let client_to_upstream = transfer_half(
        &mut client_reader,
        &mut upstream_writer,
        idle_timeout,
        "downstream client",
        "upstream server",
        &activity_tx,
        &mut counts.0,
    );
    let upstream_to_client = transfer_half(
        &mut upstream_reader,
        &mut client_writer,
        idle_timeout,
        "upstream server",
        "downstream client",
        &activity_tx,
        &mut counts.1,
    );

    let relay = async {
        tokio::try_join!(client_to_upstream, upstream_to_client)?;
        Ok(())
    };
    tokio::pin!(relay);
    tokio::select! {
        biased;
        result = &mut relay => result,
        result = wait_for_tunnel_idle(activity_rx, idle_timeout) => {
            result?;
            unreachable!("tunnel idle watchdog only returns errors")
        }
    }
}

async fn wait_for_tunnel_idle(
    mut activity: watch::Receiver<Instant>,
    idle_timeout: Duration,
) -> Result<()> {
    loop {
        let last_activity = *activity.borrow_and_update();
        let deadline = last_activity
            .checked_add(idle_timeout)
            .ok_or_else(|| anyhow::anyhow!("relay idle timeout is too large"))?;
        tokio::select! {
            biased;
            changed = activity.changed() => {
                if changed.is_err() {
                    std::future::pending::<()>().await;
                }
            }
            _ = sleep_until(deadline) => {
                if *activity.borrow() <= last_activity {
                    return Err(RelayIdleTimeout.into());
                }
            }
        }
    }
}

async fn transfer_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    write_timeout: Duration,
    read_label: &str,
    write_label: &str,
    activity: &watch::Sender<Instant>,
    transferred: &mut u64,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut writer = CountingWriter::new(writer, |n| *transferred = transferred.saturating_add(n));
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader
            .read(&mut buffer)
            .await
            .with_context(|| format!("reading from {read_label} during relay"))?;
        if read == 0 {
            timeout_with_context(
                write_timeout,
                writer.shutdown(),
                format!("shutting down {write_label} during relay"),
            )
            .await?;
            activity.send_replace(Instant::now());
            break;
        }

        write_all_and_flush(
            &mut writer,
            &buffer[..read],
            write_timeout,
            format!("forwarding to {write_label} during relay"),
        )
        .await?;
        activity.send_replace(Instant::now());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use tokio::io::{BufStream, duplex};
    use tokio::net::{TcpListener, TcpStream};

    async fn relay_with_idle_timeout<C, U>(
        client_stream: &mut C,
        upstream_stream: &mut U,
        idle_timeout: Duration,
    ) -> Result<(u64, u64)>
    where
        C: AsyncRead + AsyncWrite + Unpin,
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let mut counts = (0, 0);
        relay_counted(client_stream, upstream_stream, idle_timeout, &mut counts).await?;
        Ok(counts)
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_preserves_partial_write_counts() -> Result<()> {
        let (mut client, mut downstream) = duplex(8);
        let (mut upstream, mut origin) = duplex(2);
        client.write_all(b"abcd").await?;
        let mut counts = (0, 0);
        {
            let relay = relay_counted(
                &mut downstream,
                &mut upstream,
                Duration::from_secs(1),
                &mut counts,
            );
            tokio::pin!(relay);
            // The upstream buffer accepts two bytes, then blocks the rest of the write.
            let mut first = [0; 2];
            tokio::select! { biased;
                result = &mut relay => panic!("relay ended early: {result:?}"),
                result = origin.read_exact(&mut first) => { result?; }
            }
            assert_eq!(&first, b"ab");
        }
        assert_eq!(counts, (2, 0));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn relay_flushes_buffered_streams_in_both_directions() -> Result<()> {
        let (mut client, downstream) = duplex(8);
        let (upstream, mut origin) = duplex(8);
        let relay = tokio::spawn(async move {
            relay_with_idle_timeout(
                &mut BufStream::new(downstream),
                &mut BufStream::new(upstream),
                Duration::from_secs(1),
            )
            .await
        });
        client.write_all(b"ping").await?;
        let mut bytes = [0; 4];
        origin.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"ping");
        origin.write_all(b"pong").await?;
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"pong");
        drop(client);
        drop(origin);
        assert_eq!(relay.await??, (4, 4));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_applies_to_the_whole_tunnel() -> Result<()> {
        let client_listener = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;

        let client_addr = client_listener.local_addr()?;
        let upstream_addr = upstream_listener.local_addr()?;

        let client_accept = tokio::spawn(async move { client_listener.accept().await });
        let upstream_accept = tokio::spawn(async move { upstream_listener.accept().await });

        let client_peer = TcpStream::connect(client_addr).await?;
        let upstream_peer = TcpStream::connect(upstream_addr).await?;

        let (mut client_stream, _) = client_accept.await??;
        let (mut upstream_stream, _) = upstream_accept.await??;

        let idle_timeout = Duration::from_secs(1);

        let handle = tokio::spawn(async move {
            relay_with_idle_timeout(&mut client_stream, &mut upstream_stream, idle_timeout).await
        });

        tokio::task::yield_now().await;
        tokio::time::advance(idle_timeout - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(!handle.is_finished(), "tunnel expired before idle timeout");

        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;

        assert!(
            handle.is_finished(),
            "expected tunnel idle timeout to trigger"
        );

        let err = handle.await.expect("join should succeed").unwrap_err();
        assert!(
            err.to_string().contains("relay idle timeout exceeded"),
            "unexpected error: {err}"
        );

        drop(client_peer);
        drop(upstream_peer);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn continuous_upload_keeps_response_silent_tunnel_active() -> Result<()> {
        let (mut client_peer, mut client_stream) = duplex(1024);
        let (mut upstream_stream, mut upstream_peer) = duplex(1024);
        let idle_timeout = Duration::from_secs(1);
        let handle = tokio::spawn(async move {
            relay_with_idle_timeout(&mut client_stream, &mut upstream_stream, idle_timeout).await
        });

        for byte in 0u8..4 {
            client_peer.write_all(&[byte]).await?;
            let mut received = [0u8; 1];
            upstream_peer.read_exact(&mut received).await?;
            assert_eq!(received, [byte]);
            tokio::time::advance(Duration::from_millis(750)).await;
            tokio::task::yield_now().await;
            assert!(!handle.is_finished(), "active upload tunnel timed out");
        }

        drop(client_peer);
        drop(upstream_peer);
        let (client_bytes, upstream_bytes) = handle.await??;
        assert_eq!(client_bytes, 4);
        assert_eq!(upstream_bytes, 0);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn continuous_download_keeps_request_silent_tunnel_active() -> Result<()> {
        let (mut client_peer, mut client_stream) = duplex(1024);
        let (mut upstream_stream, mut upstream_peer) = duplex(1024);
        let idle_timeout = Duration::from_secs(1);
        let handle = tokio::spawn(async move {
            relay_with_idle_timeout(&mut client_stream, &mut upstream_stream, idle_timeout).await
        });

        for byte in 0u8..4 {
            upstream_peer.write_all(&[byte]).await?;
            let mut received = [0u8; 1];
            client_peer.read_exact(&mut received).await?;
            assert_eq!(received, [byte]);
            tokio::time::advance(Duration::from_millis(750)).await;
            tokio::task::yield_now().await;
            assert!(!handle.is_finished(), "active download tunnel timed out");
        }

        drop(client_peer);
        drop(upstream_peer);
        let (client_bytes, upstream_bytes) = handle.await??;
        assert_eq!(client_bytes, 0);
        assert_eq!(upstream_bytes, 4);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_upload_allows_long_running_download() -> Result<()> {
        let (mut client_peer, mut client_stream) = duplex(1024);
        let (mut upstream_stream, mut upstream_peer) = duplex(1024);
        let idle_timeout = Duration::from_secs(1);
        let handle = tokio::spawn(async move {
            relay_with_idle_timeout(&mut client_stream, &mut upstream_stream, idle_timeout).await
        });

        client_peer.write_all(b"upload").await?;
        client_peer.shutdown().await?;
        let mut upload = [0u8; 6];
        upstream_peer.read_exact(&mut upload).await?;
        assert_eq!(&upload, b"upload");
        let mut eof = [0u8; 1];
        assert_eq!(upstream_peer.read(&mut eof).await?, 0);

        for byte in 0u8..4 {
            upstream_peer.write_all(&[byte]).await?;
            let mut received = [0u8; 1];
            client_peer.read_exact(&mut received).await?;
            assert_eq!(received, [byte]);
            tokio::time::advance(Duration::from_millis(750)).await;
            tokio::task::yield_now().await;
            assert!(!handle.is_finished(), "half-closed active tunnel timed out");
        }

        upstream_peer.shutdown().await?;
        assert_eq!(client_peer.read(&mut eof).await?, 0);
        let (client_bytes, upstream_bytes) = handle.await??;
        assert_eq!(client_bytes, 6);
        assert_eq!(upstream_bytes, 4);
        Ok(())
    }
}
