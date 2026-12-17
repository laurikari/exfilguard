use std::task::Poll;
use std::time::Duration;

use futures::FutureExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, Interest};
use tokio::net::TcpStream;

use crate::io_util::PrefixedIo;

/// Keep access to the transport through CONNECT and both TLS layers.
pub(crate) trait Downstream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn read_closed(&self) -> bool;
}

impl Downstream for TcpStream {
    fn read_closed(&self) -> bool {
        match self
            .ready(Interest::READABLE | Interest::ERROR)
            .now_or_never()
        {
            Some(Ok(ready)) => ready.is_read_closed() || ready.is_error(),
            Some(Err(_)) => true,
            None => false,
        }
    }
}

impl<S: Downstream> Downstream for tokio_rustls::server::TlsStream<S> {
    fn read_closed(&self) -> bool {
        self.get_ref().0.read_closed()
    }
}

impl<S: Downstream> Downstream for PrefixedIo<S> {
    fn read_closed(&self) -> bool {
        self.get_ref().read_closed()
    }
}

#[cfg(test)]
impl Downstream for tokio::io::DuplexStream {
    fn read_closed(&self) -> bool {
        false
    }
}

pub(crate) async fn wait_for_http1_disconnect(reader: &mut BufReader<impl Downstream>) {
    // At an empty boundary we can observe EOF directly, including TLS close_notify.
    if !matches!(reader.fill_buf().await, Ok(bytes) if !bytes.is_empty()) {
        return;
    }
    // Never consume a body or pipelined bytes while awaiting approval. Readable
    // data can mask the next wakeup, so also check TCP closure periodically and
    // on every poll of the biased select, including when a decision arrives.
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    std::future::poll_fn(|cx| {
        if reader.get_mut().read_closed() {
            return Poll::Ready(());
        }
        while timer.poll_tick(cx).is_ready() {}
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};

    #[tokio::test]
    async fn detects_close_behind_buffered_upload_without_draining_it() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        let mut reader = BufReader::with_capacity(2, server);
        client.write_all(b"upload").await?;
        assert_eq!(reader.fill_buf().await?, b"up");
        {
            let closed = wait_for_http1_disconnect(&mut reader);
            tokio::pin!(closed);
            assert!(futures::poll!(&mut closed).is_pending());
            client.shutdown().await?;
            timeout(Duration::from_secs(3), closed).await?;
        }
        assert_eq!(reader.buffer(), b"up");
        Ok(())
    }
}
