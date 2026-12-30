//! Opt-in anti-DPI split of the initial TLS ClientHello write.
//!
//! This wrapper sits around the raw TCP stream handed to the outer TLS or
//! REALITY layer. It inspects only the first write: when that write begins a
//! TLS handshake record (`0x16 0x03 ...`), the record is forwarded in small
//! chunks with a tiny bounded pacing delay. Certificate verification, SNI,
//! ALPN, and every non-handshake or later write pass through unchanged.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// Bytes sent per fragment of the first ClientHello record.
pub(crate) const CLIENT_HELLO_CHUNK_BYTES: usize = 16;
/// Delay inserted between two ClientHello fragments.
pub(crate) const CLIENT_HELLO_CHUNK_DELAY: Duration = Duration::from_millis(1);
/// Upper bound on bytes paced for one connection.
pub(crate) const MAX_FRAGMENTED_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug)]
enum FragmentState {
    Detecting,
    Fragmenting { remaining: usize },
    Passthrough,
}

pub(crate) struct ClientHelloFragmentStream<S> {
    inner: S,
    state: FragmentState,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<S> ClientHelloFragmentStream<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            state: FragmentState::Detecting,
            timer: None,
        }
    }
}

fn is_tls_handshake_record(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientHelloFragmentStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientHelloFragmentStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Pin::new(&mut self.get_mut().inner).poll_write(cx, buf);
        }
        let this = self.get_mut();
        match this.state {
            FragmentState::Detecting => {
                if is_tls_handshake_record(buf) {
                    let record_len = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                    let remaining = record_len.min(MAX_FRAGMENTED_BYTES).min(buf.len());
                    this.state = FragmentState::Fragmenting { remaining };
                } else {
                    this.state = FragmentState::Passthrough;
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
            }
            FragmentState::Passthrough => return Pin::new(&mut this.inner).poll_write(cx, buf),
            FragmentState::Fragmenting { .. } => {}
        }

        let timer_ready = match this.timer.as_mut() {
            Some(timer) => match timer.as_mut().poll(cx) {
                Poll::Ready(()) => true,
                Poll::Pending => return Poll::Pending,
            },
            None => false,
        };
        if timer_ready {
            this.timer = None;
        }

        let remaining = match this.state {
            FragmentState::Fragmenting { remaining } => remaining,
            _ => return Pin::new(&mut this.inner).poll_write(cx, buf),
        };
        let chunk_len = buf.len().min(CLIENT_HELLO_CHUNK_BYTES).min(remaining);
        let chunk = &buf[..chunk_len];
        match Pin::new(&mut this.inner).poll_write(cx, chunk) {
            Poll::Ready(Ok(written)) => {
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                let next = remaining.saturating_sub(written);
                if next == 0 {
                    this.state = FragmentState::Passthrough;
                    this.timer = None;
                } else {
                    this.state = FragmentState::Fragmenting { remaining: next };
                    this.timer = Some(Box::pin(tokio::time::sleep_until(
                        Instant::now() + CLIENT_HELLO_CHUNK_DELAY,
                    )));
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    struct RecordingStream {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for RecordingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().expect("writes lock").push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    type Writes = Arc<Mutex<Vec<Vec<u8>>>>;

    fn recording_stream() -> (ClientHelloFragmentStream<RecordingStream>, Writes) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let stream = ClientHelloFragmentStream::new(RecordingStream {
            writes: Arc::clone(&writes),
        });
        (stream, writes)
    }

    #[tokio::test(start_paused = true)]
    async fn splits_only_the_initial_tls_handshake_record() {
        let (mut stream, writes) = recording_stream();
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x14];
        hello.extend(0u8..20);
        stream.write_all(&hello).await.expect("write hello");
        {
            let recorded = writes.lock().expect("writes lock");
            let total: usize = recorded.iter().map(Vec::len).sum();
            assert_eq!(total, hello.len());
            assert!(recorded.len() >= 2, "ClientHello must be split");
            assert!(
                recorded
                    .iter()
                    .all(|chunk| chunk.len() <= CLIENT_HELLO_CHUNK_BYTES)
            );
            assert_eq!(recorded.concat(), hello);
        }
        stream
            .write_all(b"after-handshake")
            .await
            .expect("write after handshake");
        let recorded = writes.lock().expect("writes lock");
        assert_eq!(
            recorded.last().expect("last write").as_slice(),
            b"after-handshake"
        );
    }

    #[tokio::test]
    async fn non_tls_first_write_passes_through_unchanged() {
        let (mut stream, writes) = recording_stream();
        let request = b"GET /ws HTTP/1.1\r\nHost: example.com\r\n\r\n";
        stream.write_all(request).await.expect("write request");
        let recorded = writes.lock().expect("writes lock");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].as_slice(), request);
    }

    #[tokio::test]
    async fn non_handshake_tls_record_passes_through_unchanged() {
        let (mut stream, writes) = recording_stream();
        let record = [0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        stream.write_all(&record).await.expect("write app data");
        let recorded = writes.lock().expect("writes lock");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].as_slice(), record.as_slice());
    }

    #[tokio::test(start_paused = true)]
    async fn fragmentation_pacing_is_bounded_for_oversized_records() {
        let (mut stream, writes) = recording_stream();
        let payload_len = 6000usize;
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(payload_len as u16).to_be_bytes());
        record.extend(std::iter::repeat_n(7u8, payload_len));
        stream.write_all(&record).await.expect("write big hello");
        let recorded = writes.lock().expect("writes lock");
        let total: usize = recorded.iter().map(Vec::len).sum();
        assert_eq!(total, record.len());
        let paced: usize = recorded
            .iter()
            .take(MAX_FRAGMENTED_BYTES / CLIENT_HELLO_CHUNK_BYTES)
            .map(Vec::len)
            .sum();
        assert_eq!(paced, MAX_FRAGMENTED_BYTES);
        let chunk_count = MAX_FRAGMENTED_BYTES / CLIENT_HELLO_CHUNK_BYTES;
        assert!(
            recorded
                .iter()
                .take(chunk_count)
                .all(|chunk| chunk.len() <= CLIENT_HELLO_CHUNK_BYTES)
        );
        assert_eq!(
            recorded.last().expect("tail write").len(),
            record.len() - MAX_FRAGMENTED_BYTES,
            "bytes beyond the pacing cap are forwarded in one write"
        );
    }
}
