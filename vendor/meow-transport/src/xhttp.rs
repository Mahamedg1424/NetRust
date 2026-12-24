//! XHTTP (SplitHTTP) transport layer (xhttp feature).
//!
//! Tunnels a bidirectional byte stream over Xray-core / mihomo splithttp
//! (XHTTP). HTTP/2 supports every mode: stream-one, stream-up, and packet-up.
//! HTTP/1.1 supports stream-one, where one chunked POST carries both
//! directions.
//!
//! upstream: transport/internet/splithttp/dialer.go

use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use rand::seq::IndexedRandom as _;
use rand::Rng as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::h2_common::{H2Stream, RecvState, SharedH2, SharedH2Slot, StatusPolicy};
use crate::{Result, Stream, Transport, TransportError};

/// Upper bound for x-padding bytes carried in a Referer header.
pub const MAX_X_PADDING_BYTES: usize = 64 * 1024;
/// Largest uplink packet buffered for one packet-up POST.
pub const MAX_POST_BYTES: usize = 4 * 1024 * 1024;
/// Smallest accepted packet-up POST payload.
pub const MIN_POST_BYTES: usize = 64;
/// Bound on a packet-up response body drained after each POST.
const MAX_POST_RESPONSE: usize = 64 * 1024;
/// Buffer between the caller write half and the POST pump.
const UPLINK_BUFFER: usize = 64 * 1024;
/// Largest caller slice buffered into one HTTP/1.1 chunk per `poll_write`.
const H1_WRITE_CHUNK: usize = 16 * 1024;
/// Bound on an HTTP/1.1 response head.
const MAX_HTTP1_HEAD: usize = 16 * 1024;
/// Default browser-ish User-Agent, matching Xray's fetch defaults.
const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36      (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
/// Response timeout for one HTTP/2 request.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

pub use crate::MAX_EXTRA_HEADERS;

/// Configuration for the XHTTP transport layer.
#[derive(Debug, Clone)]
pub struct XhttpConfig {
    /// Base request path, optionally with a query string.
    pub path: String,
    /// Candidate Host / :authority values.
    pub hosts: Vec<String>,
    /// http or https.
    pub scheme: String,
    /// Additional request headers.
    pub extra_headers: Vec<(String, String)>,
    /// auto, packet-up, stream-one, or stream-up.
    pub mode: String,
    /// Suppress Content-Type: application/grpc on stream bodies.
    pub no_grpc_header: bool,
    /// Random Referer x_padding length range (min, max).
    pub x_padding_bytes: Option<(usize, usize)>,
    /// Use HTTP/1.1 chunked stream-one instead of h2.
    pub http1: bool,
    /// Uplink packet cap for packet-up.
    pub max_post_bytes: usize,
    /// Delay between packet-up POSTs.
    pub min_post_interval_ms: u64,
}

impl Default for XhttpConfig {
    fn default() -> Self {
        Self {
            path: "/".into(),
            hosts: vec!["localhost".into()],
            scheme: "https".into(),
            extra_headers: Vec::new(),
            mode: "auto".into(),
            no_grpc_header: false,
            x_padding_bytes: Some((100, 1000)),
            http1: false,
            max_post_bytes: 1_000_000,
            min_post_interval_ms: 30,
        }
    }
}

/// Transport layer that wraps an inner stream with an XHTTP tunnel.
pub struct XhttpLayer {
    config: XhttpConfig,
    session: SharedH2Slot,
}

impl XhttpLayer {
    pub fn new(config: XhttpConfig) -> Self {
        Self {
            config,
            session: SharedH2Slot::default(),
        }
    }

    /// Resolve auto to a concrete mode. HTTP/1.1 cannot multiplex the
    /// packet-up downlink plus many POSTs on one socket, so auto uses the
    /// full-duplex stream-one request there.
    fn mode(&self) -> &'static str {
        match self.config.mode.trim().to_ascii_lowercase().as_str() {
            "stream-one" => "stream-one",
            "stream-up" => "stream-up",
            "packet-up" => "packet-up",
            _ if self.config.http1 => "stream-one",
            _ => "packet-up",
        }
    }

    async fn open_downlink(
        &self,
        session: &SharedH2,
        session_id: &str,
        wait: bool,
    ) -> Result<Box<dyn Stream>> {
        let request = build_request(&self.config, http::Method::GET, session_id, false)?;
        let (response, mut send) = session
            .send_request(request, wait, TransportError::Xhttp)
            .await?;
        // A GET has no request body; close our sending half so the server can
        // start the response stream immediately.
        send.send_data(Bytes::new(), true)
            .map_err(|error| TransportError::Xhttp(format!("xhttp: closing GET body: {error}")))?;
        Ok(Box::new(
            H2Stream::new(
                send,
                RecvState::with_timeout(response, RESPONSE_TIMEOUT, StatusPolicy::Success, "xhttp"),
            )
            .with_shared_driver(session.lease()),
        ))
    }

    async fn open_stream_up(
        &self,
        session: &SharedH2,
        session_id: &str,
        wait: bool,
    ) -> Result<Box<dyn Stream>> {
        let downlink = self.open_downlink(session, session_id, wait).await?;
        let request = build_request(&self.config, http::Method::POST, session_id, true)?;
        let (response, send) = session
            .send_request(request, false, TransportError::Xhttp)
            .await?;
        let mut uplink = H2Stream::new(
            send,
            RecvState::with_timeout(response, RESPONSE_TIMEOUT, StatusPolicy::Success, "xhttp"),
        )
        .with_shared_driver(session.lease());
        let (client, mut driver) = tokio::io::duplex(UPLINK_BUFFER);
        tokio::spawn(async move {
            if tokio::io::copy(&mut driver, &mut uplink).await.is_ok() {
                let _ = uplink.shutdown().await;
            }
        });
        Ok(Box::new(SplitStream {
            reader: downlink,
            writer: Box::new(client),
        }))
    }

    async fn open_packet_up(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let session_id = random_session_id();
        let downlink = self.open_downlink(session, &session_id, wait).await?;
        let (client, mut driver) = tokio::io::duplex(UPLINK_BUFFER);
        let config = self.config.clone();
        let session = session.clone();
        let max_post = config.max_post_bytes.clamp(MIN_POST_BYTES, MAX_POST_BYTES);
        let interval = config.min_post_interval_ms;
        tokio::spawn(async move {
            let mut buffer = vec![0u8; max_post];
            let mut sequence = 0u64;
            loop {
                let read = match driver.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => read,
                };
                if interval > 0 {
                    tokio::time::sleep(Duration::from_millis(interval)).await;
                }
                let suffix = format!("{session_id}/{sequence}");
                let Ok(request) = build_request(&config, http::Method::POST, &suffix, false) else {
                    break;
                };
                if post_packet(&session, request, &buffer[..read])
                    .await
                    .is_err()
                {
                    break;
                }
                sequence = sequence.saturating_add(1);
            }
        });
        Ok(Box::new(SplitStream {
            reader: downlink,
            writer: Box::new(client),
        }))
    }

    async fn open_on(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        match self.mode() {
            "stream-one" => self.open_stream_one_on(session, wait).await,
            "stream-up" => {
                let session_id = random_session_id();
                self.open_stream_up(session, &session_id, wait).await
            }
            _ => self.open_packet_up(session, wait).await,
        }
    }

    async fn open_stream_one_on(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let request = build_request(&self.config, http::Method::POST, "", true)?;
        let (response, send) = session
            .send_request(request, wait, TransportError::Xhttp)
            .await?;
        Ok(Box::new(
            H2Stream::new(
                send,
                RecvState::with_timeout(response, RESPONSE_TIMEOUT, StatusPolicy::Success, "xhttp"),
            )
            .with_shared_driver(session.lease()),
        ))
    }

    async fn dial_h2(&self, inner: Box<dyn Stream>, share: bool) -> Result<Box<dyn Stream>> {
        validate_config(&self.config)?;
        let generation = self.session.generation();
        let (h2, conn) = tokio::time::timeout(
            crate::h2_common::OPEN_TIMEOUT,
            crate::h2_common::client_builder().handshake::<_, Bytes>(inner),
        )
        .await
        .map_err(|_| TransportError::Xhttp("timed out in h2 handshake".into()))?
        .map_err(|error| crate::h2_common::h2_to_transport(error, TransportError::Xhttp))?;
        let session = SharedH2::spawn(h2, conn);
        let stream = self.open_on(&session, true).await?;
        if share {
            if let Some(generation) = generation {
                self.session.set(session, generation);
            }
        }
        Ok(stream)
    }

    async fn dial_h1(&self, mut inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        validate_config(&self.config)?;
        if self.mode() != "stream-one" {
            return Err(TransportError::Config(
                "xhttp: HTTP/1.1 supports only stream-one; set alpn=h2 for packet-up or stream-up"
                    .into(),
            ));
        }
        let head = build_h1_head(&self.config)?;
        inner
            .write_all(head.as_bytes())
            .await
            .map_err(TransportError::Io)?;
        inner.flush().await.map_err(TransportError::Io)?;
        Ok(Box::new(H1Stream::new(inner)))
    }
}

#[async_trait]
impl Transport for XhttpLayer {
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        if self.config.http1 {
            return None;
        }
        let session = self.session.live().await?;
        match self.open_on(&session, false).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                self.session.forget(&session);
                None
            }
        }
    }

    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        if self.config.http1 {
            return self.dial_h1(inner).await;
        }
        self.dial_h2(inner, false).await
    }

    async fn connect_shared(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        if self.config.http1 {
            return self.dial_h1(inner).await;
        }
        let _gate = self.session.dial.lock().await;
        if let Some(stream) = self.reuse().await {
            return Ok(stream);
        }
        self.dial_h2(inner, true).await
    }

    fn reset(&self) {
        self.session.clear();
    }
}

async fn post_packet(session: &SharedH2, request: http::Request<()>, payload: &[u8]) -> Result<()> {
    let (response, send) = session
        .send_request(request, false, TransportError::Xhttp)
        .await?;
    let mut stream = H2Stream::new(
        send,
        RecvState::with_timeout(response, RESPONSE_TIMEOUT, StatusPolicy::Success, "xhttp"),
    );
    stream
        .write_all(payload)
        .await
        .map_err(TransportError::Io)?;
    stream.shutdown().await.map_err(TransportError::Io)?;
    let mut sink = vec![0u8; MAX_POST_RESPONSE];
    loop {
        match stream.read(&mut sink).await {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) => {
                return Err(TransportError::Xhttp(format!(
                    "xhttp: POST failed: {error}"
                )))
            }
        }
    }
}

/// One tunnel made of a downlink reader and an uplink writer.
struct SplitStream {
    reader: Box<dyn Stream>,
    writer: Box<dyn Stream>,
}

impl AsyncRead for SplitStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

// ─── HTTP/1.1 stream-one ─────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum H1ReadState {
    ChunkSize,
    Data(usize),
    DataCrlf,
    Done,
}

struct H1Stream {
    inner: Box<dyn Stream>,
    pending: Vec<u8>,
    /// Bytes of `pending` already written to `inner`. Never drained while a
    /// frame is in flight so the stashed payload can still be verified.
    pending_offset: usize,
    /// Offset of the payload inside `pending` (length of the chunk-size line).
    pending_start: usize,
    /// Caller payload bytes represented by the stashed chunk. Returned once
    /// the whole chunk has flushed so retries never re-send or drop bytes.
    pending_accepted: usize,
    read_buf: Vec<u8>,
    chunked: bool,
    head_done: bool,
    state: H1ReadState,
    closed: bool,
    shutdown_sent: bool,
}

impl H1Stream {
    fn new(inner: Box<dyn Stream>) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pending_offset: 0,
            pending_start: 0,
            pending_accepted: 0,
            read_buf: Vec::new(),
            chunked: false,
            head_done: false,
            state: H1ReadState::ChunkSize,
            closed: false,
            shutdown_sent: false,
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut temp = [0u8; 4096];
        let mut buf = ReadBuf::new(&mut temp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                if buf.filled().is_empty() {
                    self.closed = true;
                } else {
                    self.read_buf.extend_from_slice(buf.filled());
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    /// Parse the response head lazily, on the first read. The request head and
    /// body writes must not block on it: an Xray server is allowed to hold the
    /// response head until it has read the first protocol bytes.
    fn poll_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.head_done {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(end) = self
                .read_buf
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let text = String::from_utf8_lossy(&self.read_buf[..end]).to_ascii_lowercase();
                let status = text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|value| value.parse::<u16>().ok());
                let Some(status) = status else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "xhttp: missing HTTP/1.1 status line",
                    )));
                };
                if status != 200 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("xhttp: HTTP/1.1 response status {status}"),
                    )));
                }
                self.chunked = text.lines().any(|line| {
                    let line = line.trim();
                    line.starts_with("transfer-encoding:") && line.contains("chunked")
                });
                self.read_buf.drain(..end + 4);
                self.head_done = true;
                return Poll::Ready(Ok(()));
            }
            if self.read_buf.len() > MAX_HTTP1_HEAD {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "xhttp: HTTP/1.1 response head is too large",
                )));
            }
            if self.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "xhttp: HTTP/1.1 response closed before headers",
                )));
            }
            match self.poll_fill(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "xhttp: HTTP/1.1 write returned zero",
                    )));
                }
                Poll::Ready(Ok(count)) => self.pending_offset += count,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
        self.pending.clear();
        self.pending_offset = 0;
        self.pending_start = 0;
        self.pending_accepted = 0;
        Poll::Ready(Ok(()))
    }

    fn clear_pending_frame(&mut self) {
        self.pending.clear();
        self.pending_offset = 0;
        self.pending_start = 0;
        self.pending_accepted = 0;
    }
}

impl AsyncRead for H1Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.poll_head(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if !self.chunked {
            if !self.read_buf.is_empty() {
                let count = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..count]);
                self.read_buf.drain(..count);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            match self.state {
                H1ReadState::Done => return Poll::Ready(Ok(())),
                H1ReadState::ChunkSize => {
                    let Some(end) = find_crlf(&self.read_buf) else {
                        if self.read_buf.len() > 256 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "xhttp: HTTP/1.1 chunk size line is too long",
                            )));
                        }
                        if self.closed {
                            return Poll::Ready(Ok(()));
                        }
                        match self.poll_fill(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        }
                    };
                    let line = String::from_utf8_lossy(&self.read_buf[..end]);
                    let size = line.split(';').next().unwrap_or("").trim().to_owned();
                    let Ok(size) = usize::from_str_radix(&size, 16) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "xhttp: invalid HTTP/1.1 chunk size",
                        )));
                    };
                    self.read_buf.drain(..end + 2);
                    self.state = if size == 0 {
                        H1ReadState::Done
                    } else {
                        H1ReadState::Data(size)
                    };
                }
                H1ReadState::Data(remaining) => {
                    if self.read_buf.is_empty() {
                        if self.closed {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "xhttp: truncated HTTP/1.1 chunk",
                            )));
                        }
                        match self.poll_fill(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        }
                    }
                    let count = remaining.min(buf.remaining()).min(self.read_buf.len());
                    buf.put_slice(&self.read_buf[..count]);
                    self.read_buf.drain(..count);
                    let left = remaining - count;
                    self.state = if left == 0 {
                        H1ReadState::DataCrlf
                    } else {
                        H1ReadState::Data(left)
                    };
                    return Poll::Ready(Ok(()));
                }
                H1ReadState::DataCrlf => {
                    if self.read_buf.len() < 2 {
                        if self.closed {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "xhttp: truncated HTTP/1.1 chunk terminator",
                            )));
                        }
                        match self.poll_fill(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        }
                    }
                    if &self.read_buf[..2] != b"\r\n" {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "xhttp: invalid HTTP/1.1 chunk terminator",
                        )));
                    }
                    self.read_buf.drain(..2);
                    self.state = H1ReadState::ChunkSize;
                }
            }
        }
    }
}

impl AsyncWrite for H1Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.pending.is_empty() {
            // A prior poll_write parked before its chunk finished flushing.
            // Acknowledge exactly that stashed payload once it finishes;
            // re-encoding `buf` here would send the prefix a second time.
            let done = self.pending_accepted;
            if done == 0
                || buf.len() < done
                || buf[..done] != self.pending[self.pending_start..self.pending_start + done]
            {
                self.clear_pending_frame();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "xhttp: HTTP/1.1 write buffer changed after Pending; \
                     AsyncWrite requires retrying with the same buffer",
                )));
            }
            match self.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(done)),
            }
        }
        let accepted = buf.len().min(H1_WRITE_CHUNK);
        let header = format!("{accepted:x}\r\n");
        self.pending_start = header.len();
        self.pending_accepted = accepted;
        self.pending_offset = 0;
        self.pending.extend_from_slice(header.as_bytes());
        self.pending.extend_from_slice(&buf[..accepted]);
        self.pending.extend_from_slice(b"\r\n");
        match self.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A partial DATA frame must finish before the terminal chunk; if it is
        // still stashed, flush it first instead of appending 0 behind it.
        if !self.shutdown_sent {
            if !self.pending.is_empty() {
                match self.poll_flush_pending(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            self.pending.extend_from_slice(b"0\r\n\r\n");
            self.shutdown_sent = true;
        }
        match self.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|window| window == b"\r\n")
}

fn build_h1_head(config: &XhttpConfig) -> Result<String> {
    let host = choose_host(config)?;
    let authority = format_authority(&host);
    let target = normalize_base_path(&config.path);
    let (referer_path, _) = split_query(&target);
    let mut head = format!(
        "POST {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {DEFAULT_USER_AGENT}\r\n"
    );
    if !config.no_grpc_header {
        head.push_str("Content-Type: application/grpc\r\n");
    }
    head.push_str("Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n");
    let has_referer = config
        .extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("referer"));
    if !has_referer {
        if let Some(referer) = padding_referer(config, &authority, referer_path) {
            let _ = write!(head, "Referer: {referer}\r\n");
        }
    }
    for (name, value) in &config.extra_headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("referer")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    Ok(head)
}

// ─── Request construction ────────────────────────────────────────────────────

fn build_request(
    config: &XhttpConfig,
    method: http::Method,
    suffix: &str,
    content_type: bool,
) -> Result<http::Request<()>> {
    validate_config(config)?;
    let host = choose_host(config)?;
    let authority = format_authority(&host);
    let base = normalize_base_path(&config.path);
    let path = if suffix.is_empty() {
        base.clone()
    } else {
        append_segment(&base, suffix)
    };
    let uri = format!("{}://{}{}", config.scheme, authority, path);
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header("user-agent", DEFAULT_USER_AGENT);
    let has_content_type = config
        .extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
    if content_type && !config.no_grpc_header && !has_content_type {
        builder = builder.header("content-type", "application/grpc");
    }
    let has_referer = config
        .extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("referer"));
    if !has_referer {
        if let Some(referer) = padding_referer(config, &authority, split_query(&base).0) {
            builder = builder.header("referer", referer);
        }
    }
    for (name, value) in &config.extra_headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|error| TransportError::Config(format!("xhttp: invalid request: {error}")))
}

fn choose_host(config: &XhttpConfig) -> Result<String> {
    config
        .hosts
        .choose(&mut rand::rng())
        .cloned()
        .ok_or_else(|| TransportError::Config("xhttp: hosts must not be empty".into()))
}

fn padding_referer(config: &XhttpConfig, authority: &str, path: &str) -> Option<String> {
    let (min, max) = config.x_padding_bytes?;
    if max == 0 {
        return None;
    }
    let length = if min >= max {
        min
    } else {
        rand::rng().random_range(min..=max)
    };
    if length == 0 {
        return None;
    }
    let padding = "X".repeat(length);
    Some(format!(
        "{}://{authority}{path}?x_padding={padding}",
        config.scheme
    ))
}

fn normalize_base_path(value: &str) -> String {
    let (path, query) = split_query(value);
    let mut normalized = String::with_capacity(path.len() + 1);
    normalized.push('/');
    normalized.push_str(path.trim_start_matches('/'));
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    if !query.is_empty() {
        normalized.push('?');
        normalized.push_str(query);
    }
    normalized
}

fn append_segment(base: &str, segment: &str) -> String {
    let (path, query) = split_query(base);
    let mut joined = String::with_capacity(path.len() + segment.len() + 1);
    joined.push_str(path.trim_end_matches('/'));
    joined.push('/');
    joined.push_str(segment);
    if !query.is_empty() {
        joined.push('?');
        joined.push_str(query);
    }
    joined
}

fn split_query(value: &str) -> (&str, &str) {
    match value.split_once('?') {
        Some((path, query)) => (path, query),
        None => (value, ""),
    }
}

fn format_authority(host: &str) -> String {
    if host.starts_with('[') || !host.contains(':') {
        host.to_string()
    } else if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn random_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

// ─── Validation ──────────────────────────────────────────────────────────────

fn validate_config(config: &XhttpConfig) -> Result<()> {
    validate_path(&config.path)?;
    if config.hosts.is_empty() {
        return Err(TransportError::Config(
            "xhttp: hosts must not be empty".into(),
        ));
    }
    for host in &config.hosts {
        validate_host(host)?;
    }
    if config.extra_headers.len() > MAX_EXTRA_HEADERS {
        return Err(TransportError::Config(format!(
            "xhttp: too many extra headers ({}, max {MAX_EXTRA_HEADERS})",
            config.extra_headers.len()
        )));
    }
    for (name, value) in &config.extra_headers {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
    }
    match config.mode.trim().to_ascii_lowercase().as_str() {
        "" | "auto" | "packet-up" | "stream-one" | "stream-up" => {}
        mode => {
            return Err(TransportError::Config(format!(
                "xhttp: unsupported mode {mode:?}"
            )));
        }
    }
    validate_scheme(&config.scheme)?;
    if let Some((min, max)) = config.x_padding_bytes {
        if min > max {
            return Err(TransportError::Config(format!(
                "xhttp: invalid x_padding_bytes: min ({min}) cannot exceed max ({max})"
            )));
        }
        if max > MAX_X_PADDING_BYTES {
            return Err(TransportError::Config(format!(
                "xhttp: x_padding_bytes max ({max}) exceeds {MAX_X_PADDING_BYTES}"
            )));
        }
    }
    Ok(())
}

fn validate_scheme(scheme: &str) -> Result<()> {
    if matches!(scheme, "http" | "https") {
        Ok(())
    } else {
        Err(TransportError::Config(format!(
            "xhttp: unsupported scheme {scheme:?}; expected 'http' or 'https'"
        )))
    }
}

fn validate_path(path: &str) -> Result<()> {
    if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(TransportError::Config(
            "xhttp: path contains whitespace or control bytes".into(),
        ));
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(TransportError::Config(
            "xhttp: host contains whitespace or control bytes".into(),
        ));
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.bytes().all(is_header_token_byte) {
        return Err(TransportError::Config(format!(
            "xhttp: invalid extra header name {name:?}"
        )));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(TransportError::Config(format!(
            "xhttp: invalid value for extra header {name:?}"
        )));
    }
    Ok(())
}

fn is_header_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_valid() {
        assert!(validate_config(&XhttpConfig::default()).is_ok());
    }

    #[test]
    fn all_modes_are_accepted() {
        for mode in ["auto", "packet-up", "stream-one", "stream-up"] {
            let config = XhttpConfig {
                mode: mode.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_ok(), "mode {mode}");
        }
        let config = XhttpConfig {
            mode: "sideways".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn path_segments_keep_the_query() {
        assert_eq!(normalize_base_path("/xhttp?ed=2048"), "/xhttp/?ed=2048");
        assert_eq!(
            append_segment("/xhttp/?ed=2048", "id/0"),
            "/xhttp/id/0?ed=2048"
        );
    }

    #[test]
    fn padding_and_headers_are_bounded() {
        let config = XhttpConfig {
            x_padding_bytes: Some((0, MAX_X_PADDING_BYTES + 1)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
        let config = XhttpConfig {
            extra_headers: vec![(String::from("bad header"), String::from("x"))],
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn h1_request_target_keeps_the_query() {
        let config = XhttpConfig {
            path: String::from("/xhttp?ed=2048"),
            ..Default::default()
        };
        let head = build_h1_head(&config).expect("head");
        assert!(
            head.starts_with("POST /xhttp/?ed=2048 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("Referer: https://localhost/xhttp/?x_padding="),
            "{head}"
        );
    }

    #[test]
    fn auto_resolves_by_http_version() {
        let layer = XhttpLayer::new(XhttpConfig::default());
        assert_eq!(layer.mode(), "packet-up");
        let layer = XhttpLayer::new(XhttpConfig {
            http1: true,
            ..Default::default()
        });
        assert_eq!(layer.mode(), "stream-one");
    }

    #[test]
    fn session_ids_are_uuid_shaped() {
        let id = random_session_id();
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[8], b'-');
        assert_eq!(id.as_bytes()[13], b'-');
        assert_eq!(id.as_bytes()[18], b'-');
        assert_eq!(id.as_bytes()[23], b'-');
    }
}
