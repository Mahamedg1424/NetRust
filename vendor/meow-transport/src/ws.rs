//! WebSocket transport layer.
//!
//! [`WsLayer`] wraps an established byte-stream (TCP or TLS) with a WebSocket
//! upgrade handshake, producing a new [`Stream`] that frames bytes as
//! binary WebSocket messages.
//!
//! # Early data
//!
//! When `max_early_data > 0`, the first `min(write_len, max_early_data)` bytes
//! of the first caller write are base64url-encoded (no padding) and sent in the
//! HTTP upgrade request as the value of `early_data_header_name` (defaults to
//! `"Sec-WebSocket-Protocol"`).  This matches upstream
//! `transport/vmess/websocket.go` byte-for-byte.
//!
//! The upgrade is *deferred* until the early-data buffer is full **or** the
//! caller flushes / reads.  `max_early_data = 0` (default) does the upgrade
//! eagerly inside [`Transport::connect`].

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::{Sink, Stream as FuturesStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::WebSocketStream;
use tracing::warn;

use crate::{Result, Stream, Transport, TransportError};

/// Surface `tungstenite::Error::Io` as the original `io::Error` — its
/// `raw_os_error` feeds `DialFailureTracker`'s local-resource
/// classification; wrapping it in `io::Error::other` would erase the
/// errno (issue #680).
fn tung_to_io(e: tokio_tungstenite::tungstenite::Error) -> io::Error {
    match e {
        tokio_tungstenite::tungstenite::Error::Io(io) => io,
        e => io::Error::other(e),
    }
}

/// Hard ceiling on tungstenite's per-connection write buffer. `start_send`
/// fails with `WriteBufferFull` — fatal for the stream — once a frame would
/// push the buffer past it, so every frame `poll_write` queues must fit.
const WS_MAX_WRITE_BUFFER: usize = 64 * 1024;

/// Largest payload `poll_write` accepts per call. Mux writers coalesce many
/// frames into one caller slice that can exceed [`WS_MAX_WRITE_BUFFER`];
/// `AsyncWrite` permits partial progress, so each masked frame stays well
/// below the ceiling with room for its header and a queued pong.
const WS_WRITE_CHUNK: usize = 16 * 1024;

const _: () = assert!(
    WS_WRITE_CHUNK * 2 <= WS_MAX_WRITE_BUFFER,
    "a write chunk plus control frames must fit tungstenite's write buffer"
);

/// Footprint-bounded WebSocket config (tungstenite defaults to a 128 KiB
/// write buffer per connection and 64 MiB max message, which inflates RSS at
/// high concurrency). 4 KiB matches `RELAY_BUF_SIZE`: the common relay write
/// is a single relay-buf chunk, and larger caller slices are split into
/// [`WS_WRITE_CHUNK`]-sized frames by `poll_write`.
fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .write_buffer_size(4 * 1024)
        .max_write_buffer_size(WS_MAX_WRITE_BUFFER)
        .max_message_size(Some(4 * 1024 * 1024))
        .max_frame_size(Some(1024 * 1024))
        .accept_unmasked_frames(false)
}

// ─── Public types ────────────────────────────────────────────────────────────

/// Early-data ceiling: 2048 bytes is the conventional value (the Xray /
/// sing-box default; upstream mihomo itself leaves `max-early-data`
/// unbounded — we cap deliberately). The deferred-upgrade buffer holds up
/// to this many caller bytes before the handshake completes — enforced at
/// config parse *and* at connect time (issue #648).
pub const MAX_WS_EARLY_DATA: usize = 2048;
/// Period between client-originated RFC 6455 Ping frames on a connected WS.
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(20);
/// A connected WS that produces neither a Pong nor any other inbound frame
/// after our Ping is treated as dead. This recovers an LTE/NAT half-open
/// socket without waiting for the proxy protocol's idle timeout. It leaves
/// room for a delayed Pong under CPU spikes, scheduling stalls, or a busy
/// relay; the deadline is only enforced after the inbound side was polled,
/// so a frame already waiting in the socket always wins over the timer.
pub const WS_PONG_TIMEOUT: Duration = Duration::from_secs(20);

static WS_PING_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Count of dead-peer WS pong timeouts in this process (diagnostics only).
pub fn ping_timeout_count() -> u64 {
    WS_PING_TIMEOUTS.load(Ordering::Relaxed)
}

/// Reset the per-session WebSocket pong-timeout diagnostic counter.
pub fn reset_ping_timeout_count() {
    WS_PING_TIMEOUTS.store(0, Ordering::Relaxed);
}

#[doc(hidden)]
pub fn record_ping_timeout_for_diagnostics() {
    WS_PING_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
}

/// Configuration for the WebSocket transport layer.
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// HTTP request path for the WebSocket upgrade.  Defaults to `"/"`.
    pub path: String,
    /// Value for the `Host` header.  If also present in
    /// [`extra_headers`](WsConfig::extra_headers), `host_header` wins
    /// (with a `warn!`).
    pub host_header: Option<String>,
    /// Additional HTTP headers sent in the upgrade request.
    /// `Host` entries here are silently dropped if `host_header` is also set
    /// (after logging a warning).
    pub extra_headers: Vec<(String, String)>,
    /// Maximum bytes to send as early data in the upgrade request header.
    /// `0` (default) disables early data — the safe default.
    /// Clamped to [`MAX_WS_EARLY_DATA`]: `meow-config` clamps at parse
    /// time and this crate clamps again at connect time (issue #648).
    pub max_early_data: usize,
    /// HTTP header name for the early data value.
    /// Defaults to `"Sec-WebSocket-Protocol"` (upstream convention).
    pub early_data_header_name: Option<String>,
    /// ALPN protocol configured on the inner TLS layer. Used only to add a
    /// safe diagnostic to non-101 upgrade failures; never sent on the wire.
    pub diagnostic_alpn: Option<String>,
    /// Interval between liveness Pings on a connected WS. Defaults to 20 s.
    pub ping_interval: Duration,
    /// Maximum wait for a Pong or other inbound frame after a Ping.
    /// Defaults to 20 s.
    pub pong_timeout: Duration,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            path: "/".into(),
            host_header: None,
            extra_headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: None,
            diagnostic_alpn: None,
            ping_interval: WS_PING_INTERVAL,
            pong_timeout: WS_PONG_TIMEOUT,
        }
    }
}

fn safe_diagnostic_text(raw: &str, limit: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .take(limit)
        .collect();
    if cleaned.is_empty() {
        String::from("none")
    } else {
        cleaned
    }
}

/// Keep only the request path plus safe query shape. Non-`ed` values are
/// always redacted so tokens embedded in paths cannot leak into logs.
fn sanitized_diagnostic_path(path: &str) -> String {
    let trimmed = path.trim();
    let (base, query) = match trimmed.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (trimmed, None),
    };
    let mut out = if base.is_empty() {
        String::from("/")
    } else if base.starts_with('/') {
        base.to_owned()
    } else {
        format!("/{base}")
    };
    if let Some(query) = query {
        let mut kept = Vec::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()).take(16) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if key.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("ed")
                && !value.is_empty()
                && value.len() <= 16
                && value
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            {
                kept.push(format!("{key}={value}"));
            } else {
                kept.push(format!("{key}=<redacted>"));
            }
        }
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    safe_diagnostic_text(&out, 240)
}

/// Format a failed WebSocket upgrade with allow-listed diagnostic context.
fn upgrade_error_message(
    error: &tokio_tungstenite::tungstenite::Error,
    host: &str,
    path: &str,
    diagnostic_alpn: Option<&str>,
) -> String {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            let code = response.status().as_u16();
            let reason = response.status().canonical_reason().unwrap_or("");
            let server = response
                .headers()
                .get("server")
                .and_then(|value| value.to_str().ok())
                .map(|value| safe_diagnostic_text(value, 80))
                .unwrap_or_else(|| String::from("none"));
            let cf_ray = if response.headers().contains_key("cf-ray") {
                "present"
            } else {
                "absent"
            };
            let status = if reason.is_empty() {
                format!("HTTP error: {code}")
            } else {
                format!("HTTP error: {code} {reason}")
            };
            format!(
                "websocket handshake: {status} \
                 [host_header={} path={} alpn={} server={} cf-ray={}]",
                safe_diagnostic_text(host, 120),
                sanitized_diagnostic_path(path),
                safe_diagnostic_text(diagnostic_alpn.unwrap_or("unknown"), 40),
                server,
                cf_ray,
            )
        }
        other => format!("websocket handshake: {other}"),
    }
}

fn upgrade_error_to_io(
    error: tokio_tungstenite::tungstenite::Error,
    host: &str,
    path: &str,
    diagnostic_alpn: Option<&str>,
) -> io::Error {
    match error {
        tokio_tungstenite::tungstenite::Error::Io(io) => io,
        other => io::Error::other(upgrade_error_message(&other, host, path, diagnostic_alpn)),
    }
}

// ─── WsLayer ─────────────────────────────────────────────────────────────────

/// Transport layer that upgrades an inner stream to WebSocket.
///
/// Wrap a TCP or TLS stream with [`Transport::connect`] to obtain a new stream
/// that frames bytes as WebSocket binary messages.
pub struct WsLayer {
    config: WsConfig,
}

impl WsLayer {
    /// Create a `WsLayer` from the given configuration.
    ///
    /// Returns `Err` if:
    /// - `host_header` is `None` — normalization (fallback to the proxy's
    ///   `server:` address) is the caller's responsibility; `meow-transport`
    ///   does not infer values from context it cannot see (ADR-0001 §1).
    /// - any key/value in `extra_headers` is not a valid HTTP header name/value —
    ///   caught here at construction time so the error surfaces as a config
    ///   error rather than a panic mid-connection.
    ///
    /// Logs a `warn!` if both `host_header` and a `Host` entry in
    /// `extra_headers` are set — the conflict is detectable at construction
    /// time and warning once here avoids per-connection spam.
    pub fn new(config: WsConfig) -> Result<Self> {
        // F1: require host_header (ADR-0001 §1 — transport never infers values).
        if config.host_header.is_none() {
            return Err(TransportError::Config(
                "ws: host_header must be set; \
                 fall back to the proxy server address in the config layer"
                    .into(),
            ));
        }

        let host = config
            .host_header
            .as_deref()
            .expect("host_header checked above");
        let uri = format!("ws://{}{}", host, config.path);
        let early_header = config
            .early_data_header_name
            .as_deref()
            .unwrap_or("Sec-WebSocket-Protocol");
        let early_value = if config.max_early_data > 0 {
            "ZWFybHk"
        } else {
            ""
        };

        // F2: validate the actual request shape at construction time.
        // build_request can fail on InvalidUri, InvalidHeaderName, or
        // InvalidHeaderValue; catching it here means begin_upgrade cannot panic
        // on deferred early-data connections.
        build_request(&uri, host, &config.extra_headers, early_header, early_value)
            .map_err(|e| TransportError::Config(format!("ws: invalid request config: {e}")))?;

        let host_in_extra = config
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if host_in_extra && config.host_header.is_some() {
            warn!(
                "ws: both host_header and extra_headers[\"Host\"] are set; \
                 host_header wins (extra Host entry dropped)"
            );
        }
        Ok(Self { config })
    }
}

#[async_trait]
impl Transport for WsLayer {
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        // Invariant: host_header is Some — enforced by WsLayer::new.
        let host = self
            .config
            .host_header
            .as_deref()
            .expect("host_header validated at WsLayer::new")
            .to_owned();
        let uri = format!("ws://{}{}", host, self.config.path);

        // Strip any Host from extra_headers; we add it explicitly.
        let extra: Vec<(String, String)> = self
            .config
            .extra_headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
            .cloned()
            .collect();

        // Clamp the early-data cap here too — the early bytes are buffered
        // then base64'd into a single header, so an unclamped programmatic
        // config would write an unbounded header (issue #648).
        let max_early_data = self.config.max_early_data.min(MAX_WS_EARLY_DATA);
        if self.config.max_early_data > MAX_WS_EARLY_DATA {
            warn!(
                "ws max-early-data {} exceeds the {MAX_WS_EARLY_DATA}-byte ceiling; clamped",
                self.config.max_early_data
            );
        }
        let early_header = self
            .config
            .early_data_header_name
            .clone()
            .unwrap_or_else(|| "Sec-WebSocket-Protocol".into());

        if max_early_data == 0 {
            // Eager path — no early data. Same bound as the deferred
            // task: a peer that never answers the upgrade must not wait
            // here forever either (issue #669).
            let request = build_request(&uri, &host, &extra, "", "")
                .map_err(|e| TransportError::Config(e.to_string()))?;
            let (ws, _) = tokio::time::timeout(
                UPGRADE_TIMEOUT,
                tokio_tungstenite::client_async_with_config(request, inner, Some(ws_config())),
            )
            .await
            .map_err(|_| {
                TransportError::WebSocket(format!("ws upgrade timed out after {UPGRADE_TIMEOUT:?}"))
            })?
            .map_err(|e| match e {
                tokio_tungstenite::tungstenite::Error::Io(io) => TransportError::Io(io),
                e => {
                    let message = upgrade_error_message(
                        &e,
                        &host,
                        &self.config.path,
                        self.config.diagnostic_alpn.as_deref(),
                    );
                    // `TransportError::WebSocket` adds the `websocket handshake:`
                    // prefix itself; avoid rendering it twice.
                    let message = message
                        .strip_prefix("websocket handshake: ")
                        .unwrap_or(&message)
                        .to_owned();
                    TransportError::WebSocket(message)
                }
            })?;
            Ok(Box::new(WsStream::connected(
                ws,
                self.config.ping_interval,
                self.config.pong_timeout,
            )))
        } else {
            // Deferred path — accumulate early data on first writes.
            Ok(Box::new(WsStream::pending(
                inner,
                uri,
                host,
                extra,
                max_early_data,
                early_header,
                self.config.diagnostic_alpn.clone(),
                self.config.ping_interval,
                self.config.pong_timeout,
            )))
        }
    }
}

// ─── Request builder ─────────────────────────────────────────────────────────

fn build_request(
    uri: &str,
    host: &str,
    extra_headers: &[(String, String)],
    early_data_header: &str,
    early_data_value: &str,
) -> std::result::Result<
    tokio_tungstenite::tungstenite::http::Request<()>,
    tokio_tungstenite::tungstenite::http::Error,
> {
    // Required WebSocket upgrade headers (RFC 6455).
    let mut builder = tokio_tungstenite::tungstenite::http::Request::builder()
        .method("GET")
        .uri(uri)
        .header("Host", host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        );

    for (k, v) in extra_headers {
        builder = builder.header(k.as_str(), v.as_str());
    }

    if !early_data_value.is_empty() {
        builder = builder.header(early_data_header, early_data_value);
    }

    builder.body(())
}

// ─── WsStream ────────────────────────────────────────────────────────────────

type BoxStream = Box<dyn Stream>;

/// Bounds the deferred-upgrade handshake task. A peer that accepts the
/// TCP connection but never answers the HTTP upgrade would otherwise
/// hold the inner stream's fd forever; the timeout also covers the
/// upgraded-side wait while the caller is still alive (issue #669).
/// Matches `reality_tls::REALITY_HANDSHAKE_TIMEOUT`.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

/// Guard around the spawned upgrade task. Aborting on drop releases the
/// inner stream (and its fd) as soon as the caller abandons the upgrade —
/// a oneshot `Receiver` drop did not cancel the task, so a hung peer
/// could pin the fd indefinitely (issue #669). A `JoinHandle` keeps
/// `WsStream: Sync` without boxing the non-Sync handshake future.
struct UpgradeTask {
    handle: tokio::task::JoinHandle<io::Result<WebSocketStream<BoxStream>>>,
    /// Set once the handle resolves — a `JoinHandle` panics when polled
    /// after completion, but a caller that retries after a failed
    /// upgrade polls us again; return a stable terminal error instead.
    done: bool,
}

impl Future for UpgradeTask {
    type Output = io::Result<WebSocketStream<BoxStream>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Err(io::Error::other("ws upgrade task already resolved")));
        }
        match Pin::new(&mut self.handle).poll(cx) {
            Poll::Ready(result) => {
                self.done = true;
                // JoinError is only reachable if the task panicked
                // (aborts happen on drop, when nothing polls the guard).
                Poll::Ready(result.unwrap_or_else(|e| Err(io::Error::other(e))))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for UpgradeTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct PendingState {
    inner: Option<BoxStream>,
    uri: String,
    host: String,
    extra_headers: Vec<(String, String)>,
    early_buf: Vec<u8>,
    max_early_data: usize,
    early_header_name: String,
    diagnostic_alpn: Option<String>,
}

struct ConnectedState {
    ws: WebSocketStream<BoxStream>,
    /// Payload of the last Binary frame, held as received (`Bytes`) and
    /// drained by `poll_read` — no copy into an intermediate Vec.
    read_buf: Bytes,
    read_pos: usize,
    ping_timer: Pin<Box<tokio::time::Sleep>>,
    pong_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    ping_interval: Duration,
    pong_timeout: Duration,
    pong_pending: bool,
    /// True while tungstenite still has bytes queued (Pong/Ping/data) that
    /// have not reached the socket. The read path must keep driving this
    /// flush even when no further inbound frame is ready: a Pending flush
    /// from a Pong reply is not retried by `poll_next` on its own.
    flush_pending: bool,
    /// Last application write; liveness Pings are idle-only so an active
    /// upload is never interrupted by a control frame.
    last_write: tokio::time::Instant,
}

impl ConnectedState {
    fn new(
        ws: WebSocketStream<BoxStream>,
        ping_interval: Duration,
        pong_timeout: Duration,
    ) -> Self {
        let ping_interval = if ping_interval.is_zero() {
            WS_PING_INTERVAL
        } else {
            ping_interval
        };
        let pong_timeout = if pong_timeout.is_zero() {
            WS_PONG_TIMEOUT
        } else {
            pong_timeout
        };
        Self {
            ws,
            read_buf: Bytes::new(),
            read_pos: 0,
            ping_timer: Box::pin(tokio::time::sleep(ping_interval)),
            pong_deadline: None,
            ping_interval,
            pong_timeout,
            pong_pending: false,
            flush_pending: false,
            last_write: tokio::time::Instant::now(),
        }
    }

    fn reset_ping_timer(&mut self) {
        self.ping_timer
            .as_mut()
            .reset(tokio::time::Instant::now() + self.ping_interval);
    }

    /// Any inbound frame proves the peer is alive; clear a pending Ping.
    fn note_inbound(&mut self) {
        self.pong_pending = false;
        self.pong_deadline = None;
        self.reset_ping_timer();
    }

    fn note_write(&mut self) {
        self.last_write = tokio::time::Instant::now();
    }

    /// Drive the periodic Ping and arm the Pong deadline. This never declares
    /// the peer dead: the read path checks inbound frames before calling
    /// [`Self::poll_pong_deadline`], and the write path only enforces it once
    /// the socket stops accepting progress.
    fn poll_liveness(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if self.flush_pending || self.pong_pending {
            match Pin::new(&mut self.ws).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.flush_pending = false,
                Poll::Ready(Err(error)) => return Some(tung_to_io(error)),
                Poll::Pending => return None,
            }
        }
        if self.pong_pending {
            return None;
        }
        // Idle-only Ping: an active upload keeps resetting the timer so a
        // strict CDN/Xray peer never sees a control frame mid-stream.
        if self.last_write.elapsed() < self.ping_interval {
            self.reset_ping_timer();
            // Register the read/write waker on the freshly reset timer. A
            // reset without polling leaves an idle read asleep forever and
            // prevents the first Ping from ever being sent.
            let _ = self.ping_timer.as_mut().poll(cx);
            return None;
        }
        if self.ping_timer.as_mut().poll(cx).is_ready() {
            match Pin::new(&mut self.ws).poll_ready(cx) {
                Poll::Pending => {
                    // Respect write backpressure; retry shortly without
                    // counting this as a missed Pong. Poll the reset timer so
                    // the task wakes even if the sink never signals readiness.
                    self.ping_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_millis(100));
                    let _ = self.ping_timer.as_mut().poll(cx);
                    return None;
                }
                Poll::Ready(Err(error)) => return Some(tung_to_io(error)),
                Poll::Ready(Ok(())) => {
                    if let Err(error) =
                        Pin::new(&mut self.ws).start_send(Message::Ping(Bytes::new()))
                    {
                        return Some(tung_to_io(error));
                    }
                    match Pin::new(&mut self.ws).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.flush_pending = false,
                        Poll::Ready(Err(error)) => return Some(tung_to_io(error)),
                        Poll::Pending => self.flush_pending = true,
                    }
                    self.pong_pending = true;
                    self.pong_deadline = Some(Box::pin(tokio::time::sleep(self.pong_timeout)));
                    self.reset_ping_timer();
                }
            }
        }
        None
    }

    /// Declare the peer dead only after the caller has observed that there
    /// is no inbound frame ready to consume. Any frame clears `pong_pending`
    /// and drops the deadline before this check runs.
    fn poll_pong_deadline(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if !self.pong_pending {
            return None;
        }
        let deadline = self.pong_deadline.as_mut()?;
        if deadline.as_mut().poll(cx).is_ready() {
            record_ping_timeout_for_diagnostics();
            return Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "ws: pong timeout (dead transport)",
            ));
        }
        None
    }
}

enum WsInner {
    Pending(Box<PendingState>),
    /// Upgrade in progress; aborting the guard on drop releases the fd.
    Upgrading(UpgradeTask),
    Connected(Box<ConnectedState>),
}

struct WsStream {
    inner: WsInner,
    ping_interval: Duration,
    pong_timeout: Duration,
}

impl WsStream {
    fn connected(
        ws: WebSocketStream<BoxStream>,
        ping_interval: Duration,
        pong_timeout: Duration,
    ) -> Self {
        Self {
            inner: WsInner::Connected(Box::new(ConnectedState::new(
                ws,
                ping_interval,
                pong_timeout,
            ))),
            ping_interval,
            pong_timeout,
        }
    }

    fn pending(
        inner: BoxStream,
        uri: String,
        host: String,
        extra_headers: Vec<(String, String)>,
        max_early_data: usize,
        early_header_name: String,
        diagnostic_alpn: Option<String>,
        ping_interval: Duration,
        pong_timeout: Duration,
    ) -> Self {
        Self {
            inner: WsInner::Pending(Box::new(PendingState {
                inner: Some(inner),
                uri,
                host,
                extra_headers,
                early_buf: Vec::new(),
                max_early_data,
                early_header_name,
                diagnostic_alpn,
            })),
            ping_interval,
            pong_timeout,
        }
    }
}

/// Transition `state` → `WsInner::Upgrading` by spawning the handshake task.
fn begin_upgrade(state: &mut PendingState) -> UpgradeTask {
    let inner = state.inner.take().expect("inner stream taken only once");
    let early_value = if state.early_buf.is_empty() {
        String::new()
    } else {
        URL_SAFE_NO_PAD.encode(&state.early_buf)
    };
    let request = build_request(
        &state.uri,
        &state.host,
        &state.extra_headers,
        &state.early_header_name,
        &early_value,
    )
    .expect("WsConfig produces a valid HTTP upgrade request");

    let host = state.host.clone();
    let path = state.uri.clone();
    let diagnostic_alpn = state.diagnostic_alpn.clone();
    let handle = tokio::spawn(async move {
        match tokio::time::timeout(
            UPGRADE_TIMEOUT,
            tokio_tungstenite::client_async_with_config(request, inner, Some(ws_config())),
        )
        .await
        {
            Ok(Ok((ws, _))) => Ok(ws),
            Ok(Err(e)) => Err(upgrade_error_to_io(
                e,
                &host,
                path.strip_prefix("ws://")
                    .and_then(|rest| rest.find('/').map(|index| &rest[index..]))
                    .unwrap_or("/"),
                diagnostic_alpn.as_deref(),
            )),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("ws upgrade timed out after {UPGRADE_TIMEOUT:?}"),
            )),
        }
    });
    UpgradeTask {
        handle,
        done: false,
    }
}

// ─── Poll helpers ─────────────────────────────────────────────────────────────

/// Poll the upgrade channel; on success, replace `inner` with a `Connected`
/// state.  Returns `Poll::Pending` while the handshake is in progress, or
/// `Poll::Ready(Err(_))` on failure.
///
/// Returns `Poll::Ready(Ok(()))` when `inner` has been replaced with
/// `WsInner::Connected`.
fn poll_upgrade(
    inner: &mut WsInner,
    cx: &mut Context<'_>,
    ping_interval: Duration,
    pong_timeout: Duration,
) -> Poll<io::Result<()>> {
    let WsInner::Upgrading(task) = inner else {
        unreachable!("poll_upgrade called outside Upgrading state")
    };
    match Pin::new(task).poll(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(ws)) => {
            *inner = WsInner::Connected(Box::new(ConnectedState::new(
                ws,
                ping_interval,
                pong_timeout,
            )));
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
    }
}

// ─── AsyncRead ───────────────────────────────────────────────────────────────

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let ping_interval = self.ping_interval;
        let pong_timeout = self.pong_timeout;
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    // A read forces the upgrade to start (with whatever
                    // early data has been buffered so far).
                    let task = begin_upgrade(state);
                    self.inner = WsInner::Upgrading(task);
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx, ping_interval, pong_timeout) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => { /* now Connected, loop */ }
                    }
                }
                WsInner::Connected(state) => {
                    // Drain leftover bytes from the previous frame.
                    if state.read_pos < state.read_buf.len() {
                        let rem = &state.read_buf[state.read_pos..];
                        let n = rem.len().min(buf.remaining());
                        buf.put_slice(&rem[..n]);
                        state.read_pos += n;
                        if state.read_pos == state.read_buf.len() {
                            state.read_buf = Bytes::new();
                            state.read_pos = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }

                    // Poll next WebSocket message BEFORE looking at the Pong
                    // deadline. Under a CPU spike or scheduler stall the
                    // timer and a valid Pong/Binary frame can become ready
                    // together; the frame is proof of life and must win.
                    let msg = match Pin::new(&mut state.ws).poll_next(cx) {
                        Poll::Ready(x) => x,
                        Poll::Pending => {
                            if let Some(error) = state.poll_liveness(cx) {
                                return Poll::Ready(Err(error));
                            }
                            if let Some(error) = state.poll_pong_deadline(cx) {
                                return Poll::Ready(Err(error));
                            }
                            return Poll::Pending;
                        }
                    };
                    match msg {
                        None => return Poll::Ready(Ok(())), // EOF
                        Some(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                        Some(Ok(Message::Binary(data))) => {
                            state.note_inbound();
                            state.read_buf = data;
                            state.read_pos = 0;
                            // loop to drain
                        }
                        Some(Ok(Message::Close(_))) => {
                            return Poll::Ready(Ok(())); // EOF
                        }
                        Some(Ok(Message::Text(_))) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ws: unexpected text frame",
                            )));
                        }
                        Some(Ok(Message::Ping(_))) => {
                            // Tungstenite queues the matching Pong. Drive it
                            // now so a read-only tunnel still answers promptly.
                            state.note_inbound();
                            match Pin::new(&mut state.ws).poll_flush(cx) {
                                Poll::Ready(Ok(())) => state.flush_pending = false,
                                Poll::Ready(Err(error)) => {
                                    return Poll::Ready(Err(tung_to_io(error)));
                                }
                                Poll::Pending => state.flush_pending = true,
                            }
                        }
                        Some(Ok(Message::Pong(_) | Message::Frame(_))) => {
                            state.note_inbound();
                        }
                    }
                }
            }
        }
    }
}

// ─── AsyncWrite ──────────────────────────────────────────────────────────────

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let ping_interval = self.ping_interval;
        let pong_timeout = self.pong_timeout;
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    let remaining = state.max_early_data - state.early_buf.len();
                    let take = remaining.min(buf.len());
                    state.early_buf.extend_from_slice(&buf[..take]);

                    if state.early_buf.len() >= state.max_early_data {
                        // Buffer full — start the upgrade.
                        let task = begin_upgrade(state);
                        self.inner = WsInner::Upgrading(task);
                        // Return the bytes consumed so far; any overflow
                        // will be written in the next poll_write call.
                        return Poll::Ready(Ok(take));
                    }
                    // Buffer not yet full; report bytes accepted.
                    return Poll::Ready(Ok(take));
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx, ping_interval, pong_timeout) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => { /* now Connected, loop */ }
                    }
                }
                WsInner::Connected(state) => {
                    if let Some(error) = state.poll_liveness(cx) {
                        return Poll::Ready(Err(error));
                    }
                    // Drain the previously accepted frame before queuing
                    // another. Sink readiness alone can accept small frames
                    // while the socket is blocked, filling the bounded buffer.
                    match Pin::new(&mut state.ws).poll_flush(cx) {
                        Poll::Ready(Ok(())) => state.flush_pending = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                        Poll::Pending => {
                            state.flush_pending = true;
                            if let Some(error) = state.poll_pong_deadline(cx) {
                                return Poll::Ready(Err(error));
                            }
                            return Poll::Pending;
                        }
                    }
                    match Pin::new(&mut state.ws).poll_ready(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(tung_to_io(e)));
                        }
                        Poll::Pending => {
                            if let Some(error) = state.poll_pong_deadline(cx) {
                                return Poll::Ready(Err(error));
                            }
                            return Poll::Pending;
                        }
                    }
                    // ADR-0008 HP-3: one `Bytes::copy_from_slice` per
                    // WS-relayed chunk. With tokio-tungstenite >=0.26 the
                    // `Bytes` payload is uniquely owned, so tungstenite masks
                    // it in place (`try_into_mut`) instead of re-copying the
                    // frame — one allocation per chunk, down from the 0.24
                    // `Vec<u8>` copy + internal re-copy.
                    // Partial write: see `WS_WRITE_CHUNK` for why a caller
                    // slice is capped below tungstenite's write-buffer ceiling.
                    let accepted = buf.len().min(WS_WRITE_CHUNK);
                    state.note_write();
                    if let Err(e) = Pin::new(&mut state.ws)
                        .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..accepted])))
                    {
                        return Poll::Ready(Err(tung_to_io(e)));
                    }
                    // Drive the queued frame onto the wire. tokio-tungstenite's
                    // Sink buffers messages internally — without an explicit
                    // poll_flush here, a lone write (SS sends one address+payload
                    // packet then awaits a read) sits in the sink forever and
                    // both sides deadlock.
                    match Pin::new(&mut state.ws).poll_flush(cx) {
                        Poll::Ready(Ok(())) => state.flush_pending = false,
                        Poll::Pending => {
                            state.flush_pending = true;
                            if let Some(error) = state.poll_pong_deadline(cx) {
                                return Poll::Ready(Err(error));
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                    }
                    return Poll::Ready(Ok(accepted));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ping_interval = self.ping_interval;
        let pong_timeout = self.pong_timeout;
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    // Flush forces the upgrade (with buffered early data).
                    let task = begin_upgrade(state);
                    self.inner = WsInner::Upgrading(task);
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx, ping_interval, pong_timeout) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => { /* now Connected, loop */ }
                    }
                }
                WsInner::Connected(state) => {
                    if let Some(error) = state.poll_liveness(cx) {
                        return Poll::Ready(Err(error));
                    }
                    match Pin::new(&mut state.ws).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            state.flush_pending = false;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(tung_to_io(error))),
                        Poll::Pending => {
                            state.flush_pending = true;
                            if let Some(error) = state.poll_pong_deadline(cx) {
                                return Poll::Ready(Err(error));
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ping_interval = self.ping_interval;
        let pong_timeout = self.pong_timeout;
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    let task = begin_upgrade(state);
                    self.inner = WsInner::Upgrading(task);
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx, ping_interval, pong_timeout) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                }
                WsInner::Connected(state) => {
                    return Pin::new(&mut state.ws).poll_close(cx).map_err(tung_to_io);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt as _;
    use tokio::io::AsyncReadExt as _;

    fn valid_config() -> WsConfig {
        WsConfig {
            path: "/".into(),
            host_header: Some("example.com".into()),
            extra_headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: None,
            diagnostic_alpn: None,
            ..WsConfig::default()
        }
    }

    fn assert_invalid_config(config: WsConfig, expected: &str) {
        let Err(err) = WsLayer::new(config) else {
            panic!("invalid websocket config unexpectedly succeeded");
        };
        match err {
            TransportError::Config(msg) => {
                assert!(
                    msg.contains(expected),
                    "expected config error containing {expected:?}, got: {msg}"
                );
            }
            other => panic!("expected TransportError::Config, got: {other:?}"),
        }
    }

    #[test]
    fn ws_new_rejects_crlf_in_path_before_deferred_upgrade() {
        let mut config = valid_config();
        config.path = "/ok\r\nX-Injected: yes".into();
        config.max_early_data = 1;

        assert_invalid_config(config, "invalid request config");
    }

    #[test]
    fn ws_new_rejects_crlf_in_host_header() {
        let mut config = valid_config();
        config.host_header = Some("good.example\r\nX-Injected: yes".into());

        assert_invalid_config(config, "invalid request config");
    }

    #[test]
    fn ws_new_rejects_invalid_early_data_header_name() {
        let mut config = valid_config();
        config.max_early_data = 1;
        config.early_data_header_name = Some("Bad Header".into());

        assert_invalid_config(config, "invalid request config");
    }

    #[test]
    fn ws_http_error_without_reason_has_single_space() {
        let response = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(525)
            .body(None)
            .expect("525 response");
        let error = tokio_tungstenite::tungstenite::Error::Http(response);
        let message = upgrade_error_message(
            &error,
            "ws.example.test:443",
            "/ws?ed=2048",
            Some("http/1.1"),
        );
        assert!(
            message.contains("HTTP error: 525 [host_header=ws.example.test:443"),
            "{message}"
        );
        assert!(!message.contains("525  ["), "{message}");
        assert!(message.contains("path=/ws?ed=2048"), "{message}");
        assert!(message.contains("alpn=http/1.1"), "{message}");
    }

    fn liveness_config() -> WsConfig {
        WsConfig {
            host_header: Some("example.com".into()),
            ping_interval: Duration::from_millis(30),
            pong_timeout: Duration::from_millis(40),
            ..WsConfig::default()
        }
    }

    #[tokio::test]
    async fn ws_silent_peer_fails_after_ping_timeout() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let layer = WsLayer::new(liveness_config()).expect("valid ws config");
        let server = tokio::spawn(async move {
            let _ws = tokio_tungstenite::accept_async(server_io)
                .await
                .expect("server ws upgrade");
            // Accept but never poll the socket: no Pong and no other frames.
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let mut stream = layer
            .connect(Box::new(client_io))
            .await
            .expect("client ws upgrade");
        let mut buf = [0u8; 16];
        let started = tokio::time::Instant::now();
        let error = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf))
            .await
            .expect("dead peer must not leave read pending")
            .expect_err("silent peer must fail liveness");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("pong timeout"));
        assert!(started.elapsed() >= Duration::from_millis(60));
        server.abort();
    }

    #[tokio::test]
    async fn ws_server_ping_is_answered_with_pong() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let layer = WsLayer::new(liveness_config()).expect("valid ws config");
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(server_io)
                .await
                .expect("server ws upgrade");
            ws.send(Message::Ping(Bytes::from_static(b"alive")))
                .await
                .expect("send server ping");
            loop {
                match tokio::time::timeout(Duration::from_millis(300), ws.next()).await {
                    Ok(Some(Ok(Message::Pong(payload)))) => return payload,
                    Ok(Some(Ok(_))) => continue,
                    other => panic!("expected pong, got {other:?}"),
                }
            }
        });
        let mut stream = layer
            .connect(Box::new(client_io))
            .await
            .expect("client ws upgrade");
        let mut buf = [0u8; 16];
        // The read drives the control-frame loop; no pong bytes are payload.
        let _ = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
        let pong = tokio::time::timeout(Duration::from_millis(300), server)
            .await
            .expect("server must receive pong")
            .expect("server task join");
        assert_eq!(&pong[..], b"alive");
    }

    #[tokio::test]
    async fn ws_client_sends_ping_while_read_is_idle() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let layer = WsLayer::new(liveness_config()).expect("valid ws config");
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(server_io)
                .await
                .expect("server ws upgrade");
            loop {
                match tokio::time::timeout(Duration::from_millis(250), ws.next()).await {
                    Ok(Some(Ok(Message::Ping(payload)))) => return payload,
                    Ok(Some(Ok(_))) => continue,
                    other => panic!("expected client ping, got {other:?}"),
                }
            }
        });
        let mut stream = layer
            .connect(Box::new(client_io))
            .await
            .expect("client ws upgrade");
        let mut buf = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_millis(150), stream.read(&mut buf)).await;
        let ping = tokio::time::timeout(Duration::from_millis(250), server)
            .await
            .expect("server must receive client ping")
            .expect("server task join");
        assert!(ping.is_empty());
    }
}

#[cfg(test)]
mod io_preserve_tests {
    use super::*;

    #[test]
    fn tung_to_io_preserves_raw_errno() {
        // 105 = ENOBUFS on Linux; opaque elsewhere — the assert is
        // round-trip preservation, not the platform meaning.
        let e = tokio_tungstenite::tungstenite::Error::Io(io::Error::from_raw_os_error(105));
        let io = tung_to_io(e);
        assert_eq!(io.raw_os_error(), Some(105));
    }

    /// An inner stream that fails every op with a raw errno (issue #680).
    struct ErrnoStream(i32);

    impl AsyncRead for ErrnoStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
    }

    impl AsyncWrite for ErrnoStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
    }

    #[tokio::test]
    async fn eager_connect_surfaces_io_errno() {
        let layer = WsLayer::new(WsConfig {
            path: "/".into(),
            host_header: Some("example.com".into()),
            extra_headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: None,
            diagnostic_alpn: None,
            ..WsConfig::default()
        })
        .expect("config");
        let Err(err) = layer.connect(Box::new(ErrnoStream(105))).await else {
            panic!("upgrade on an always-failing stream must error");
        };
        match err {
            TransportError::Io(io) => assert_eq!(io.raw_os_error(), Some(105)),
            other => panic!("io-bearing upgrade failure must surface as Io, got {other:?}"),
        }
    }

    #[test]
    fn tung_to_io_keeps_non_io_errors_wrapped() {
        let io = tung_to_io(tokio_tungstenite::tungstenite::Error::ConnectionClosed);
        assert_eq!(io.raw_os_error(), None);
        assert_eq!(io.kind(), io::ErrorKind::Other);
    }
}
