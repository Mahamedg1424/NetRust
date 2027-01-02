//! Bounded desktop lifecycle diagnostics for multi-hour sessions.
//!
//! The UI only formats short, non-secret records and hands them to a dedicated
//! writer thread through a bounded non-blocking channel. All file I/O and ring
//! compaction happen off the render thread. The on-disk file keeps at most
//! [`MAX_DIAG_LINES`] lines and [`MAX_DIAG_BYTES`] bytes, so a long uptime with
//! repeated reconnects cannot grow without bound.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::core::xray_engine::StabilitySnapshot;
use crate::ipc::EngineClient;
use crate::models::AppState;

const DIAG_FILE: &str = "lifecycle_diag.log";
pub(crate) const MAX_DIAG_LINES: usize = 200;
pub(crate) const MAX_DIAG_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 1024;
/// Events are rare; if the writer thread is stalled the producer drops new
/// records instead of ever blocking the UI thread.
const EVENT_CHANNEL_CAPACITY: usize = 128;
const PERIODIC_HEALTH_INTERVAL: Duration = Duration::from_secs(60);

/// Fixed-capacity line ring shared by the writer thread and its unit tests.
#[derive(Debug)]
pub(crate) struct BoundedLog {
    lines: VecDeque<String>,
    bytes: usize,
    max_lines: usize,
    max_bytes: usize,
}

impl BoundedLog {
    pub(crate) fn new(max_lines: usize, max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::with_capacity(max_lines.min(256)),
            bytes: 0,
            max_lines: max_lines.max(1),
            max_bytes: max_bytes.max(2),
        }
    }

    pub(crate) fn from_text(text: &str, max_lines: usize, max_bytes: usize) -> Self {
        let mut ring = Self::new(max_lines, max_bytes);
        for line in text.lines() {
            ring.push(line.to_owned());
        }
        ring
    }

    pub(crate) fn push(&mut self, mut line: String) {
        line = line.replace(['\r', '\n'], " ");
        if line.len() > MAX_LINE_BYTES {
            let mut end = MAX_LINE_BYTES;
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
        }
        if line.is_empty() {
            return;
        }
        let added = line.len() + 1;
        if added > self.max_bytes {
            return;
        }
        while self.lines.len() >= self.max_lines || self.bytes + added > self.max_bytes {
            let Some(old) = self.lines.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.len() + 1);
        }
        self.bytes += added;
        self.lines.push_back(line);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lines.len()
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn render(&self) -> String {
        let mut output = String::with_capacity(self.bytes);
        for line in &self.lines {
            output.push_str(line);
            output.push('\n');
        }
        output
    }
}

fn write_ring(path: &Path, ring: &BoundedLog) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
    {
        let _ = file.write_all(ring.render().as_bytes());
        let _ = file.flush();
    }
}

fn writer_thread(path: Option<PathBuf>, rx: Receiver<String>) {
    let mut ring = BoundedLog::new(MAX_DIAG_LINES, MAX_DIAG_BYTES);
    if let Some(path) = &path {
        let bounded_read = fs::metadata(path)
            .ok()
            .is_some_and(|meta| meta.len() <= (MAX_DIAG_BYTES * 2) as u64);
        if bounded_read && let Ok(existing) = fs::read_to_string(path) {
            ring = BoundedLog::from_text(&existing, MAX_DIAG_LINES, MAX_DIAG_BYTES);
        }
    }
    while let Ok(line) = rx.recv() {
        ring.push(line);
        while let Ok(next) = rx.try_recv() {
            ring.push(next);
        }
        if let Some(path) = &path {
            write_ring(path, &ring);
        }
    }
    if let Some(path) = &path {
        write_ring(path, &ring);
    }
}

pub(crate) struct LifecycleDiag {
    tx: Option<SyncSender<String>>,
    writer: Option<JoinHandle<()>>,
    next_session_id: u64,
    active_anchor: Option<Instant>,
    active_session_id: Option<u64>,
    last_health_at: Option<Instant>,
}

impl LifecycleDiag {
    pub(crate) fn new() -> Self {
        let path = crate::storage::config_dir()
            .ok()
            .map(|directory| directory.join(DIAG_FILE));
        let (tx, rx) = sync_channel(EVENT_CHANNEL_CAPACITY);
        let writer = std::thread::Builder::new()
            .name(String::from("netrust-lifecycle-diag"))
            .spawn(move || writer_thread(path, rx))
            .ok();
        Self {
            tx: writer.as_ref().map(|_| tx),
            writer,
            next_session_id: 0,
            active_anchor: None,
            active_session_id: None,
            last_health_at: None,
        }
    }

    fn enqueue(&self, line: String) {
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        // Full or disconnected both mean "drop this record, never wait".
        let _ = tx.try_send(line);
    }

    fn line(event: &str, body: &str) -> String {
        let safe = crate::crash::redact(body);
        format!(
            "[{}] netrust {} event={} {}",
            crate::crash::utc_timestamp(),
            env!("CARGO_PKG_VERSION"),
            event,
            safe
        )
    }

    fn session_prefix(&self) -> String {
        self.active_session_id
            .map(|id| format!("session_id={id} "))
            .unwrap_or_default()
    }

    /// Record an engine lifecycle transition. `detail` is always passed
    /// through the crash redactor before it reaches the writer thread.
    pub(crate) fn event(&self, event: &str, reason: &str, detail: &str) {
        let body = if detail.is_empty() {
            format!("{}reason={reason}", self.session_prefix())
        } else {
            format!("{}reason={reason} detail={detail}", self.session_prefix())
        };
        self.enqueue(Self::line(event, &body));
    }

    /// Start or continue a user session. A redundant `Connected` snapshot
    /// after a soft route rebuild keeps the original id and anchor.
    pub(crate) fn connected(&mut self, state: &AppState) {
        let Some(anchor) = state.connected_since else {
            return;
        };
        if self.active_anchor != Some(anchor) {
            self.next_session_id = self.next_session_id.saturating_add(1);
            self.active_anchor = Some(anchor);
            self.active_session_id = Some(self.next_session_id);
            self.last_health_at = None;
            self.event(
                "connected",
                "Connected",
                &format!(
                    "uptime_s={} route_rebuild=false",
                    state.session_duration().as_secs()
                ),
            );
        } else {
            self.event(
                "reconnected",
                "UpstreamReconnected",
                &format!(
                    "uptime_s={} route_rebuild=true",
                    state.session_duration().as_secs()
                ),
            );
        }
    }

    /// Emit at most one periodic health sample per minute while connected.
    /// Reads only lock-free atomics and never touches the network or disk.
    pub(crate) fn periodic_health(&mut self, state: &AppState, engine: &EngineClient) {
        if state.status != crate::models::ConnectionStatus::Connected {
            return;
        }
        let now = Instant::now();
        if self
            .last_health_at
            .is_some_and(|last| now.saturating_duration_since(last) < PERIODIC_HEALTH_INTERVAL)
        {
            return;
        }
        if self.active_anchor.is_none() && state.connected_since.is_some() {
            self.connected(state);
        }
        if self.active_anchor.is_none() {
            return;
        }
        self.last_health_at = Some(now);
        let snapshot = engine.stability_snapshot();
        let body = format!(
            "{}reason=PeriodicHealth {}",
            self.session_prefix(),
            health_fields(&snapshot, state.session_duration_at(now).as_secs())
        );
        self.enqueue(Self::line("health", &body));
    }

    /// Compact, lock-free snapshot embedded in Logs → Copy diag. Contains only
    /// counters and the local session ordinal, never profile or network data.
    pub(crate) fn copy_summary(&self, state: &AppState, engine: &EngineClient) -> String {
        let snapshot = engine.stability_snapshot();
        let session = self
            .active_session_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| String::from("none"));
        format!(
            "diag session_id={session} status={} {}",
            state.status.label(),
            health_fields(&snapshot, state.session_duration().as_secs())
        )
    }
}

fn health_fields(snapshot: &StabilitySnapshot, uptime_s: u64) -> String {
    format!(
        "uptime_s={uptime_s} reconnect_count={} protect_fail={} bind_fail={} dns_err={} \
         ws_ping_timeout={} stream_timeout={} half_open_reset={} active_flows={} \
         dropped_flows_full={} backoff_ms={} mtu={} active_tcp={} active_udp={} \
         udp_err={} quic_drop={} dns_timeout={} tun_write_err={} \
         route_rebuild_count={} enetunreach_count={} direct_v6_unreach={} \
         dial_family={} dial_stage={} server_pin={} last_err_class={} \
         udp_queue_drops={} accept_overflow={} max_active_udp_flows={} \
         max_active_tcp_flows={} tcp_read_buffer_bytes={} tcp_max_unacked_bytes={}",
        snapshot.reconnect_count,
        snapshot.protect_fail,
        snapshot.bind_fail,
        snapshot.dns_err,
        snapshot.ws_ping_timeout,
        snapshot.stream_timeout,
        snapshot.half_open_reset,
        snapshot.active_flows,
        snapshot.dropped_flows_full,
        snapshot.backoff_ms,
        snapshot.mtu,
        snapshot.active_tcp,
        snapshot.active_udp,
        snapshot.udp_err,
        snapshot.quic_drop,
        snapshot.dns_timeout,
        snapshot.tun_write_err,
        snapshot.route_rebuild_count,
        snapshot.enetunreach_count,
        snapshot.direct_v6_unreach,
        snapshot.dial_family,
        snapshot.dial_stage,
        snapshot.server_pin,
        snapshot.last_err_class,
        snapshot.udp_queue_drops,
        snapshot.accept_overflow,
        snapshot.max_active_udp_flows,
        snapshot.max_active_tcp_flows,
        snapshot.tcp_read_buffer_bytes,
        snapshot.tcp_max_unacked_bytes
    )
}

impl Drop for LifecycleDiag {
    fn drop(&mut self) {
        // Disconnect the channel first so the writer drains and exits, then
        // join it so no detached thread outlives the application.
        self.tx.take();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diag_ring_keeps_only_the_newest_200_lines() {
        let mut ring = BoundedLog::new(MAX_DIAG_LINES, MAX_DIAG_BYTES);
        for index in 0..450 {
            ring.push(format!("event=test seq={index}"));
        }
        assert_eq!(ring.len(), 200);
        let text = ring.render();
        assert!(text.lines().count() <= 200);
        assert!(text.contains("seq=449"));
        assert!(!text.contains("seq=249\n"));
        assert!(text.starts_with("event=test seq=250\n"));
    }

    #[test]
    fn diag_ring_enforces_the_64_kib_byte_budget() {
        let mut ring = BoundedLog::new(MAX_DIAG_LINES, MAX_DIAG_BYTES);
        let line = "x".repeat(1000);
        for _ in 0..500 {
            ring.push(line.clone());
        }
        assert!(ring.len() <= 65);
        assert!(ring.bytes() <= MAX_DIAG_BYTES);
        assert!(ring.render().len() <= MAX_DIAG_BYTES);
    }

    #[test]
    fn diag_reload_is_idempotent_and_bounded() {
        let mut first = BoundedLog::new(MAX_DIAG_LINES, MAX_DIAG_BYTES);
        for index in 0..260 {
            first.push(format!("event=reload seq={index}"));
        }
        let reloaded = BoundedLog::from_text(&first.render(), MAX_DIAG_LINES, MAX_DIAG_BYTES);
        assert_eq!(reloaded.len(), 200);
        assert_eq!(reloaded.render(), first.render());
    }

    #[test]
    fn diag_reload_of_unterminated_file_keeps_records_separate() {
        let mut ring = BoundedLog::from_text("event=one\nevent=two", 10, 1024);
        ring.push(String::from("event=three"));
        assert_eq!(ring.render(), "event=one\nevent=two\nevent=three\n");
    }

    #[test]
    fn health_fields_include_all_stability_counters() {
        let fields = health_fields(
            &StabilitySnapshot {
                protect_fail: 1,
                bind_fail: 2,
                dns_err: 3,
                ws_ping_timeout: 4,
                stream_timeout: 5,
                half_open_reset: 6,
                active_flows: 7,
                dropped_flows_full: 8,
                reconnect_count: 9,
                backoff_ms: 10,
                mtu: 1500,
                active_tcp: 11,
                active_udp: 12,
                udp_err: 13,
                quic_drop: 14,
                dns_timeout: 15,
                tun_write_err: 16,
                route_rebuild_count: 17,
                enetunreach_count: 18,
                direct_v6_unreach: 19,
                dial_family: "v4",
                dial_stage: "connect",
                server_pin: true,
                last_err_class: "udp_error",
                udp_queue_drops: 20,
                accept_overflow: 21,
                max_active_udp_flows: 1024,
                max_active_tcp_flows: 2048,
                tcp_read_buffer_bytes: 16384,
                tcp_max_unacked_bytes: 16384,
            },
            3661,
        );
        for expected in [
            "uptime_s=3661",
            "reconnect_count=9",
            "protect_fail=1",
            "bind_fail=2",
            "dns_err=3",
            "ws_ping_timeout=4",
            "stream_timeout=5",
            "half_open_reset=6",
            "active_flows=7",
            "dropped_flows_full=8",
            "backoff_ms=10",
            "mtu=1500",
            "active_tcp=11",
            "active_udp=12",
            "udp_err=13",
            "quic_drop=14",
            "dns_timeout=15",
            "tun_write_err=16",
            "route_rebuild_count=17",
            "enetunreach_count=18",
            "direct_v6_unreach=19",
            "dial_family=v4",
            "dial_stage=connect",
            "server_pin=true",
            "last_err_class=udp_error",
            "udp_queue_drops=20",
            "accept_overflow=21",
            "max_active_udp_flows=1024",
            "max_active_tcp_flows=2048",
            "tcp_read_buffer_bytes=16384",
            "tcp_max_unacked_bytes=16384",
        ] {
            assert!(fields.contains(expected), "missing {expected}: {fields}");
        }
    }
}
