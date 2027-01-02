//! Linux daemon IPC protocol, Unix-socket framing, and the UI-side engine
//! client. The daemon owns the single [`EngineHandle`], tray, system proxy,
//! and long-running supervision; `--ui` processes attach over this local
//! socket and never touch the engine or privileged resources directly.
//!
//! Commands carry only parsed [`Profile`] values. A one-time sudo password may
//! accompany a TUN connect request over the owner-only Unix socket; it is
//! never logged, persisted, or broadcast in events. When omitted, the daemon
//! falls back to the saved password in its own config directory.

use std::sync::Arc;

use crate::core::lifecycle::LifecycleReason;
use crate::core::xray_engine::{EngineEvent, EngineHandle, StabilitySnapshot};
use crate::models::{
    CompiledRoutingPolicy, ConnectionMode, HostCheckResult, LifetimeTrafficSnapshot, LogLevel,
    NetworkOptions, ProbeKind, ProbeOutcome, ProbeRequest, Profile, RoutingPolicy,
};

/// Hard cap on one IPC JSON frame. Large profile imports are not sent over
/// IPC; a single profile, routing policy, or stability snapshot is far below
/// this ceiling.
#[cfg_attr(not(unix), allow(dead_code))]
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Commands sent from a UI (or a launcher probe) to the daemon.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum DaemonCommand {
    /// First frame on every connection. `role` is `"ui"` or `"ping"`.
    Hello {
        role: String,
    },
    Connect {
        profile: Profile,
        failover_profiles: Vec<Profile>,
        mode: ConnectionMode,
        network: NetworkOptions,
        routing: RoutingPolicy,
        sudo_password: Option<String>,
        network_handle: u64,
        reason: LifecycleReason,
    },
    Disconnect {
        reason: LifecycleReason,
    },
    UpdateRouting {
        routing: RoutingPolicy,
    },
    SwitchProfile {
        profile: Profile,
        failover_profiles: Vec<Profile>,
        routing: RoutingPolicy,
    },
    Probe(ProbeRequest),
    SetSystemProxy {
        enabled: bool,
        port: u16,
    },
    Quit,
}

/// Serializable mirror of [`StabilitySnapshot`] with owned string labels.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RemoteStability {
    pub protect_fail: u64,
    pub bind_fail: u64,
    pub dns_err: u64,
    pub ws_ping_timeout: u64,
    pub stream_timeout: u64,
    pub half_open_reset: u64,
    pub active_flows: u64,
    pub dropped_flows_full: u64,
    pub reconnect_count: u64,
    pub backoff_ms: u64,
    pub mtu: u16,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub udp_err: u64,
    pub quic_drop: u64,
    pub dns_timeout: u64,
    pub tun_write_err: u64,
    pub route_rebuild_count: u64,
    pub enetunreach_count: u64,
    pub direct_v6_unreach: u64,
    pub dial_family: String,
    pub dial_stage: String,
    pub server_pin: bool,
    pub last_err_class: String,
    pub udp_queue_drops: u64,
    pub accept_overflow: u64,
    pub max_active_udp_flows: u64,
    pub max_active_tcp_flows: u64,
    pub tcp_read_buffer_bytes: u64,
    pub tcp_max_unacked_bytes: u64,
}

impl From<&StabilitySnapshot> for RemoteStability {
    fn from(value: &StabilitySnapshot) -> Self {
        Self {
            protect_fail: value.protect_fail,
            bind_fail: value.bind_fail,
            dns_err: value.dns_err,
            ws_ping_timeout: value.ws_ping_timeout,
            stream_timeout: value.stream_timeout,
            half_open_reset: value.half_open_reset,
            active_flows: value.active_flows,
            dropped_flows_full: value.dropped_flows_full,
            reconnect_count: value.reconnect_count,
            backoff_ms: value.backoff_ms,
            mtu: value.mtu,
            active_tcp: value.active_tcp,
            active_udp: value.active_udp,
            udp_err: value.udp_err,
            quic_drop: value.quic_drop,
            dns_timeout: value.dns_timeout,
            tun_write_err: value.tun_write_err,
            route_rebuild_count: value.route_rebuild_count,
            enetunreach_count: value.enetunreach_count,
            direct_v6_unreach: value.direct_v6_unreach,
            dial_family: value.dial_family.to_owned(),
            dial_stage: value.dial_stage.to_owned(),
            server_pin: value.server_pin,
            last_err_class: value.last_err_class.to_owned(),
            udp_queue_drops: value.udp_queue_drops,
            accept_overflow: value.accept_overflow,
            max_active_udp_flows: value.max_active_udp_flows,
            max_active_tcp_flows: value.max_active_tcp_flows,
            tcp_read_buffer_bytes: value.tcp_read_buffer_bytes,
            tcp_max_unacked_bytes: value.tcp_max_unacked_bytes,
        }
    }
}

fn static_label(value: &str) -> &'static str {
    match value {
        "v4" => "v4",
        "v6" => "v6",
        "unknown" => "unknown",
        "resolve" => "resolve",
        "protect" => "protect",
        "bind" => "bind",
        "connect" => "connect",
        "handshake" => "handshake",
        "none" => "none",
        "udp_error" => "udp_error",
        "quic_drop" => "quic_drop",
        "route_rebuild" => "route_rebuild",
        "stream_timeout" => "stream_timeout",
        "half_open_reset" => "half_open_reset",
        "upstream_error" => "upstream_error",
        "dns_timeout" => "dns_timeout",
        "tun_write_error" => "tun_write_error",
        "enetunreach" => "enetunreach",
        "ws_ping_timeout" => "ws_ping_timeout",
        "direct_v6_unreach" => "direct_v6_unreach",
        _ => "unknown",
    }
}

impl From<&RemoteStability> for StabilitySnapshot {
    fn from(value: &RemoteStability) -> Self {
        Self {
            protect_fail: value.protect_fail,
            bind_fail: value.bind_fail,
            dns_err: value.dns_err,
            ws_ping_timeout: value.ws_ping_timeout,
            stream_timeout: value.stream_timeout,
            half_open_reset: value.half_open_reset,
            active_flows: value.active_flows,
            dropped_flows_full: value.dropped_flows_full,
            reconnect_count: value.reconnect_count,
            backoff_ms: value.backoff_ms,
            mtu: value.mtu,
            active_tcp: value.active_tcp,
            active_udp: value.active_udp,
            udp_err: value.udp_err,
            quic_drop: value.quic_drop,
            dns_timeout: value.dns_timeout,
            tun_write_err: value.tun_write_err,
            route_rebuild_count: value.route_rebuild_count,
            enetunreach_count: value.enetunreach_count,
            direct_v6_unreach: value.direct_v6_unreach,
            dial_family: static_label(&value.dial_family),
            dial_stage: static_label(&value.dial_stage),
            server_pin: value.server_pin,
            last_err_class: static_label(&value.last_err_class),
            udp_queue_drops: value.udp_queue_drops,
            accept_overflow: value.accept_overflow,
            max_active_udp_flows: value.max_active_udp_flows,
            max_active_tcp_flows: value.max_active_tcp_flows,
            tcp_read_buffer_bytes: value.tcp_read_buffer_bytes,
            tcp_max_unacked_bytes: value.tcp_max_unacked_bytes,
        }
    }
}

/// Periodic daemon-to-UI state snapshot.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RemoteSnapshot {
    pub stability: RemoteStability,
    pub uploaded: u64,
    pub downloaded: u64,
    pub running: bool,
    /// Version of the daemon answering this connection. Empty for daemons
    /// older than this field so a new UI can detect a stale pre-update daemon.
    pub daemon_version: String,
    /// App-lifetime traffic owned by the daemon/core so closing the UI to the
    /// tray and reopening `--ui` preserves the exact cumulative total.
    pub lifetime: LifetimeTrafficSnapshot,
}

/// Engine event with owned log target so it can cross the IPC boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum RemoteEngineEvent {
    Connecting,
    Connected {
        local_port: u16,
    },
    Reconnecting {
        reason: LifecycleReason,
        detail: String,
    },
    Lifecycle {
        reason: LifecycleReason,
        detail: String,
    },
    Disconnected,
    Log {
        level: LogLevel,
        target: String,
        message: String,
    },
    Traffic {
        uploaded: u64,
        downloaded: u64,
        upload_kbps: f32,
        download_kbps: f32,
    },
    ProbeResult {
        batch: u64,
        profile_id: u64,
        kind: ProbeKind,
        outcome: ProbeOutcome,
    },
    ProbeFinished {
        batch: u64,
        kind: ProbeKind,
        total: usize,
        completed: usize,
        failed: usize,
        cancelled: bool,
    },
    HostCheckFinished {
        batch: u64,
        result: Result<HostCheckResult, String>,
    },
    SudoAuthFailed,
    Failed(String),
}

fn known_target(target: &str) -> &'static str {
    match target {
        "CORE" => "CORE",
        "TUN" => "TUN",
        "PROXY" => "PROXY",
        "SETTINGS" => "SETTINGS",
        "PROFILES" => "PROFILES",
        "ROUTING" => "ROUTING",
        "PING" => "PING",
        "CHECK" => "CHECK",
        "SYSTEM" => "SYSTEM",
        "TRAY" => "TRAY",
        "WATCHDOG" => "WATCHDOG",
        "UPDATE" => "UPDATE",
        "TEST" => "TEST",
        "TLS" => "TLS",
        "DNS" => "DNS",
        "NET" => "NET",
        "HOST" => "HOST",
        "FREE" => "FREE",
        "DAEMON" => "DAEMON",
        "UI" => "UI",
        "MUX" => "MUX",
        "TIMING" => "TIMING",
        "SSH" => "SSH",
        "ENGINE" => "ENGINE",
        _ => "CORE",
    }
}

impl From<EngineEvent> for RemoteEngineEvent {
    fn from(event: EngineEvent) -> Self {
        match event {
            EngineEvent::Connecting => Self::Connecting,
            EngineEvent::Connected { local_port } => Self::Connected { local_port },
            EngineEvent::Reconnecting { reason, detail } => Self::Reconnecting { reason, detail },
            EngineEvent::Lifecycle { reason, detail } => Self::Lifecycle { reason, detail },
            EngineEvent::Disconnected => Self::Disconnected,
            EngineEvent::Log {
                level,
                target,
                message,
            } => Self::Log {
                level,
                target: target.to_owned(),
                message,
            },
            EngineEvent::Traffic {
                uploaded,
                downloaded,
                upload_kbps,
                download_kbps,
            } => Self::Traffic {
                uploaded,
                downloaded,
                upload_kbps,
                download_kbps,
            },
            EngineEvent::ProbeResult {
                batch,
                profile_id,
                kind,
                outcome,
            } => Self::ProbeResult {
                batch,
                profile_id,
                kind,
                outcome,
            },
            EngineEvent::ProbeFinished {
                batch,
                kind,
                total,
                completed,
                failed,
                cancelled,
            } => Self::ProbeFinished {
                batch,
                kind,
                total,
                completed,
                failed,
                cancelled,
            },
            EngineEvent::HostCheckFinished { batch, result } => {
                Self::HostCheckFinished { batch, result }
            }
            EngineEvent::SudoAuthFailed => Self::SudoAuthFailed,
            EngineEvent::Failed(message) => Self::Failed(message),
        }
    }
}

impl From<RemoteEngineEvent> for EngineEvent {
    fn from(event: RemoteEngineEvent) -> Self {
        match event {
            RemoteEngineEvent::Connecting => Self::Connecting,
            RemoteEngineEvent::Connected { local_port } => Self::Connected { local_port },
            RemoteEngineEvent::Reconnecting { reason, detail } => {
                Self::Reconnecting { reason, detail }
            }
            RemoteEngineEvent::Lifecycle { reason, detail } => Self::Lifecycle { reason, detail },
            RemoteEngineEvent::Disconnected => Self::Disconnected,
            RemoteEngineEvent::Log {
                level,
                target,
                message,
            } => Self::Log {
                level,
                target: known_target(&target),
                message,
            },
            RemoteEngineEvent::Traffic {
                uploaded,
                downloaded,
                upload_kbps,
                download_kbps,
            } => Self::Traffic {
                uploaded,
                downloaded,
                upload_kbps,
                download_kbps,
            },
            RemoteEngineEvent::ProbeResult {
                batch,
                profile_id,
                kind,
                outcome,
            } => Self::ProbeResult {
                batch,
                profile_id,
                kind,
                outcome,
            },
            RemoteEngineEvent::ProbeFinished {
                batch,
                kind,
                total,
                completed,
                failed,
                cancelled,
            } => Self::ProbeFinished {
                batch,
                kind,
                total,
                completed,
                failed,
                cancelled,
            },
            RemoteEngineEvent::HostCheckFinished { batch, result } => {
                Self::HostCheckFinished { batch, result }
            }
            RemoteEngineEvent::SudoAuthFailed => Self::SudoAuthFailed,
            RemoteEngineEvent::Failed(message) => Self::Failed(message),
        }
    }
}

/// Events sent from the daemon to an attached UI.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum DaemonEvent {
    Engine(RemoteEngineEvent),
    Snapshot(RemoteSnapshot),
    /// Another launcher asked to show the UI; the existing window should come
    /// forward instead of spawning a second one.
    ShowRequested,
    /// A UI connected while another UI was already attached.
    UiAlreadyRunning,
    /// A launcher probe found no attached UI.
    NoUiAttached,
    /// The daemon is shutting down; the UI should close cleanly.
    Shutdown,
}

/// Write one length-prefixed JSON frame.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn write_frame<T: serde::Serialize>(
    writer: &mut impl std::io::Write,
    value: &T,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame exceeds maximum size",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "IPC frame too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

/// Read one length-prefixed JSON frame. Returns `Ok(None)` on a clean EOF
/// before any length bytes arrive.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn read_frame<T: serde::de::DeserializeOwned>(
    reader: &mut impl std::io::Read,
) -> std::io::Result<Option<T>> {
    let mut len_bytes = [0u8; 4];
    let mut read = 0usize;
    while read < len_bytes.len() {
        match reader.read(&mut len_bytes[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated IPC frame header",
                ));
            }
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame length out of range",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let value = serde_json::from_slice(&payload)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    Ok(Some(value))
}

#[cfg(unix)]
mod unix_paths {
    use std::path::{Path, PathBuf};

    /// `$XDG_RUNTIME_DIR/netrust`, falling back to a per-user temp directory
    /// when XDG_RUNTIME_DIR is unavailable (headless/minimal sessions).
    pub fn runtime_dir() -> PathBuf {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let user = std::env::var("USER")
                    .or_else(|_| std::env::var("LOGNAME"))
                    .unwrap_or_else(|_| String::from("user"));
                let sanitized: String = user
                    .chars()
                    .map(|character| {
                        if character.is_ascii_alphanumeric() || character == '-' || character == '_'
                        {
                            character
                        } else {
                            '_'
                        }
                    })
                    .collect();
                std::env::temp_dir().join(format!("netrust-{sanitized}"))
            });
        base.join("netrust")
    }

    pub fn socket_path() -> PathBuf {
        runtime_dir().join("daemon.sock")
    }

    pub fn ensure_dir(path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !path.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            match builder.create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "runtime path is not a directory",
            ));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }

    pub fn restrict_socket(path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
}

#[cfg(unix)]
pub use unix_paths::{ensure_dir as ensure_runtime_dir, restrict_socket, runtime_dir, socket_path};

/// UI-side engine facade: either the in-process engine (Windows/macOS and
/// Linux fallback) or a remote connection to the Linux daemon.
pub enum EngineClient {
    Local(EngineHandle),
    #[cfg(unix)]
    Remote(RemoteEngine),
}

impl EngineClient {
    pub fn local(handle: EngineHandle) -> Self {
        Self::Local(handle)
    }

    #[cfg(unix)]
    pub fn remote(remote: RemoteEngine) -> Self {
        Self::Remote(remote)
    }

    pub fn is_remote(&self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(unix)]
            Self::Remote(_) => true,
        }
    }

    pub fn is_running(&self) -> bool {
        match self {
            Self::Local(handle) => handle.is_running(),
            #[cfg(unix)]
            Self::Remote(remote) => remote.is_running(),
        }
    }

    pub fn try_event(&mut self) -> Option<EngineEvent> {
        match self {
            Self::Local(handle) => handle.try_event(),
            #[cfg(unix)]
            Self::Remote(remote) => remote.try_event(),
        }
    }

    pub fn disconnect(&mut self) -> bool {
        match self {
            Self::Local(handle) => handle.disconnect(),
            #[cfg(unix)]
            Self::Remote(remote) => remote.disconnect(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_failover(
        &mut self,
        profile: Profile,
        failover_profiles: Vec<Profile>,
        mode: ConnectionMode,
        network: NetworkOptions,
        routing_plan: Arc<CompiledRoutingPolicy>,
        sudo_password: Option<String>,
        network_handle: u64,
        reason: LifecycleReason,
    ) -> bool {
        match self {
            Self::Local(handle) => handle.connect_with_failover(
                profile,
                failover_profiles,
                mode,
                network,
                routing_plan,
                sudo_password,
                network_handle,
                reason,
            ),
            #[cfg(unix)]
            Self::Remote(remote) => remote.connect_with_failover(
                profile,
                failover_profiles,
                mode,
                network,
                routing_plan.source().clone(),
                sudo_password,
                network_handle,
                reason,
            ),
        }
    }

    pub fn update_routing(&mut self, routing_plan: Arc<CompiledRoutingPolicy>) -> bool {
        match self {
            Self::Local(handle) => handle.update_routing(routing_plan),
            #[cfg(unix)]
            Self::Remote(remote) => remote.update_routing(routing_plan.source().clone()),
        }
    }

    pub fn hot_switch_profile(
        &mut self,
        profile: Profile,
        failover_profiles: Vec<Profile>,
        routing_plan: Arc<CompiledRoutingPolicy>,
    ) -> bool {
        match self {
            Self::Local(handle) => {
                handle.hot_switch_profile(profile, failover_profiles, routing_plan)
            }
            #[cfg(unix)]
            Self::Remote(remote) => {
                remote.hot_switch_profile(profile, failover_profiles, routing_plan.source().clone())
            }
        }
    }

    pub fn probe(&mut self, request: ProbeRequest) -> bool {
        match self {
            Self::Local(handle) => handle.probe(request),
            #[cfg(unix)]
            Self::Remote(remote) => remote.probe(request),
        }
    }

    pub fn stability_snapshot(&self) -> StabilitySnapshot {
        match self {
            Self::Local(handle) => handle.stability_snapshot(),
            #[cfg(unix)]
            Self::Remote(remote) => remote.stability_snapshot(),
        }
    }

    /// App-lifetime RX/TX totals plus the per-profile breakdown.
    pub fn lifetime_traffic_snapshot(&self) -> LifetimeTrafficSnapshot {
        match self {
            Self::Local(handle) => handle.lifetime_traffic_snapshot(),
            #[cfg(unix)]
            Self::Remote(remote) => remote.lifetime_traffic_snapshot(),
        }
    }

    /// Close the UI connection. For a remote client this leaves the daemon
    /// and tunnel running; for a local engine it performs the full shutdown.
    pub fn shutdown(&mut self) {
        match self {
            Self::Local(handle) => handle.shutdown(),
            #[cfg(unix)]
            Self::Remote(_) => {}
        }
    }

    pub fn set_system_proxy(&mut self, enabled: bool, port: u16) -> bool {
        #[cfg(not(unix))]
        let _ = (enabled, port);
        match self {
            Self::Local(_) => false,
            #[cfg(unix)]
            Self::Remote(remote) => remote.set_system_proxy(enabled, port),
        }
    }

    pub fn take_show_request(&mut self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(unix)]
            Self::Remote(remote) => remote.take_show_request(),
        }
    }

    pub fn take_shutdown_request(&mut self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(unix)]
            Self::Remote(remote) => remote.take_shutdown_request(),
        }
    }

    /// Register a callback invoked from the IPC reader thread as soon as the
    /// daemon requests shutdown or the control transport disappears. Linux
    /// UI processes use this to wake an idle eframe/winit event loop.
    pub fn set_wake_callback<F>(&mut self, callback: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        match self {
            Self::Local(_) => {
                let _ = callback;
            }
            #[cfg(unix)]
            Self::Remote(remote) => remote.set_wake_callback(callback),
        }
    }

    pub fn take_already_running(&mut self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(unix)]
            Self::Remote(remote) => remote.take_already_running(),
        }
    }

    /// Ask the Linux daemon to shut down (used before a self-update replaces
    /// the running image). Local engines shut down in-process instead.
    pub fn quit_daemon(&mut self) -> bool {
        match self {
            Self::Local(handle) => {
                handle.shutdown();
                true
            }
            #[cfg(unix)]
            Self::Remote(remote) => remote.quit_daemon(),
        }
    }

    /// Send `Quit` and wait briefly until the frame is on the daemon socket.
    /// Used when the UI is about to exit and must not drop the request during
    /// teardown; the daemon then shuts down and restores the system proxy.
    pub fn quit_daemon_and_flush(&mut self) -> bool {
        match self {
            Self::Local(handle) => {
                handle.shutdown();
                true
            }
            #[cfg(unix)]
            Self::Remote(remote) => remote.quit_daemon_and_flush(),
        }
    }

    /// Replace a dead in-process engine handle (local watchdog recovery).
    ///
    /// The replacement shares the existing `TrafficCounters` so the
    /// app-lifetime `TOTAL` tile survives an engine-thread recovery.
    pub fn replace_local_engine(&mut self) {
        match self {
            Self::Local(handle) => {
                let traffic = handle.traffic_counters();
                *handle = EngineHandle::spawn_with_traffic(traffic);
            }
            #[cfg(unix)]
            Self::Remote(_) => {}
        }
    }
}

#[cfg(unix)]
mod remote {
    use std::collections::VecDeque;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use super::{
        DaemonCommand, DaemonEvent, LifetimeTrafficSnapshot, RemoteSnapshot, read_frame,
        socket_path, write_frame,
    };
    use crate::core::lifecycle::LifecycleReason;
    use crate::core::xray_engine::{EngineEvent, StabilitySnapshot};
    use crate::models::{ConnectionMode, NetworkOptions, ProbeRequest, Profile, RoutingPolicy};

    enum ClientEvent {
        Daemon(DaemonEvent),
        TransportLost,
    }

    enum ManagerRequest {
        Command(DaemonCommand),
        /// Write `Quit` immediately and report whether the frame reached the
        /// daemon socket, so an exiting UI does not drop the request.
        QuitAndFlush(SyncSender<bool>),
    }

    type WakeCallback = Arc<dyn Fn() + Send + Sync>;

    fn notify_wake(wake: &Mutex<Option<WakeCallback>>) {
        let callback = wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(callback) = callback {
            callback();
        }
    }

    /// Background connection manager for one UI process. Reconnects with
    /// bounded backoff if the daemon restarts, and queues a small bounded set
    /// of commands while disconnected.
    pub struct RemoteEngine {
        commands: Option<SyncSender<ManagerRequest>>,
        events: Receiver<ClientEvent>,
        snapshot: Arc<Mutex<RemoteSnapshot>>,
        stop: Arc<AtomicBool>,
        manager: Option<JoinHandle<()>>,
        show_requested: bool,
        shutdown_requested: Arc<AtomicBool>,
        wake: Arc<Mutex<Option<WakeCallback>>>,
        already_running: bool,
    }

    impl RemoteEngine {
        /// Start the remote client. The manager connects asynchronously and
        /// keeps retrying if the daemon is still starting.
        pub fn connect() -> Result<Self, String> {
            Self::connect_at(socket_path())
        }

        pub(crate) fn connect_at(path: std::path::PathBuf) -> Result<Self, String> {
            if !path.exists() {
                return Err(format!(
                    "NetRust daemon socket is unavailable at {}",
                    path.display()
                ));
            }
            let (command_tx, command_rx) = mpsc::sync_channel(256);
            let (event_tx, event_rx) = mpsc::channel();
            let snapshot = Arc::new(Mutex::new(RemoteSnapshot::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let shutdown_requested = Arc::new(AtomicBool::new(false));
            let wake = Arc::new(Mutex::new(None));
            let snapshot_thread = Arc::clone(&snapshot);
            let stop_thread = Arc::clone(&stop);
            let shutdown_thread = Arc::clone(&shutdown_requested);
            let wake_thread = Arc::clone(&wake);
            let manager = std::thread::Builder::new()
                .name(String::from("netrust-ipc-client"))
                .spawn(move || {
                    manager_loop(
                        path,
                        command_rx,
                        event_tx,
                        snapshot_thread,
                        stop_thread,
                        shutdown_thread,
                        wake_thread,
                    );
                })
                .map_err(|error| format!("Could not start IPC client thread: {error}"))?;
            Ok(Self {
                commands: Some(command_tx),
                events: event_rx,
                snapshot,
                stop,
                manager: Some(manager),
                show_requested: false,
                shutdown_requested,
                wake,
                already_running: false,
            })
        }

        pub fn set_wake_callback<F>(&mut self, callback: F)
        where
            F: Fn() + Send + Sync + 'static,
        {
            *self
                .wake
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(callback));
        }

        fn send(&self, command: DaemonCommand) -> bool {
            self.commands
                .as_ref()
                .is_some_and(|sender| sender.try_send(ManagerRequest::Command(command)).is_ok())
        }

        pub fn quit_daemon_and_flush(&mut self) -> bool {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            let Some(sender) = self.commands.as_ref() else {
                return false;
            };
            if sender
                .try_send(ManagerRequest::QuitAndFlush(ack_tx))
                .is_err()
            {
                return false;
            }
            ack_rx
                .recv_timeout(Duration::from_millis(750))
                .unwrap_or(false)
        }

        pub fn disconnect(&mut self) -> bool {
            self.send(DaemonCommand::Disconnect {
                reason: LifecycleReason::UserStop,
            })
        }

        #[allow(clippy::too_many_arguments)]
        pub fn connect_with_failover(
            &mut self,
            profile: Profile,
            failover_profiles: Vec<Profile>,
            mode: ConnectionMode,
            network: NetworkOptions,
            routing: RoutingPolicy,
            sudo_password: Option<String>,
            network_handle: u64,
            reason: LifecycleReason,
        ) -> bool {
            self.send(DaemonCommand::Connect {
                profile,
                failover_profiles,
                mode,
                network,
                routing,
                sudo_password,
                network_handle,
                reason,
            })
        }

        pub fn update_routing(&mut self, routing: RoutingPolicy) -> bool {
            self.send(DaemonCommand::UpdateRouting { routing })
        }

        pub fn hot_switch_profile(
            &mut self,
            profile: Profile,
            failover_profiles: Vec<Profile>,
            routing: RoutingPolicy,
        ) -> bool {
            self.send(DaemonCommand::SwitchProfile {
                profile,
                failover_profiles,
                routing,
            })
        }

        pub fn probe(&mut self, request: ProbeRequest) -> bool {
            self.send(DaemonCommand::Probe(request))
        }

        pub fn set_system_proxy(&mut self, enabled: bool, port: u16) -> bool {
            self.send(DaemonCommand::SetSystemProxy { enabled, port })
        }

        pub fn quit_daemon(&mut self) -> bool {
            self.send(DaemonCommand::Quit)
        }

        pub fn is_running(&self) -> bool {
            self.snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .running
        }

        pub fn stability_snapshot(&self) -> StabilitySnapshot {
            let snapshot = self
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            StabilitySnapshot::from(&snapshot.stability)
        }

        pub fn lifetime_traffic_snapshot(&self) -> LifetimeTrafficSnapshot {
            self.snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .lifetime
                .clone()
        }

        pub fn try_event(&mut self) -> Option<EngineEvent> {
            loop {
                match self.events.try_recv() {
                    Ok(ClientEvent::Daemon(DaemonEvent::Snapshot(snapshot))) => {
                        *self
                            .snapshot
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = snapshot;
                    }
                    Ok(ClientEvent::Daemon(DaemonEvent::Engine(event))) => {
                        return Some(event.into());
                    }
                    Ok(ClientEvent::Daemon(DaemonEvent::ShowRequested)) => {
                        self.show_requested = true;
                    }
                    Ok(ClientEvent::Daemon(DaemonEvent::UiAlreadyRunning)) => {
                        self.already_running = true;
                    }
                    Ok(ClientEvent::Daemon(DaemonEvent::NoUiAttached)) => {}
                    Ok(ClientEvent::Daemon(DaemonEvent::Shutdown)) => {
                        self.shutdown_requested.store(true, Ordering::SeqCst);
                    }
                    Ok(ClientEvent::TransportLost) => {
                        // The daemon owns the tray and engine on Linux. If its
                        // control socket disappears (Quit or crash), close this
                        // UI completely instead of leaving a ghost window or
                        // dock entry behind.
                        self.shutdown_requested.store(true, Ordering::SeqCst);
                        return Some(EngineEvent::Log {
                            level: crate::models::LogLevel::Warn,
                            target: "DAEMON",
                            message: String::from("Control daemon connection lost; closing UI"),
                        });
                    }
                    Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => {
                        return None;
                    }
                }
            }
        }

        pub fn take_show_request(&mut self) -> bool {
            std::mem::take(&mut self.show_requested)
        }

        pub fn take_shutdown_request(&mut self) -> bool {
            self.shutdown_requested.swap(false, Ordering::SeqCst)
        }

        pub fn take_already_running(&mut self) -> bool {
            std::mem::take(&mut self.already_running)
        }
    }

    impl Drop for RemoteEngine {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            self.commands.take();
            if let Some(manager) = self.manager.take() {
                let _ = manager.join();
            }
        }
    }

    fn sleep_unless_stopped(stop: &AtomicBool, duration: Duration) {
        let deadline = std::time::Instant::now() + duration;
        while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(
                Duration::from_millis(25)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }

    fn manager_loop(
        path: std::path::PathBuf,
        command_rx: Receiver<ManagerRequest>,
        event_tx: mpsc::Sender<ClientEvent>,
        snapshot: Arc<Mutex<RemoteSnapshot>>,
        stop: Arc<AtomicBool>,
        shutdown_requested: Arc<AtomicBool>,
        wake: Arc<Mutex<Option<WakeCallback>>>,
    ) {
        let mut pending: VecDeque<DaemonCommand> = VecDeque::new();
        let mut backoff = Duration::from_millis(150);
        while !stop.load(Ordering::SeqCst) {
            // Drain queued commands even while disconnected.
            loop {
                match command_rx.try_recv() {
                    Ok(ManagerRequest::Command(command)) => {
                        if pending.len() >= 64 {
                            pending.pop_front();
                        }
                        pending.push_back(command);
                    }
                    Ok(ManagerRequest::QuitAndFlush(ack)) => {
                        let _ = ack.try_send(false);
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }

            let mut stream = match UnixStream::connect(&path) {
                Ok(stream) => stream,
                Err(_) => {
                    sleep_unless_stopped(&stop, backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                    continue;
                }
            };
            if write_frame(
                &mut stream,
                &DaemonCommand::Hello {
                    role: String::from("ui"),
                },
            )
            .is_err()
            {
                sleep_unless_stopped(&stop, backoff);
                continue;
            }
            let Ok(mut read_stream) = stream.try_clone() else {
                continue;
            };
            let (lost_tx, lost_rx) = mpsc::channel::<()>();
            let reader_events = event_tx.clone();
            let reader_snapshot = Arc::clone(&snapshot);
            let reader_stop = Arc::clone(&stop);
            let reader_shutdown = Arc::clone(&shutdown_requested);
            let reader_wake = Arc::clone(&wake);
            let mut reader = std::thread::Builder::new()
                .name(String::from("netrust-ipc-reader"))
                .spawn(move || {
                    loop {
                        match read_frame::<DaemonEvent>(&mut read_stream) {
                            Ok(Some(event)) => {
                                if let DaemonEvent::Snapshot(snapshot) = &event {
                                    *reader_snapshot
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                        snapshot.clone();
                                }
                                if matches!(event, DaemonEvent::Shutdown) {
                                    reader_shutdown.store(true, Ordering::SeqCst);
                                    notify_wake(&reader_wake);
                                }
                                if reader_events.send(ClientEvent::Daemon(event)).is_err() {
                                    break;
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    if !reader_stop.load(Ordering::SeqCst) {
                        reader_shutdown.store(true, Ordering::SeqCst);
                        notify_wake(&reader_wake);
                    }
                    let _ = lost_tx.send(());
                })
                .ok();
            backoff = Duration::from_millis(150);

            let mut connected = true;
            while connected && !stop.load(Ordering::SeqCst) {
                // Flush queued commands first.
                while let Some(command) = pending.front() {
                    match write_frame(&mut stream, command) {
                        Ok(()) => {
                            pending.pop_front();
                        }
                        Err(_) => {
                            connected = false;
                            break;
                        }
                    }
                }
                if !connected {
                    break;
                }
                match command_rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(ManagerRequest::Command(command)) => {
                        if pending.len() >= 64 {
                            pending.pop_front();
                        }
                        pending.push_back(command);
                    }
                    Ok(ManagerRequest::QuitAndFlush(ack)) => {
                        match write_frame(&mut stream, &DaemonCommand::Quit) {
                            Ok(()) => {
                                let _ = ack.try_send(true);
                            }
                            Err(_) => {
                                let _ = ack.try_send(false);
                                connected = false;
                            }
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        if let Some(reader) = reader.take() {
                            let _ = reader.join();
                        }
                        return;
                    }
                }
                if lost_rx.try_recv().is_ok() {
                    connected = false;
                }
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
            if let Some(reader) = reader.take() {
                let _ = reader.join();
            }
            snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .running = false;
            if !stop.load(Ordering::SeqCst) {
                shutdown_requested.store(true, Ordering::SeqCst);
                notify_wake(&wake);
            }
            let _ = event_tx.send(ClientEvent::TransportLost);
            sleep_unless_stopped(&stop, backoff);
        }
    }
}

#[cfg(unix)]
pub use remote::RemoteEngine;

/// Connect a UI process to the Linux daemon socket. Kept as a platform-neutral
/// helper so the desktop UI compiles unchanged on Windows/macOS.
pub fn connect_remote() -> Result<EngineClient, String> {
    #[cfg(unix)]
    {
        RemoteEngine::connect().map(EngineClient::remote)
    }
    #[cfg(not(unix))]
    {
        Err(String::from(
            "The NetRust background daemon is only available on Linux",
        ))
    }
}

/// Convenience helper for tests and launchers: send one `Hello { role: "ping" }`
/// to verify a live daemon socket without attaching as a UI.
#[cfg(not(unix))]
pub fn ping_daemon() -> bool {
    false
}

#[cfg(unix)]
pub fn ping_daemon() -> bool {
    use std::os::unix::net::UnixStream;
    let Ok(mut stream) = UnixStream::connect(socket_path()) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    if write_frame(
        &mut stream,
        &DaemonCommand::Hello {
            role: String::from("ping"),
        },
    )
    .is_err()
    {
        return false;
    }
    // A live daemon replies with an initial Snapshot frame.
    matches!(read_frame::<DaemonEvent>(&mut stream), Ok(Some(_)))
}

#[cfg(unix)]
pub fn ping_daemon_version() -> Option<String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path()).ok()?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    write_frame(
        &mut stream,
        &DaemonCommand::Hello {
            role: String::from("ping"),
        },
    )
    .ok()?;
    match read_frame::<DaemonEvent>(&mut stream).ok()?? {
        DaemonEvent::Snapshot(snapshot) => Some(snapshot.daemon_version),
        _ => None,
    }
}

/// Ask a daemon that has no UI attached to quit. Used by a newly installed
/// binary to cleanly stop the previous AppImage's daemon. This runs in a
/// short-lived helper process because an older daemon may signal attached UI
/// peers while shutting down.
#[cfg(unix)]
pub fn quit_daemon_as_ui() -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path())
        .map_err(|error| format!("could not connect to the old daemon: {error}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(750)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(750)));
    write_frame(
        &mut stream,
        &DaemonCommand::Hello {
            role: String::from("ui"),
        },
    )
    .map_err(|error| format!("could not greet the old daemon: {error}"))?;
    let reply: DaemonEvent = read_frame(&mut stream)
        .map_err(|error| format!("could not read the old daemon reply: {error}"))?
        .ok_or_else(|| String::from("the old daemon closed without replying"))?;
    match reply {
        DaemonEvent::Snapshot(_) => write_frame(&mut stream, &DaemonCommand::Quit)
            .map_err(|error| format!("could not ask the old daemon to quit: {error}")),
        DaemonEvent::UiAlreadyRunning => Err(String::from(
            "another NetRust window is still attached to the old daemon",
        )),
        other => Err(format!("unexpected old daemon reply: {other:?}")),
    }
}

/// Ask a live daemon to show its attached UI. Returns `true` when an existing
/// UI was found (and asked to show itself); `false` means no UI is attached or
/// the daemon is unavailable, so the caller may start a new UI window.
#[cfg(unix)]
pub fn request_show_ui() -> bool {
    use std::os::unix::net::UnixStream;
    let Ok(mut stream) = UnixStream::connect(socket_path()) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    if write_frame(
        &mut stream,
        &DaemonCommand::Hello {
            role: String::from("show"),
        },
    )
    .is_err()
    {
        return false;
    }
    matches!(
        read_frame::<DaemonEvent>(&mut stream),
        Ok(Some(DaemonEvent::UiAlreadyRunning))
    )
}

#[cfg(not(unix))]
#[cfg_attr(not(unix), allow(dead_code))]
pub fn request_show_ui() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_preserves_command() {
        let command = DaemonCommand::SetSystemProxy {
            enabled: true,
            port: 10808,
        };
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &command).expect("write");
        let mut cursor = std::io::Cursor::new(buffer);
        let decoded: DaemonCommand = read_frame(&mut cursor).expect("read").expect("frame");
        match decoded {
            DaemonCommand::SetSystemProxy { enabled, port } => {
                assert!(enabled);
                assert_eq!(port, 10808);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(
            read_frame::<DaemonCommand>(&mut cursor)
                .expect("eof")
                .is_none()
        );
    }

    #[test]
    fn oversize_or_zero_frame_length_is_rejected() {
        let mut cursor =
            std::io::Cursor::new(((MAX_FRAME_BYTES as u32) + 1).to_be_bytes().to_vec());
        assert!(read_frame::<DaemonCommand>(&mut cursor).is_err());
        let mut cursor = std::io::Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(read_frame::<DaemonCommand>(&mut cursor).is_err());
    }

    #[test]
    fn remote_stability_roundtrip_keeps_labels_and_new_caps() {
        let snapshot = StabilitySnapshot {
            protect_fail: 1,
            bind_fail: 2,
            dns_err: 3,
            active_udp: 4,
            quic_drop: 5,
            dial_family: "v6",
            dial_stage: "handshake",
            last_err_class: "quic_drop",
            udp_queue_drops: 6,
            accept_overflow: 7,
            max_active_udp_flows: 1024,
            max_active_tcp_flows: 2048,
            tcp_read_buffer_bytes: 16384,
            tcp_max_unacked_bytes: 16384,
            ..StabilitySnapshot::default()
        };
        let remote = RemoteStability::from(&snapshot);
        let json = serde_json::to_string(&remote).expect("serialize");
        let decoded: RemoteStability = serde_json::from_str(&json).expect("deserialize");
        let back = StabilitySnapshot::from(&decoded);
        assert_eq!(back.protect_fail, 1);
        assert_eq!(back.bind_fail, 2);
        assert_eq!(back.dns_err, 3);
        assert_eq!(back.active_udp, 4);
        assert_eq!(back.quic_drop, 5);
        assert_eq!(back.dial_family, "v6");
        assert_eq!(back.dial_stage, "handshake");
        assert_eq!(back.last_err_class, "quic_drop");
        assert_eq!(back.udp_queue_drops, 6);
        assert_eq!(back.accept_overflow, 7);
        assert_eq!(back.max_active_udp_flows, 1024);
        assert_eq!(back.max_active_tcp_flows, 2048);
        assert_eq!(back.tcp_read_buffer_bytes, 16384);
        assert_eq!(back.tcp_max_unacked_bytes, 16384);
    }

    #[test]
    fn remote_snapshot_roundtrip_preserves_lifetime_totals() {
        use crate::models::{LifetimeTrafficSnapshot, ProfileTraffic};

        let snapshot = RemoteSnapshot {
            uploaded: 64_100_000,
            downloaded: 70_100_000,
            running: true,
            daemon_version: String::from("0.50.0-nightly.9"),
            lifetime: LifetimeTrafficSnapshot {
                rx_bytes: 70_100_000,
                tx_bytes: 64_100_000,
                profiles: vec![
                    ProfileTraffic {
                        profile_id: 1,
                        rx_bytes: 40_000_000,
                        tx_bytes: 34_000_000,
                    },
                    ProfileTraffic {
                        profile_id: 2,
                        rx_bytes: 30_100_000,
                        tx_bytes: 30_100_000,
                    },
                ],
            },
            ..RemoteSnapshot::default()
        };
        let frame = {
            let mut buffer = Vec::new();
            write_frame(&mut buffer, &DaemonEvent::Snapshot(snapshot.clone())).expect("write");
            let mut cursor = std::io::Cursor::new(buffer);
            match read_frame::<DaemonEvent>(&mut cursor)
                .expect("read")
                .expect("frame")
            {
                DaemonEvent::Snapshot(decoded) => decoded,
                other => panic!("unexpected event: {other:?}"),
            }
        };
        assert_eq!(frame.lifetime, snapshot.lifetime);
        assert_eq!(frame.lifetime.combined_bytes(), 134_200_000);
        assert_eq!(frame.lifetime.profiles.len(), 2);
        // An older daemon frame without a lifetime field still decodes.
        let legacy = r#"{"stability":{},"uploaded":0,"downloaded":0,"running":false}"#;
        let decoded: RemoteSnapshot = serde_json::from_str(legacy).expect("legacy decode");
        assert_eq!(decoded.lifetime, LifetimeTrafficSnapshot::default());
        assert!(decoded.daemon_version.is_empty());
        assert_eq!(frame.daemon_version, "0.50.0-nightly.9");
    }

    #[test]
    fn unknown_log_target_is_mapped_to_stable_label() {
        let event = RemoteEngineEvent::Log {
            level: LogLevel::Info,
            target: String::from("CUSTOM"),
            message: String::from("hello"),
        };
        match EngineEvent::from(event) {
            EngineEvent::Log { target, .. } => assert_eq!(target, "CORE"),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtime_dir_is_user_only_and_socket_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "netrust-ipc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let dir = base.join("netrust");
        ensure_runtime_dir(&dir).expect("ensure dir");
        let mode = std::fs::metadata(&dir)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let socket = dir.join("daemon.sock");
        std::fs::write(&socket, b"x").expect("create");
        restrict_socket(&socket).expect("chmod");
        let mode = std::fs::metadata(&socket)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&base);
    }
}
