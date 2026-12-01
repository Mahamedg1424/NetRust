//! Native outbound engine and the connector boundary used by the local proxy.
//!
//! VLESS and VMess share the same transport stack: an optional BoringSSL TLS
//! or REALITY layer (with browser ClientHello shaping), followed by an
//! optional WebSocket layer and the protocol header. SSH, SOCKS5, and HTTP
//! are implemented directly on Tokio sockets.
//!
//! The engine owns a dedicated Tokio runtime thread. The UI sends commands
//! through a bounded channel and receives status, log, and traffic events on a
//! bounded channel; it never performs socket I/O itself.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use meow_common::{MeowError, Metadata, Network, ProxyAdapter, ProxyPacketConn};
use meow_proxy::dialer::{DirectDialer, TcpDialer, UdpTarget};
use meow_proxy::mux::MuxOptions;
use meow_proxy::shadowsocks_adapter::ShadowsocksAdapter;
use meow_proxy::transport_chain::TransportChain;
use meow_proxy::trojan::TrojanAdapter;
use meow_proxy::vless_adapter::{VlessAdapter, VlessFlow};
use meow_proxy::vmess::{Security as VmessSecurity, VmessAdapter};
use meow_transport::Stream;
use meow_transport::grpc::{GrpcConfig, GrpcLayer};
use meow_transport::h2::{H2Config, H2Layer};
use meow_transport::tls::{RealityConfig, TlsConfig, TlsLayer};
use meow_transport::ws::{WsConfig, WsLayer};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;

use crate::core::host_checker;
use crate::core::proxy_server;
use crate::core::ssh_tunnel;
use crate::core::tun_mode;
use crate::models::{
    ConnectionMode, HostCheckResult, LogLevel, NetworkOptions, PROBE_CONCURRENCY, ProbeKind,
    ProbeOutcome, ProbeRequest, Profile, Protocol, Security, Transport, normalize_connection_id,
    normalize_vless_flow, standard_uuid_bytes,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum number of simultaneous outbound protocol handshakes. Startup can
/// queue hundreds of browser connections; pacing the TCP+TLS+WebSocket
/// handshakes avoids the upstream TLS EOF / WSAECONNRESET storm.
const HANDSHAKE_CONCURRENCY: usize = 16;
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(25);
/// End-to-end delay probe: a real HTTP request through the profile's own
/// outbound. `generate_204` is the smallest reliable "the tunnel works" reply.
const DELAY_PROBE_HOST: &str = "www.gstatic.com";
const DELAY_PROBE_PORT: u16 = 80;
const DELAY_PROBE_PATH: &str = "/generate_204";
const DELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_DELAY_HEAD: usize = 16 * 1024;
/// Reply head cap for the HTTP CONNECT outbound. It bounds the accumulated
/// header bytes against a broken or hostile proxy.
const MAX_HTTP_REPLY_HEAD: usize = 16 * 1024;
/// Capacity of the per-connection head buffer. A CONNECT reply is normally a
/// few hundred bytes, so this keeps the hot path at one or two syscalls.
const HTTP_REPLY_BUFFER: usize = 4 * 1024;
/// Number of queued UI events. Logs and traffic are dropped before this queue
/// fills, leaving headroom for status events that the UI must not miss.
const EVENT_QUEUE_CAPACITY: usize = 4_096;
const EVENT_DROPPABLE_HEADROOM: usize = 512;
const COMMAND_QUEUE_CAPACITY: usize = 256;
const STARTUP_READY_CAPACITY: usize = 8;
const PROXY_STOP_GRACE: Duration = Duration::from_secs(2);

/// A validated destination requested by the loopback proxy client.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Whether the destination is local-only: multicast, broadcast,
    /// link-local, or loopback. Such traffic can never be usefully relayed by
    /// a remote proxy, and forwarding it would leak local network topology
    /// (mDNS, SSDP, LLMNR, router advertisements) to the upstream server.
    pub fn is_local_only(&self) -> bool {
        if self.host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => {
                address.is_multicast()
                    || address.is_broadcast()
                    || address.is_link_local()
                    || address.is_loopback()
                    || address.is_unspecified()
            }
            Ok(IpAddr::V6(address)) => {
                let first_segment = address.segments()[0];
                address.is_multicast()
                    || first_segment & 0xffc0 == 0xfe80
                    || address.is_loopback()
                    || address.is_unspecified()
            }
            Err(_) => false,
        }
    }

    pub fn new(host: impl Into<String>, port: u16) -> Result<Self, ConnectError> {
        let host = host.into();
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(&host);
        if host.is_empty()
            || host.len() > 255
            || !host.is_ascii()
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ' || b == b'/' || b == b'\\')
        {
            return Err(ConnectError::new(
                "request",
                "destination host is empty, non-ASCII, or contains control characters",
            ));
        }
        if port == 0 {
            return Err(ConnectError::new("request", "destination port is zero"));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Failure from an outbound connector. The stage names the phase that failed;
/// the message is safe to display because connectors never include credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectError {
    pub stage: &'static str,
    pub message: String,
}

impl ConnectError {
    pub fn new(stage: &'static str, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.stage, self.message)
    }
}

impl std::error::Error for ConnectError {}

/// Shared live traffic counters for one active route.
///
/// The local proxy normally updates these while bridging bytes. An outbound
/// that counts its own decrypted stream (SSH) reports `counts_traffic()` and
/// updates the same atomics instead, so the dashboard never double-counts.
#[derive(Default)]
pub(crate) struct TrafficCounters {
    pub(crate) up: AtomicU64,
    pub(crate) down: AtomicU64,
}

/// Byte stream returned by every outbound connector.
pub trait OutboundStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> OutboundStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedStream = Box<dyn OutboundStream>;

/// One outbound UDP association. Each association is bound to the target it
/// was opened for; `recv` reports the source address carried by the upstream
/// protocol, or the bound target when the wire format has no per-datagram
/// source.
#[async_trait]
pub trait OutboundUdp: Send + Sync {
    async fn send(&self, payload: &[u8]) -> Result<(), ConnectError>;
    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError>;
}

pub type BoxedUdp = Box<dyn OutboundUdp>;

/// Unified route from the loopback listener to one active profile.
#[async_trait]
pub trait OutboundConnector: Send + Sync {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError>;

    fn supports_udp(&self) -> bool {
        false
    }

    async fn connect_udp(&self, _target: &Target) -> Result<BoxedUdp, ConnectError> {
        Err(ConnectError::new(
            "udp",
            format!("{} does not support UDP", self.describe()),
        ))
    }

    /// Whether this connector updates [`TrafficCounters`] itself.
    fn counts_traffic(&self) -> bool {
        false
    }

    /// Release long-lived protocol resources before the route is dropped.
    async fn shutdown(&self) {}

    fn describe(&self) -> String;
}

#[derive(Clone, Debug)]
pub enum EngineEvent {
    Connecting,
    Connected,
    Disconnected,
    Log {
        level: LogLevel,
        target: &'static str,
        message: String,
    },
    Traffic {
        uploaded: u64,
        downloaded: u64,
        upload_kbps: f32,
        download_kbps: f32,
    },
    /// A single real TCP handshake finished.
    ProbeResult {
        batch: u64,
        profile_id: u64,
        kind: ProbeKind,
        outcome: ProbeOutcome,
    },
    /// A latency batch completed or was cancelled.
    ProbeFinished {
        batch: u64,
        kind: ProbeKind,
        total: usize,
        completed: usize,
        failed: usize,
        cancelled: bool,
    },
    /// The Host Checker finished (or failed before receiving headers).
    HostCheckFinished {
        batch: u64,
        result: Result<HostCheckResult, String>,
    },
    /// sudo rejected the password before the TUN worker became ready.
    SudoAuthFailed,
    Failed(String),
}

/// Bounded event sink with reserved headroom for lifecycle events.
///
/// Proxy logs and 250 ms traffic samples are high-volume and lossy by design.
/// When the queue approaches capacity they are dropped first, so a flood of
/// tunnel logs cannot displace Connected, Failed, or SudoAuthFailed.
#[derive(Clone)]
pub(crate) struct EventSender {
    tx: mpsc::Sender<EngineEvent>,
}

impl EventSender {
    pub(crate) fn new(tx: mpsc::Sender<EngineEvent>) -> Self {
        Self { tx }
    }

    pub(crate) fn send(&self, event: EngineEvent) -> Result<(), ()> {
        let droppable = matches!(
            &event,
            EngineEvent::Log { .. }
                | EngineEvent::Traffic { .. }
                | EngineEvent::ProbeResult {
                    kind: ProbeKind::All,
                    ..
                }
        );
        if droppable && self.tx.capacity() <= EVENT_DROPPABLE_HEADROOM {
            return Err(());
        }
        self.tx.try_send(event).map_err(|_| ())
    }
}

enum EngineCommand {
    Connect {
        profile: Box<Profile>,
        mode: ConnectionMode,
        network: NetworkOptions,
        sudo_password: Option<String>,
    },
    Disconnect,
    Probe(ProbeRequest),
}

/// UI-side handle for the background engine.
pub struct EngineHandle {
    commands: Option<mpsc::Sender<EngineCommand>>,
    stop: tokio::sync::watch::Sender<bool>,
    events: mpsc::Receiver<EngineEvent>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EngineHandle {
    pub fn spawn() -> Self {
        let (command_tx, command_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let (event_tx, event_rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let event_tx = EventSender::new(event_tx);
        let thread_event_tx = event_tx.clone();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::Builder::new()
            .name(String::from("netrust-engine"))
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => {
                        runtime.block_on(run_engine(command_rx, stop_rx, thread_event_tx))
                    }
                    Err(error) => {
                        let _ = thread_event_tx.send(EngineEvent::Failed(format!(
                            "engine runtime failed: {error}"
                        )));
                    }
                }
            });
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(error) => {
                let _ = event_tx.send(EngineEvent::Failed(format!(
                    "failed to start the netrust engine thread: {error}"
                )));
                None
            }
        };
        Self {
            commands: Some(command_tx),
            stop: stop_tx,
            events: event_rx,
            thread,
        }
    }

    pub fn connect(
        &self,
        profile: Profile,
        mode: ConnectionMode,
        network: NetworkOptions,
        sudo_password: Option<String>,
    ) -> bool {
        self.commands.as_ref().is_some_and(|commands| {
            commands
                .try_send(EngineCommand::Connect {
                    profile: Box::new(profile),
                    mode,
                    network,
                    sudo_password,
                })
                .is_ok()
        })
    }

    pub fn disconnect(&self) -> bool {
        self.commands
            .as_ref()
            .is_some_and(|commands| commands.try_send(EngineCommand::Disconnect).is_ok())
    }

    /// Queue a probe request without blocking the UI thread.
    pub fn probe(&self, request: ProbeRequest) -> bool {
        self.commands
            .as_ref()
            .is_some_and(|commands| commands.try_send(EngineCommand::Probe(request)).is_ok())
    }

    pub fn try_event(&mut self) -> Option<EngineEvent> {
        self.events.try_recv().ok()
    }

    /// Stop the engine and wait for its route/TUN cleanup before process exit.
    ///
    /// Closing the command sender is the engine's shutdown signal. The engine
    /// stops the listener, sends STOP to a privileged TUN worker, and restores
    /// routes before it returns.
    pub fn shutdown(&mut self) {
        // The watch flag wakes the engine even when the bounded command
        // queue is full, so exit cannot be delayed by queued connects.
        let _ = self.stop.send(true);
        if let Some(commands) = self.commands.take() {
            let _ = commands.try_send(EngineCommand::Disconnect);
            drop(commands);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct PreparedRoute {
    connector: Arc<dyn OutboundConnector>,
    traffic: Arc<TrafficCounters>,
    listener: tokio::net::TcpListener,
    shutdown: tokio::sync::watch::Sender<bool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    tun: Option<tun_mode::TunSession>,
    tun_failure: Option<tokio::sync::watch::Receiver<Option<String>>>,
}

enum PrepareError {
    Failed(String),
    SudoAuth,
}

impl From<String> for PrepareError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

struct ReadyRoute {
    generation: u64,
    result: Result<PreparedRoute, PrepareError>,
}

struct ActiveRoute {
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    tun: Option<tun_mode::TunSession>,
}

impl ActiveRoute {
    async fn stop(mut self) {
        let _ = self.shutdown.send(true);
        if timeout(PROXY_STOP_GRACE, &mut self.task).await.is_err() {
            self.task.abort();
            let _ = timeout(Duration::from_secs(1), &mut self.task).await;
        }
        if let Some(tun) = self.tun.take() {
            tun.stop().await;
        }
    }
}

impl Drop for ActiveRoute {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
        self.tun.take();
    }
}

const PROBE_CANCEL_GRACE: Duration = Duration::from_millis(600);

struct ProbeBatch {
    cancel: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ProbeBatch {
    async fn stop(mut self) {
        let _ = self.cancel.send(true);
        if timeout(PROBE_CANCEL_GRACE, &mut self.task).await.is_err() {
            self.task.abort();
            let _ = timeout(Duration::from_millis(250), &mut self.task).await;
        }
    }
}

impl Drop for ProbeBatch {
    fn drop(&mut self) {
        let _ = self.cancel.send(true);
        self.task.abort();
    }
}

#[derive(Default)]
struct ProbeTasks {
    profile: Option<ProbeBatch>,
    host: Option<ProbeBatch>,
}

impl ProbeTasks {
    async fn cancel_profile(&mut self) {
        if let Some(batch) = self.profile.take() {
            batch.stop().await;
        }
    }

    async fn cancel_host(&mut self) {
        if let Some(batch) = self.host.take() {
            batch.stop().await;
        }
    }

    async fn cancel_all(&mut self) {
        self.cancel_profile().await;
        self.cancel_host().await;
    }

    async fn start_profile(
        &mut self,
        batch: u64,
        kind: ProbeKind,
        targets: Vec<crate::models::ProbeTarget>,
        events: EventSender,
    ) {
        self.cancel_profile().await;
        let (cancel, cancel_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_profile_batch(batch, kind, targets, events, cancel_rx));
        self.profile = Some(ProbeBatch { cancel, task });
    }

    async fn start_host(
        &mut self,
        batch: u64,
        target: String,
        mode: crate::models::HostCheckMode,
        proxy_port: u16,
        events: EventSender,
    ) {
        self.cancel_host().await;
        let (cancel, cancel_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_host_batch(
            batch, target, mode, proxy_port, events, cancel_rx,
        ));
        self.host = Some(ProbeBatch { cancel, task });
    }
}

async fn wait_for_probe_cancel(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    let _ = cancel.changed().await;
}

async fn run_profile_batch(
    batch: u64,
    kind: ProbeKind,
    targets: Vec<crate::models::ProbeTarget>,
    events: EventSender,
    mut cancel: tokio::sync::watch::Receiver<bool>,
) {
    let total = targets.len();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(PROBE_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for target in targets {
        let semaphore = Arc::clone(&semaphore);
        let mut task_cancel = cancel.clone();
        let profile = target.profile;
        let profile_id = target.profile_id;
        tasks.spawn(async move {
            let permit = semaphore.acquire_owned().await.ok()?;
            let result = tokio::select! {
                _ = wait_for_probe_cancel(&mut task_cancel) => return None,
                result = real_delay(&profile) => result,
            };
            drop(permit);
            Some((profile_id, result))
        });
    }

    let mut completed = 0usize;
    let mut failed = 0usize;
    loop {
        tokio::select! {
            _ = wait_for_probe_cancel(&mut cancel) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                break;
            }
            next = tasks.join_next() => {
                match next {
                    Some(Ok(Some((profile_id, result)))) => {
                        completed += 1;
                        let outcome = match result {
                            Ok(milliseconds) => ProbeOutcome::Latency(milliseconds),
                            Err(error) if error.contains("timed out") => ProbeOutcome::Timeout,
                            Err(error) => ProbeOutcome::Unreachable(error),
                        };
                        if !matches!(&outcome, ProbeOutcome::Latency(_)) {
                            failed += 1;
                            log(
                                &events,
                                LogLevel::Warn,
                                "PING",
                                format!("End-to-end delay test failed: {}", outcome.summary()),
                            );
                        }
                        let _ = events.send(EngineEvent::ProbeResult {
                            batch,
                            profile_id,
                            kind,
                            outcome,
                        });
                    }
                    Some(Ok(None)) => {}
                    Some(Err(error)) => {
                        completed += 1;
                        failed += 1;
                        log(
                            &events,
                            LogLevel::Error,
                            "PING",
                            format!("A latency probe task failed: {error}"),
                        );
                    }
                    None => break,
                }
            }
        }
    }

    let cancelled = *cancel.borrow() || cancel.has_changed().is_err();
    let _ = events.send(EngineEvent::ProbeFinished {
        batch,
        kind,
        total,
        completed,
        failed,
        cancelled,
    });
}

/// Measure the end-to-end delay through `profile`: build that profile's real
/// outbound connector, then send an HTTP request through it.
async fn real_delay(profile: &Profile) -> Result<u32, String> {
    let connector =
        build_connector_with(profile, None, Arc::new(TrafficCounters::default()), None)?;
    let result = measure_delay(connector.as_ref()).await;
    connector.shutdown().await;
    result
}

/// Send `GET /generate_204` through `connector` and time the response head.
/// Only the head is read (capped at 16 KiB), so no body is downloaded and a
/// bare TCP SYN is never reported as a tunnel delay.
async fn measure_delay(connector: &dyn OutboundConnector) -> Result<u32, String> {
    let target =
        Target::new(DELAY_PROBE_HOST, DELAY_PROBE_PORT).map_err(|error| error.to_string())?;
    let started = Instant::now();
    let deadline = started + DELAY_PROBE_TIMEOUT;

    let mut stream = timeout(delay_budget(deadline)?, connector.connect(&target))
        .await
        .map_err(|_| String::from("tunnel handshake timed out after 8 seconds"))?
        .map_err(|error| format!("tunnel handshake failed: {error}"))?;

    let request = format!(
        "GET {DELAY_PROBE_PATH} HTTP/1.1\r\nHost: {DELAY_PROBE_HOST}\r\nUser-Agent: netrust/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    timeout(
        delay_budget(deadline)?,
        stream.write_all(request.as_bytes()),
    )
    .await
    .map_err(|_| String::from("tunnel write timed out after 8 seconds"))?
    .map_err(|error| format!("tunnel write failed: {error}"))?;

    let head = timeout(delay_budget(deadline)?, read_delay_head(&mut stream))
        .await
        .map_err(|_| String::from("HTTP response timed out after 8 seconds"))??;
    let text = String::from_utf8_lossy(&head);
    let status_line = text.lines().next().unwrap_or_default().trim();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    if !matches!(code, 200 | 204) {
        return Err(format!("probe target answered {status_line}"));
    }
    Ok(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

fn delay_budget(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err(String::from("delay test timed out after 8 seconds"));
    }
    Ok(deadline - now)
}

async fn read_delay_head<S>(stream: &mut S) -> Result<Vec<u8>, String>
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| format!("HTTP response read failed: {error}"))?;
        if read == 0 {
            return Err(String::from(
                "tunnel closed before the probe target answered",
            ));
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() >= MAX_DELAY_HEAD {
            return Err(String::from("probe response headers exceeded 16 KiB"));
        }
    }
}

async fn run_host_batch(
    batch: u64,
    target: String,
    mode: crate::models::HostCheckMode,
    proxy_port: u16,
    events: EventSender,
    mut cancel: tokio::sync::watch::Receiver<bool>,
) {
    let result = tokio::select! {
        _ = wait_for_probe_cancel(&mut cancel) => None,
        result = host_checker::check_host(&target, mode, proxy_port) => Some(result),
    };
    let result = match result {
        Some(Ok(result)) => Ok(result),
        Some(Err(error)) => Err(error.to_string()),
        None => Err(String::from("host check cancelled")),
    };
    let _ = events.send(EngineEvent::HostCheckFinished { batch, result });
}
async fn run_engine(
    mut commands: mpsc::Receiver<EngineCommand>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    events: EventSender,
) {
    let (ready_tx, mut ready_rx) = mpsc::channel::<ReadyRoute>(STARTUP_READY_CAPACITY);
    let mut startup: Option<(u64, tokio::task::JoinHandle<()>)> = None;
    let mut active: Option<ActiveRoute> = None;
    let mut tun_failure: Option<tokio::sync::watch::Receiver<Option<String>>> = None;
    let mut generation = 0u64;
    let mut probes = ProbeTasks::default();

    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            _ = stop.changed() => break,
            command = commands.recv() => {
                if *stop.borrow() {
                    break;
                }
                match command {
                    Some(EngineCommand::Connect {
                        profile,
                        mode,
                        network,
                        sudo_password,
                    }) => {
                        probes.cancel_all().await;
                        if let Some(active) = active.take() {
                            active.stop().await;
                            log(&events, LogLevel::Info, "CORE", "Stopped the previous route.");
                        }
                        tun_failure = None;
                        stop_startup(startup.take()).await;
                        generation = generation.wrapping_add(1);
                        let current = generation;
                        let _ = events.send(EngineEvent::Connecting);
                        let task_events = events.clone();
                        let task_ready = ready_tx.clone();
                        startup = Some((current, tokio::spawn(async move {
                            let result = prepare_route(
                                *profile,
                                mode,
                                network,
                                sudo_password,
                                &task_events,
                            )
                            .await;
                            let _ = task_ready
                                .send(ReadyRoute {
                                    generation: current,
                                    result,
                                })
                                .await;
                        })));
                    }
                    Some(EngineCommand::Disconnect) => {
                        probes.cancel_all().await;
                        generation = generation.wrapping_add(1);
                        stop_startup(startup.take()).await;
                        if let Some(active) = active.take() {
                            active.stop().await;
                        }
                        tun_failure = None;
                        let _ = events.send(EngineEvent::Disconnected);
                        log(&events, LogLevel::Info, "CORE", "Route stopped.");
                    }
                    Some(EngineCommand::Probe(request)) => match request {
                        ProbeRequest::Profiles {
                            batch,
                            kind,
                            targets,
                        } => {
                            probes.start_profile(batch, kind, targets, events.clone()).await;
                        }
                        ProbeRequest::HostCheck {
                            batch,
                            target,
                            mode,
                            proxy_port,
                        } => {
                            probes
                                .start_host(batch, target, mode, proxy_port, events.clone())
                                .await;
                        }
                        ProbeRequest::CancelProfileProbes => probes.cancel_profile().await,
                    },
                    None => break,
                }
            }
            prepared = ready_rx.recv() => {
                if *stop.borrow() {
                    break;
                }
                let Some(prepared) = prepared else { continue };
                if prepared.generation != generation {
                    continue;
                }
                startup = None;
                match prepared.result {
                    Ok(prepared) => {
                        let PreparedRoute {
                            connector,
                            traffic,
                            listener,
                            shutdown,
                            shutdown_rx,
                            tun,
                            tun_failure: failure,
                        } = prepared;
                        tun_failure = failure;
                        let task_events = events.clone();
                        let task = tokio::spawn(async move {
                            proxy_server::serve(
                                listener,
                                connector,
                                task_events,
                                shutdown_rx,
                                traffic,
                            )
                            .await;
                        });
                        active = Some(ActiveRoute {
                            shutdown,
                            task,
                            tun,
                        });
                        let _ = events.send(EngineEvent::Connected);
                    }
                    Err(PrepareError::SudoAuth) => {
                        let _ = events.send(EngineEvent::SudoAuthFailed);
                    }
                    Err(PrepareError::Failed(message)) => {
                        let _ = events.send(EngineEvent::Failed(message));
                    }
                }
            }
            failure = wait_for_tun_failure(&mut tun_failure) => {
                if *stop.borrow() {
                    break;
                }
                generation = generation.wrapping_add(1);
                stop_startup(startup.take()).await;
                if let Some(active) = active.take() {
                    active.stop().await;
                }
                tun_failure = None;
                log(&events, LogLevel::Error, "TUN", failure.clone());
                let _ = events.send(EngineEvent::Failed(failure));
            }
        }
    }

    probes.cancel_all().await;
    stop_startup(startup.take()).await;
    if let Some(active) = active.take() {
        active.stop().await;
    }
}

async fn stop_startup(startup: Option<(u64, tokio::task::JoinHandle<()>)>) {
    let Some((_, handle)) = startup else {
        return;
    };
    handle.abort();
    let _ = timeout(Duration::from_secs(1), handle).await;
}

async fn wait_for_tun_failure(
    failure: &mut Option<tokio::sync::watch::Receiver<Option<String>>>,
) -> String {
    let Some(failure) = failure.as_mut() else {
        return std::future::pending::<String>().await;
    };
    loop {
        if let Some(message) = failure.borrow().clone() {
            return message;
        }
        if failure.changed().await.is_err() {
            return std::future::pending::<String>().await;
        }
    }
}

fn enabled_label(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

/// Map the connection's network snapshot onto the TUN runtime options.
fn tun_options(network: NetworkOptions) -> tun_mode::TunOptions {
    tun_mode::TunOptions {
        socks_port: network.local_port,
        dns_server: network.tun_dns,
        bypass_lan: network.bypass_lan,
        block_ipv6: network.block_ipv6_in_tun,
    }
}

async fn prepare_route(
    profile: Profile,
    mode: ConnectionMode,
    network: NetworkOptions,
    sudo_password: Option<String>,
    events: &EventSender,
) -> Result<PreparedRoute, PrepareError> {
    let original_summary = profile.summary();
    log(
        events,
        LogLevel::Info,
        "CORE",
        format!(
            "Preparing {original_summary} outbound to {}:{} in {}.",
            profile.address,
            profile.port,
            mode.label()
        ),
    );
    if mode == ConnectionMode::Tun {
        log(
            events,
            LogLevel::Info,
            "NETWORK",
            format!(
                "TUN options: listener 127.0.0.1:{}, LAN bypass {}, IPv6 leak block {}, DNS {}.",
                network.local_port,
                enabled_label(network.bypass_lan),
                enabled_label(network.block_ipv6_in_tun),
                network.tun_dns
            ),
        );
    }

    let mut profile = profile;
    let tun_server = if mode == ConnectionMode::Tun {
        log(
            events,
            LogLevel::Info,
            "TUN",
            format!(
                "Resolving tunnel server {} with the system resolver before changing routes.",
                profile.address
            ),
        );
        let server_ip = match tun_mode::resolve_server_ipv4(&profile).await {
            Ok(address) => address,
            Err(message) => {
                log(events, LogLevel::Error, "TUN", message.clone());
                return Err(PrepareError::Failed(message));
            }
        };
        log(
            events,
            LogLevel::Success,
            "TUN",
            format!(
                "Resolved tunnel server {} to {server_ip}; the connector will dial the pinned IPv4 address.",
                profile.address
            ),
        );
        profile = tun_mode::pin_server_ip(&profile, server_ip);
        Some(server_ip)
    } else {
        None
    };

    let outbound_bind = match tun_server {
        Some(server_ip) => {
            match tokio::task::spawn_blocking(move || tun_mode::physical_local_ipv4(server_ip))
                .await
            {
                Ok(Ok(address)) => {
                    log(
                        events,
                        LogLevel::Info,
                        "TUN",
                        format!(
                            "Binding outbound sockets to physical IPv4 {address} so tunnel traffic cannot loop through Wintun."
                        ),
                    );
                    Some(address)
                }
                Ok(Err(message)) => {
                    let message = format!("cannot detect the physical IPv4 address: {message}");
                    log(events, LogLevel::Error, "TUN", message.clone());
                    return Err(PrepareError::Failed(message));
                }
                Err(error) => {
                    let message = format!("physical IPv4 detection task failed: {error}");
                    log(events, LogLevel::Error, "TUN", message.clone());
                    return Err(PrepareError::Failed(message));
                }
            }
        }
        None => None,
    };
    let traffic = Arc::new(TrafficCounters::default());
    let ssh_log: Option<ssh_tunnel::LogSink> = (profile.protocol == Protocol::Ssh).then(|| {
        let events = events.clone();
        Arc::new(move |level, message| log(&events, level, "SSH", message)) as ssh_tunnel::LogSink
    });
    if profile.mux_enabled {
        if matches!(profile.transport, Transport::Grpc | Transport::Http2) {
            log(
                events,
                LogLevel::Debug,
                "MUX",
                format!(
                    "Mux skipped: the {} transport already multiplexes streams.",
                    profile.transport.display()
                ),
            );
        } else if !matches!(
            profile.protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
        ) {
            log(
                events,
                LogLevel::Debug,
                "MUX",
                format!(
                    "Mux is not available for {}; using single streams.",
                    profile.protocol.label()
                ),
            );
        }
    }
    let connector = build_connector_with(&profile, outbound_bind, Arc::clone(&traffic), ssh_log)?;
    if profile.security == Security::Tls && profile.allow_insecure {
        log(
            events,
            LogLevel::Warn,
            "TLS",
            format!(
                "TLS certificate and hostname verification are disabled for {} (allow_insecure). Only use this with a trusted server.",
                profile.endpoint()
            ),
        );
    }
    log(
        events,
        LogLevel::Info,
        "CORE",
        format!("Transport ready: {}.", connector.describe()),
    );

    let local_port = network.local_port;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", local_port))
        .await
        .map_err(|error| format!("cannot bind 127.0.0.1:{local_port}: {error}"))?;
    log(
        events,
        LogLevel::Info,
        "PROXY",
        format!("Mixed SOCKS5/HTTP listener bound on 127.0.0.1:{local_port}."),
    );

    // Probe the profile's own endpoint, never a third-party host: a sample
    // domain can be blocked by the local network, which used to abort an
    // otherwise healthy start. The probe is advisory, so a failure is logged
    // and the listener still starts.
    let probe_endpoint = profile.endpoint();
    log(
        events,
        LogLevel::Info,
        "CORE",
        format!("Running outbound handshake probe through {probe_endpoint}."),
    );
    match Target::new(profile.address.clone(), profile.port) {
        Ok(target) => match timeout(PREFLIGHT_TIMEOUT, connector.connect(&target)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                log(
                    events,
                    LogLevel::Success,
                    "CORE",
                    format!("{} handshake succeeded.", connector.describe()),
                );
            }
            Ok(Err(error)) => log(
                events,
                LogLevel::Warn,
                "CORE",
                format!(
                    "{} handshake probe to {probe_endpoint} failed: {error}. Starting the listener anyway; the first proxied connection may fail.",
                    connector.describe()
                ),
            ),
            Err(_) => log(
                events,
                LogLevel::Warn,
                "CORE",
                format!(
                    "{} handshake probe to {probe_endpoint} timed out after {}s. Starting the listener anyway; the first proxied connection may fail.",
                    connector.describe(),
                    PREFLIGHT_TIMEOUT.as_secs()
                ),
            ),
        },
        Err(error) => log(
            events,
            LogLevel::Warn,
            "CORE",
            format!("Outbound handshake probe skipped for {probe_endpoint}: {error}"),
        ),
    }

    let (tun, tun_failure) = if let Some(server_ip) = tun_server {
        let sink: tun_mode::LogSink = {
            let events = events.clone();
            Arc::new(move |level, message| log(&events, level, "TUN", message))
        };
        let started = if tun_mode::sudo_required() {
            let Some(password) = sudo_password.as_deref() else {
                let message = String::from("sudo password is required to start TUN mode");
                log(events, LogLevel::Error, "TUN", message.clone());
                return Err(PrepareError::Failed(message));
            };
            tun_mode::start_privileged_worker(server_ip, tun_options(network), password, sink)
                .await
                .map(tun_mode::TunSession::Privileged)
        } else {
            tun_mode::start(server_ip, tun_options(network), sink)
                .await
                .map(tun_mode::TunSession::Direct)
                .map_err(tun_mode::TunWorkerError::Failed)
        };
        match started {
            Ok(runtime) => {
                let failure = runtime.failure_receiver();
                (Some(runtime), Some(failure))
            }
            Err(tun_mode::TunWorkerError::Authentication) => {
                log(
                    events,
                    LogLevel::Error,
                    "SUDO",
                    "sudo rejected the password; the TUN worker was not started.",
                );
                return Err(PrepareError::SudoAuth);
            }
            Err(tun_mode::TunWorkerError::Failed(message)) => {
                log(events, LogLevel::Error, "TUN", message.clone());
                return Err(PrepareError::Failed(message));
            }
        }
    } else {
        (None, None)
    };

    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    Ok(PreparedRoute {
        connector,
        traffic,
        listener,
        shutdown,
        shutdown_rx,
        tun,
        tun_failure,
    })
}

fn log(events: &EventSender, level: LogLevel, target: &'static str, message: impl Into<String>) {
    let _ = events.send(EngineEvent::Log {
        level,
        target,
        message: message.into(),
    });
}

#[cfg(test)]
fn build_connector(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
) -> Result<Arc<dyn OutboundConnector>, String> {
    build_connector_with(profile, bind_ip, Arc::new(TrafficCounters::default()), None)
}

fn build_connector_with(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
    traffic: Arc<TrafficCounters>,
    ssh_log: Option<ssh_tunnel::LogSink>,
) -> Result<Arc<dyn OutboundConnector>, String> {
    if profile.address.trim().is_empty() {
        return Err(String::from("profile address is empty"));
    }
    if profile.port == 0 {
        return Err(String::from("profile port is zero"));
    }
    match profile.protocol {
        Protocol::Vless => build_meow_connector(profile, true, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        Protocol::Vmess => build_meow_connector(profile, false, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        Protocol::Ssh => ssh_tunnel::SshRoute::new(profile, traffic, ssh_log)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        Protocol::Socks5 => build_socks5_connector(profile, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        Protocol::Http => build_http_connector(profile, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        Protocol::Trojan => build_trojan_connector(profile, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        Protocol::Shadowsocks => build_shadowsocks_connector(profile, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
        // Slipstream profiles are modelled, imported, exported, and edited, but
        // the DNS-framed QUIC transport is not wired into the engine yet.
        // Fail loudly instead of silently downgrading to a different protocol.
        Protocol::Slipstream | Protocol::SlipstreamSsh => Err(format!(
            "Slipstream transport is not wired into the engine yet ({} profile)",
            profile.protocol.label()
        )),
    }
}

/// Trojan owns its TLS handshake inside the adapter, so only `tcp` is valid.
fn build_trojan_connector(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
) -> Result<MeowRoute, String> {
    if profile.transport != Transport::Tcp {
        return Err(format!(
            "Trojan only supports the tcp transport; {} is not supported",
            profile.transport.label()
        ));
    }
    let password = profile.credential.trim();
    if password.is_empty() {
        return Err(String::from("Trojan requires a password"));
    }
    let sni = effective_sni(profile);
    if sni.trim().is_empty() {
        return Err(String::from("Trojan requires a TLS server name"));
    }
    // `TrojanAdapter::new` builds its TLS layer with `expect`, so validate the
    // same configuration here and return a readable error instead of panicking
    // inside the adapter when the profile carries an unusable SNI.
    let mut config = TlsConfig::new(sni.clone());
    if profile.allow_insecure {
        config.skip_cert_verify = true;
    }
    TlsLayer::new(&config).map_err(|error| format!("Trojan TLS configuration: {error}"))?;

    let mut adapter = TrojanAdapter::new(
        "netrust-trojan",
        &profile.address,
        profile.port,
        password,
        &sni,
        profile.allow_insecure,
        true,
        dialer_for(bind_ip),
    );
    if let Some(options) = mux_options_for(profile) {
        adapter = adapter.with_mux(options);
    }
    Ok(MeowRoute {
        adapter: Arc::new(adapter),
        label: String::from("Trojan tcp tls"),
        handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
    })
}

/// Shadowsocks owns its AEAD cipher. The method lives in `username` and the
/// password in `credential`, matching the `ss://` URI import/export format.
fn build_shadowsocks_connector(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
) -> Result<MeowRoute, String> {
    if profile.transport != Transport::Tcp {
        return Err(format!(
            "Shadowsocks only supports the tcp transport; {} is not supported",
            profile.transport.label()
        ));
    }
    if profile.security != Security::None {
        return Err(String::from(
            "Shadowsocks does not use TLS; set the profile security to none",
        ));
    }
    let method = profile.username.trim().to_ascii_lowercase();
    if method.is_empty() {
        return Err(String::from(
            "Shadowsocks requires a cipher method, for example aes-256-gcm",
        ));
    }
    if !crate::models::is_supported_shadowsocks_method(&method) {
        return Err(format!(
            "unsupported Shadowsocks method {method}; use an AEAD method such as aes-256-gcm"
        ));
    }
    let password = profile.credential.as_str();
    if password.is_empty() {
        return Err(String::from("Shadowsocks requires a password"));
    }
    let mut adapter = ShadowsocksAdapter::new(
        "netrust-ss",
        &profile.address,
        profile.port,
        password,
        &method,
        true,
        None,
        None,
        None,
        dialer_for(bind_ip),
    )
    .map_err(|error| format!("Shadowsocks adapter: {error}"))?;
    if let Some(options) = mux_options_for(profile) {
        adapter = adapter.with_mux(options);
    }
    Ok(MeowRoute {
        adapter: Arc::new(adapter),
        label: format!("Shadowsocks tcp {method}"),
        handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
    })
}

/// Build the mux options for a profile, or `None` when mux is off.
///
/// Transports that already multiplex (gRPC/HTTP2 streams carry many requests on
/// one session) skip the extra layer: wrapping them would add a second mux over
/// the first. That fallback is logged at debug level so the behaviour stays
/// discoverable without adding noise to the info view.
fn mux_options_for(profile: &Profile) -> Option<MuxOptions> {
    if !profile.mux_enabled {
        return None;
    }
    if matches!(profile.transport, Transport::Grpc | Transport::Http2) {
        return None;
    }
    let concurrency = profile
        .mux_concurrency
        .clamp(1, crate::models::MAX_MUX_CONCURRENCY) as usize;
    Some(MuxOptions {
        max_connections: 1,
        max_streams: concurrency,
        min_streams: 1,
        ..MuxOptions::default()
    })
}

/// Direct dialer, or the physical-interface dialer while TUN mode is active.
fn dialer_for(bind_ip: Option<Ipv4Addr>) -> Arc<dyn TcpDialer> {
    match bind_ip {
        Some(address) => Arc::new(PhysicalDialer::new(address)),
        None => Arc::new(DirectDialer),
    }
}

fn build_meow_connector(
    profile: &Profile,
    vless: bool,
    bind_ip: Option<Ipv4Addr>,
) -> Result<MeowRoute, String> {
    // Every supported transport is layered by `build_transport_chain`, so the
    // protocol adapters only need to reject what they cannot carry. Trojan and
    // Shadowsocks are handled by their own builders, which accept tcp only.
    if !matches!(
        profile.transport,
        Transport::Tcp | Transport::Ws | Transport::Grpc | Transport::Http2
    ) {
        return Err(format!(
            "{} over {} is not supported",
            profile.protocol.label(),
            profile.transport.label()
        ));
    }
    let credential = normalize_connection_id(profile.protocol, &profile.credential)?;
    let uuid = resolve_xray_uuid(&credential);
    let chain = build_transport_chain(profile)?;
    let dialer: Arc<dyn TcpDialer> = match bind_ip {
        Some(address) => Arc::new(PhysicalDialer::new(address)),
        None => Arc::new(DirectDialer),
    };
    let label = format!(
        "{} {} {}",
        profile.protocol.label(),
        profile.transport.display(),
        profile.security.display()
    );

    if vless {
        let flow = normalize_vless_flow(&profile.flow);
        let flow = match flow.as_str() {
            "" => None,
            "xtls-rprx-vision" => {
                if profile.security == Security::None || profile.transport != Transport::Tcp {
                    return Err(String::from(
                        "xtls-rprx-vision requires tcp with tls or reality",
                    ));
                }
                Some(VlessFlow::XtlsRprxVision)
            }
            other => return Err(format!("unsupported VLESS flow: {other}")),
        };
        let mut adapter = VlessAdapter::new(
            "netrust-vless",
            &profile.address,
            profile.port,
            uuid,
            flow,
            true,
            chain,
            dialer.clone(),
        );
        if let Some(options) = mux_options_for(profile) {
            adapter = adapter.with_mux(options);
        }
        Ok(MeowRoute {
            adapter: Arc::new(adapter),
            label,
            handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
        })
    } else {
        let mut adapter = VmessAdapter::new(
            "netrust-vmess",
            &profile.address,
            profile.port,
            uuid,
            VmessSecurity::Aes128Gcm,
            true,
            chain,
            dialer.clone(),
        );
        if let Some(options) = mux_options_for(profile) {
            adapter = adapter.with_mux(options);
        }
        Ok(MeowRoute {
            adapter: Arc::new(adapter),
            label,
            handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
        })
    }
}

/// `:authority` / `Host` value for the gRPC and h2 transports: the configured
/// virtual host, then SNI, then the server address.
fn transport_authority(profile: &Profile) -> String {
    let host = if !profile.host.trim().is_empty() {
        profile.host.trim()
    } else if !profile.sni.trim().is_empty() {
        profile.sni.trim()
    } else {
        profile.address.trim()
    };
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn build_transport_chain(profile: &Profile) -> Result<TransportChain, String> {
    let mut chain = TransportChain::empty();

    if matches!(profile.security, Security::Tls | Security::Reality) {
        let sni = effective_sni(profile);
        let mut config = TlsConfig::new(sni);
        if profile.security == Security::Tls && profile.allow_insecure {
            config.skip_cert_verify = true;
        }
        config.alpn = parse_alpn(&profile.alpn)?;
        let fingerprint = profile.fingerprint.trim();
        config.fingerprint = if !fingerprint.is_empty() {
            Some(fingerprint.to_owned())
        } else if profile.security == Security::Reality {
            Some(String::from("chrome"))
        } else {
            None
        };

        if profile.security == Security::Reality {
            let public_key = decode_reality_key(&profile.reality_public_key)?;
            let short_id = decode_short_id(&profile.reality_short_id)?;
            config.reality = Some(RealityConfig {
                public_key,
                short_id,
                support_x25519_mlkem768: false,
                protocol_clock: None,
            });
        }

        let layer = TlsLayer::new(&config).map_err(|error| format!("TLS layer: {error}"))?;
        chain.push(Box::new(layer));
    }

    // gRPC and plain HTTP/2 tunnel the protocol stream inside HTTP/2, so they
    // are layered after TLS exactly like WebSocket.
    if profile.transport == Transport::Grpc {
        let service_name = profile.path.trim();
        let service_name = if service_name.is_empty() {
            String::from("GunService")
        } else {
            service_name.trim_matches('/').to_owned()
        };
        let authority = transport_authority(profile);
        chain.push(Box::new(GrpcLayer::new(GrpcConfig {
            service_name,
            authority,
        })));
    }
    if profile.transport == Transport::Http2 {
        let path = profile.path.trim();
        let path = if path.is_empty() {
            String::from("/")
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        chain.push(Box::new(H2Layer::new(H2Config {
            path,
            hosts: vec![transport_authority(profile)],
        })));
    }

    if profile.transport == Transport::Ws {
        let path = normalize_ws_path(&profile.path);
        let host = if !profile.host.trim().is_empty() {
            profile.host.trim().to_owned()
        } else if !profile.sni.trim().is_empty() {
            profile.sni.trim().to_owned()
        } else {
            profile.address.clone()
        };
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        let layer = WsLayer::new(WsConfig {
            path,
            host_header: Some(host),
            ..WsConfig::default()
        })
        .map_err(|error| format!("WS layer: {error}"))?;
        chain.push(Box::new(layer));
    }

    Ok(chain)
}

/// Direct dialer that pins every outbound TCP/UDP socket to the physical
/// interface address. Without the bind, Windows may source a tunnel socket
/// from Wintun even though the server bypass route itself is correct.
struct PhysicalDialer {
    local_ip: Ipv4Addr,
}

impl PhysicalDialer {
    fn new(local_ip: Ipv4Addr) -> Self {
        Self { local_ip }
    }

    fn bind_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.local_ip), 0)
    }
}

#[async_trait]
impl TcpDialer for PhysicalDialer {
    async fn dial(&self, host: &str, port: u16, internal: bool) -> io::Result<Box<dyn Stream>> {
        let addresses = tokio::net::lookup_host((host, port)).await?;
        let mut last_error = None;
        for address in addresses {
            if !address.is_ipv4() {
                continue;
            }
            match self.dial_addr(address, internal).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no IPv4 address available for {host}:{port}"),
            )
        }))
    }

    async fn dial_addr(&self, address: SocketAddr, _internal: bool) -> io::Result<Box<dyn Stream>> {
        if !address.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "physical dialer cannot bind an IPv6 socket to {}",
                    self.local_ip
                ),
            ));
        }
        let socket = TcpSocket::new_v4()?;
        socket.bind(self.bind_addr())?;
        let stream = socket.connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }

    async fn dial_udp_conn(
        &self,
        remote: UdpTarget,
        _internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        let candidates = match remote {
            UdpTarget::Addr(address) => vec![address],
            UdpTarget::Name { host, port } => tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect(),
        };
        let mut last_error = None;
        for remote in candidates {
            if !remote.is_ipv4() {
                continue;
            }
            let socket = match UdpSocket::bind(self.bind_addr()).await {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            match socket.connect(remote).await {
                Ok(()) => {
                    return Ok(Arc::new(BoundUdpConn { socket, remote }));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no IPv4 UDP dial candidates")
        }))
    }

    fn supports_udp(&self) -> bool {
        true
    }
}

struct BoundUdpConn {
    socket: UdpSocket,
    remote: SocketAddr,
}

#[async_trait]
impl ProxyPacketConn for BoundUdpConn {
    async fn read_packet(&self, buffer: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
        self.socket
            .recv(buffer)
            .await
            .map(|length| (length, self.remote))
            .map_err(MeowError::Io)
    }

    async fn write_packet(
        &self,
        buffer: &[u8],
        _destination: &SocketAddr,
    ) -> meow_common::Result<usize> {
        self.socket.send(buffer).await.map_err(MeowError::Io)
    }

    fn local_addr(&self) -> meow_common::Result<SocketAddr> {
        self.socket.local_addr().map_err(MeowError::Io)
    }

    fn close(&self) -> meow_common::Result<()> {
        Ok(())
    }
}

struct MeowRoute {
    adapter: Arc<dyn ProxyAdapter>,
    label: String,
    handshake_limiter: Arc<Semaphore>,
}

#[async_trait]
impl OutboundConnector for MeowRoute {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        let metadata = Metadata {
            host: target.host.as_str().into(),
            dst_port: target.port,
            ..Metadata::default()
        };
        let _permit = self
            .handshake_limiter
            .acquire()
            .await
            .map_err(|_| ConnectError::new("protocol handshake", "handshake limiter closed"))?;
        let dial = timeout(CONNECT_TIMEOUT, self.adapter.dial_tcp(&metadata))
            .await
            .map_err(|_| {
                ConnectError::new(
                    "protocol handshake",
                    format!("timed out after {}s", CONNECT_TIMEOUT.as_secs()),
                )
            })?
            .map_err(|error| ConnectError::new("protocol handshake", error.to_string()))?;
        Ok(Box::new(dial))
    }

    fn supports_udp(&self) -> bool {
        self.adapter.support_udp()
    }

    async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
        if !self.adapter.support_udp() {
            return Err(ConnectError::new(
                "udp",
                format!(
                    "{} does not support UDP with the selected flow or transport",
                    self.label
                ),
            ));
        }
        let metadata = Metadata {
            network: Network::Udp,
            host: target.host.as_str().into(),
            dst_port: target.port,
            ..Metadata::default()
        };
        let conn = timeout(CONNECT_TIMEOUT, self.adapter.dial_udp(&metadata))
            .await
            .map_err(|_| {
                ConnectError::new(
                    "udp handshake",
                    format!("timed out after {}s", CONNECT_TIMEOUT.as_secs()),
                )
            })?
            .map_err(|error| ConnectError::new("udp handshake", error.to_string()))?;
        Ok(Box::new(MeowUdp {
            conn,
            target: target.clone(),
        }))
    }

    fn describe(&self) -> String {
        self.label.clone()
    }
}

struct MeowUdp {
    conn: Box<dyn ProxyPacketConn>,
    target: Target,
}

#[async_trait]
impl OutboundUdp for MeowUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ConnectError> {
        let address = target_socket_addr(&self.target);
        let written = self
            .conn
            .write_packet(payload, &address)
            .await
            .map_err(|error| ConnectError::new("udp send", error.to_string()))?;
        if written != payload.len() {
            return Err(ConnectError::new(
                "udp send",
                "upstream accepted only part of the datagram",
            ));
        }
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError> {
        let (length, source) = self
            .conn
            .read_packet(buffer)
            .await
            .map_err(|error| ConnectError::new("udp receive", error.to_string()))?;
        if source.ip().is_unspecified() || source.port() == 0 {
            return Ok((length, self.target.clone()));
        }
        let source = Target::new(source.ip().to_string(), source.port())
            .map_err(|error| ConnectError::new("udp receive", error.to_string()))?;
        Ok((length, source))
    }
}

fn target_socket_addr(target: &Target) -> SocketAddr {
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => SocketAddr::new(IpAddr::V4(address), target.port),
        Ok(IpAddr::V6(address)) => SocketAddr::new(IpAddr::V6(address), target.port),
        Err(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), target.port),
    }
}

/// Connect from a socket pinned to the physical interface address. Tokio's
/// `TcpSocket` allows the bind before `connect`, which `TcpStream::connect`
/// cannot express.
async fn connect_tcp(host: &str, port: u16, bind_ip: Option<Ipv4Addr>) -> io::Result<TcpStream> {
    let Some(bind_ip) = bind_ip else {
        return TcpStream::connect((host, port)).await;
    };
    let addresses = tokio::net::lookup_host((host, port)).await?;
    let mut last_error = None;
    for address in addresses {
        if !address.is_ipv4() {
            continue;
        }
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))?;
        match socket.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no IPv4 address available for {host}:{port}"),
        )
    }))
}

struct Socks5Route {
    host: String,
    port: u16,
    username: String,
    password: String,
    bind_ip: Option<Ipv4Addr>,
}

fn build_socks5_connector(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
) -> Result<Socks5Route, String> {
    Ok(Socks5Route {
        host: profile.address.clone(),
        port: profile.port,
        username: profile.username.clone(),
        password: profile.credential.clone(),
        bind_ip,
    })
}

#[async_trait]
impl OutboundConnector for Socks5Route {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        let stream = timeout(
            CONNECT_TIMEOUT,
            connect_tcp(self.host.as_str(), self.port, self.bind_ip),
        )
        .await
        .map_err(|_| ConnectError::new("socks5 connect", "proxy TCP connect timed out"))?
        .map_err(|error| ConnectError::new("socks5 connect", error.to_string()))?;
        let _ = stream.set_nodelay(true);

        let stream = timeout(CONNECT_TIMEOUT, async move {
            let mut stream = stream;
            let use_auth = !self.username.is_empty() || !self.password.is_empty();
            let greeting: &[u8] = if use_auth {
                &[0x05, 0x02, 0x00, 0x02]
            } else {
                &[0x05, 0x01, 0x00]
            };
            stream
                .write_all(greeting)
                .await
                .map_err(|error| ConnectError::new("socks5 greeting", error.to_string()))?;
            let mut choice = [0u8; 2];
            stream
                .read_exact(&mut choice)
                .await
                .map_err(|error| ConnectError::new("socks5 greeting", error.to_string()))?;
            if choice[0] != 0x05 {
                return Err(ConnectError::new("socks5 greeting", "invalid version"));
            }
            match choice[1] {
                0x00 => {}
                0x02 if use_auth => {
                    if self.username.len() > 255 || self.password.len() > 255 {
                        return Err(ConnectError::new(
                            "socks5 auth",
                            "username or password exceeds 255 bytes",
                        ));
                    }
                    let mut auth =
                        Vec::with_capacity(3 + self.username.len() + self.password.len());
                    auth.push(0x01);
                    auth.push(self.username.len() as u8);
                    auth.extend_from_slice(self.username.as_bytes());
                    auth.push(self.password.len() as u8);
                    auth.extend_from_slice(self.password.as_bytes());
                    stream
                        .write_all(&auth)
                        .await
                        .map_err(|error| ConnectError::new("socks5 auth", error.to_string()))?;
                    let mut reply = [0u8; 2];
                    stream
                        .read_exact(&mut reply)
                        .await
                        .map_err(|error| ConnectError::new("socks5 auth", error.to_string()))?;
                    if reply[0] != 0x01 || reply[1] != 0x00 {
                        return Err(ConnectError::new(
                            "socks5 auth",
                            "proxy rejected the credentials",
                        ));
                    }
                }
                _ => {
                    return Err(ConnectError::new(
                        "socks5 greeting",
                        "proxy requires an unsupported authentication method",
                    ));
                }
            }

            let mut request = vec![0x05, 0x01, 0x00];
            request.extend_from_slice(&encode_socks_addr(target)?);
            stream
                .write_all(&request)
                .await
                .map_err(|error| ConnectError::new("socks5 request", error.to_string()))?;

            let mut head = [0u8; 4];
            stream
                .read_exact(&mut head)
                .await
                .map_err(|error| ConnectError::new("socks5 reply", error.to_string()))?;
            if head[0] != 0x05 {
                return Err(ConnectError::new("socks5 reply", "invalid version"));
            }
            if head[1] != 0x00 {
                return Err(ConnectError::new(
                    "socks5 reply",
                    format!("proxy returned status 0x{:02x}", head[1]),
                ));
            }
            drain_socks_addr(&mut stream, head[3]).await?;
            Ok::<_, ConnectError>(stream)
        })
        .await
        .map_err(|_| ConnectError::new("socks5 handshake", "proxy handshake timed out"))??;
        Ok(Box::new(stream))
    }

    fn supports_udp(&self) -> bool {
        true
    }

    async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
        let stream = timeout(
            CONNECT_TIMEOUT,
            connect_tcp(self.host.as_str(), self.port, self.bind_ip),
        )
        .await
        .map_err(|_| ConnectError::new("socks5 connect", "proxy TCP connect timed out"))?
        .map_err(|error| ConnectError::new("socks5 connect", error.to_string()))?;
        let _ = stream.set_nodelay(true);

        let (control, endpoint) = timeout(CONNECT_TIMEOUT, async move {
            let mut stream = stream;
            let use_auth = !self.username.is_empty() || !self.password.is_empty();
            let greeting: &[u8] = if use_auth {
                &[0x05, 0x02, 0x00, 0x02]
            } else {
                &[0x05, 0x01, 0x00]
            };
            stream
                .write_all(greeting)
                .await
                .map_err(|error| ConnectError::new("socks5 greeting", error.to_string()))?;
            let mut choice = [0u8; 2];
            stream
                .read_exact(&mut choice)
                .await
                .map_err(|error| ConnectError::new("socks5 greeting", error.to_string()))?;
            if choice[0] != 0x05 {
                return Err(ConnectError::new("socks5 greeting", "invalid version"));
            }
            match choice[1] {
                0x00 => {}
                0x02 if use_auth => {
                    if self.username.len() > 255 || self.password.len() > 255 {
                        return Err(ConnectError::new(
                            "socks5 auth",
                            "username or password exceeds 255 bytes",
                        ));
                    }
                    let mut auth =
                        Vec::with_capacity(3 + self.username.len() + self.password.len());
                    auth.push(0x01);
                    auth.push(self.username.len() as u8);
                    auth.extend_from_slice(self.username.as_bytes());
                    auth.push(self.password.len() as u8);
                    auth.extend_from_slice(self.password.as_bytes());
                    stream
                        .write_all(&auth)
                        .await
                        .map_err(|error| ConnectError::new("socks5 auth", error.to_string()))?;
                    let mut reply = [0u8; 2];
                    stream
                        .read_exact(&mut reply)
                        .await
                        .map_err(|error| ConnectError::new("socks5 auth", error.to_string()))?;
                    if reply[0] != 0x01 || reply[1] != 0x00 {
                        return Err(ConnectError::new(
                            "socks5 auth",
                            "proxy rejected the credentials",
                        ));
                    }
                }
                _ => {
                    return Err(ConnectError::new(
                        "socks5 greeting",
                        "proxy requires an unsupported authentication method",
                    ));
                }
            }

            // UDP ASSOCIATE carries the address the client will send from.
            // The relay is bound locally, so an unspecified IPv4 endpoint is
            // the portable choice; servers key the association by this TCP
            // control connection regardless.
            stream
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(|error| ConnectError::new("socks5 udp request", error.to_string()))?;
            let mut head = [0u8; 4];
            stream
                .read_exact(&mut head)
                .await
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
            if head[0] != 0x05 {
                return Err(ConnectError::new("socks5 udp reply", "invalid version"));
            }
            if head[1] != 0x00 {
                return Err(ConnectError::new(
                    "socks5 udp reply",
                    format!("proxy returned status 0x{:02x}", head[1]),
                ));
            }
            let bound = read_socks_reply_target(&mut stream, head[3]).await?;
            let peer = stream
                .peer_addr()
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
            let endpoint = resolve_socks_udp_endpoint(&bound, peer).await?;
            Ok::<_, ConnectError>((stream, endpoint))
        })
        .await
        .map_err(|_| ConnectError::new("socks5 handshake", "proxy handshake timed out"))??;

        let bind = match (endpoint.is_ipv4(), self.bind_ip) {
            (true, Some(address)) => SocketAddr::new(IpAddr::V4(address), 0),
            (true, None) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            (false, _) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|error| ConnectError::new("socks5 udp socket", error.to_string()))?;
        Ok(Box::new(Socks5Udp {
            _control: control,
            socket,
            endpoint,
            target: target.clone(),
        }))
    }

    fn describe(&self) -> String {
        String::from("SOCKS5")
    }
}

struct Socks5Udp {
    _control: TcpStream,
    socket: UdpSocket,
    endpoint: SocketAddr,
    target: Target,
}

#[async_trait]
impl OutboundUdp for Socks5Udp {
    async fn send(&self, payload: &[u8]) -> Result<(), ConnectError> {
        let mut packet = vec![0u8; 3];
        packet.extend_from_slice(&encode_socks_addr(&self.target)?);
        packet.extend_from_slice(payload);
        let sent = self
            .socket
            .send_to(&packet, self.endpoint)
            .await
            .map_err(|error| ConnectError::new("socks5 udp send", error.to_string()))?;
        if sent != packet.len() {
            return Err(ConnectError::new(
                "socks5 udp send",
                "proxy accepted only part of the datagram",
            ));
        }
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError> {
        loop {
            let (length, source) = self
                .socket
                .recv_from(buffer)
                .await
                .map_err(|error| ConnectError::new("socks5 udp receive", error.to_string()))?;
            if source != self.endpoint {
                continue;
            }
            let (target, payload_offset) = {
                let (target, payload) = proxy_server::parse_udp_packet(&buffer[..length])
                    .map_err(|error| ConnectError::new("socks5 udp receive", error))?;
                (target, length - payload.len())
            };
            let payload_length = length - payload_offset;
            buffer.copy_within(payload_offset..length, 0);
            return Ok((payload_length, target));
        }
    }
}

struct HttpRoute {
    host: String,
    port: u16,
    username: String,
    password: String,
    bind_ip: Option<Ipv4Addr>,
}

fn build_http_connector(profile: &Profile, bind_ip: Option<Ipv4Addr>) -> Result<HttpRoute, String> {
    Ok(HttpRoute {
        host: profile.address.clone(),
        port: profile.port,
        username: profile.username.clone(),
        password: profile.credential.clone(),
        bind_ip,
    })
}

#[async_trait]
impl OutboundConnector for HttpRoute {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        let stream = timeout(
            CONNECT_TIMEOUT,
            connect_tcp(self.host.as_str(), self.port, self.bind_ip),
        )
        .await
        .map_err(|_| ConnectError::new("http connect", "proxy TCP connect timed out"))?
        .map_err(|error| ConnectError::new("http connect", error.to_string()))?;
        let _ = stream.set_nodelay(true);

        let stream = timeout(CONNECT_TIMEOUT, async move {
            let mut stream = BufReader::with_capacity(HTTP_REPLY_BUFFER, stream);
            let authority = target.authority();
            let mut request = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
            );
            if !self.username.is_empty() || !self.password.is_empty() {
                let raw = format!("{}:{}", self.username, self.password);
                let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
                request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
            }
            request.push_str("\r\n");
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|error| ConnectError::new("http connect", error.to_string()))?;

            let response = read_http_reply_head(&mut stream)
                .await
                .map_err(|error| ConnectError::new("http reply", error))?;
            let text = String::from_utf8_lossy(&response);
            let status = text.lines().next().unwrap_or_default();
            let code = status
                .split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<u16>().ok())
                .unwrap_or(0);
            if !(200..300).contains(&code) {
                return Err(ConnectError::new(
                    "http reply",
                    format!("proxy returned {status}"),
                ));
            }
            Ok::<_, ConnectError>(stream)
        })
        .await
        .map_err(|_| ConnectError::new("http connect", "proxy handshake timed out"))??;
        Ok(Box::new(stream))
    }

    fn describe(&self) -> String {
        String::from("HTTP CONNECT")
    }
}

/// Read the CONNECT reply head through a buffered reader.
///
/// A byte-at-a-time read costs one syscall per header byte, so the reply is
/// consumed line by line from a buffered reader instead. Because the
/// `BufReader` owns the socket, bytes that arrive right after the head (a
/// server-first target such as SMTP) stay buffered and are delivered to the
/// caller, and the head itself is capped at [`MAX_HTTP_REPLY_HEAD`].
async fn read_http_reply_head(stream: &mut BufReader<TcpStream>) -> Result<Vec<u8>, String> {
    let mut head = Vec::with_capacity(256);
    let mut line = Vec::with_capacity(128);
    loop {
        let remaining = MAX_HTTP_REPLY_HEAD.saturating_sub(head.len());
        if remaining == 0 {
            return Err(String::from("proxy response headers exceeded 16 KiB"));
        }
        line.clear();
        let read = (&mut *stream)
            .take(remaining as u64)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err(String::from(
                "proxy closed the connection before its CONNECT reply",
            ));
        }
        head.extend_from_slice(&line);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() >= MAX_HTTP_REPLY_HEAD {
            return Err(String::from("proxy response headers exceeded 16 KiB"));
        }
    }
}

fn effective_sni(profile: &Profile) -> String {
    if !profile.sni.trim().is_empty() {
        profile.sni.trim().to_owned()
    } else if !profile.host.trim().is_empty() {
        profile.host.trim().to_owned()
    } else {
        profile.address.clone()
    }
}

fn parse_alpn(raw: &str) -> Result<Vec<String>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            if value.len() > 255 {
                Err(String::from("ALPN identifier exceeds 255 bytes"))
            } else {
                Ok(value.to_owned())
            }
        })
        .collect()
}

fn normalize_ws_path(raw: &str) -> String {
    let path = raw.trim();
    if path.is_empty() {
        String::from("/")
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

/// Resolve a VLESS/VMess id to the 16-byte value used on the wire.
///
/// Canonical UUIDs are decoded directly. Any other relaxed id is mapped with
/// RFC 4122 UUIDv5: SHA-1 over the Nil namespace bytes plus the id bytes.
fn resolve_xray_uuid(id: &str) -> [u8; 16] {
    let id = id.trim();
    if let Some(bytes) = standard_uuid_bytes(id) {
        return bytes;
    }
    let mut hasher = Sha1::new();
    hasher.update([0u8; 16]);
    hasher.update(id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

fn decode_reality_key(raw: &str) -> Result<[u8; 32], String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(String::from("REALITY public key is missing"));
    }
    let decoded =
        decode_base64(raw).ok_or_else(|| String::from("REALITY public key is not valid base64"))?;
    decoded
        .try_into()
        .map_err(|_| String::from("REALITY public key must be 32 bytes"))
}

fn decode_short_id(raw: &str) -> Result<[u8; 8], String> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Ok([0u8; 8]);
    }
    if compact.len() > 16 || !compact.len().is_multiple_of(2) {
        return Err(String::from("REALITY short id must be up to 16 hex digits"));
    }
    let mut bytes = [0u8; 8];
    for (index, chunk) in compact.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk)
            .map_err(|_| String::from("REALITY short id contains non-ASCII bytes"))?;
        bytes[index] = u8::from_str_radix(text, 16)
            .map_err(|_| String::from("REALITY short id must be hexadecimal"))?;
    }
    Ok(bytes)
}

fn decode_base64(raw: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(raw))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(raw))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw))
        .ok()
}

fn encode_socks_addr(target: &Target) -> Result<Vec<u8>, ConnectError> {
    let mut bytes = Vec::new();
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(address) => {
                bytes.push(0x01);
                bytes.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                bytes.push(0x04);
                bytes.extend_from_slice(&address.octets());
            }
        }
    } else {
        if target.host.len() > 255 {
            return Err(ConnectError::new(
                "socks5 request",
                "destination name exceeds 255 bytes",
            ));
        }
        bytes.push(0x03);
        bytes.push(target.host.len() as u8);
        bytes.extend_from_slice(target.host.as_bytes());
    }
    bytes.extend_from_slice(&target.port.to_be_bytes());
    Ok(bytes)
}

async fn read_socks_reply_target<S>(stream: &mut S, atyp: u8) -> Result<Target, ConnectError>
where
    S: AsyncRead + Unpin,
{
    let host = match atyp {
        0x01 => {
            let mut address = [0u8; 4];
            stream
                .read_exact(&mut address)
                .await
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
            IpAddr::V4(address.into()).to_string()
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream
                .read_exact(&mut address)
                .await
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
            IpAddr::V6(address.into()).to_string()
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream
                .read_exact(&mut length)
                .await
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
            let mut address = vec![0u8; length[0] as usize];
            stream
                .read_exact(&mut address)
                .await
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
            String::from_utf8(address)
                .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?
        }
        _ => {
            return Err(ConnectError::new(
                "socks5 udp reply",
                "unknown address type",
            ));
        }
    };
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
    Target::new(host, u16::from_be_bytes(port))
}

async fn resolve_socks_udp_endpoint(
    bound: &Target,
    peer: SocketAddr,
) -> Result<SocketAddr, ConnectError> {
    if let Ok(address) = bound.host.parse::<IpAddr>() {
        let address = if address.is_unspecified() {
            peer.ip()
        } else {
            address
        };
        return Ok(SocketAddr::new(address, bound.port));
    }
    let addresses = timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((bound.host.as_str(), bound.port)),
    )
    .await
    .map_err(|_| ConnectError::new("socks5 udp reply", "relay name lookup timed out"))?
    .map_err(|error| ConnectError::new("socks5 udp reply", error.to_string()))?;
    addresses
        .into_iter()
        .next()
        .ok_or_else(|| ConnectError::new("socks5 udp reply", "relay name resolved to no addresses"))
}

async fn drain_socks_addr<S>(stream: &mut S, atyp: u8) -> Result<(), ConnectError>
where
    S: AsyncRead + Unpin,
{
    match atyp {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|error| ConnectError::new("socks5 reply", error.to_string()))?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|error| ConnectError::new("socks5 reply", error.to_string()))?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream
                .read_exact(&mut length)
                .await
                .map_err(|error| ConnectError::new("socks5 reply", error.to_string()))?;
            let mut rest = vec![0u8; length[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|error| ConnectError::new("socks5 reply", error.to_string()))?;
        }
        _ => {
            return Err(ConnectError::new("socks5 reply", "unknown address type"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_accepts_domains_and_bracketed_ipv6() {
        let domain = Target::new("example.com", 443).expect("domain");
        assert_eq!(domain.authority(), "example.com:443");

        let ipv6 = Target::new("[2001:db8::1]", 8443).expect("ipv6");
        assert_eq!(ipv6.host, "2001:db8::1");
        assert_eq!(ipv6.authority(), "[2001:db8::1]:8443");
    }

    #[test]
    fn blocked_destinations_are_never_routed_to_the_upstream() {
        for host in [
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.1.1",
            "127.0.0.1",
            "127.10.20.30",
            "0.0.0.0",
        ] {
            let target = Target::new(host, 5353).expect("ipv4 literal");
            assert!(target.is_local_only(), "{host} must be blocked");
        }
        for host in ["ff02::fb", "ff02::1", "fe80::1", "::1", "::"] {
            let target = Target::new(host, 5353).expect("ipv6 literal");
            assert!(target.is_local_only(), "{host} must be blocked");
        }
        assert!(
            Target::new("localhost", 80)
                .expect("localhost")
                .is_local_only()
        );
        assert!(
            Target::new("LocalHost", 80)
                .expect("localhost")
                .is_local_only()
        );
        for host in [
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "example.com",
        ] {
            let target = Target::new(host, 443).expect("routable target");
            assert!(!target.is_local_only(), "{host} must stay routable");
        }
    }

    #[test]
    fn target_rejects_bad_input() {
        assert!(Target::new("", 443).is_err());
        assert!(Target::new("example.com", 0).is_err());
        assert!(Target::new("bad host", 443).is_err());
        assert!(Target::new("bad\\nhost", 443).is_err());
    }

    #[test]
    fn uuid_resolution_accepts_canonical_and_derives_v5() {
        let uuid = resolve_xray_uuid("b831381d-6324-4d53-ad4f-8cda48b30811");
        assert_eq!(uuid[0], 0xb8);
        assert_eq!(uuid[15], 0x11);

        let compact = resolve_xray_uuid("b831381d63244d53ad4f8cda48b30811");
        assert_eq!(compact, uuid);

        let custom = resolve_xray_uuid("test");
        assert_eq!(
            custom,
            [
                0xe8, 0xb7, 0x64, 0xda, 0x5f, 0xe5, 0x51, 0xed, 0x8a, 0xf8, 0xc5, 0xc6, 0xec, 0xa2,
                0x8d, 0x7a,
            ]
        );
        assert_eq!(custom[6] >> 4, 5);
        assert_eq!(custom[8] >> 6, 2);
    }

    #[test]
    fn short_id_is_zero_padded_from_hex() {
        assert_eq!(decode_short_id("").expect("empty"), [0u8; 8]);
        assert_eq!(
            decode_short_id("0102").expect("short"),
            [1, 2, 0, 0, 0, 0, 0, 0]
        );
        assert!(decode_short_id("abc").is_err());
        assert!(decode_short_id("zz").is_err());
    }

    #[test]
    fn reality_key_requires_32_base64_bytes() {
        let key = [7u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(decode_reality_key(&encoded).expect("key"), key);
        assert!(decode_reality_key("").is_err());
        assert!(decode_reality_key("c2hvcnQ=").is_err());
    }

    #[test]
    fn websocket_paths_are_normalized() {
        assert_eq!(normalize_ws_path(""), "/");
        assert_eq!(normalize_ws_path("ws"), "/ws");
        assert_eq!(normalize_ws_path("/ws?ed=2048"), "/ws?ed=2048");
    }

    #[test]
    fn alpn_filters_empty_entries() {
        assert_eq!(
            parse_alpn("h2, http/1.1,,").expect("alpn"),
            vec![String::from("h2"), String::from("http/1.1")]
        );
    }

    #[test]
    fn reality_ws_profile_builds_a_two_layer_chain() {
        let mut profile = Profile::new(1, Protocol::Vless, "test", "example.com", 443);
        profile.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
        profile.security = Security::Reality;
        profile.transport = Transport::Ws;
        profile.sni = String::from("www.example.com");
        profile.host = String::from("cdn.example.com");
        profile.path = String::from("ray");
        profile.reality_public_key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        profile.reality_short_id = String::from("0102");

        let chain = build_transport_chain(&profile).expect("reality ws chain");
        assert_eq!(chain.len(), 2);
        let connector = build_connector(&profile, None).expect("reality ws connector");
        assert!(connector.describe().contains("VLESS"));
    }

    #[test]
    fn vmess_tls_ws_profile_builds() {
        let mut profile = Profile::new(2, Protocol::Vmess, "test", "example.com", 443);
        profile.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
        profile.security = Security::Tls;
        profile.transport = Transport::Ws;
        profile.sni = String::from("example.com");

        let chain = build_transport_chain(&profile).expect("vmess chain");
        assert_eq!(chain.len(), 2);
        let connector = build_connector(&profile, None).expect("vmess connector");
        assert!(connector.describe().contains("VMESS"));
    }

    #[test]
    fn cdn_fronted_vless_ws_tls_profile_builds() {
        let mut profile = Profile::new(5, Protocol::Vless, "2czt8ytd9o", "www.nagwa.com", 443);
        profile.credential = String::from("test");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.sni = String::from("www.nagwa.com.khartoshking.dpdns.org");
        profile.host = String::from("www.nagwa.com.khartoshking.dpdns.org");
        profile.path = String::from("/asta");
        profile.alpn = String::from("http/1.1");
        profile.fingerprint = String::from("chrome");

        let chain = build_transport_chain(&profile).expect("CDN TLS WS chain");
        assert_eq!(chain.len(), 2);
        let connector = build_connector(&profile, None).expect("CDN VLESS connector");
        assert!(connector.describe().contains("VLESS"));

        profile.credential = "a".repeat(31);
        let error = build_connector(&profile, None).err().expect("31-byte id");
        assert!(error.contains("30 bytes or less"));
    }

    #[test]
    fn vless_none_and_empty_flow_build_standard_adapters() {
        for flow in ["none", "NONE", " none ", ""] {
            let mut profile = Profile::new(6, Protocol::Vless, "test", "example.com", 443);
            profile.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
            profile.security = Security::Tls;
            profile.sni = String::from("example.com");
            profile.flow = String::from(flow);

            let connector = build_connector(&profile, None)
                .unwrap_or_else(|error| panic!("flow {flow:?} should build: {error}"));
            assert!(connector.describe().contains("VLESS"));
        }
    }

    #[test]
    fn vision_requires_tls_and_tcp() {
        let mut profile = Profile::new(3, Protocol::Vless, "test", "example.com", 443);
        profile.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
        profile.flow = String::from("xtls-rprx-vision");

        let error = build_connector(&profile, None)
            .err()
            .expect("vision without tls");
        assert!(error.contains("tls or reality"));
    }

    /// Connector that ignores the probe target and dials a local HTTP server,
    /// standing in for a fully established tunnel.
    struct LocalHttpConnector(std::net::SocketAddr);

    #[async_trait]
    impl OutboundConnector for LocalHttpConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            let stream = TcpStream::connect(self.0)
                .await
                .map_err(|error| ConnectError::new("local mock", error.to_string()))?;
            Ok(Box::new(stream))
        }

        fn describe(&self) -> String {
            String::from("local mock tunnel")
        }
    }

    async fn mock_http_server(response: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock server bind");
        let address = listener.local_addr().expect("mock server address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0u8; 1024];
                let _ = socket.read(&mut request).await;
                let _ = socket.write_all(response).await;
            }
        });
        address
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_delay_measures_a_204_through_the_tunnel() {
        let address = mock_http_server(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let delay = measure_delay(&LocalHttpConnector(address))
            .await
            .expect("a 204 reply must count as a successful end-to-end measurement");
        assert!(delay < 5_000, "measured delay was {delay} ms");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_delay_reports_http_status_and_handshake_failures() {
        let address =
            mock_http_server(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        let error = measure_delay(&LocalHttpConnector(address))
            .await
            .expect_err("a 503 reply must not count as latency");
        assert!(error.contains("503"), "{error}");

        struct FailingConnector;

        #[async_trait]
        impl OutboundConnector for FailingConnector {
            async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
                Err(ConnectError::new(
                    "protocol handshake",
                    "credentials rejected",
                ))
            }

            fn describe(&self) -> String {
                String::from("failing tunnel")
            }
        }

        let error = measure_delay(&FailingConnector)
            .await
            .expect_err("a failed handshake must not report a delay");
        assert!(error.contains("handshake"), "{error}");
    }

    #[test]
    fn trojan_and_shadowsocks_connectors_build() {
        let mut trojan = Profile::new(11, Protocol::Trojan, "Trojan", "trojan.example.com", 443);
        trojan.credential = String::from("secret");
        trojan.security = Security::Tls;
        trojan.sni = String::from("trojan.example.com");
        let connector = build_connector(&trojan, None).expect("trojan connector should build");
        assert_eq!(connector.describe(), "Trojan tcp tls");

        let mut ss = Profile::new(12, Protocol::Shadowsocks, "SS", "ss.example.com", 8388);
        ss.username = String::from("aes-256-gcm");
        ss.credential = String::from("secret");
        let connector = build_connector(&ss, None).expect("shadowsocks connector should build");
        assert_eq!(connector.describe(), "Shadowsocks tcp aes-256-gcm");

        // The TUN-mode physical dialer path must build as well.
        let pinned = build_connector(&ss, Some(Ipv4Addr::new(192, 0, 2, 10)))
            .expect("shadowsocks connector should build with a bound dialer");
        assert!(pinned.describe().contains("Shadowsocks"));
    }

    #[test]
    fn trojan_and_shadowsocks_reject_unsupported_configurations() {
        let mut trojan = Profile::new(13, Protocol::Trojan, "Trojan", "trojan.example.com", 443);
        trojan.credential = String::from("secret");
        trojan.transport = Transport::Ws;
        let error = build_connector(&trojan, None)
            .err()
            .expect("trojan over ws must be rejected");
        assert!(error.contains("tcp"), "{error}");

        trojan.transport = Transport::Tcp;
        trojan.credential.clear();
        let error = build_connector(&trojan, None)
            .err()
            .expect("trojan without a password must be rejected");
        assert!(error.contains("password"), "{error}");

        let mut ss = Profile::new(14, Protocol::Shadowsocks, "SS", "ss.example.com", 8388);
        ss.username = String::from("aes-256-gcm");
        ss.credential = String::from("secret");
        ss.transport = Transport::Grpc;
        let error = build_connector(&ss, None)
            .err()
            .expect("shadowsocks over grpc must be rejected");
        assert!(error.contains("tcp"), "{error}");

        ss.transport = Transport::Tcp;
        ss.security = Security::Tls;
        let error = build_connector(&ss, None)
            .err()
            .expect("shadowsocks with tls must be rejected");
        assert!(error.contains("does not use TLS"), "{error}");

        ss.security = Security::None;
        ss.username = String::from("rc4-md5");
        let error = build_connector(&ss, None)
            .err()
            .expect("an unknown cipher must be rejected");
        assert!(error.contains("unsupported Shadowsocks method"), "{error}");

        ss.username = String::from("aes-256-gcm");
        ss.credential.clear();
        let error = build_connector(&ss, None)
            .err()
            .expect("shadowsocks without a password must be rejected");
        assert!(error.contains("password"), "{error}");
    }

    #[test]
    fn mux_options_apply_to_meow_adapters_and_skip_multiplexed_transports() {
        let mut vless = Profile::new(41, Protocol::Vless, "M", "m.example.com", 443);
        vless.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
        vless.security = Security::Tls;
        vless.mux_enabled = true;
        vless.mux_concurrency = 24;
        let options = mux_options_for(&vless).expect("mux options for vlss");
        assert_eq!(options.max_streams, 24);
        assert_eq!(options.max_connections, 1);
        let connector = build_connector(&vless, None).expect("muxed vless builds");
        assert!(connector.describe().contains("VLESS"));

        // gRPC already multiplexes: mux is skipped instead of layered twice.
        let mut grpc = vless.clone();
        grpc.transport = Transport::Grpc;
        assert!(
            mux_options_for(&grpc).is_none(),
            "grpc must not stack a second mux layer"
        );

        // Out-of-range concurrency is clamped in both directions.
        let mut clamped = vless.clone();
        clamped.mux_concurrency = 0;
        assert_eq!(mux_options_for(&clamped).expect("clamped").max_streams, 1);

        // Mux is available for every meow-backed protocol.
        for (protocol, credential) in [
            (Protocol::Vmess, "4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42"),
            (Protocol::Trojan, "secret"),
        ] {
            let mut profile = Profile::new(42, protocol, "P", "p.example.com", 443);
            profile.credential = String::from(credential);
            profile.mux_enabled = true;
            assert!(
                build_connector(&profile, None).is_ok(),
                "{} with mux should build",
                protocol.label()
            );
        }
    }

    #[test]
    fn reality_requires_a_valid_public_key() {
        let mut profile = Profile::new(4, Protocol::Vless, "test", "example.com", 443);
        profile.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
        profile.security = Security::Reality;
        profile.reality_public_key = String::from("not-a-key");

        let error = build_transport_chain(&profile)
            .err()
            .expect("bad reality key");
        assert!(error.contains("REALITY public key"));
    }
}
