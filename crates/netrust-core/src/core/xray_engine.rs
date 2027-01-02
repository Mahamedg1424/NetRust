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
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use meow_common::{MeowError, Metadata, Network, ProxyAdapter, ProxyPacketConn};
use meow_proxy::dialer::{TcpDialer, UdpTarget};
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
use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
use percent_encoding::percent_decode_str;
use sha1::{Digest, Sha1};
use sha2::Sha224;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;

use crate::core::direct_bridge::{self, DirectBridgeConfig, DirectBridgeContext};
use crate::core::dns;
use crate::core::dns_cache::{DNS_CACHE_CAPACITY, DnsCache};
use crate::core::host_checker;
use crate::core::lifecycle::LifecycleReason;
use crate::core::lifetime_traffic::LifetimeTrafficAccumulator;
use crate::core::outbound_iface;
use crate::core::process_lookup;
use crate::core::proxy_server;
use crate::core::socket_config;
use crate::core::socket_protect;
use crate::core::ssh_tunnel;
use crate::core::tls_fragment::ClientHelloFragmentStream;
use crate::core::tun_dns;
use crate::core::tun_mode;
use crate::models::{
    CompiledRoutingPolicy, ConnectionMode, HostCheckResult, LifetimeTrafficSnapshot, LogLevel,
    NetworkOptions, PROBE_CONCURRENCY, ProbeKind, ProbeOutcome, ProbeRequest, ProcessIdentity,
    Profile, Protocol, RouteAction, RoutingPolicyHandle, Security, Transport,
    normalize_connection_id, normalize_vless_flow, standard_uuid_bytes,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// UDP association handshake budget shared with the local SOCKS5 relay's
/// outer wait. TCP keeps the longer [`CONNECT_TIMEOUT`].
pub(crate) const UDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on a session's pinned server address before it is re-resolved.
const SERVER_ADDRESS_PIN_TTL: Duration = Duration::from_secs(600);
/// Repeated dial failures to a pinned server address force a fresh lookup.
const SERVER_ADDRESS_PIN_REFRESH_FAILURES: u32 = 2;
/// Per-address budget for one TCP attempt. A blocked or throttled CDN edge
/// falls over to the next A record instead of consuming the caller's 20-25 s
/// timeout.
const DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
/// Budget for the only candidate, or for the final fallback when several
/// addresses were resolved. A single-IP server on a throttled ISP link needs
/// more than the fast failover budget, but racing candidates should still
/// abandon a blocked edge after four seconds.
const DIAL_FINAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(12);
/// Delay before starting the next resolved address, so the first IPv4 edge
/// gets the first chance while a blackholed edge is still being tried.
const DIAL_STAGGER: Duration = Duration::from_millis(150);
/// Maximum number of simultaneous outbound protocol handshakes. Startup can
/// queue hundreds of browser connections; pacing the TCP+TLS+WebSocket
/// handshakes avoids the upstream TLS EOF / WSAECONNRESET storm.
/// Concurrent protocol handshakes allowed per route. This is deliberately
/// separate from the listener's relay slots: active relays hold no permit,
/// and a queued handshake's wait is bounded by the same `CONNECT_TIMEOUT` as
/// the dial itself.
const HANDSHAKE_CONCURRENCY: usize = 64;
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(12);
/// Steady-state latency probe target: the smallest reliable "the tunnel works"
/// reply. Only the response head is read, so no body is downloaded.
const LATENCY_PROBE_HOST: &str = "www.gstatic.com";
const LATENCY_PROBE_PORT: u16 = 80;
const LATENCY_PROBE_PATH: &str = "/generate_204";
/// Upper bound for building the probe transport (TCP + TLS + protocol
/// setup). Handshake time is setup cost and is never part of the reported RTT.
const DELAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(3_000);
/// Upper bound for the warm-up plus the timed request/response exchange.
const DELAY_RTT_TIMEOUT: Duration = Duration::from_millis(2_500);
/// Fast liveness probe: TCP reachability gets 1.5 s and the whole check,
/// including the single proxy exchange, is capped at 2.5 s.
const ALIVE_TCP_TIMEOUT: Duration = Duration::from_millis(1_500);
const ALIVE_PROBE_TOTAL: Duration = Duration::from_millis(2_500);
/// Upper bound for an explicit connector shutdown after a measurement, so a
/// probe instance can never linger.
const DELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_DELAY_HEAD: usize = 16 * 1024;
/// Largest warm-up response body drained so the timed request starts on a
/// clean HTTP/1.1 connection.
const MAX_DELAY_BODY: usize = 64 * 1024;
/// Optional download-throughput probe target: a small Cloudflare speed-test
/// response over plain HTTP, so no new TLS stack or certificate policy is
/// introduced for a measurement.
const SPEED_PROBE_HOST: &str = "speed.cloudflare.com";
const SPEED_PROBE_PORT: u16 = 80;
const SPEED_PROBE_PATH: &str = "/__down?bytes=262144";
const SPEED_PROBE_BYTES: usize = 256 * 1024;
const SPEED_PROBE_MAX_BYTES: usize = 512 * 1024;
const SPEED_PROBE_MIN_BYTES: usize = 32 * 1024;
pub(crate) const SPEED_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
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
/// How long the proxy accept loop may take to abort live relays after STOP.
/// `serve` cancels every task on the shutdown watch, so anything above a
/// scheduler round-trip is an upstream future ignoring its own abort.
const PROXY_STOP_GRACE: Duration = Duration::from_millis(200);
/// Final wait after aborting a proxy task that missed the grace period. This
/// is a drop confirmation, not a network timeout.
const PROXY_ABORT_GRACE: Duration = Duration::from_millis(50);
/// How often the supervisor checks that the live listener task still exists.
/// A panic or early return in `proxy_server::serve` otherwise leaves the UI
/// showing Connected while every new connection gets `ECONNREFUSED`.
const ROUTE_HEALTH_INTERVAL: Duration = Duration::from_secs(5);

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
                // An IPv4-mapped address must be judged as IPv4: otherwise
                // `::ffff:127.0.0.1` or `::ffff:224.0.0.251` would slip past
                // the local-only guard and reach the upstream proxy.
                if let Some(mapped) = address.to_ipv4_mapped() {
                    return mapped.is_multicast()
                        || mapped.is_broadcast()
                        || mapped.is_link_local()
                        || mapped.is_loopback()
                        || mapped.is_unspecified();
                }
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

/// One address family a family-restricted route is allowed to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressFamily {
    V4,
    V6,
}

impl AddressFamily {
    fn wants(self, address: IpAddr) -> bool {
        match self {
            Self::V4 => address.is_ipv4(),
            Self::V6 => address.is_ipv6(),
        }
    }

    /// Protocol family name used in user-facing messages.
    const fn socket_label(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    /// DNS record name used in user-facing messages.
    const fn record_label(self) -> &'static str {
        match self {
            Self::V4 => "A (IPv4)",
            Self::V6 => "AAAA (IPv6)",
        }
    }
}

/// Pin a destination to one address family before the tunnel dials it.
///
/// A dual-stack tunnel lets the upstream server choose the family, which is
/// exactly what breaks Gemini and Google AI endpoints on IPv6 exits. A
/// restricted rule therefore resolves the name itself and hands the tunnel a
/// literal, and it refuses a literal of the other family outright: a browser
/// fails over to the permitted family immediately instead of waiting for an
/// upstream timeout.
///
/// In TUN mode this lookup must return real records. It is answered by the
/// in-process DNS interceptor in `tun_dns.rs`, which forwards to the configured
/// resolver over DNS-over-TCP inside the tunnel. A fake-IP resolver here handed
/// the tunnel an unreachable `198.18.0.0/15` address, which the server-side
/// dial reported as `ERR_CONNECTION_CLOSED`.
async fn pin_to_family(target: &Target, family: AddressFamily) -> Result<Target, ConnectError> {
    if let Ok(address) = target.host.parse::<IpAddr>() {
        if family.wants(address) {
            return Ok(target.clone());
        }
        // `::ffff:1.2.3.4` is an IPv4 destination wearing an IPv6 literal.
        if let IpAddr::V6(address) = address
            && let Some(mapped) = address.to_ipv4_mapped()
            && family.wants(IpAddr::V4(mapped))
        {
            return Target::new(mapped.to_string(), target.port);
        }
        return Err(ConnectError::new(
            "routing",
            format!(
                "{} route rejected literal {} destination {}. Retry over {} instead.",
                family.socket_label(),
                other_family_label(family),
                target.host,
                family.socket_label()
            ),
        ));
    }
    let addresses = dns::resolve(target.host.as_str(), target.port)
        .await
        .map_err(|error| {
            ConnectError::new(
                "routing resolve",
                format!("cannot resolve {}: {error}", target.host),
            )
        })?;
    let chosen = addresses
        .into_iter()
        .find(|address| family.wants(address.ip()));
    match chosen {
        Some(address) => Target::new(address.ip().to_string(), target.port),
        None => Err(ConnectError::new(
            "routing resolve",
            format!(
                "{} has no {} answer; the {} rule cannot use it",
                target.host,
                family.record_label(),
                family.socket_label()
            ),
        )),
    }
}

fn other_family_label(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::V4 => "IPv6",
        AddressFamily::V6 => "IPv4",
    }
}

/// Failure from an outbound connector. The stage names the phase that failed;
/// the message is safe to display because connectors never include credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectError {
    pub stage: &'static str,
    pub message: String,
    /// Expected environmental failure (for example IPv6 on an IPv4-only
    /// physical network). Callers log it at reduced severity instead of
    /// treating it as an upstream outage.
    pub expected: bool,
}

impl ConnectError {
    pub fn new(stage: &'static str, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
            expected: false,
        }
    }

    pub fn expected(stage: &'static str, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
            expected: true,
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
///
/// The monotonic activity timestamps and upstream handshake failure count are
/// read by the supervisor's liveness watchdog: a route that stays open while
/// the upstream silently disappears must be replaced even though the local
/// listener is still accepting sockets.
#[derive(Default)]
pub struct TrafficCounters {
    pub(crate) up: AtomicU64,
    pub(crate) down: AtomicU64,
    pub(crate) last_tx_bytes_at: AtomicU64,
    pub(crate) last_rx_bytes_at: AtomicU64,
    pub(crate) upstream_failures: AtomicU64,
    pub(crate) active_connections: AtomicU64,
    pub(crate) stream_timeouts: AtomicU64,
    pub(crate) half_open_resets: AtomicU64,
    pub(crate) dropped_flows_full: AtomicU64,
    pub(crate) reconnect_count: AtomicU64,
    pub(crate) last_backoff_ms: AtomicU64,
    pub(crate) active_tcp: AtomicU64,
    pub(crate) active_udp: AtomicU64,
    pub(crate) udp_errors: AtomicU64,
    pub(crate) quic_drops: AtomicU64,
    pub(crate) route_rebuilds: AtomicU64,
    pub(crate) last_error_class: AtomicU64,
    /// App-lifetime totals and per-profile usage. Updated on the existing
    /// traffic telemetry tick; never cleared by route resets.
    pub(crate) lifetime: Mutex<LifetimeTrafficAccumulator>,
}

/// Compact, numeric-only snapshot emitted by a privileged TUN worker. The
/// parent engine forwards these fields into its own [`TrafficCounters`] so
/// dashboards show live bytes/flows instead of frozen parent-side totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct WorkerStats {
    pub up: u64,
    pub down: u64,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub udp_errors: u64,
    pub quic_drops: u64,
    pub dropped_flows_full: u64,
    pub stream_timeouts: u64,
    pub half_open_resets: u64,
}

/// Bounded error-class slugs stored as small integers. No error text, host,
/// or address is ever retained here.
const ERR_NONE: u64 = 0;
const ERR_UDP: u64 = 1;
const ERR_QUIC_DROP: u64 = 2;
const ERR_ROUTE_REBUILD: u64 = 3;
const ERR_STREAM_TIMEOUT: u64 = 4;
const ERR_HALF_OPEN_RESET: u64 = 5;
const ERR_UPSTREAM: u64 = 6;
pub(crate) const ERR_DNS_TIMEOUT: u64 = 7;
pub(crate) const ERR_TUN_WRITE: u64 = 8;
const ERR_ENETUNREACH: u64 = 9;

/// Proxy/upstream ENETUNREACH failures only. Direct-dial failures must never
/// increment this counter or feed the health-probe stall detector.
static ENETUNREACH_COUNT: AtomicU64 = AtomicU64::new(0);
/// Separate diagnostic counter for direct IPv6 ENETUNREACH failures.
static DIRECT_V6_UNREACH_COUNT: AtomicU64 = AtomicU64::new(0);
/// Monotonic deadline for the short-lived "direct IPv6 is unavailable" cache.
static DIRECT_IPV6_UNAVAILABLE_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
/// 0 unknown, 1 available, 2 unavailable (Android LinkProperties hint).
static PHYSICAL_IPV6_HINT: AtomicU8 = AtomicU8::new(0);
const DIRECT_IPV6_COOLDOWN_MS: u64 = 45_000;
/// 0 unknown, 1 IPv4, 2 IPv6.
static DIAL_FAMILY: AtomicU64 = AtomicU64::new(0);
/// 0 unknown, 1 resolve, 2 protect, 3 bind, 4 connect, 5 handshake.
static DIAL_STAGE: AtomicU64 = AtomicU64::new(0);
/// Whether the current route has a resolved, pinned proxy-server address.
static SERVER_PINNED: AtomicBool = AtomicBool::new(false);
static LAST_PROTECT_OK: AtomicBool = AtomicBool::new(true);
/// Monotonic timestamp of the most recent origin-side HTTP failure
/// (Cloudflare 520-526 or HTTP 500) that arms the short probe cooldown.
static CLOUDFLARE_525_AT_MS: AtomicU64 = AtomicU64::new(0);

const CLOUDFLARE_525_PROBE_COOLDOWN_MS: u64 = 30_000;
const ENETUNREACH_STORM_THRESHOLD: u64 = 3;
const ORIGIN_BACKOFF_BASE: Duration = Duration::from_millis(250);
const ORIGIN_BACKOFF_MAX: Duration = Duration::from_secs(2);

fn note_dial_context(address: Option<SocketAddr>, stage: u64) {
    DIAL_STAGE.store(stage, Ordering::Relaxed);
    if let Some(address) = address {
        DIAL_FAMILY.store(if address.is_ipv4() { 1 } else { 2 }, Ordering::Relaxed);
    }
}

pub(crate) fn note_dial_stage(stage: u64) {
    DIAL_STAGE.store(stage, Ordering::Relaxed);
}

/// Whether a network callback for the same physical handle should force a
/// retry instead of being ignored. A healthy live route is left untouched,
/// while a route that failed in the resolve stage (or has no active route to
/// pin an address for) must rebuild when the network reports readiness again.
fn should_retry_same_network_handle(
    network_handle: u64,
    last_network_handle: u64,
    has_active_route: bool,
    resolve_failures: u64,
    dial_stage: u64,
    server_pinned: bool,
) -> bool {
    if network_handle == 0 || network_handle != last_network_handle {
        return true;
    }
    !has_active_route || resolve_failures > 0 || dial_stage == 1 || !server_pinned
}

pub(crate) fn note_protect_result(ok: bool) {
    LAST_PROTECT_OK.store(ok, Ordering::Relaxed);
}

/// Record one proxy/upstream ENETUNREACH (os error 101) dial failure for
/// lifecycle diagnostics and the health-probe stall detector.
pub(crate) fn note_enetunreach(address: Option<SocketAddr>) {
    ENETUNREACH_COUNT.fetch_add(1, Ordering::Relaxed);
    note_global_error_class(ERR_ENETUNREACH);
    note_dial_context(address, 4);
}

fn direct_ipv6_unavailable(now_ms: u64) -> bool {
    let until = DIRECT_IPV6_UNAVAILABLE_UNTIL_MS.load(Ordering::Relaxed);
    until != 0 && now_ms < until
}

fn direct_ipv6_usable() -> bool {
    PHYSICAL_IPV6_HINT.load(Ordering::Relaxed) != 2 && !direct_ipv6_unavailable(activity_clock_ms())
}

fn reset_direct_ipv6_cooldown() {
    DIRECT_IPV6_UNAVAILABLE_UNTIL_MS.store(0, Ordering::Relaxed);
}

/// Tell the engine whether Android's active physical network currently has
/// global-reachable IPv6 (non-link-local and non-ULA). `false` skips direct IPv6
/// candidates until the next network change; `true` clears the cooldown.
pub fn set_physical_ipv6_available(available: bool) {
    PHYSICAL_IPV6_HINT.store(if available { 1 } else { 2 }, Ordering::Relaxed);
    if available {
        reset_direct_ipv6_cooldown();
    }
}

/// Record one direct-dial ENETUNREACH. IPv6 failures arm the short-lived
/// cooldown and increment a separate diagnostic counter; neither direct IPv6
/// nor direct IPv4 ENETUNREACH writes `last_err_class` (reserved for unexpected
/// proxy, DNS, and TUN errors), and neither touches the proxy stall counter.
fn note_direct_enetunreach(address: SocketAddr) {
    if address.is_ipv6() {
        DIRECT_V6_UNREACH_COUNT.fetch_add(1, Ordering::Relaxed);
        let until = activity_clock_ms().saturating_add(DIRECT_IPV6_COOLDOWN_MS);
        DIRECT_IPV6_UNAVAILABLE_UNTIL_MS.store(until, Ordering::Relaxed);
    }
}

/// Whether a raw dial error is a routing-family failure that warrants
/// demoting the family / invalidating cached DNS.
fn is_unreachable_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(101 | 113 | 99 | 10051 | 10065 | 10049)
    ) || error_text_is_enetunreach(&error.to_string())
}

fn error_text_is_enetunreach(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("network is unreachable")
        || lower.contains("os error 101")
        || lower.contains("10051")
}

/// Only proxy/upstream ENETUNREACH failures may confirm an upstream stall.
/// Direct-dial IPv6 failures use a separate counter and never reach this gate.
fn should_confirm_enetunreach_storm(
    probe_error: Option<&str>,
    candidate_kind_present: bool,
    proxy_enetunreach_count: u64,
) -> bool {
    candidate_kind_present
        && probe_error.is_some_and(error_text_is_enetunreach)
        && proxy_enetunreach_count >= ENETUNREACH_STORM_THRESHOLD
}

fn note_origin_http_failure() {
    CLOUDFLARE_525_AT_MS.store(activity_clock_ms(), Ordering::Relaxed);
}

fn note_cloudflare_525() {
    note_origin_http_failure();
}

/// Origin-side 525/500 failures suppress routine health probes, but a proxy
/// ENETUNREACH storm must still be allowed to confirm a local routing failure.
fn health_probe_allowed_at(
    now_ms: u64,
    last_origin_failure_ms: u64,
    proxy_enetunreach_count: u64,
) -> bool {
    let cooldown = last_origin_failure_ms != 0
        && now_ms.saturating_sub(last_origin_failure_ms) < CLOUDFLARE_525_PROBE_COOLDOWN_MS;
    !cooldown || proxy_enetunreach_count >= ENETUNREACH_STORM_THRESHOLD
}

fn health_probe_allowed(now_ms: u64, proxy_enetunreach_count: u64) -> bool {
    health_probe_allowed_at(
        now_ms,
        CLOUDFLARE_525_AT_MS.load(Ordering::Relaxed),
        proxy_enetunreach_count,
    )
}

/// Short, bounded exponential backoff for origin-side HTTP failures. It is
/// per route and resets on any successful handshake or non-origin failure so
/// a local network change is never delayed by a stale 525/500 cooldown.
#[derive(Default)]
struct OriginBackoff {
    state: std::sync::Mutex<OriginBackoffState>,
}

#[derive(Default)]
struct OriginBackoffState {
    consecutive_failures: u32,
    next_allowed_at: Option<Instant>,
}

impl OriginBackoff {
    fn next_delay(&self) -> Duration {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .next_allowed_at
            .map(|at| at.saturating_duration_since(Instant::now()))
            .unwrap_or_default()
    }

    async fn wait(&self) {
        let delay = self.next_delay();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    fn note_origin_failure(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        let exponent = state.consecutive_failures.saturating_sub(1).min(3);
        let delay = ORIGIN_BACKOFF_BASE
            .saturating_mul(1u32 << exponent)
            .min(ORIGIN_BACKOFF_MAX);
        state.next_allowed_at = Some(Instant::now() + delay);
    }

    fn note_success(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.consecutive_failures = 0;
        state.next_allowed_at = None;
    }

    fn note_other_failure(&self) {
        self.note_success();
    }
}

/// Outcome of one bounded handshake attempt: either the permit queue closed
/// or the transport dial itself returned an error string.
enum HandshakeAttemptError {
    LimiterClosed,
    Dial(String),
}

/// Process-wide last error class for events that happen outside a route
/// counter (DNS resolver timeouts and TUN device write errors).
static LAST_GLOBAL_ERR_CLASS: AtomicU64 = AtomicU64::new(ERR_NONE);

pub(crate) fn note_global_error_class(class: u64) {
    LAST_GLOBAL_ERR_CLASS.store(class, Ordering::Relaxed);
}

fn error_class_label(code: u64) -> &'static str {
    match code {
        ERR_UDP => "udp_error",
        ERR_QUIC_DROP => "quic_drop",
        ERR_ROUTE_REBUILD => "route_rebuild",
        ERR_STREAM_TIMEOUT => "stream_timeout",
        ERR_HALF_OPEN_RESET => "half_open_reset",
        ERR_UPSTREAM => "upstream_error",
        ERR_DNS_TIMEOUT => "dns_timeout",
        ERR_TUN_WRITE => "tun_write_error",
        ERR_ENETUNREACH => "enetunreach",
        _ => "none",
    }
}

/// RAII gauge for one relayed TCP or UDP flow. Decrements on every exit path.
pub(crate) struct ActiveFlowGuard {
    counters: Arc<TrafficCounters>,
    tcp: bool,
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        let counter = if self.tcp {
            &self.counters.active_tcp
        } else {
            &self.counters.active_udp
        };
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_sub(1))
        });
    }
}

/// Compact, non-secret stability counters for lifecycle diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StabilitySnapshot {
    pub protect_fail: u64,
    /// Socket bind failures while pinning an outbound dial to a physical NIC.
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
    /// Observed ENETUNREACH dial failures (diagnostics only).
    pub enetunreach_count: u64,
    /// Direct-dial IPv6 ENETUNREACH failures (excluded from `last_err_class`).
    pub direct_v6_unreach: u64,
    /// Last outbound dial address family: `v4`, `v6`, or `unknown`.
    pub dial_family: &'static str,
    /// Last outbound dial stage: `resolve`, `protect`, `bind`, `connect`,
    /// `handshake`, or `unknown`.
    pub dial_stage: &'static str,
    /// Whether the active route already pinned a resolved server address.
    pub server_pin: bool,
    /// Bounded slug, never free-form error text.
    pub last_err_class: &'static str,
    /// Datagrams dropped/evicted by the bounded ipstack UDP queues.
    pub udp_queue_drops: u64,
    /// Streams dropped because the bounded ipstack accept queue was full.
    pub accept_overflow: u64,
    /// Hard cap on concurrent Direct L3 Bridge UDP flows.
    pub max_active_udp_flows: u64,
    /// Hard cap on concurrent Direct L3 Bridge TCP flows.
    pub max_active_tcp_flows: u64,
    /// Per-flow TCP out-of-order receive buffer ceiling (bytes).
    pub tcp_read_buffer_bytes: u64,
    /// Per-flow TCP unacknowledged send buffer ceiling (bytes).
    pub tcp_max_unacked_bytes: u64,
}

impl Default for StabilitySnapshot {
    fn default() -> Self {
        Self {
            protect_fail: 0,
            bind_fail: 0,
            dns_err: 0,
            ws_ping_timeout: 0,
            stream_timeout: 0,
            half_open_reset: 0,
            active_flows: 0,
            dropped_flows_full: 0,
            reconnect_count: 0,
            backoff_ms: 0,
            mtu: 0,
            active_tcp: 0,
            active_udp: 0,
            udp_err: 0,
            quic_drop: 0,
            dns_timeout: 0,
            tun_write_err: 0,
            route_rebuild_count: 0,
            enetunreach_count: 0,
            direct_v6_unreach: 0,
            dial_family: "unknown",
            dial_stage: "unknown",
            server_pin: false,
            last_err_class: "none",
            udp_queue_drops: 0,
            accept_overflow: 0,
            max_active_udp_flows: 0,
            max_active_tcp_flows: 0,
            tcp_read_buffer_bytes: 0,
            tcp_max_unacked_bytes: 0,
        }
    }
}

/// Process-wide count of outbound socket bind failures. Like `protect_fail`
/// this is telemetry only and never influences routing or recovery decisions.
static BIND_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Record one failed outbound bind without retaining the OS error text, which
/// can include interface addresses.
pub(crate) fn note_bind_failure() {
    BIND_FAILURES.fetch_add(1, Ordering::Relaxed);
}

fn bind_failure_count() -> u64 {
    BIND_FAILURES.load(Ordering::Relaxed)
}

fn activity_clock_ms() -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let elapsed = ORIGIN.get_or_init(Instant::now).elapsed();
    // Reserve 0 for "no activity recorded yet".
    u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

impl TrafficCounters {
    /// Cumulative `(uploaded, downloaded)` bytes for the current route.
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }

    /// Snapshot the worker-owned counters for one `NETRUST_WORKER_STATS_V1`
    /// line. Only numbers are exported; no addresses, hosts, or credentials.
    pub(crate) fn worker_stats(&self) -> WorkerStats {
        WorkerStats {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
            active_udp: self.active_udp.load(Ordering::Relaxed),
            udp_errors: self.udp_errors.load(Ordering::Relaxed),
            quic_drops: self.quic_drops.load(Ordering::Relaxed),
            dropped_flows_full: self.dropped_flows_full.load(Ordering::Relaxed),
            stream_timeouts: self.stream_timeouts.load(Ordering::Relaxed),
            half_open_resets: self.half_open_resets.load(Ordering::Relaxed),
        }
    }

    /// Clear gauges that only the privileged worker owns when its stdout
    /// reaches EOF or the runtime stops.
    pub(crate) fn clear_worker_gauges(&self) {
        self.active_tcp.store(0, Ordering::Relaxed);
        self.active_udp.store(0, Ordering::Relaxed);
    }

    /// Feed one telemetry sample from the active route counters into the
    /// app-lifetime accumulator. Called on the existing 250 ms traffic tick.
    pub(crate) fn observe_lifetime_sample(&self, rx_bytes: u64, tx_bytes: u64) {
        let mut lifetime = self
            .lifetime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        lifetime.observe(rx_bytes, tx_bytes);
    }

    /// Bind the lifetime accumulator to the profile whose route is starting.
    pub(crate) fn begin_lifetime_session(&self, profile_id: u64) {
        let mut lifetime = self
            .lifetime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        lifetime.start_session(profile_id);
    }

    /// Flush the final active-route counters into the lifetime total before a
    /// route teardown or reset. The lifetime totals themselves are preserved.
    pub(crate) fn end_lifetime_session(&self) {
        let rx_bytes = self.down.load(Ordering::Relaxed);
        let tx_bytes = self.up.load(Ordering::Relaxed);
        let mut lifetime = self
            .lifetime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        lifetime.observe(rx_bytes, tx_bytes);
        lifetime.end_session();
    }

    /// App-lifetime RX/TX totals plus the per-profile breakdown.
    pub fn lifetime_snapshot(&self) -> LifetimeTrafficSnapshot {
        self.lifetime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot()
    }

    /// Clear both counters when a new route starts.
    pub fn reset(&self) {
        self.up.store(0, Ordering::Relaxed);
        self.down.store(0, Ordering::Relaxed);
        self.last_tx_bytes_at.store(0, Ordering::Relaxed);
        self.last_rx_bytes_at.store(0, Ordering::Relaxed);
        self.upstream_failures.store(0, Ordering::Relaxed);
        self.stream_timeouts.store(0, Ordering::Relaxed);
        self.half_open_resets.store(0, Ordering::Relaxed);
        self.dropped_flows_full.store(0, Ordering::Relaxed);
        self.reconnect_count.store(0, Ordering::Relaxed);
        self.last_backoff_ms.store(0, Ordering::Relaxed);
        self.udp_errors.store(0, Ordering::Relaxed);
        self.quic_drops.store(0, Ordering::Relaxed);
        self.route_rebuilds.store(0, Ordering::Relaxed);
        ENETUNREACH_COUNT.store(0, Ordering::Relaxed);
        DIRECT_V6_UNREACH_COUNT.store(0, Ordering::Relaxed);
        DIRECT_IPV6_UNAVAILABLE_UNTIL_MS.store(0, Ordering::Relaxed);
        BIND_FAILURES.store(0, Ordering::Relaxed);
        CLOUDFLARE_525_AT_MS.store(0, Ordering::Relaxed);
        DIAL_FAMILY.store(0, Ordering::Relaxed);
        DIAL_STAGE.store(0, Ordering::Relaxed);
        SERVER_PINNED.store(false, Ordering::Relaxed);
        LAST_PROTECT_OK.store(true, Ordering::Relaxed);
        LAST_GLOBAL_ERR_CLASS.store(ERR_NONE, Ordering::Relaxed);
        self.last_error_class.store(ERR_NONE, Ordering::Relaxed);
        crate::core::dns::reset_session_counters();
        crate::core::tun_mode::reset_session_counters();
        crate::core::socket_protect::reset_session_counters();
        meow_transport::ws::reset_ping_timeout_count();
        // A fresh route resets the delta baseline; app-lifetime totals and
        // per-profile history remain intact.
        self.lifetime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reset_baseline();
    }

    /// Account one host-supplied traffic sample on the shared lock-free
    /// counters. Embedders that own an alternate transport can use this to
    /// keep the status snapshot live without exposing the atomics or their
    /// internal activity clock.
    pub fn record_host_traffic(&self, tx_bytes: u64, rx_bytes: u64) {
        self.note_tx(tx_bytes);
        self.note_rx(rx_bytes);
    }

    /// Record bytes written into the upstream tunnel and stamp the TX activity.
    pub(crate) fn note_tx(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.up.fetch_add(bytes, Ordering::Relaxed);
        self.last_tx_bytes_at
            .store(activity_clock_ms(), Ordering::Relaxed);
    }

    /// Record payload bytes read from the upstream tunnel and stamp RX activity.
    pub(crate) fn note_rx(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.down.fetch_add(bytes, Ordering::Relaxed);
        self.last_rx_bytes_at
            .store(activity_clock_ms(), Ordering::Relaxed);
    }

    /// Record an upstream transport/handshake failure for the watchdog.
    pub(crate) fn note_upstream_failure(&self) {
        self.upstream_failures.fetch_add(1, Ordering::Relaxed);
        self.last_error_class.store(ERR_UPSTREAM, Ordering::Relaxed);
    }

    pub(crate) fn note_stream_timeout(&self) {
        self.stream_timeouts.fetch_add(1, Ordering::Relaxed);
        self.last_error_class
            .store(ERR_STREAM_TIMEOUT, Ordering::Relaxed);
    }

    pub(crate) fn note_half_open_reset(&self) {
        self.half_open_resets.fetch_add(1, Ordering::Relaxed);
        self.last_error_class
            .store(ERR_HALF_OPEN_RESET, Ordering::Relaxed);
    }

    pub(crate) fn note_dropped_flow_full(&self) {
        self.dropped_flows_full.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn note_reconnect(&self, backoff_ms: u64) {
        self.reconnect_count.fetch_add(1, Ordering::Relaxed);
        self.last_backoff_ms.store(backoff_ms, Ordering::Relaxed);
    }

    pub(crate) fn note_udp_error(&self) {
        self.udp_errors.fetch_add(1, Ordering::Relaxed);
        self.last_error_class.store(ERR_UDP, Ordering::Relaxed);
    }

    pub(crate) fn note_quic_drop(&self) {
        self.quic_drops.fetch_add(1, Ordering::Relaxed);
        self.last_error_class
            .store(ERR_QUIC_DROP, Ordering::Relaxed);
    }

    pub(crate) fn note_route_rebuild(&self) {
        self.route_rebuilds.fetch_add(1, Ordering::Relaxed);
        self.last_error_class
            .store(ERR_ROUTE_REBUILD, Ordering::Relaxed);
    }

    pub(crate) fn tcp_flow_guard(self: &Arc<Self>) -> ActiveFlowGuard {
        self.active_tcp.fetch_add(1, Ordering::Relaxed);
        ActiveFlowGuard {
            counters: Arc::clone(self),
            tcp: true,
        }
    }

    pub(crate) fn udp_flow_guard(self: &Arc<Self>) -> ActiveFlowGuard {
        self.active_udp.fetch_add(1, Ordering::Relaxed);
        ActiveFlowGuard {
            counters: Arc::clone(self),
            tcp: false,
        }
    }

    /// Snapshot process and route health counters without taking any lock.
    pub fn stability_snapshot(&self) -> StabilitySnapshot {
        let ws_ping_timeout = meow_transport::ws::ping_timeout_count();
        let route_class = self.last_error_class.load(Ordering::Relaxed);
        let class = if route_class != ERR_NONE {
            route_class
        } else {
            let global = LAST_GLOBAL_ERR_CLASS.load(Ordering::Relaxed);
            if global != ERR_NONE {
                global
            } else if ws_ping_timeout > 0 {
                ERR_STREAM_TIMEOUT
            } else {
                ERR_NONE
            }
        };
        StabilitySnapshot {
            protect_fail: crate::core::socket_protect::protect_failure_count(),
            bind_fail: bind_failure_count()
                .saturating_add(crate::core::socket_protect::bind_failure_count()),
            dns_err: crate::core::dns::resolution_error_count(),
            ws_ping_timeout,
            stream_timeout: self.stream_timeouts.load(Ordering::Relaxed),
            half_open_reset: self.half_open_resets.load(Ordering::Relaxed),
            active_flows: self.active_connections.load(Ordering::Relaxed),
            dropped_flows_full: self.dropped_flows_full.load(Ordering::Relaxed),
            reconnect_count: self.reconnect_count.load(Ordering::Relaxed),
            backoff_ms: self.last_backoff_ms.load(Ordering::Relaxed),
            mtu: crate::core::tun_mode::TUN_MTU,
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
            active_udp: self.active_udp.load(Ordering::Relaxed),
            udp_err: self.udp_errors.load(Ordering::Relaxed),
            quic_drop: self.quic_drops.load(Ordering::Relaxed),
            dns_timeout: crate::core::dns::timeout_count(),
            tun_write_err: crate::core::tun_mode::tun_write_error_count(),
            route_rebuild_count: self.route_rebuilds.load(Ordering::Relaxed),
            enetunreach_count: ENETUNREACH_COUNT.load(Ordering::Relaxed),
            direct_v6_unreach: DIRECT_V6_UNREACH_COUNT.load(Ordering::Relaxed),
            dial_family: match DIAL_FAMILY.load(Ordering::Relaxed) {
                1 => "v4",
                2 => "v6",
                _ => "unknown",
            },
            dial_stage: match DIAL_STAGE.load(Ordering::Relaxed) {
                1 => "resolve",
                2 => "protect",
                3 => "bind",
                4 => "connect",
                5 => "handshake",
                _ => "unknown",
            },
            server_pin: SERVER_PINNED.load(Ordering::Relaxed),
            last_err_class: if class == ERR_STREAM_TIMEOUT
                && route_class == ERR_NONE
                && ws_ping_timeout > 0
            {
                "ws_ping_timeout"
            } else {
                error_class_label(class)
            },
            udp_queue_drops: ipstack::udp_dropped_datagrams(),
            accept_overflow: ipstack::accept_dropped_streams(),
            max_active_udp_flows: crate::core::direct_bridge::MAX_ACTIVE_UDP_FLOWS as u64,
            max_active_tcp_flows: crate::core::direct_bridge::MAX_ACTIVE_TCP_FLOWS as u64,
            tcp_read_buffer_bytes: ipstack::TCP_READ_BUFFER_SIZE as u64,
            tcp_max_unacked_bytes: u64::from(ipstack::TCP_MAX_UNACK_BYTES),
        }
    }

    /// Count of upstream transport failures since the route started.
    pub fn upstream_failure_count(&self) -> u64 {
        self.upstream_failures.load(Ordering::Relaxed)
    }

    /// Number of client sessions currently served by the mixed listener.
    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Track one client session for the lifetime of the returned guard.
    pub(crate) fn connection_guard(self: &Arc<Self>) -> ActiveConnectionGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        ActiveConnectionGuard {
            traffic: Arc::clone(self),
        }
    }

    /// `(tx, rx, last_tx_ms, last_rx_ms, upstream_failures)` for the watchdog.
    pub fn activity_snapshot(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
            self.last_tx_bytes_at.load(Ordering::Relaxed),
            self.last_rx_bytes_at.load(Ordering::Relaxed),
            self.upstream_failures.load(Ordering::Relaxed),
        )
    }
}

/// Applies cumulative worker snapshots to the parent's counters as deltas.
/// Byte deltas keep the parent activity clock fresh (so the watchdog sees
/// worker RX progress); error-counter deltas never double count; flow gauges
/// are absolute because only the privileged worker owns the Direct L3 bridge.
#[derive(Debug, Default)]
pub(crate) struct WorkerStatsForwarder {
    last: WorkerStats,
}

impl WorkerStatsForwarder {
    pub(crate) fn apply(&mut self, traffic: &TrafficCounters, stats: &WorkerStats) {
        let delta = |previous: u64, current: u64| {
            if current >= previous {
                current - previous
            } else {
                current
            }
        };
        traffic.note_tx(delta(self.last.up, stats.up));
        traffic.note_rx(delta(self.last.down, stats.down));
        traffic
            .active_tcp
            .store(stats.active_tcp, Ordering::Relaxed);
        traffic
            .active_udp
            .store(stats.active_udp, Ordering::Relaxed);
        let udp_delta = delta(self.last.udp_errors, stats.udp_errors);
        let quic_delta = delta(self.last.quic_drops, stats.quic_drops);
        let dropped_delta = delta(self.last.dropped_flows_full, stats.dropped_flows_full);
        let timeout_delta = delta(self.last.stream_timeouts, stats.stream_timeouts);
        let half_open_delta = delta(self.last.half_open_resets, stats.half_open_resets);
        traffic.udp_errors.fetch_add(udp_delta, Ordering::Relaxed);
        traffic.quic_drops.fetch_add(quic_delta, Ordering::Relaxed);
        traffic
            .dropped_flows_full
            .fetch_add(dropped_delta, Ordering::Relaxed);
        traffic
            .stream_timeouts
            .fetch_add(timeout_delta, Ordering::Relaxed);
        traffic
            .half_open_resets
            .fetch_add(half_open_delta, Ordering::Relaxed);
        if udp_delta > 0 {
            traffic.last_error_class.store(ERR_UDP, Ordering::Relaxed);
        }
        if quic_delta > 0 {
            traffic
                .last_error_class
                .store(ERR_QUIC_DROP, Ordering::Relaxed);
        }
        self.last = *stats;
    }
}

/// RAII guard that keeps the lock-free active-connection counter accurate even
/// when a client task exits early or is aborted during route shutdown.
pub(crate) struct ActiveConnectionGuard {
    traffic: Arc<TrafficCounters>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        // A route replacement can let an old session drop its guard around the
        // same time as a new session starts. Saturate so a late drop can never
        // wrap the unsigned counter to `u64::MAX`.
        let _ = self.traffic.active_connections.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |active| Some(active.saturating_sub(1)),
        );
    }
}

/// Outbound progress with no inbound payload for this long arms a stall probe.
const UPSTREAM_NO_RX_TIMEOUT: Duration = Duration::from_secs(15);
/// A route-health tick gap at least this large means the process was suspended
/// or Doze coalesced timers. It is a wake grace period, never a stall proof.
const WATCHDOG_WAKE_GAP: Duration = Duration::from_secs(12);
/// Do not restart a route for a stall or failure during this wake grace window.
const WATCHDOG_WAKE_GRACE: Duration = Duration::from_secs(30);
/// Space between active probe attempts after a failed probe. This is wider
/// than one health tick so a probe that times out while the worker is busy or
/// the link is briefly congested does not immediately launch the next one.
const WATCHDOG_PROBE_RETRY: Duration = Duration::from_secs(8);
/// Transient probe timeouts under load must not tear down every relay. Three
/// consecutive failed probes are required before a route is rebuilt.
const WATCHDOG_PROBE_FAILURES_REQUIRED: u32 = 3;
/// Upper bound for one active probe, including connector setup and one HTTP
/// response-head exchange through the selected transport.
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded exponential reconnect backoff: 1s, 2s, 4s, 8s, then 15s.
const UPSTREAM_RECONNECT_DELAYS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
];

fn upstream_reconnect_delay(attempt: usize) -> Duration {
    UPSTREAM_RECONNECT_DELAYS[attempt.min(UPSTREAM_RECONNECT_DELAYS.len() - 1)]
}

/// Pure liveness state machine for one active upstream route.
///
/// RX progress always wins and resets the stall window. A route is declared
/// stalled only when TX has advanced since the last RX progress and no RX
/// arrived for [`UPSTREAM_NO_RX_TIMEOUT`]; an idle route with neither TX nor
/// RX is left alone. Any new upstream handshake failure is surfaced
/// immediately so the supervisor can rebuild dead transports without waiting
/// for the client timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchdogCandidate {
    Stall,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfirmedStall {
    reason: LifecycleReason,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpstreamWatchdogAction {
    None,
    WakeGrace { gap: Duration },
    ProbeRequired,
}

/// Pure liveness state machine for one active upstream route.
///
/// RX progress always wins. An idle route is never touched. TX-without-RX or
/// a new handshake failure only arms a candidate; an active health probe must
/// fail consecutive attempts before the supervisor rebuilds the route. A large
/// route-health tick gap is a process/Doze wake and resets the baselines inside
/// a grace window. No wall clock is used.
#[derive(Debug, Clone, Copy)]
struct UpstreamWatchdog {
    baseline_tx: u64,
    baseline_rx: u64,
    baseline_failures: u64,
    tx_at_last_rx: u64,
    last_rx_progress_at: Instant,
    last_tx_progress_at: Instant,
    last_check_at: Instant,
    candidate_since: Option<Instant>,
    candidate_kind: Option<WatchdogCandidate>,
    probe_in_flight: bool,
    probe_failures: u32,
    next_probe_at: Option<Instant>,
    grace_until: Option<Instant>,
}

impl UpstreamWatchdog {
    fn new(now: Instant, tx: u64, rx: u64, failures: u64) -> Self {
        Self {
            baseline_tx: tx,
            baseline_rx: rx,
            baseline_failures: failures,
            tx_at_last_rx: tx,
            last_rx_progress_at: now,
            last_tx_progress_at: now,
            last_check_at: now,
            candidate_since: None,
            candidate_kind: None,
            probe_in_flight: false,
            probe_failures: 0,
            next_probe_at: None,
            grace_until: None,
        }
    }

    fn in_grace(&self, now: Instant) -> bool {
        self.grace_until.is_some_and(|until| now < until)
    }

    fn clear_candidate(&mut self) {
        self.candidate_since = None;
        self.candidate_kind = None;
        self.probe_failures = 0;
        self.next_probe_at = None;
    }

    fn start_candidate(&mut self, now: Instant, kind: WatchdogCandidate) {
        if self.candidate_kind.is_none() {
            self.candidate_since = Some(now);
            self.candidate_kind = Some(kind);
            self.next_probe_at = Some(now);
        }
    }

    fn reset_after_wake(&mut self, now: Instant, tx: u64, rx: u64, failures: u64) {
        self.baseline_tx = tx;
        self.baseline_rx = rx;
        self.baseline_failures = failures;
        self.tx_at_last_rx = tx;
        self.last_rx_progress_at = now;
        self.last_tx_progress_at = now;
        self.last_check_at = now;
        self.candidate_since = None;
        self.candidate_kind = None;
        self.probe_in_flight = false;
        self.probe_failures = 0;
        self.next_probe_at = None;
        self.grace_until = Some(now + WATCHDOG_WAKE_GRACE);
    }

    /// Fold one activity sample into the baselines. Returns true on RX progress.
    fn observe(&mut self, now: Instant, tx: u64, rx: u64, failures: u64) -> bool {
        if rx > self.baseline_rx {
            self.baseline_rx = rx;
            self.baseline_tx = tx;
            // Failures observed together with fresh inbound bytes belong to
            // individual destinations, not to a dead transport. Absorb them
            // so they cannot arm a candidate on the next tick.
            self.baseline_failures = failures;
            self.tx_at_last_rx = tx;
            self.last_tx_progress_at = now;
            self.last_rx_progress_at = now;
            self.clear_candidate();
            return true;
        }
        if tx > self.baseline_tx {
            self.baseline_tx = tx;
            self.last_tx_progress_at = now;
        }
        if failures > self.baseline_failures {
            self.baseline_failures = failures;
            if !self.in_grace(now) {
                self.start_candidate(now, WatchdogCandidate::Failure);
            }
        }
        false
    }

    fn check(&mut self, now: Instant, tx: u64, rx: u64, failures: u64) -> UpstreamWatchdogAction {
        let gap = now.saturating_duration_since(self.last_check_at);
        self.last_check_at = now;
        if gap >= WATCHDOG_WAKE_GAP {
            self.reset_after_wake(now, tx, rx, failures);
            return UpstreamWatchdogAction::WakeGrace { gap };
        }

        if self.observe(now, tx, rx, failures) {
            return UpstreamWatchdogAction::None;
        }
        if self.in_grace(now) {
            return UpstreamWatchdogAction::None;
        }

        let stalled_for = now.saturating_duration_since(self.last_rx_progress_at);
        if self.candidate_kind.is_none()
            && tx > self.tx_at_last_rx
            && stalled_for >= UPSTREAM_NO_RX_TIMEOUT
        {
            self.start_candidate(now, WatchdogCandidate::Stall);
        }

        if self.candidate_kind.is_none() || self.probe_in_flight {
            return UpstreamWatchdogAction::None;
        }
        if self.next_probe_at.is_some_and(|at| now >= at) {
            return UpstreamWatchdogAction::ProbeRequired;
        }
        UpstreamWatchdogAction::None
    }

    fn probe_started(&mut self) {
        if self.candidate_kind.is_some() {
            self.probe_in_flight = true;
            self.next_probe_at = None;
        }
    }

    /// Return a confirmed stall only after the required consecutive probe
    /// failures. A successful probe or any RX progress clears the candidate.
    fn on_probe_result(
        &mut self,
        now: Instant,
        tx: u64,
        rx: u64,
        failures: u64,
        result: Result<(), String>,
    ) -> Option<ConfirmedStall> {
        if !self.probe_in_flight {
            return None;
        }
        self.probe_in_flight = false;
        if self.observe(now, tx, rx, failures) {
            return None;
        }
        if result.is_ok() {
            self.clear_candidate();
            self.baseline_tx = tx;
            self.baseline_rx = rx;
            self.tx_at_last_rx = tx;
            self.last_tx_progress_at = now;
            self.last_rx_progress_at = now;
            return None;
        }
        if self.candidate_kind.is_none() {
            // RX progress (or a wake reset) disarmed the candidate while this
            // probe was in flight. A stale probe result must not re-arm it.
            return None;
        }
        self.probe_failures = self.probe_failures.saturating_add(1);
        if self.probe_failures < WATCHDOG_PROBE_FAILURES_REQUIRED {
            self.next_probe_at = Some(now + WATCHDOG_PROBE_RETRY);
            return None;
        }
        let error = result
            .err()
            .unwrap_or_default()
            .replace(['\r', '\n'], " ")
            .chars()
            .take(240)
            .collect::<String>();
        let reason = match self.candidate_kind {
            Some(WatchdogCandidate::Failure) => LifecycleReason::UpstreamError,
            _ => LifecycleReason::WatchdogStallConfirmed,
        };
        let detail = format!(
            "tx_age_ms={} rx_age_ms={} probe_failures={} probe_result={}",
            now.saturating_duration_since(self.last_tx_progress_at)
                .as_millis(),
            now.saturating_duration_since(self.last_rx_progress_at)
                .as_millis(),
            self.probe_failures,
            error
        );
        Some(ConfirmedStall { reason, detail })
    }

    /// An origin-side HTTP failure (Cloudflare 525/500) is not proof that the
    /// local route is dead. Clear the candidate so probes do not turn an
    /// origin outage into a rebuild loop; a later ENETUNREACH failure can arm
    /// a fresh candidate and confirm normally.
    fn on_origin_failure(&mut self, now: Instant, tx: u64, rx: u64, failures: u64) {
        self.probe_in_flight = false;
        self.observe(now, tx, rx, failures);
        self.clear_candidate();
    }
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

    /// Whether the active routing policy contains process/app rules that need
    /// socket-to-process attribution for this connection.
    fn needs_process_lookup(&self) -> bool {
        false
    }

    /// Connect on behalf of `process`, when the caller could identify the
    /// originating application. Connectors that do not implement process
    /// routing delegate to [`Self::connect`].
    async fn connect_with_process(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedStream, ConnectError> {
        let _ = process;
        self.connect(target).await
    }

    /// Dial a fixed infrastructure endpoint (the TUN DNS upstream) through the
    /// raw tunnel, bypassing the destination rule list.
    ///
    /// A `Direct` default or a `Direct` CIDR rule would otherwise send a
    /// resolver dial back into the TUN and loop, and a `Block` rule would cut
    /// name resolution entirely.
    async fn connect_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.connect(target).await
    }

    /// Dial a fixed infrastructure endpoint on the physical network, bypassing
    /// the tunnel and destination rules. TUN DNS uses this for `Direct` rules.
    async fn connect_direct_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.connect_service(target).await
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn connect_udp(&self, _target: &Target) -> Result<BoxedUdp, ConnectError> {
        Err(ConnectError::new(
            "udp",
            format!("{} does not support UDP", self.describe()),
        ))
    }

    /// Open a UDP association on behalf of `process`.
    async fn connect_udp_with_process(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedUdp, ConnectError> {
        let _ = process;
        self.connect_udp(target).await
    }

    /// Whether this connector updates [`TrafficCounters`] itself.
    fn counts_traffic(&self) -> bool {
        false
    }

    /// Whether destination sniffing (TLS SNI / HTTP Host) is required before
    /// routing. Empty or all-proxy policies keep the raw IP target, matching
    /// the loopback relay and avoiding an unnecessary ClientHello wait.
    fn needs_domain_sniff(&self) -> bool {
        false
    }

    /// Release long-lived protocol resources before the route is dropped.
    async fn shutdown(&self) {}

    fn describe(&self) -> String;
}

/// Atomically swappable upstream connector used by the loopback listener and
/// Direct L3 bridge. Existing connections keep their dialed stream; new
/// connections resolve the current inner connector on every call.
pub(crate) struct LiveConnector {
    inner: RwLock<Arc<dyn OutboundConnector>>,
}

impl LiveConnector {
    pub(crate) fn new(inner: Arc<dyn OutboundConnector>) -> Self {
        Self {
            inner: RwLock::new(inner),
        }
    }

    pub(crate) fn replace(&self, inner: Arc<dyn OutboundConnector>) -> Arc<dyn OutboundConnector> {
        let mut slot = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::replace(&mut *slot, inner)
    }

    fn current(&self) -> Arc<dyn OutboundConnector> {
        Arc::clone(
            &self
                .inner
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }
}

#[async_trait]
impl OutboundConnector for LiveConnector {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.current().connect(target).await
    }

    async fn connect_with_process(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedStream, ConnectError> {
        self.current().connect_with_process(target, process).await
    }

    fn needs_process_lookup(&self) -> bool {
        self.current().needs_process_lookup()
    }

    async fn connect_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.current().connect_service(target).await
    }

    async fn connect_direct_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.current().connect_direct_service(target).await
    }

    fn supports_udp(&self) -> bool {
        self.current().supports_udp()
    }

    async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
        self.current().connect_udp(target).await
    }

    async fn connect_udp_with_process(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedUdp, ConnectError> {
        self.current()
            .connect_udp_with_process(target, process)
            .await
    }

    fn counts_traffic(&self) -> bool {
        self.current().counts_traffic()
    }

    fn needs_domain_sniff(&self) -> bool {
        self.current().needs_domain_sniff()
    }

    async fn shutdown(&self) {
        self.current().shutdown().await;
    }

    fn describe(&self) -> String {
        self.current().describe()
    }
}

#[derive(Clone, Debug)]
pub enum EngineEvent {
    Connecting,
    Connected {
        /// Actual mixed-listener port after any automatic fallback.
        local_port: u16,
    },
    /// The upstream transport stalled or failed and the supervisor is
    /// rebuilding it while keeping the local listener/TUN alive.
    Reconnecting {
        reason: LifecycleReason,
        detail: String,
    },
    /// Structured lifecycle evidence. These events are never droppable.
    Lifecycle {
        reason: LifecycleReason,
        detail: String,
    },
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
    /// One steady-state tunnel RTT measurement finished.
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
        failover_profiles: Vec<Profile>,
        mode: ConnectionMode,
        network: NetworkOptions,
        routing_plan: Arc<CompiledRoutingPolicy>,
        sudo_password: Option<String>,
        dns_cache: Arc<DnsCache>,
        traffic: Arc<TrafficCounters>,
        network_handle: u64,
        reason: LifecycleReason,
    },
    Disconnect {
        reason: LifecycleReason,
    },
    /// Swap the active route's compiled routing policy without reconnecting.
    UpdateRouting {
        routing_plan: Arc<CompiledRoutingPolicy>,
    },
    /// Swap the upstream profile while keeping the TUN, VpnService descriptor,
    /// and loopback listener alive. Existing flows drain on the old upstream;
    /// new flows use the replacement connector.
    HotSwitchProfile {
        profile: Box<Profile>,
        failover_profiles: Vec<Profile>,
        routing_plan: Arc<CompiledRoutingPolicy>,
    },
    /// Android's default physical network changed (Wi-Fi <-> cellular).
    /// Rebuild the upstream transport immediately on the new network.
    NotifyNetworkChanged {
        network_handle: u64,
    },
    Probe(ProbeRequest),
}

/// Cloneable control surface for an [`EngineHandle`] whose event receiver is
/// owned by another thread (the Android FFI event pump).
#[derive(Clone)]
pub struct EngineControl {
    commands: mpsc::Sender<EngineCommand>,
}

impl EngineControl {
    /// Ask the supervisor to rebuild the active upstream route immediately.
    pub fn notify_network_changed(&self, network_handle: u64) -> bool {
        self.commands
            .try_send(EngineCommand::NotifyNetworkChanged { network_handle })
            .is_ok()
    }

    /// Disconnect with a host-supplied reason without waiting on the supervisor.
    pub fn disconnect_with_reason(&self, reason: LifecycleReason) -> bool {
        self.commands
            .try_send(EngineCommand::Disconnect { reason })
            .is_ok()
    }

    /// Ask the supervisor to swap the active upstream profile without
    /// restarting the TUN/VpnService descriptor or loopback listener.
    pub fn hot_switch_profile(
        &self,
        profile: Profile,
        failover_profiles: Vec<Profile>,
        routing_plan: Arc<CompiledRoutingPolicy>,
    ) -> bool {
        self.commands
            .try_send(EngineCommand::HotSwitchProfile {
                profile: Box::new(profile),
                failover_profiles,
                routing_plan,
            })
            .is_ok()
    }
}

/// UI-side handle for the background engine.
pub struct EngineHandle {
    commands: Option<mpsc::Sender<EngineCommand>>,
    stop: tokio::sync::watch::Sender<bool>,
    events: mpsc::Receiver<EngineEvent>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Session-scoped DNS cache, flushed on stop and profile switches.
    dns_cache: Arc<DnsCache>,
    /// Cumulative counters shared with the active route. Hosts that need a
    /// pull-based snapshot (Android's one-second meter) hold this same `Arc`.
    traffic: Arc<TrafficCounters>,
}

impl EngineHandle {
    pub fn spawn() -> Self {
        Self::spawn_with_traffic(Arc::new(TrafficCounters::default()))
    }

    /// Spawn the engine with counters owned by the caller. The counters are
    /// reset when each route starts and shared with the connector/relay, so a
    /// host can poll them without receiving every traffic event.
    pub fn spawn_with_traffic(traffic: Arc<TrafficCounters>) -> Self {
        let (command_tx, command_rx) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
        let (event_tx, event_rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let event_tx = EventSender::new(event_tx);
        let thread_event_tx = event_tx.clone();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::Builder::new()
            .name(String::from("netrust-engine"))
            .spawn(move || {
                crate::core::runtime::block_on(run_engine(command_rx, stop_rx, thread_event_tx))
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
            dns_cache: Arc::new(DnsCache::new(DNS_CACHE_CAPACITY)),
            traffic,
        }
    }

    /// Whether the supervisor thread still exists and can accept commands.
    ///
    /// A background panic leaves the join handle finished while the UI keeps
    /// its event receiver; the watchdog uses this to replace the dead handle
    /// before reconnecting instead of queueing commands nobody will read.
    pub fn is_running(&self) -> bool {
        self.commands.is_some()
            && self
                .thread
                .as_ref()
                .is_some_and(|thread| !thread.is_finished())
    }

    pub fn connect(
        &self,
        profile: Profile,
        mode: ConnectionMode,
        network: NetworkOptions,
        routing_plan: Arc<CompiledRoutingPolicy>,
        sudo_password: Option<String>,
    ) -> bool {
        self.connect_on_network(
            profile,
            mode,
            network,
            routing_plan,
            sudo_password,
            0,
            LifecycleReason::UserStart,
        )
    }

    /// Connect with the identity of the physical network the host selected.
    /// Zero means the host has no handle (desktop and legacy callers).
    pub fn connect_on_network(
        &self,
        profile: Profile,
        mode: ConnectionMode,
        network: NetworkOptions,
        routing_plan: Arc<CompiledRoutingPolicy>,
        sudo_password: Option<String>,
        network_handle: u64,
        reason: LifecycleReason,
    ) -> bool {
        self.connect_with_failover(
            profile,
            Vec::new(),
            mode,
            network,
            routing_plan,
            sudo_password,
            network_handle,
            reason,
        )
    }

    /// Connect with an ordered Auto-Failover candidate list. Candidates are
    /// tried in order after repeated health-probe failures or rebuild errors.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_failover(
        &self,
        profile: Profile,
        failover_profiles: Vec<Profile>,
        mode: ConnectionMode,
        network: NetworkOptions,
        routing_plan: Arc<CompiledRoutingPolicy>,
        sudo_password: Option<String>,
        network_handle: u64,
        reason: LifecycleReason,
    ) -> bool {
        self.commands.as_ref().is_some_and(|commands| {
            commands
                .try_send(EngineCommand::Connect {
                    profile: Box::new(profile),
                    failover_profiles,
                    mode,
                    network,
                    routing_plan,
                    sudo_password,
                    dns_cache: Arc::clone(&self.dns_cache),
                    traffic: Arc::clone(&self.traffic),
                    network_handle,
                    reason,
                })
                .is_ok()
        })
    }

    /// Cumulative `(uploaded, downloaded)` bytes of the current or last route.
    pub fn traffic_snapshot(&self) -> (u64, u64) {
        self.traffic.snapshot()
    }

    /// App-lifetime RX/TX totals plus the per-profile breakdown.
    pub fn lifetime_traffic_snapshot(&self) -> LifetimeTrafficSnapshot {
        self.traffic.lifetime_snapshot()
    }

    /// Lock-free stability counters for host diagnostics. Reads only atomics
    /// and never waits on the engine command queue or route locks.
    pub fn stability_snapshot(&self) -> StabilitySnapshot {
        self.traffic.stability_snapshot()
    }

    /// Shared lock-free counters for a host-owned periodic diagnostics worker.
    pub fn traffic_counters(&self) -> Arc<TrafficCounters> {
        Arc::clone(&self.traffic)
    }

    /// Cloneable command handle for external network-change notifications.
    pub fn control(&self) -> Option<EngineControl> {
        self.commands.as_ref().map(|commands| EngineControl {
            commands: commands.clone(),
        })
    }

    pub fn disconnect(&self) -> bool {
        self.disconnect_with_reason(LifecycleReason::UserStop)
    }

    /// Replace the live route's routing policy. Returns false when the command
    /// queue is full or the engine has shut down.
    pub fn update_routing(&self, routing_plan: Arc<CompiledRoutingPolicy>) -> bool {
        self.commands.as_ref().is_some_and(|commands| {
            commands
                .try_send(EngineCommand::UpdateRouting { routing_plan })
                .is_ok()
        })
    }

    /// Swap the active profile while connected without dropping the TUN,
    /// Android VpnService descriptor, or loopback listener. Returns false when
    /// the command queue is full or the engine has shut down.
    pub fn hot_switch_profile(
        &self,
        profile: Profile,
        failover_profiles: Vec<Profile>,
        routing_plan: Arc<CompiledRoutingPolicy>,
    ) -> bool {
        self.commands.as_ref().is_some_and(|commands| {
            commands
                .try_send(EngineCommand::HotSwitchProfile {
                    profile: Box::new(profile),
                    failover_profiles,
                    routing_plan,
                })
                .is_ok()
        })
    }

    /// Disconnect with an explicit host-supplied reason.
    pub fn disconnect_with_reason(&self, reason: LifecycleReason) -> bool {
        self.commands.as_ref().is_some_and(|commands| {
            commands
                .try_send(EngineCommand::Disconnect { reason })
                .is_ok()
        })
    }

    /// Queue a probe request without blocking the UI thread.
    pub fn probe(&self, request: ProbeRequest) -> bool {
        self.commands
            .as_ref()
            .is_some_and(|commands| commands.try_send(EngineCommand::Probe(request)).is_ok())
    }

    #[cfg(test)]
    pub(crate) fn dns_cache(&self) -> &Arc<DnsCache> {
        &self.dns_cache
    }

    pub fn try_event(&mut self) -> Option<EngineEvent> {
        self.events.try_recv().ok()
    }

    /// Clone the engine stop watch so a host can cancel a dialing handshake
    /// without waiting for its event pump to observe `pump_stop`.
    pub fn stop_watch(&self) -> tokio::sync::watch::Sender<bool> {
        self.stop.clone()
    }

    /// Publish shutdown without joining the engine thread.
    ///
    /// The watch wakes `run_engine` even when the bounded command queue is full;
    /// the disconnect command is best-effort. Hosts use this from a
    /// latency-sensitive stop path, then let the event pump perform the join.
    pub fn signal_stop(&self) {
        let _ = self.stop.send(true);
        if let Some(commands) = self.commands.as_ref() {
            let _ = commands.try_send(EngineCommand::Disconnect {
                reason: LifecycleReason::EngineShutdown,
            });
        }
    }

    /// Stop the engine and wait for its route/TUN cleanup before process exit.
    ///
    /// Closing the command sender is the engine's shutdown signal. The engine
    /// stops the listener, sends STOP to a privileged TUN worker, and restores
    /// routes before it returns.
    pub fn shutdown(&mut self) {
        // DNS answers are session-scoped: drop them before waiting for the
        // route/TUN teardown so a stopped or switching profile never reuses
        // another tunnel's records.
        self.dns_cache.clear();
        dns::clear_resolution_cache();
        // The watch flag wakes the engine even when the bounded command
        // queue is full, so exit cannot be delayed by queued connects.
        self.signal_stop();
        self.commands.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Signal stop now and perform the joining shutdown on a detached
    /// thread. Latency-sensitive hosts (the Android startup path) use this
    /// from a cancelled-start path so a wedged dial can never keep the
    /// calling thread — and the locks it sits under — blocked on the join.
    pub fn shutdown_in_background(mut self) {
        self.signal_stop();
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-engine-stop"))
            .spawn(move || self.shutdown());
        // On spawn failure the closure (and the handle inside it) is dropped,
        // which runs the idempotent `Drop` shutdown path inline. On success
        // the handle is dropped at the end of this call, detaching the
        // worker thread.
        if let Err(error) = spawned {
            eprintln!("[CORE] could not spawn the engine stop worker: {error}");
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
    live_connector: Arc<LiveConnector>,
    probe_connector: Arc<dyn OutboundConnector>,
    probe_target: Result<Target, ConnectError>,
    probe_endpoint: String,
    relay: proxy_server::RelayPolicy,
    dns_cache: Arc<DnsCache>,
    traffic: Arc<TrafficCounters>,
    listeners: Vec<tokio::net::TcpListener>,
    local_port: u16,
    shutdown: tokio::sync::watch::Sender<bool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    tun: Option<tun_mode::TunSession>,
    tun_failure: Option<tokio::sync::watch::Receiver<Option<String>>>,
    bridge_context: Arc<DirectBridgeContext>,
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
    live_connector: Arc<LiveConnector>,
    traffic: Arc<TrafficCounters>,
    /// Advisory preflight probe that runs once after the route is ready.
    probe_task: Option<tokio::task::JoinHandle<()>>,
    /// End-to-end watchdog probe through the active loopback listener.
    health_probe: Option<(u64, tokio::task::JoinHandle<()>)>,
    health_seq: u64,
    /// Raw upstream connector (before routing policy) used by the watchdog.
    /// The probe is a transport handshake only; it never depends on an
    /// external HTTP endpoint or on destination reachability.
    health_connector: Arc<dyn OutboundConnector>,
    health_target: Result<Target, String>,
    tun: Option<tun_mode::TunSession>,
    dns_cache: Arc<DnsCache>,
    bridge_context: Option<Arc<DirectBridgeContext>>,
}

impl ActiveRoute {
    async fn stop(mut self) {
        // Cancel first and release the source pin in the same poll: every
        // relay and pending dial observes the shutdown watch on its next
        // await, and a queued dial can no longer bind to the disappearing
        // physical interface.
        let _ = self.shutdown.send(true);
        outbound_iface::clear_pin();
        if let Some(context) = &self.bridge_context {
            direct_bridge::clear_active_context(context);
        }
        let tun = self.tun.take();
        let probe = self.probe_task.take();
        let health_probe = self.health_probe.take();
        // TUN route removal shells out per route. Run it concurrently with the
        // relay drain instead of serializing two independent teardowns.
        let stop_tun = async move {
            if let Some(tun) = tun {
                tun.stop().await;
            }
        };
        let stop_proxy = async {
            if timeout(PROXY_STOP_GRACE, &mut self.task).await.is_err() {
                self.task.abort();
                let _ = timeout(PROXY_ABORT_GRACE, &mut self.task).await;
            }
        };
        let stop_probe = async move {
            if let Some(mut probe) = probe {
                probe.abort();
                let _ = timeout(PROXY_ABORT_GRACE, &mut probe).await;
            }
            if let Some((_, mut health)) = health_probe {
                health.abort();
                let _ = timeout(PROXY_ABORT_GRACE, &mut health).await;
            }
        };
        tokio::join!(stop_proxy, stop_tun, stop_probe);
        // Flush the final route bytes before clearing the session baseline.
        self.traffic.end_lifetime_session();
        // Session boundary: the TUN is gone, so are its DNS answers.
        self.dns_cache.clear();
        dns::clear_resolution_cache();
        process_lookup::clear_process_cache();
        crate::core::memory::trim_heap();
    }
}

impl Drop for ActiveRoute {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
        if let Some(probe) = self.probe_task.take() {
            probe.abort();
        }
        if let Some((_, health)) = self.health_probe.take() {
            health.abort();
        }
        self.tun.take();
        outbound_iface::clear_pin();
        if let Some(context) = &self.bridge_context {
            direct_bridge::clear_active_context(context);
        }
        self.traffic.end_lifetime_session();
        self.dns_cache.clear();
        dns::clear_resolution_cache();
    }
}

/// The last accepted connection request, retained so the supervisor can rebuild
/// only the upstream route after a stall or physical-network switch. On
/// Android the VpnService TUN descriptor is owned by the FFI bridge, not this
/// route, so rebuilding keeps that local interface open while fresh sockets
/// are protected and rebound to the new network.
#[derive(Clone)]
struct SessionSpec {
    profile: Profile,
    failover_profiles: Vec<Profile>,
    failover_index: usize,
    mode: ConnectionMode,
    network: NetworkOptions,
    routing: RoutingPolicyHandle,
    sudo_password: Option<String>,
    dns_cache: Arc<DnsCache>,
    traffic: Arc<TrafficCounters>,
}

/// Advance an Auto-Failover session to the next ordered candidate. Returns
/// true when a candidate was selected.
fn rotate_failover_profile(spec: &mut SessionSpec, events: &EventSender) -> bool {
    if spec.failover_profiles.is_empty() {
        return false;
    }
    spec.failover_index = (spec.failover_index + 1) % spec.failover_profiles.len();
    spec.profile = spec.failover_profiles[spec.failover_index].clone();
    let candidate = spec.failover_index + 1;
    let total = spec.failover_profiles.len();
    log(
        events,
        LogLevel::Warn,
        "FAILOVER",
        format!(
            "Auto-Failover switched to candidate {candidate}/{total} ({}).",
            spec.profile.name
        ),
    );
    true
}

struct ReconnectState {
    /// Index into the bounded backoff table for the next retry.
    attempt: usize,
    next_at: tokio::time::Instant,
    /// True while a replacement route's handshake/routes are being prepared.
    startup_in_flight: bool,
}

fn spawn_prepare(
    spec: SessionSpec,
    generation: u64,
    events: EventSender,
    ready_tx: mpsc::Sender<ReadyRoute>,
    allow_listener_fallback: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let result = prepare_route(
            spec.profile,
            spec.mode,
            spec.network,
            spec.routing,
            spec.sudo_password,
            spec.dns_cache,
            spec.traffic,
            &events,
            allow_listener_fallback,
        )
        .await;
        let _ = ready_tx.send(ReadyRoute { generation, result }).await;
    })
}

/// Tear down one unhealthy route and arm the bounded reconnect timer.
async fn retire_active_route(
    active: &mut Option<ActiveRoute>,
    startup: &mut Option<(u64, tokio::task::JoinHandle<()>)>,
    watchdog: &mut Option<UpstreamWatchdog>,
    reconnect: &mut Option<ReconnectState>,
    events: &EventSender,
    traffic: Option<&TrafficCounters>,
    reason: LifecycleReason,
    detail: &str,
    immediate: bool,
) {
    stop_startup(startup.take()).await;
    if let Some(route) = active.take() {
        route.stop().await;
    }
    *watchdog = None;
    let delay = if immediate {
        Duration::ZERO
    } else {
        upstream_reconnect_delay(0)
    };
    if let Some(traffic) = traffic {
        traffic.note_reconnect(delay.as_millis() as u64);
        traffic.note_route_rebuild();
    }
    *reconnect = Some(ReconnectState {
        attempt: 0,
        next_at: tokio::time::Instant::now() + delay,
        startup_in_flight: false,
    });
    let detail = detail.to_string();
    let _ = events.send(EngineEvent::Reconnecting {
        reason,
        detail: detail.clone(),
    });
    log(
        events,
        LogLevel::Warn,
        "WATCHDOG",
        format!(
            "Upstream route unhealthy ({}: {detail}); rebuilding the transport (next attempt in {}s).",
            reason.label(),
            delay.as_secs(),
        ),
    );
}

const PROBE_CANCEL_GRACE: Duration = Duration::from_millis(200);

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
        let via_listener = target.via_listener;
        tasks.spawn(async move {
            let permit = semaphore.acquire_owned().await.ok()?;
            let result = tokio::select! {
                _ = wait_for_probe_cancel(&mut task_cancel) => return None,
                result = real_delay(&profile, via_listener, None) => result,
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

/// Measure the steady-state RTT of `profile`.
///
/// When the profile is the active connected route, its loopback listener is
/// already serving that tunnel, so the probe reuses it instead of building a
/// second engine. Otherwise the probe builds the real outbound connector and
/// treats the transport handshake as setup: the first (warm-up) exchange is not
/// timed, and the reported value is a second request on the same stream so it
/// reflects tunnel RTT instead of cold-start overhead.
/// Measure a profile's steady-state tunnel RTT without starting a listener.
///
/// `via_listener` reuses the loopback listener of the already-connected route;
/// `None` builds a temporary connector and shuts it down after the measurement.
/// This is the embedder-facing entry point used by the Android FFI bridge.
pub async fn probe_profile_latency(
    profile: &Profile,
    via_listener: Option<u16>,
) -> Result<u32, String> {
    probe_profile_latency_with_log(profile, via_listener, None).await
}

/// Embedder variant of [`probe_profile_latency`] with a transport log sink.
///
/// The Android FFI bridge uses this so an SSH probe reports the socket bind,
/// protect, and handshake phase through `engine_logs` even though a probe
/// builds a temporary connector instead of a listener.
pub async fn probe_profile_latency_with_log(
    profile: &Profile,
    via_listener: Option<u16>,
    log: Option<crate::core::tun_mode::LogSink>,
) -> Result<u32, String> {
    real_delay(profile, via_listener, log)
        .await
        .map_err(|message| map_cloudflare_error(message.as_str()))
}

/// Latency plus the optional download sample returned by one probe run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeMetrics {
    pub latency_ms: u32,
    /// Measured download speed in KiB/s; `None` when the optional probe was
    /// disabled or the endpoint was unavailable.
    pub download_kbps: Option<u32>,
}

/// Measure latency and, when requested, a small download sample through the
/// same probe path. A speed failure never invalidates the latency result.
pub async fn probe_profile_metrics(
    profile: &Profile,
    via_listener: Option<u16>,
    measure_download: bool,
) -> Result<ProbeMetrics, String> {
    if let Some(port) = via_listener {
        let latency_ms = measure_listener_rtt(port).await?;
        let download_kbps = if measure_download {
            measure_listener_download(port).await.ok()
        } else {
            None
        };
        return Ok(ProbeMetrics {
            latency_ms,
            download_kbps,
        });
    }

    let connector =
        build_connector_with(profile, None, Arc::new(TrafficCounters::default()), None)?;
    let result: Result<ProbeMetrics, String> = async {
        let latency_ms = measure_tunnel_rtt(
            connector.as_ref(),
            DELAY_HANDSHAKE_TIMEOUT,
            DELAY_RTT_TIMEOUT,
        )
        .await?;
        let download_kbps = if measure_download {
            measure_tunnel_download(connector.as_ref()).await.ok()
        } else {
            None
        };
        Ok(ProbeMetrics {
            latency_ms,
            download_kbps,
        })
    }
    .await;
    let _ = timeout(DELAY_SHUTDOWN_TIMEOUT, connector.shutdown()).await;
    result.map_err(|message| map_cloudflare_error(message.as_str()))
}

/// Synchronous Free Nodes entry point for a probe run with an optional speed
/// sample. Kept separate from [`probe_profile_metrics`] because the desktop
/// worker owns the runtime boundary.
pub fn probe_proxy_profile_metrics(
    profile: &Profile,
    measure_download: bool,
) -> Result<ProbeMetrics, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("could not start the probe runtime: {error}"))?;
    runtime.block_on(probe_profile_metrics(profile, None, measure_download))
}

/// Fast two-stage Free Nodes liveness probe.
///
/// The endpoint TCP socket is checked with `TCP_NODELAY` and a 1.5-second
/// cap; a blackholed host fails before TLS. The proxy handshake and one
/// `generate_204` exchange then share the remaining budget of the 2.5-second
/// total, so a host that accepts TCP but cannot proxy traffic is marked dead
/// quickly. This deliberately has no warm-up sample and no download unless the
/// caller explicitly asks for the opt-in Speed test.
pub async fn probe_proxy_profile_fail_fast(
    profile: &Profile,
    measure_download: bool,
) -> Result<ProbeMetrics, String> {
    if profile.address.trim().is_empty() {
        return Err(String::from("profile address is empty"));
    }
    if profile.port == 0 {
        return Err(String::from("profile port is zero"));
    }
    let total_started = Instant::now();
    ensure_tcp_reachable(profile).await?;

    let deadline = total_started + ALIVE_PROBE_TOTAL;
    let connector =
        build_connector_with(profile, None, Arc::new(TrafficCounters::default()), None)?;
    let result: Result<ProbeMetrics, String> = async {
        let target = Target::new(LATENCY_PROBE_HOST, LATENCY_PROBE_PORT)
            .map_err(|error| error.to_string())?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(String::from(
                "liveness budget expired after TCP reachability",
            ));
        }
        let mut stream = timeout(remaining, connector.connect(&target))
            .await
            .map_err(|_| String::from("proxy handshake exceeded the 2.5-second liveness budget"))?
            .map_err(|error| format!("proxy handshake failed: {error}"))?;
        let exchange_started = Instant::now();
        probe_exchange(&mut stream, false, deadline).await?;
        Ok(ProbeMetrics {
            latency_ms: elapsed_ms(exchange_started),
            download_kbps: None,
        })
    }
    .await;
    let download_kbps = if measure_download && result.is_ok() {
        measure_tunnel_download(connector.as_ref()).await.ok()
    } else {
        None
    };
    let _ = timeout(DELAY_SHUTDOWN_TIMEOUT, connector.shutdown()).await;
    match result {
        Ok(mut metrics) => {
            metrics.download_kbps = download_kbps;
            Ok(metrics)
        }
        Err(error) => Err(map_cloudflare_error(error.as_str())),
    }
}

/// Stage one of the fast liveness probe: protect (on Android), bind, and dial
/// the endpoint with `TCP_NODELAY` inside the 1.5-second budget.
async fn ensure_tcp_reachable(profile: &Profile) -> Result<(), String> {
    let deadline = Instant::now() + ALIVE_TCP_TIMEOUT;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let addresses = timeout(remaining, async {
        tokio::net::lookup_host((profile.address.as_str(), profile.port))
            .await
            .map(|addresses| addresses.collect::<Vec<_>>())
    })
    .await
    .map_err(|_| String::from("TCP reachability timed out after 1.5 seconds"))?
    .map_err(|error| format!("TCP reachability resolution failed: {error}"))?;
    let mut last_error = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, connect_address(address, None, DialKind::Proxy)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                return Ok(());
            }
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => last_error = Some(String::from("connect timed out")),
        }
    }
    Err(format!(
        "TCP reachability failed: {}",
        last_error.unwrap_or_else(|| String::from("no resolved address"))
    ))
}

/// Fetch one HTTP resource through a profile's real outbound tunnel.
///
/// The bulk tester uses this for its exit-country lookup: multi-hop bridges
/// answer from the exit node, so the geo service sees the exit IP rather than
/// the entry relay. The dial uses `connect_service` so a profile's routing
/// rules cannot block the fixed GeoIP endpoints. A temporary connector is
/// built for the request and shut down before returning, even when the
/// request fails or times out.
pub(crate) async fn tunnel_http_get(
    profile: &Profile,
    host: &str,
    port: u16,
    path: &str,
    max_response: usize,
    budget: Duration,
) -> Result<Vec<u8>, String> {
    let connector =
        build_connector_with(profile, None, Arc::new(TrafficCounters::default()), None)?;
    let exchange = timeout(budget, async {
        let target =
            Target::new(host, port).map_err(|error| format!("invalid tunnel target: {error}"))?;
        let mut stream = connector
            .connect_service(&target)
            .await
            .map_err(|error| format!("tunnel handshake failed: {error}"))?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: netrust/{}\r\n\
             Accept: */*\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|error| format!("tunnel request write failed: {error}"))?;
        stream
            .flush()
            .await
            .map_err(|error| format!("tunnel request flush failed: {error}"))?;
        let mut response = Vec::new();
        (&mut stream)
            .take(max_response as u64)
            .read_to_end(&mut response)
            .await
            .map_err(|error| format!("tunnel response read failed: {error}"))?;
        Ok::<Vec<u8>, String>(response)
    })
    .await;
    let _ = timeout(DELAY_SHUTDOWN_TIMEOUT, connector.shutdown()).await;
    match exchange {
        Ok(result) => result,
        Err(_) => Err(format!(
            "tunnel request timed out after {} ms",
            budget.as_millis()
        )),
    }
}

async fn real_delay(
    profile: &Profile,
    via_listener: Option<u16>,
    log: Option<ssh_tunnel::LogSink>,
) -> Result<u32, String> {
    if let Some(port) = via_listener {
        return measure_listener_rtt(port).await;
    }
    let connector = build_connector_with(profile, None, Arc::new(TrafficCounters::default()), log)?;
    let result = measure_tunnel_rtt(
        connector.as_ref(),
        DELAY_HANDSHAKE_TIMEOUT,
        DELAY_RTT_TIMEOUT,
    )
    .await;
    // Never let a probe instance outlive its single measurement.
    let _ = timeout(DELAY_SHUTDOWN_TIMEOUT, connector.shutdown()).await;
    result
}

/// Connect through a freshly built connector, then time one request over the
/// established stream. `connect` performs the full protocol handshake and the
/// warm-up request finishes the origin connection setup; neither is measured.
async fn measure_tunnel_rtt(
    connector: &dyn OutboundConnector,
    handshake_timeout: Duration,
    rtt_timeout: Duration,
) -> Result<u32, String> {
    let target =
        Target::new(LATENCY_PROBE_HOST, LATENCY_PROBE_PORT).map_err(|error| error.to_string())?;
    let mut stream = timeout(handshake_timeout, connector.connect(&target))
        .await
        .map_err(|_| {
            format!(
                "tunnel handshake timed out after {:.1} seconds",
                handshake_timeout.as_secs_f64()
            )
        })?
        .map_err(|error| format!("tunnel handshake failed: {error}"))?;
    timed_probe_rtt(&mut stream, rtt_timeout).await
}

/// Measure RTT through the already-open loopback listener of the active route.
async fn measure_listener_rtt(port: u16) -> Result<u32, String> {
    let mut stream = timeout(
        DELAY_HANDSHAKE_TIMEOUT,
        open_loopback_probe(port, LATENCY_PROBE_HOST, LATENCY_PROBE_PORT),
    )
    .await
    .map_err(|_| String::from("active listener handshake timed out after 3.5 seconds"))??;
    timed_probe_rtt(&mut stream, DELAY_RTT_TIMEOUT).await
}

/// Measure the optional download sample through the already-open listener.
async fn measure_listener_download(port: u16) -> Result<u32, String> {
    let mut stream = timeout(
        DELAY_HANDSHAKE_TIMEOUT,
        open_loopback_probe(port, SPEED_PROBE_HOST, SPEED_PROBE_PORT),
    )
    .await
    .map_err(|_| String::from("active listener speed probe timed out"))??;
    measure_http_download(&mut stream).await
}

/// Dial the loopback proxy and CONNECT to the probe target. The tunnel is
/// already up; this only builds one proxied stream and is never timed.
async fn open_loopback_probe(port: u16, host: &str, target_port: u16) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|error| {
            format!("active listener is not reachable on 127.0.0.1:{port}: {error}")
        })?;
    socket_config::configure_tcp_best_effort(&stream);
    let authority = format!("{host}:{target_port}");
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("active listener CONNECT write failed: {error}"))?;
    stream
        .flush()
        .await
        .map_err(|error| format!("active listener CONNECT flush failed: {error}"))?;
    let (head, _) = read_probe_head(&mut stream)
        .await
        .map_err(|error| format!("active listener CONNECT failed: {error}"))?;
    let response = parse_probe_response(&head)?;
    if response.status != 200 {
        return Err(format!(
            "active listener CONNECT returned HTTP {}",
            response.status
        ));
    }
    Ok(stream)
}

/// Open a fresh tunnel stream to the optional speed endpoint and measure one
/// bounded body. The connector's protocol handshake is setup and is excluded
/// from the reported throughput.
async fn measure_tunnel_download(connector: &dyn OutboundConnector) -> Result<u32, String> {
    let target = Target::new(SPEED_PROBE_HOST, SPEED_PROBE_PORT)
        .map_err(|error| format!("invalid speed endpoint: {error}"))?;
    let mut stream = timeout(DELAY_HANDSHAKE_TIMEOUT, connector.connect(&target))
        .await
        .map_err(|_| String::from("speed probe handshake timed out"))?
        .map_err(|error| format!("speed probe handshake failed: {error}"))?;
    measure_http_download(&mut stream).await
}

/// Measure one bounded HTTP body through an established probe stream.
///
/// The response head is excluded from the timing; any body bytes that arrived
/// with the head are counted, because they are already part of the transfer.
async fn measure_http_download<S>(stream: &mut S) -> Result<u32, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + SPEED_PROBE_TIMEOUT;
    let request = format!(
        "GET {SPEED_PROBE_PATH} HTTP/1.1\r\nHost: {SPEED_PROBE_HOST}\r\nUser-Agent: netrust/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    timeout(
        probe_budget(deadline, "download request write")?,
        stream.write_all(request.as_bytes()),
    )
    .await
    .map_err(|_| String::from("download request write timed out"))?
    .map_err(|error| format!("download request write failed: {error}"))?;
    timeout(
        probe_budget(deadline, "download request flush")?,
        stream.flush(),
    )
    .await
    .map_err(|_| String::from("download request flush timed out"))?
    .map_err(|error| format!("download request flush failed: {error}"))?;

    let (head, mut body) = timeout(
        probe_budget(deadline, "download response headers")?,
        read_speed_head(stream),
    )
    .await
    .map_err(|_| String::from("download response headers timed out"))??;
    let response = parse_probe_response(&head)?;
    if !matches!(response.status, 200 | 206) {
        return Err(format!(
            "download endpoint answered HTTP {}",
            response.status
        ));
    }
    if response.chunked {
        return Err(String::from(
            "download endpoint used an unsupported chunked body",
        ));
    }
    let limit = response
        .content_length
        .unwrap_or(SPEED_PROBE_BYTES)
        .min(SPEED_PROBE_MAX_BYTES);
    if limit < SPEED_PROBE_MIN_BYTES {
        return Err(String::from("download response body is too small"));
    }
    if body.len() > limit {
        body.truncate(limit);
    }
    let mut bytes = body.len();
    let mut chunk = [0u8; 8 * 1024];
    let started = Instant::now();
    while bytes < limit {
        let budget = probe_budget(deadline, "download body")?;
        let read = timeout(budget, stream.read(&mut chunk))
            .await
            .map_err(|_| String::from("download body timed out"))?
            .map_err(|error| format!("download body read failed: {error}"))?;
        if read == 0 {
            break;
        }
        bytes += read;
    }
    if bytes < SPEED_PROBE_MIN_BYTES {
        return Err(String::from("download body ended before a usable sample"));
    }
    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
    let kbps = (bytes as u64 * 1000 / elapsed_ms / 1024).min(u32::MAX as u64) as u32;
    if kbps == 0 {
        return Err(String::from("download sample was too short to measure"));
    }
    Ok(kbps)
}

/// Read a response head while preserving any body bytes read past the
/// terminator. `read_probe_head` intentionally discards those for the RTT path;
/// throughput needs them because the body is the measurement.
async fn read_speed_head<S>(stream: &mut S) -> Result<(Vec<u8>, Vec<u8>), String>
where
    S: AsyncRead + Unpin,
{
    let mut data = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| format!("download response read failed: {error}"))?;
        if read == 0 {
            return Err(String::from("download endpoint closed before headers"));
        }
        data.extend_from_slice(&chunk[..read]);
        if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = position + 4;
            let body = data.split_off(end);
            return Ok((data, body));
        }
        if data.len() >= MAX_DELAY_HEAD {
            return Err(String::from("download response headers exceeded 16 KiB"));
        }
    }
}

/// Time two `generate_204` exchanges on an established stream: the first warms
/// the origin connection, the second one is the reported RTT. Both share one
/// budget, so a slow handshake can never stretch the probe past its deadline.
async fn timed_probe_rtt<S>(stream: &mut S, rtt_timeout: Duration) -> Result<u32, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + rtt_timeout;
    let warmup_started = Instant::now();
    let warmup = probe_exchange(stream, true, deadline).await?;
    let warmup_ms = elapsed_ms(warmup_started);
    if warmup.connection_close {
        // The origin declined keep-alive, so there is no reusable stream to
        // time twice. The warm-up still crossed the established tunnel; report
        // it rather than failing a healthy probe.
        return Ok(warmup_ms);
    }
    let started = Instant::now();
    probe_exchange(stream, false, deadline).await?;
    Ok(elapsed_ms(started))
}

/// One HTTP request/response exchange on an established probe stream.
async fn probe_exchange<S>(
    stream: &mut S,
    keep_alive: bool,
    deadline: Instant,
) -> Result<ProbeResponse, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let request = format!(
        "GET {LATENCY_PROBE_PATH} HTTP/1.1\r\nHost: {LATENCY_PROBE_HOST}\r\nUser-Agent: netrust/{}\r\nAccept: */*\r\nConnection: {connection}\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let budget = probe_budget(deadline, "request write")?;
    timeout(budget, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| String::from("probe request write timed out"))?
        .map_err(|error| format!("probe request write failed: {error}"))?;
    // A buffered adapter must flush before the response can arrive.
    let budget = probe_budget(deadline, "request flush")?;
    timeout(budget, stream.flush())
        .await
        .map_err(|_| String::from("probe request flush timed out"))?
        .map_err(|error| format!("probe request flush failed: {error}"))?;

    let budget = probe_budget(deadline, "response")?;
    let (head, overread) = timeout(budget, read_probe_head(stream))
        .await
        .map_err(|_| String::from("probe response timed out"))??;
    let mut response = parse_probe_response(&head)?;
    if !matches!(response.status, 200 | 204) {
        return Err(cloudflare_diagnostic(response.status)
            .unwrap_or_else(|| format!("probe target answered HTTP {}", response.status)));
    }
    if keep_alive && !drain_probe_body(stream, &response, overread, deadline).await? {
        // A chunked or oversized body cannot be consumed safely. Mark the
        // stream as single-use so the caller reports the warm-up sample
        // instead of failing a healthy probe.
        response.connection_close = true;
    }
    Ok(response)
}

/// Read response headers only, returning the number of body bytes that were
/// read past the header terminator so a keep-alive stream stays aligned.
async fn read_probe_head<S>(stream: &mut S) -> Result<(Vec<u8>, usize), String>
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| format!("probe response read failed: {error}"))?;
        if read == 0 {
            return Err(String::from(
                "tunnel closed before the probe target answered",
            ));
        }
        head.extend_from_slice(&chunk[..read]);
        if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = position + 4;
            let overread = head.len() - end;
            head.truncate(end);
            return Ok((head, overread));
        }
        if head.len() >= MAX_DELAY_HEAD {
            return Err(String::from("probe response headers exceeded 16 KiB"));
        }
    }
}

struct ProbeResponse {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    /// The origin said it will close the connection after this response, so the
    /// stream cannot carry the timed second request.
    connection_close: bool,
}

fn parse_probe_response(head: &[u8]) -> Result<ProbeResponse, String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid probe status line: {}", status_line.trim()))?;
    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("connection") && value.eq_ignore_ascii_case("close") {
            connection_close = true;
        }
    }
    Ok(ProbeResponse {
        status,
        content_length,
        chunked,
        connection_close,
    })
}

/// Drain a warm-up response body so the timed request reads a clean status
/// line. `204` replies (the normal case) have no body at all.
///
/// Returns `false` when the body cannot be consumed safely (chunked or larger
/// than the 64 KiB cap); the stream is then single-use but the response itself
/// was valid.
async fn drain_probe_body<S>(
    stream: &mut S,
    response: &ProbeResponse,
    overread: usize,
    deadline: Instant,
) -> Result<bool, String>
where
    S: AsyncRead + Unpin,
{
    if response.chunked {
        return Ok(false);
    }
    let Some(total) = response.content_length else {
        return Ok(matches!(response.status, 204 | 304));
    };
    if total == 0 {
        return Ok(true);
    }
    if total > MAX_DELAY_BODY {
        return Ok(false);
    }
    let mut remaining = total.saturating_sub(overread);
    let mut chunk = [0u8; 1024];
    while remaining > 0 {
        let budget = probe_budget(deadline, "body drain")?;
        let read = timeout(budget, stream.read(&mut chunk))
            .await
            .map_err(|_| String::from("probe body drain timed out"))?
            .map_err(|error| format!("probe body read failed: {error}"))?;
        if read == 0 {
            return Err(String::from(
                "connection closed while draining the probe response body",
            ));
        }
        remaining = remaining.saturating_sub(read);
    }
    Ok(true)
}

fn probe_budget(deadline: Instant, phase: &str) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err(format!("probe {phase} timed out after the deadline"));
    }
    Ok(deadline - now)
}

fn elapsed_ms(started: Instant) -> u32 {
    u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)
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
async fn hot_switch_upstream(
    spec: &mut SessionSpec,
    route: &mut ActiveRoute,
    profile: Profile,
    failover_profiles: Vec<Profile>,
    routing_plan: Arc<CompiledRoutingPolicy>,
    events: &EventSender,
    watchdog: &mut Option<UpstreamWatchdog>,
) -> Result<(), String> {
    let mut profile = profile;
    let previous_pin = outbound_iface::snapshot_pin();
    let old_server_ip = spec.profile.address.parse::<Ipv4Addr>().ok();

    let mut outbound_bind = None;
    #[cfg(target_os = "linux")]
    let mut bridge_interface_name = None;
    #[cfg(not(target_os = "linux"))]
    let bridge_interface_name: Option<String> = None;
    let mut server_ip = None;
    if spec.mode == ConnectionMode::Tun {
        let resolved = tun_mode::resolve_server_ipv4(&profile).await?;
        server_ip = Some(resolved);
        profile = tun_mode::pin_server_ip(&profile, resolved);
        let bind = match outbound_iface::local_ipv4() {
            Some(existing) => existing,
            None => tokio::task::spawn_blocking(move || tun_mode::physical_local_ipv4(resolved))
                .await
                .map_err(|error| format!("physical IPv4 detection task failed: {error}"))??,
        };
        outbound_bind = Some(bind);
        #[cfg(target_os = "linux")]
        {
            let interface =
                tokio::task::spawn_blocking(move || tun_mode::physical_interface_name(resolved))
                    .await
                    .ok()
                    .and_then(Result::ok);
            if let Some(interface) = interface.as_deref() {
                match outbound_iface::set_interface_name(interface) {
                    Ok(()) => bridge_interface_name = Some(interface.to_owned()),
                    Err(error) => log(
                        events,
                        LogLevel::Warn,
                        "TUN",
                        format!(
                            "Hot-switch SO_BINDTODEVICE pinning on {interface} is unavailable: {error}; falling back to source-address binding."
                        ),
                    ),
                }
            }
            let mut pin = outbound_iface::PinGuard::new_linux(bind);
            pin.commit();
        }
        #[cfg(target_os = "windows")]
        {
            match tun_mode::physical_interface_index(resolved) {
                Ok(index) => {
                    let mut pin = outbound_iface::PinGuard::new(index, bind);
                    pin.commit();
                }
                Err(error) => log(
                    events,
                    LogLevel::Warn,
                    "TUN",
                    format!(
                        "Hot-switch physical interface index detection failed: {error}; falling back to source-address binding."
                    ),
                ),
            }
        }
    }

    let tunnel_log_target = match profile.protocol {
        Protocol::Ssh => Some("SSH"),
        _ => None,
    };
    let ssh_log: Option<ssh_tunnel::LogSink> = tunnel_log_target.map(|target| {
        let events = events.clone();
        Arc::new(move |level, message| log(&events, level, target, message)) as ssh_tunnel::LogSink
    });
    let raw_connector =
        match build_connector_with(&profile, outbound_bind, Arc::clone(&spec.traffic), ssh_log) {
            Ok(connector) => connector,
            Err(error) => {
                outbound_iface::restore_pin(previous_pin);
                return Err(error);
            }
        };
    // Preflight through a neutral endpoint rather than the proxy server's own
    // host:port. REALITY and gRPC TLS profiles expect a normal destination
    // (typically HTTPS/80 through the tunnel) and may reject a self-target.
    let preflight_target = Target::new(LATENCY_PROBE_HOST, LATENCY_PROBE_PORT);
    let mut added_bypass = None;
    if spec.mode == ConnectionMode::Tun
        && let Some(server_ip) = server_ip
        && old_server_ip != Some(server_ip)
    {
        if let Some(tun) = route.tun.as_mut()
            && let Err(error) = tun.add_bypass(server_ip).await
        {
            outbound_iface::restore_pin(previous_pin);
            return Err(error);
        }
        added_bypass = Some(server_ip);
    }
    let preflight = match preflight_target {
        Ok(target) => match timeout(PREFLIGHT_TIMEOUT, raw_connector.connect(&target)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                Ok(())
            }
            Ok(Err(error)) if probe_error_proves_transport_alive(&error) => Ok(()),
            Ok(Err(error)) => Err(format!("hot-switch preflight failed: {error}")),
            Err(_) => Err(format!(
                "hot-switch preflight timed out after {}s",
                PREFLIGHT_TIMEOUT.as_secs()
            )),
        },
        Err(error) => Err(error.to_string()),
    };
    if let Err(message) = preflight {
        if let Some(server_ip) = added_bypass
            && let Some(tun) = route.tun.as_mut()
        {
            let _ = tun.remove_bypass(server_ip).await;
        }
        outbound_iface::restore_pin(previous_pin);
        return Err(message);
    }
    let health_target = match Target::new(profile.address.clone(), profile.port) {
        Ok(target) => target,
        Err(error) => {
            if let Some(server_ip) = added_bypass
                && let Some(tun) = route.tun.as_mut()
            {
                let _ = tun.remove_bypass(server_ip).await;
            }
            outbound_iface::restore_pin(previous_pin);
            return Err(error.message);
        }
    };

    let proxy_dns = (spec.mode == ConnectionMode::Proxy).then(|| {
        dns::ConfiguredResolver::new(
            spec.network.tun_dns,
            spec.network.tun_dns_secondary,
            spec.network.split_dns_rules.clone(),
        )
    });
    let routed = wrap_with_routing_and_dns(
        Arc::clone(&raw_connector),
        RoutingPolicyHandle::new(Arc::clone(&routing_plan)),
        outbound_bind,
        events.clone(),
        proxy_dns,
    );
    let previous_connector = route.live_connector.replace(routed);

    if spec.mode == ConnectionMode::Tun {
        let Some(server_ip) = server_ip else {
            let _ = route.live_connector.replace(previous_connector);
            return Err(String::from("hot-switch server address is unavailable"));
        };
        let dns = route
            .bridge_context
            .as_ref()
            .map(|context| context.dns.clone())
            .ok_or_else(|| String::from("Direct L3 Bridge DNS context is unavailable"))?;
        let new_context = Arc::new(DirectBridgeContext::new(
            Arc::clone(&route.live_connector) as Arc<dyn OutboundConnector>,
            dns,
            events.clone(),
            Arc::clone(&spec.traffic),
            spec.network.block_quic,
            spec.network.block_ipv6_in_tun,
        ));
        let bridge_config = DirectBridgeConfig {
            profile: profile.clone(),
            routing: routing_plan.source().clone(),
            dns_server: spec.network.tun_dns,
            dns_server_secondary: spec.network.tun_dns_secondary,
            block_quic: spec.network.block_quic,
            block_ipv6: spec.network.block_ipv6_in_tun,
            mtu: spec.network.tun_mtu,
            outbound_bind,
            interface_name: bridge_interface_name,
            split_dns_rules: spec.network.split_dns_rules.clone(),
            server_ip: Some(server_ip),
        };
        if let Some(tun) = route.tun.as_mut()
            && let Err(error) = tun.hot_switch(&bridge_config).await
        {
            let _ = route.live_connector.replace(previous_connector);
            if let Some(server_ip) = added_bypass
                && let Some(tun) = route.tun.as_mut()
            {
                let _ = tun.remove_bypass(server_ip).await;
            }
            outbound_iface::restore_pin(previous_pin.clone());
            return Err(error);
        }
        direct_bridge::set_active_context(Arc::clone(&new_context));
        route.bridge_context = Some(new_context);
        if let Some(old_server_ip) = old_server_ip
            && old_server_ip != server_ip
            && let Some(tun) = route.tun.as_mut()
            && let Err(error) = tun.remove_bypass(old_server_ip).await
        {
            log(
                events,
                LogLevel::Warn,
                "TUN",
                format!("Could not remove old hot-switch server bypass {old_server_ip}: {error}"),
            );
        }
    } else if let Some(old_context) = route.bridge_context.as_ref() {
        let new_context = Arc::new(DirectBridgeContext::new(
            Arc::clone(&route.live_connector) as Arc<dyn OutboundConnector>,
            old_context.dns.clone(),
            events.clone(),
            Arc::clone(&spec.traffic),
            old_context.block_quic,
            old_context.block_ipv6,
        ));
        direct_bridge::set_active_context(Arc::clone(&new_context));
        route.bridge_context = Some(new_context);
    }
    route.health_connector = Arc::clone(&raw_connector);
    route.health_target = Ok(health_target);
    if let Some((_, probe)) = route.health_probe.take() {
        probe.abort();
    }
    if let Some(probe) = route.probe_task.take() {
        probe.abort();
    }
    route.health_seq = 0;
    // Commit session state only after every fallible step succeeded so a
    // failed switch leaves the previous profile, routing, and counters intact.
    spec.failover_profiles = failover_profiles;
    spec.failover_index = 0;
    spec.routing.replace(routing_plan);
    spec.dns_cache.clear();
    dns::clear_resolution_cache();
    // Attribute every byte accrued before the switch to the previous profile,
    // then bind the fresh route counters to the replacement profile.
    spec.traffic.end_lifetime_session();
    spec.traffic.reset();
    spec.traffic.begin_lifetime_session(profile.id);
    let (tx, rx, _last_tx, _last_rx, failures) = spec.traffic.activity_snapshot();
    *watchdog = Some(UpstreamWatchdog::new(Instant::now(), tx, rx, failures));
    let probe_endpoint = profile.endpoint();
    route.probe_task = Some(spawn_preflight_probe(
        Arc::clone(&raw_connector),
        Target::new(LATENCY_PROBE_HOST, LATENCY_PROBE_PORT),
        probe_endpoint,
        events.clone(),
    ));
    direct_bridge::notify_flow_reset();
    spec.profile = profile;
    spec.dns_cache.clear();
    dns::clear_resolution_cache();
    Ok(())
}

async fn run_engine(
    mut commands: mpsc::Receiver<EngineCommand>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    events: EventSender,
) {
    let (ready_tx, mut ready_rx) = mpsc::channel::<ReadyRoute>(STARTUP_READY_CAPACITY);
    let mut startup: Option<(u64, tokio::task::JoinHandle<()>)> = None;
    let mut startup_is_reconnect = false;
    let mut active: Option<ActiveRoute> = None;
    let mut tun_failure: Option<tokio::sync::watch::Receiver<Option<String>>> = None;
    let mut generation = 0u64;
    let mut probes = ProbeTasks::default();
    let mut route_health = tokio::time::interval(ROUTE_HEALTH_INTERVAL);
    route_health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut maintenance = tokio::time::interval(Duration::from_secs(60));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    maintenance.tick().await;
    let mut watchdog: Option<UpstreamWatchdog> = None;
    let mut active_spec: Option<SessionSpec> = None;
    let mut reconnect: Option<ReconnectState> = None;
    let mut last_network_handle = 0u64;
    let mut health_generation = 0u64;
    let (health_tx, mut health_rx) = mpsc::channel::<(u64, Result<(), String>)>(4);

    loop {
        if *stop.borrow() {
            break;
        }
        let reconnect_deadline = reconnect.as_ref().map(|state| state.next_at);
        tokio::select! {
            _ = stop.changed() => break,
            command = commands.recv() => {
                if *stop.borrow() {
                    break;
                }
                match command {
                    Some(EngineCommand::Connect {
                        profile,
                        failover_profiles,
                        mode,
                        network,
                        routing_plan,
                        sudo_password,
                        dns_cache,
                        traffic,
                        network_handle,
                        reason,
                    }) => {
                        last_network_handle = network_handle;
                        reset_direct_ipv6_cooldown();
                        let _ = events.send(EngineEvent::Lifecycle {
                            reason,
                            detail: String::from("engine accepted a connect command"),
                        });
                        probes.cancel_all().await;
                        dns::clear_resolution_cache();
                        if let Some(active) = active.take() {
                            active.stop().await;
                            log(&events, LogLevel::Info, "CORE", "Stopped the previous route.");
                        }
                        tun_failure = None;
                        stop_startup(startup.take()).await;
                        dns::clear_resolution_cache();
                        reconnect = None;
                        startup_is_reconnect = false;
                        watchdog = None;
                        generation = generation.wrapping_add(1);
                        let current = generation;
                        let spec = SessionSpec {
                            profile: *profile,
                            failover_profiles,
                            failover_index: 0,
                            mode,
                            network,
                            routing: RoutingPolicyHandle::new(routing_plan),
                            sudo_password,
                            dns_cache,
                            traffic,
                        };
                        active_spec = Some(spec.clone());
                        let _ = events.send(EngineEvent::Connecting);
                        startup = Some((
                            current,
                            spawn_prepare(
                                spec,
                                current,
                                events.clone(),
                                ready_tx.clone(),
                                true,
                            ),
                        ));
                    }
                    Some(EngineCommand::Disconnect { reason }) => {
                        let _ = events.send(EngineEvent::Lifecycle {
                            reason,
                            detail: String::from("engine accepted a disconnect command"),
                        });
                        generation = generation.wrapping_add(1);
                        active_spec = None;
                        reconnect = None;
                        startup_is_reconnect = false;
                        watchdog = None;
                        // Publish the status before teardown. The UI swaps to
                        // STOPPING at click time and to Disconnected here, so
                        // route cleanup and the desktop-proxy restore can run
                        // in parallel instead of stretching the visible stop.
                        let _ = events.send(EngineEvent::Disconnected);
                        let cancel_probes = probes.cancel_all();
                        let stop_startup_task = stop_startup(startup.take());
                        let stop_active = async {
                            if let Some(active) = active.take() {
                                active.stop().await;
                            }
                        };
                        tokio::join!(cancel_probes, stop_startup_task, stop_active);
                        dns::clear_resolution_cache();
                        tun_failure = None;
                        log(&events, LogLevel::Info, "CORE", "Route stopped.");
                    }
                    Some(EngineCommand::UpdateRouting { routing_plan }) => {
                        if let Some(spec) = active_spec.as_mut() {
                            spec.routing.replace(routing_plan);
                            spec.dns_cache.clear();
                            dns::clear_resolution_cache();
                            let policy = spec.routing.current();
                            log(
                                &events,
                                LogLevel::Info,
                                "ROUTING",
                                format!(
                                    "Routing policy updated live: default {}, {} rules.",
                                    policy.default_action.label(),
                                    policy.rule_count()
                                ),
                            );
                        }
                    }
                    Some(EngineCommand::HotSwitchProfile {
                        profile,
                        failover_profiles,
                        routing_plan,
                    }) => {
                        let (Some(spec), Some(route)) = (active_spec.as_mut(), active.as_mut()) else {
                            log(
                                &events,
                                LogLevel::Warn,
                                "CORE",
                                "Ignoring profile hot switch because no route is active.",
                            );
                            continue;
                        };
                        let _ = events.send(EngineEvent::Lifecycle {
                            reason: LifecycleReason::ProfileSwitching,
                            detail: String::from("live profile switch preflight started"),
                        });
                        match hot_switch_upstream(
                            spec,
                            route,
                            *profile,
                            failover_profiles,
                            routing_plan,
                            &events,
                            &mut watchdog,
                        )
                        .await
                        {
                            Ok(()) => {
                                process_lookup::clear_process_cache();
                                crate::core::memory::trim_heap();
                                let _ = events.send(EngineEvent::Lifecycle {
                                    reason: LifecycleReason::ProfileSwitched,
                                    detail: String::from(
                                        "upstream profile hot-switched; TUN and listener kept alive",
                                    ),
                                });
                                log(
                                    &events,
                                    LogLevel::Success,
                                    "CORE",
                                    "Upstream profile hot-switched; existing flows drain on the previous upstream and new flows use the replacement.",
                                );
                            }
                            Err(message) => {
                                let _ = events.send(EngineEvent::Lifecycle {
                                    reason: LifecycleReason::ProfileSwitchFailed,
                                    detail: message.clone(),
                                });
                                log(
                                    &events,
                                    LogLevel::Error,
                                    "CORE",
                                    format!("Profile hot switch failed: {message}"),
                                );
                            }
                        }
                    }
                    Some(EngineCommand::NotifyNetworkChanged { network_handle }) => {
                        if active_spec.is_none() {
                            continue;
                        }
                        let has_active_route = active.is_some();
                        let resolve_failures = dns::resolution_error_count();
                        let dial_stage = DIAL_STAGE.load(Ordering::Relaxed);
                        let server_pinned = SERVER_PINNED.load(Ordering::Relaxed);
                        if !should_retry_same_network_handle(
                            network_handle,
                            last_network_handle,
                            has_active_route,
                            resolve_failures,
                            dial_stage,
                            server_pinned,
                        ) {
                            let detail = format!("same_network_handle={network_handle}");
                            let _ = events.send(EngineEvent::Lifecycle {
                                reason: LifecycleReason::NetworkCallbackIgnored,
                                detail,
                            });
                            log(
                                &events,
                                LogLevel::Info,
                                "NETWORK",
                                "Network callback ignored; the physical network handle did not change.",
                            );
                            continue;
                        }
                        last_network_handle = network_handle;
                        reset_direct_ipv6_cooldown();
                        // A retry after a resolve-stage failure must not reuse
                        // the stale cached answer or the failed negative entry.
                        dns::clear_resolution_cache();
                        if active.is_some() {
                            tun_failure = None;
                            probes.cancel_all().await;
                            retire_active_route(
                                &mut active,
                                &mut startup,
                                &mut watchdog,
                                &mut reconnect,
                                &events,
                                active_spec.as_ref().map(|spec| spec.traffic.as_ref()),
                                LifecycleReason::NetworkHandleChanged,
                                &format!("physical network handle={network_handle}"),
                                true,
                            )
                            .await;
                        } else if let Some(state) = reconnect.as_mut() {
                            if !state.startup_in_flight {
                                state.next_at = tokio::time::Instant::now();
                            }
                            log(
                                &events,
                                LogLevel::Info,
                                "NETWORK",
                                "Physical network restored; retrying the upstream transport now.",
                            );
                        }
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
                        ProbeRequest::CancelHostCheck => probes.cancel_host().await,
                    },
                    None => break,
                }
            }
            _ = route_health.tick(), if active.is_some() => {
                let now = Instant::now();
                if active.as_ref().is_some_and(|route| route.task.is_finished()) {
                    tun_failure = None;
                    probes.cancel_all().await;
                    retire_active_route(
                        &mut active,
                        &mut startup,
                        &mut watchdog,
                        &mut reconnect,
                        &events,
                        active_spec.as_ref().map(|spec| spec.traffic.as_ref()),
                        LifecycleReason::UpstreamError,
                        "local proxy listener stopped unexpectedly",
                        false,
                    )
                    .await;
                } else {
                    let action = match (watchdog.as_mut(), active_spec.as_ref()) {
                        (Some(state), Some(spec)) => {
                            let (tx, rx, _last_tx, _last_rx, failures) =
                                spec.traffic.activity_snapshot();
                            state.check(now, tx, rx, failures)
                        }
                        _ => UpstreamWatchdogAction::None,
                    };
                    match action {
                        UpstreamWatchdogAction::None => {}
                        UpstreamWatchdogAction::WakeGrace { gap } => {
                            if let Some(route) = active.as_mut() {
                                route.health_seq = 0;
                                if let Some((_, mut probe)) = route.health_probe.take() {
                                    probe.abort();
                                    let _ = timeout(PROXY_ABORT_GRACE, &mut probe).await;
                                }
                            }
                            let detail = format!("route_health_gap_ms={}", gap.as_millis());
                            let _ = events.send(EngineEvent::Lifecycle {
                                reason: LifecycleReason::WakeClockJumpIgnored,
                                detail: detail.clone(),
                            });
                            log(
                                &events,
                                LogLevel::Info,
                                "WATCHDOG",
                                format!(
                                    "Process wake or Doze gap detected ({detail}); grace period started without rebuilding the tunnel."
                                ),
                            );
                        }
                        UpstreamWatchdogAction::ProbeRequired => {
                            let mut started = false;
                            if let Some(route) = active.as_mut() {
                                // Real traffic just proved the origin is
                                // failing with Cloudflare 525/500; probing now
                                // only adds TLS/WS handshake storms against it.
                                // A proxy ENETUNREACH storm still gets one
                                // probe so a local routing failure can confirm.
                                let can_start = health_probe_allowed(
                                    activity_clock_ms(),
                                    ENETUNREACH_COUNT.load(Ordering::Relaxed),
                                ) && route
                                    .health_probe
                                    .as_ref()
                                    .is_none_or(|(_, probe)| probe.is_finished());
                                if can_start {
                                    if let Some((_, old_probe)) = route.health_probe.take() {
                                        old_probe.abort();
                                    }
                                    health_generation = health_generation.wrapping_add(1);
                                    let seq = health_generation;
                                    let probe = spawn_health_probe(
                                        Arc::clone(&route.health_connector),
                                        route.health_target.clone(),
                                        seq,
                                        health_tx.clone(),
                                    );
                                    route.health_seq = seq;
                                    route.health_probe = Some((seq, probe));
                                    started = true;
                                }
                            }
                            if started {
                                if let Some(state) = watchdog.as_mut() {
                                    state.probe_started();
                                }
                                log(
                                    &events,
                                    LogLevel::Debug,
                                    "WATCHDOG",
                                    "Upstream health probe started after a suspected stall.",
                                );
                            }
                        }
                    }
                }
            }
            health = health_rx.recv() => {
                let Some((seq, result)) = health else {
                    continue;
                };
                let Some(route) = active.as_mut() else {
                    continue;
                };
                if route.health_seq != seq {
                    continue;
                }
                if let Some((_, mut probe)) = route.health_probe.take() {
                    probe.abort();
                    let _ = timeout(PROXY_ABORT_GRACE, &mut probe).await;
                }
                let now = Instant::now();
                let candidate_kind_present = watchdog
                    .as_ref()
                    .is_some_and(|state| state.candidate_kind.is_some());
                let probe_error = result.as_ref().err().map(String::as_str);
                let origin_failure = probe_error.is_some_and(error_text_is_origin_http_failure);
                let enetunreach_storm = should_confirm_enetunreach_storm(
                    probe_error,
                    candidate_kind_present,
                    ENETUNREACH_COUNT.load(Ordering::Relaxed),
                );
                let confirmed = match (watchdog.as_mut(), active_spec.as_ref()) {
                    (Some(state), Some(spec)) => {
                        let (tx, rx, _last_tx, _last_rx, failures) =
                            spec.traffic.activity_snapshot();
                        if origin_failure {
                            state.on_origin_failure(now, tx, rx, failures);
                            None
                        } else {
                            let confirmed = state.on_probe_result(now, tx, rx, failures, result);
                            if confirmed.is_none() && enetunreach_storm {
                                Some(ConfirmedStall {
                                    reason: LifecycleReason::UpstreamError,
                                    detail: format!(
                                        "outbound dials returned ENETUNREACH repeatedly (count={})",
                                        ENETUNREACH_COUNT.load(Ordering::Relaxed)
                                    ),
                                })
                            } else {
                                confirmed
                            }
                        }
                    }
                    _ => None,
                };
                if let Some(confirmed) = confirmed {
                    tun_failure = None;
                    probes.cancel_all().await;
                    if let Some(spec) = active_spec.as_mut() {
                        rotate_failover_profile(spec, &events);
                    }
                    retire_active_route(
                        &mut active,
                        &mut startup,
                        &mut watchdog,
                        &mut reconnect,
                        &events,
                        active_spec.as_ref().map(|spec| spec.traffic.as_ref()),
                        confirmed.reason,
                        &confirmed.detail,
                        false,
                    )
                    .await;
                }
            }
            _ = maintenance.tick(), if active.is_some() => {
                if let Some(route) = active.as_ref() {
                    route.dns_cache.maintenance(Instant::now());
                }
                dns::maintain_resolution_cache();
                process_lookup::clear_process_cache();
                crate::core::memory::trim_heap();
            }
            _ = async {
                match reconnect_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if reconnect.as_ref().is_some_and(|state| !state.startup_in_flight)
                && startup.is_none()
                && active.is_none() =>
            {
                let Some(spec) = active_spec.clone() else {
                    reconnect = None;
                    continue;
                };
                if let Some(state) = reconnect.as_mut() {
                    state.startup_in_flight = true;
                }
                generation = generation.wrapping_add(1);
                let current = generation;
                startup = Some((
                    current,
                    spawn_prepare(spec, current, events.clone(), ready_tx.clone(), false),
                ));
                startup_is_reconnect = true;
            }
            prepared = ready_rx.recv() => {
                if *stop.borrow() {
                    break;
                }
                let Some(prepared) = prepared else { continue };
                if prepared.generation != generation {
                    continue;
                }
                let was_reconnect = startup_is_reconnect;
                startup = None;
                startup_is_reconnect = false;
                match prepared.result {
                    Ok(prepared) => {
                        let PreparedRoute {
                            connector,
                            live_connector,
                            probe_connector,
                            probe_target,
                            probe_endpoint,
                            relay,
                            dns_cache,
                            traffic,
                            listeners,
                            local_port,
                            shutdown,
                            shutdown_rx,
                            tun,
                            tun_failure: failure,
                            bridge_context,
                        } = prepared;
                        tun_failure = failure;
                        let route_traffic = Arc::clone(&traffic);
                        let task_events = events.clone();
                        let task = tokio::spawn(async move {
                            proxy_server::serve_listeners(
                                listeners,
                                connector,
                                task_events,
                                shutdown_rx,
                                traffic,
                                relay,
                            )
                            .await;
                        });
                        active = Some(ActiveRoute {
                            shutdown,
                            task,
                            live_connector,
                            traffic: route_traffic,
                            probe_task: None,
                            health_probe: None,
                            health_seq: 0,
                            health_connector: Arc::clone(&probe_connector),
                            health_target: probe_target
                                .as_ref()
                                .map(|target| target.clone())
                                .map_err(|error| error.to_string()),
                            tun,
                            dns_cache,
                            bridge_context: Some(bridge_context),
                        });
                        reconnect = None;
                        if let Some(spec) = active_spec.as_mut() {
                            // Keep the supervisor's session description in sync
                            // with the port the listener actually bound. Android's
                            // Direct L3 Bridge targets this fixed port, so every
                            // rebuilt listener must reuse it exactly.
                            spec.network.local_port = local_port;
                            let (tx, rx, _last_tx, _last_rx, failures) =
                                spec.traffic.activity_snapshot();
                            watchdog =
                                Some(UpstreamWatchdog::new(Instant::now(), tx, rx, failures));
                        }
                        let _ = events.send(EngineEvent::Connected { local_port });
                        if let Some(route) = active.as_mut() {
                            route.probe_task = Some(spawn_preflight_probe(
                                probe_connector,
                                probe_target,
                                probe_endpoint,
                                events.clone(),
                            ));
                        }
                        if was_reconnect {
                            let _ = events.send(EngineEvent::Lifecycle {
                                reason: LifecycleReason::UpstreamReconnected,
                                detail: String::from("upstream route rebuilt and listening"),
                            });
                            log(
                                &events,
                                LogLevel::Info,
                                "CORE",
                                "Upstream transport rebuilt; tunnel is connected again.",
                            );
                        }
                    }
                    Err(PrepareError::SudoAuth) => {
                        reconnect = None;
                        active_spec = None;
                        let _ = events.send(EngineEvent::SudoAuthFailed);
                    }
                    Err(PrepareError::Failed(message)) => {
                        if was_reconnect {
                            if let Some(spec) = active_spec.as_mut() {
                                rotate_failover_profile(spec, &events);
                            }
                            if let Some(state) = reconnect.as_mut() {
                                state.startup_in_flight = false;
                                state.attempt = state.attempt.saturating_add(1);
                                let delay = upstream_reconnect_delay(state.attempt);
                                state.next_at = tokio::time::Instant::now() + delay;
                                if let Some(spec) = active_spec.as_ref() {
                                    spec.traffic.note_reconnect(delay.as_millis() as u64);
                                }
                                log(
                                    &events,
                                    LogLevel::Warn,
                                    "WATCHDOG",
                                    format!(
                                        "Reconnect attempt failed: {message}; retrying in {}s.",
                                        delay.as_secs()
                                    ),
                                );
                            } else {
                                reconnect = None;
                                active_spec = None;
                            }
                        } else {
                            let rotated = active_spec
                                .as_mut()
                                .is_some_and(|spec| rotate_failover_profile(spec, &events));
                            if rotated {
                                reconnect = Some(ReconnectState {
                                    attempt: 0,
                                    next_at: tokio::time::Instant::now(),
                                    startup_in_flight: false,
                                });
                                log(
                                    &events,
                                    LogLevel::Warn,
                                    "FAILOVER",
                                    format!(
                                        "Initial route failed ({message}); trying the next Auto-Failover candidate."
                                    ),
                                );
                            } else {
                                active_spec = None;
                                let _ = events.send(EngineEvent::Failed(message));
                            }
                        }
                    }
                }
            }
            failure = wait_for_tun_failure(&mut tun_failure) => {
                if *stop.borrow() {
                    break;
                }
                if active_spec.is_some() {
                    tun_failure = None;
                    probes.cancel_all().await;
                    retire_active_route(
                        &mut active,
                        &mut startup,
                        &mut watchdog,
                        &mut reconnect,
                        &events,
                        active_spec.as_ref().map(|spec| spec.traffic.as_ref()),
                        LifecycleReason::UpstreamError,
                        &failure,
                        false,
                    )
                    .await;
                } else {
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
    }

    probes.cancel_all().await;
    stop_startup(startup.take()).await;
    if let Some(active) = active.take() {
        active.stop().await;
    }
    dns::clear_resolution_cache();
}

async fn stop_startup(startup: Option<(u64, tokio::task::JoinHandle<()>)>) {
    let Some((_, handle)) = startup else {
        return;
    };
    // Abort first: a startup task blocked in a connect/route syscall still
    // yields a cancelled JoinHandle immediately, so STOP never waits for its
    // network timeout.
    handle.abort();
    let _ = timeout(PROXY_STOP_GRACE, handle).await;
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

/// Probe the configured upstream after local readiness has already been
/// published. ActiveRoute owns this task and aborts it on stop or replacement.
fn spawn_preflight_probe(
    connector: Arc<dyn OutboundConnector>,
    target: Result<Target, ConnectError>,
    endpoint: String,
    events: EventSender,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let probe_started = Instant::now();
        log(
            &events,
            LogLevel::Info,
            "CORE",
            format!("Running outbound handshake probe through {endpoint}."),
        );
        match target {
            Ok(target) => match timeout(PREFLIGHT_TIMEOUT, connector.connect(&target)).await {
                Ok(Ok(stream)) => {
                    drop(stream);
                    log(
                        &events,
                        LogLevel::Success,
                        "CORE",
                        format!(
                            "{} handshake succeeded (stage=preflight elapsed_ms={}).",
                            connector.describe(),
                            probe_started.elapsed().as_millis()
                        ),
                    );
                }
                Ok(Err(error)) => log(
                    &events,
                    LogLevel::Warn,
                    "CORE",
                    format!(
                        "{} handshake probe to {endpoint} failed: {error}. The listener remains available; the first proxied connection may fail.",
                        connector.describe()
                    ),
                ),
                Err(_) => log(
                    &events,
                    LogLevel::Warn,
                    "CORE",
                    format!(
                        "{} handshake probe to {endpoint} timed out after {}s (stage=preflight elapsed_ms={}). The listener remains available; the first proxied connection may fail.",
                        connector.describe(),
                        PREFLIGHT_TIMEOUT.as_secs(),
                        probe_started.elapsed().as_millis()
                    ),
                ),
            },
            Err(error) => log(
                &events,
                LogLevel::Warn,
                "CORE",
                format!("Outbound handshake probe skipped for {endpoint}: {error}"),
            ),
        }
    })
}

/// Active watchdog probe. It opens one raw upstream tunnel stream (protocol
/// handshake + target request only) and immediately drops it. It never dials
/// an external HTTP endpoint and never depends on one destination being
/// reachable, so a single failing site cannot make a healthy route look dead.
fn spawn_health_probe(
    connector: Arc<dyn OutboundConnector>,
    target: Result<Target, String>,
    seq: u64,
    results: mpsc::Sender<(u64, Result<(), String>)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let result = match target {
            Ok(target) => match timeout(HEALTH_PROBE_TIMEOUT, connector.connect(&target)).await {
                Ok(Ok(stream)) => {
                    drop(stream);
                    Ok(())
                }
                Ok(Err(error)) if probe_error_proves_transport_alive(&error) => Ok(()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err(format!(
                    "upstream handshake probe timed out after {}s",
                    HEALTH_PROBE_TIMEOUT.as_secs()
                )),
            },
            Err(error) => Err(error),
        };
        let _ = results.send((seq, result)).await;
    })
}

/// A proxy-level rejection (for example a SOCKS5/HTTP proxy refusing a
/// self-connect to its own listener) still proves the upstream transport and
/// proxy protocol are alive; it must not count toward the three-strike route
/// rebuild.
fn probe_error_proves_transport_alive(error: &ConnectError) -> bool {
    matches!(
        error.stage,
        "socks5 greeting" | "socks5 auth" | "socks5 reply" | "http reply"
    ) || error.message.contains("proxy returned status")
        || error.message.contains("proxy returned ")
}

/// Map the connection's network snapshot onto the TUN runtime options.
fn tun_options(network: &NetworkOptions) -> tun_mode::TunOptions {
    tun_mode::TunOptions {
        socks_port: network.local_port,
        dns_server: network.tun_dns,
        bypass_lan: network.bypass_lan,
        block_ipv6: network.block_ipv6_in_tun,
        block_quic: network.block_quic,
        mtu: network.tun_mtu,
    }
}

async fn prepare_route(
    profile: Profile,
    mode: ConnectionMode,
    network: NetworkOptions,
    routing: RoutingPolicyHandle,
    sudo_password: Option<String>,
    dns_cache: Arc<DnsCache>,
    traffic: Arc<TrafficCounters>,
    events: &EventSender,
    allow_listener_fallback: bool,
) -> Result<PreparedRoute, PrepareError> {
    // Stage timings are debug evidence only; they never include credentials.
    // The local listener is published before the advisory upstream probe, so
    // these marks measure what a user waits for before any proxy traffic can
    // start rather than the background server handshake.
    let startup_started = Instant::now();
    let original_summary = profile.summary();
    let mut network = network;
    meow_transport::h2_common::set_low_latency(
        network.latency_mode == crate::models::LatencyMode::LowLatency,
    );
    // A previous TUN session may have pinned upstream sockets to a NIC that is
    // no longer correct. Only the TUN branch below installs a new index.
    outbound_iface::clear_pin();
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    let mut interface_pin: Option<outbound_iface::PinGuard> = None;
    #[cfg(target_os = "linux")]
    let mut bridge_interface_name: Option<String> = None;
    #[cfg(not(target_os = "linux"))]
    let bridge_interface_name: Option<String> = None;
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
                "TUN options: listener {}, LAN bypass {}, IPv6 leak block {}, DNS {} / {}.",
                network.local_port,
                enabled_label(network.bypass_lan),
                enabled_label(network.block_ipv6_in_tun),
                network.tun_dns,
                network.tun_dns_secondary
            ),
        );
    }

    let mut profile = profile;
    // Android attaches Direct L3 bridge after the engine starts, so the desktop TUN
    // pre-resolve path below never runs for it. Warm the platform resolver
    // before the listener is published so the first tunnel flow dials the
    // pinned IPv4 address instead of starting a DNS resolve storm. The
    // original hostname stays in `profile` for TLS SNI and WebSocket Host,
    // and a network-handle change rebuilds the dialer's own pin.
    if mode == ConnectionMode::Proxy && crate::core::host_resolver::installed() {
        let host = profile
            .address
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if !host.is_empty() && host.parse::<IpAddr>().is_err() {
            match timeout(Duration::from_secs(3), dns::resolve(host, profile.port)).await {
                Ok(Ok(addresses)) => {
                    if let Some(address) = addresses.first() {
                        log(
                            events,
                            LogLevel::Info,
                            "TUN",
                            format!(
                                "Pre-resolved tunnel server {host} to {} through the platform network resolver; keeping the original hostname for TLS SNI and WebSocket Host.",
                                address.ip()
                            ),
                        );
                    }
                }
                Ok(Err(error)) => log(
                    events,
                    LogLevel::Warn,
                    "TUN",
                    format!(
                        "Could not pre-resolve tunnel server {host} through the platform network resolver: {error}"
                    ),
                ),
                Err(_) => log(
                    events,
                    LogLevel::Warn,
                    "TUN",
                    format!(
                        "Timed out pre-resolving tunnel server {host} through the platform network resolver."
                    ),
                ),
            }
        }
    }
    let (tun_server, tun_bypass_ips) = if mode == ConnectionMode::Tun {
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
        let mut bypass_ips = vec![server_ip];
        for extra in crate::core::secondary_proxy::active_server_ips() {
            if !bypass_ips.contains(&extra) {
                bypass_ips.push(extra);
            }
        }
        profile = tun_mode::pin_server_ip(&profile, server_ip);
        (Some(server_ip), bypass_ips)
    } else {
        (None, Vec::new())
    };

    let outbound_bind = match tun_server {
        Some(server_ip) => {
            match tokio::task::spawn_blocking(move || tun_mode::physical_local_ipv4(server_ip))
                .await
            {
                Ok(Ok(address)) => {
                    let tun_interface = if cfg!(target_os = "windows") {
                        "Wintun"
                    } else {
                        "the TUN interface"
                    };
                    log(
                        events,
                        LogLevel::Info,
                        "TUN",
                        format!(
                            "Binding outbound sockets to physical IPv4 {address} so tunnel traffic cannot loop through {tun_interface}."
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
    #[cfg(target_os = "windows")]
    if let Some(server_ip) = tun_server {
        // Both halves are required: the source bind fixes Windows source
        // selection, and IP_UNICAST_IF forces the physical NIC even when the
        // Wintun adapter owns a matching route. Pin every upstream socket so
        // the TUN adapter cannot capture its own transport.
        match tun_mode::physical_interface_index(server_ip) {
            Ok(index) => {
                let Some(local_ipv4) = outbound_bind else {
                    let message =
                        String::from("physical IPv4 address is unavailable for interface pinning");
                    log(events, LogLevel::Error, "TUN", message.clone());
                    return Err(PrepareError::Failed(message));
                };
                interface_pin = Some(outbound_iface::PinGuard::new(index, local_ipv4));
                log(
                    events,
                    LogLevel::Info,
                    "TUN",
                    format!(
                        "Pinning upstream sockets to physical interface IF {index} from source {local_ipv4} with IP_UNICAST_IF."
                    ),
                );
            }
            Err(message) => {
                let message = format!("cannot detect the physical interface index: {message}");
                log(events, LogLevel::Error, "TUN", message.clone());
                return Err(PrepareError::Failed(message));
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(server_ip) = tun_server {
        let interface = match tokio::task::spawn_blocking(move || {
            tun_mode::physical_interface_name(server_ip)
        })
        .await
        {
            Ok(Ok(interface)) => Some(interface),
            Ok(Err(message)) => {
                log(
                    events,
                    LogLevel::Warn,
                    "TUN",
                    format!(
                        "Could not detect the physical interface for Linux SO_BINDTODEVICE pinning: {message}; falling back to source-address binding."
                    ),
                );
                None
            }
            Err(error) => {
                log(
                    events,
                    LogLevel::Warn,
                    "TUN",
                    format!(
                        "Physical interface detection task failed: {error}; falling back to source-address binding."
                    ),
                );
                None
            }
        };
        let local_ipv4 = outbound_bind;
        bridge_interface_name = interface.clone();
        let pinned = match interface {
            Some(interface) => match outbound_iface::set_interface_name(&interface) {
                Ok(()) => {
                    log(
                        events,
                        LogLevel::Info,
                        "TUN",
                        format!(
                            "Pinning outbound sockets to physical interface {interface} with SO_BINDTODEVICE from source {}.",
                            local_ipv4
                                .map(|address| address.to_string())
                                .unwrap_or_else(|| String::from("unknown"))
                        ),
                    );
                    true
                }
                Err(error) => {
                    log(
                        events,
                        LogLevel::Warn,
                        "TUN",
                        format!(
                            "SO_BINDTODEVICE pinning on physical interface {interface} is unavailable: {error}; falling back to source-address binding."
                        ),
                    );
                    false
                }
            },
            None => false,
        };
        if let Some(local_ipv4) = local_ipv4 {
            interface_pin = Some(outbound_iface::PinGuard::new_linux(local_ipv4));
            if !pinned {
                log(
                    events,
                    LogLevel::Info,
                    "TUN",
                    format!(
                        "Linux physical fallback keeps source-address binding to {local_ipv4}."
                    ),
                );
            }
        }
    }
    // A new route starts a new session meter even when the same host-owned
    // counters are reused across reconnects. Flush the previous route's
    // final bytes into the app-lifetime total first, then bind this profile.
    traffic.end_lifetime_session();
    traffic.reset();
    traffic.begin_lifetime_session(profile.id);
    // The SSH route reports into the UI log through this sink.
    let tunnel_log_target = match profile.protocol {
        Protocol::Ssh => Some("SSH"),
        _ => None,
    };
    let ssh_log: Option<ssh_tunnel::LogSink> = tunnel_log_target.map(|target| {
        let events = events.clone();
        Arc::new(move |level, message| log(&events, level, target, message)) as ssh_tunnel::LogSink
    });
    if profile.mux_enabled {
        if matches!(
            profile.transport,
            Transport::Grpc | Transport::Http2 | Transport::Xhttp
        ) {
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
    let probe_connector = Arc::clone(&connector);
    log(
        events,
        LogLevel::Debug,
        "TIMING",
        format!(
            "stage=connector_ready elapsed_ms={}",
            startup_started.elapsed().as_millis()
        ),
    );
    let probe_target = Target::new(profile.address.clone(), profile.port);
    let probe_endpoint = profile.endpoint();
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
    let initial_policy = routing.current();
    if initial_policy.is_passthrough() {
        log(
            events,
            LogLevel::Debug,
            "ROUTING",
            "No outbound rules are enabled; every destination uses the tunnel as-is.",
        );
    } else {
        log(
            events,
            LogLevel::Info,
            "ROUTING",
            format!(
                "{} of {} rule(s) enabled; unmatched destinations use {}.",
                initial_policy.enabled_rule_count(),
                initial_policy.rule_count(),
                initial_policy.default_action.label()
            ),
        );
    }

    let requested_port = network.local_port;
    let scope = if network.allow_lan {
        ListenerScope::Lan
    } else {
        ListenerScope::Loopback
    };
    let bound = if allow_listener_fallback {
        bind_mixed_listener(scope, requested_port)?
    } else {
        bind_mixed_listener_exact(scope, requested_port)?
    };
    let local_port = bound.port;
    if let Some(requested) = bound.fallback_from {
        log(
            events,
            LogLevel::Warn,
            "PROXY",
            format!(
                "Configured listener {}:{requested} was unavailable ({}); using {}:{local_port} instead.",
                bound.bind_label,
                bound
                    .fallback_error
                    .as_deref()
                    .unwrap_or("the address could not be bound"),
                bound.bind_label
            ),
        );
    }
    // The TUN bridge, Android host, system-proxy setter, and status UI all
    // consume the actual port, never the configured port that failed.
    network.local_port = local_port;
    log(
        events,
        LogLevel::Debug,
        "TIMING",
        format!(
            "stage=listener elapsed_ms={}",
            startup_started.elapsed().as_millis()
        ),
    );
    let bind_label = bound.bind_label;
    let listeners = bound.listeners;
    if network.allow_lan {
        let addresses = crate::core::lan::detect_lan_addresses();
        let hint = addresses
            .first()
            .map(|entry| entry.endpoint(local_port))
            .unwrap_or_else(|| String::from("no LAN address detected"));
        log(
            events,
            LogLevel::Info,
            "PROXY",
            format!(
                "Mixed SOCKS5/HTTP listener bound on {bind_label}:{local_port} for LAN/hotspot sharing ({hint})."
            ),
        );
        if network.lan_auth.is_some() {
            log(
                events,
                LogLevel::Info,
                "PROXY",
                "LAN proxy authentication is enabled for non-loopback clients.",
            );
        }
    } else {
        log(
            events,
            LogLevel::Info,
            "PROXY",
            format!("Mixed SOCKS5/HTTP listener bound on {bind_label}:{local_port}."),
        );
    }

    // The advisory probe retains the raw connector, and a Block rule must
    // never cut NetRust's own handshake to its server. Apply routing only to
    // destinations received by the local ingress listener.
    //
    // TUN mode layers DNS interception at the virtual address, TLS/HTTP name
    // sniffing so domain rules match raw IP destinations, and QUIC blocking
    // for TCP-only outbounds. LAN sharing adds non-loopback authentication to
    // the same listener.
    let dns_intercept = tun_dns::DnsIntercept {
        address: tun_mode::DNS_ADDRESS,
        upstream: network.tun_dns,
        upstream_secondary: network.tun_dns_secondary,
        policy: routing.clone(),
        cache: Arc::clone(&dns_cache),
        upstream_pool: Arc::new(tun_dns::DnsUpstreamPool::new()),
        split_dns: network.split_dns_rules.clone(),
    };
    let relay = proxy_server::RelayPolicy {
        dns: tun_server.map(|_| dns_intercept.clone()),
        sniff_domains: tun_server.is_some(),
        block_quic: tun_server.is_some() && network.block_quic,
        auth: network
            .lan_auth
            .clone()
            .map(|auth| proxy_server::ProxyAuth {
                username: auth.username,
                password: auth.password,
            }),
    };
    let proxy_dns = (mode == ConnectionMode::Proxy).then(|| {
        dns::ConfiguredResolver::new(
            network.tun_dns,
            network.tun_dns_secondary,
            network.split_dns_rules.clone(),
        )
    });
    let routed_connector = wrap_with_routing_and_dns(
        connector,
        routing.clone(),
        outbound_bind,
        events.clone(),
        proxy_dns,
    );
    let live_connector = Arc::new(LiveConnector::new(routed_connector));
    let connector: Arc<dyn OutboundConnector> = live_connector.clone();
    let bridge_context = Arc::new(DirectBridgeContext::new(
        Arc::clone(&connector),
        dns_intercept,
        events.clone(),
        Arc::clone(&traffic),
        network.block_quic,
        network.block_ipv6_in_tun,
    ));
    direct_bridge::set_active_context(Arc::clone(&bridge_context));

    let (tun, tun_failure) = if let Some(server_ip) = tun_server {
        let sink: tun_mode::LogSink = {
            let events = events.clone();
            Arc::new(move |level, message| log(&events, level, "TUN", message))
        };
        let started = if tun_mode::sudo_required() {
            let Some(password) = sudo_password.as_deref() else {
                let message = String::from("sudo password is required to start TUN mode");
                log(events, LogLevel::Error, "TUN", message.clone());
                direct_bridge::clear_active_context(&bridge_context);
                return Err(PrepareError::Failed(message));
            };
            let bridge_config = DirectBridgeConfig {
                profile: profile.clone(),
                routing: routing.current().source().clone(),
                dns_server: network.tun_dns,
                dns_server_secondary: network.tun_dns_secondary,
                block_quic: network.block_quic,
                block_ipv6: network.block_ipv6_in_tun,
                mtu: network.tun_mtu,
                outbound_bind,
                interface_name: bridge_interface_name.clone(),
                split_dns_rules: network.split_dns_rules.clone(),
                server_ip: Some(server_ip),
            };
            tun_mode::start_privileged_worker(
                server_ip,
                &tun_bypass_ips,
                tun_options(&network),
                &bridge_config,
                password,
                sink,
                Arc::clone(&traffic),
            )
            .await
            .map(tun_mode::TunSession::Privileged)
        } else {
            tun_mode::start(server_ip, &tun_bypass_ips, tun_options(&network), sink)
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
                direct_bridge::clear_active_context(&bridge_context);
                return Err(PrepareError::SudoAuth);
            }
            Err(tun_mode::TunWorkerError::Failed(message)) => {
                log(events, LogLevel::Error, "TUN", message.clone());
                direct_bridge::clear_active_context(&bridge_context);
                return Err(PrepareError::Failed(message));
            }
        }
    } else {
        (None, None)
    };

    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    if let Some(pin) = interface_pin.as_mut() {
        pin.commit();
    }
    log(
        events,
        LogLevel::Debug,
        "TIMING",
        format!(
            "stage=local_ready elapsed_ms={}",
            startup_started.elapsed().as_millis()
        ),
    );
    Ok(PreparedRoute {
        connector,
        live_connector,
        probe_connector,
        probe_target,
        probe_endpoint,
        relay,
        dns_cache,
        traffic,
        listeners,
        local_port,
        shutdown,
        shutdown_rx,
        tun,
        tun_failure,
        bridge_context,
    })
}

/// How many nearby ports to try before letting the OS choose an ephemeral
/// port. The fallback is intentionally bounded, not an unbounded port scan.
const LISTENER_FALLBACK_ATTEMPTS: u16 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenerScope {
    Loopback,
    Lan,
}

impl ListenerScope {
    fn bind_label(self) -> &'static str {
        match self {
            ListenerScope::Loopback => "127.0.0.1",
            ListenerScope::Lan => "0.0.0.0",
        }
    }
}

struct BoundMixedListener {
    listeners: Vec<tokio::net::TcpListener>,
    bind_label: &'static str,
    port: u16,
    fallback_from: Option<u16>,
    fallback_error: Option<String>,
}

/// Bind the mixed SOCKS5/HTTP listener with address reuse enabled.
///
/// A rapid Android LAN-sharing restart stops the old engine and immediately
/// starts a replacement. The old listener can still be in TIME_WAIT on the
/// same port, so SO_REUSEADDR must be set before bind; otherwise the
/// replacement fails with EADDRINUSE and the UI stays on "Connecting".
///
/// A Windows host with Hyper-V/WinNAT excluded port ranges can reject the
/// configured port with `PermissionDenied` (WSAEACCES, os error 10013), and a
/// stale or unrelated process can own it with `AddrInUse`. Those two errors
/// are recoverable: try nearby ports and finally let the OS choose an
/// ephemeral port. Every other bind failure still aborts startup, and the
/// listener remains loopback-only unless LAN sharing was explicitly enabled.
fn bind_mixed_listener(
    scope: ListenerScope,
    local_port: u16,
) -> Result<BoundMixedListener, String> {
    if local_port == 0 {
        let (listeners, bind_label) = bind_mixed_listener_once(scope, 0)
            .map_err(|error| format!("cannot bind {}:0: {error}", scope.bind_label()))?;
        let port = listeners
            .first()
            .ok_or_else(|| String::from("listener set was empty"))?
            .local_addr()
            .map_err(|error| {
                format!(
                    "cannot read the bound {}:0 address: {error}",
                    scope.bind_label()
                )
            })?
            .port();
        return Ok(BoundMixedListener {
            listeners,
            bind_label,
            port,
            fallback_from: None,
            fallback_error: None,
        });
    }

    let first_error = match bind_mixed_listener_once(scope, local_port) {
        Ok((listeners, bind_label)) => {
            return Ok(BoundMixedListener {
                listeners,
                bind_label,
                port: local_port,
                fallback_from: None,
                fallback_error: None,
            });
        }
        Err(error) if fallback_eligible(&error) => error,
        Err(error) => {
            return Err(format!(
                "cannot bind {}:{local_port}: {error}",
                scope.bind_label()
            ));
        }
    };

    let mut last_error = first_error.to_string();
    for offset in 1..=LISTENER_FALLBACK_ATTEMPTS {
        let Some(candidate) = local_port.checked_add(offset) else {
            break;
        };
        if candidate == 0 {
            continue;
        }
        match bind_mixed_listener_once(scope, candidate) {
            Ok((listeners, bind_label)) => {
                return Ok(BoundMixedListener {
                    listeners,
                    bind_label,
                    port: candidate,
                    fallback_from: Some(local_port),
                    fallback_error: Some(first_error.to_string()),
                });
            }
            Err(error) if fallback_eligible(&error) => {
                last_error = error.to_string();
            }
            Err(error) => {
                last_error = error.to_string();
                break;
            }
        }
    }

    match bind_mixed_listener_once(scope, 0) {
        Ok((listeners, bind_label)) => {
            let port = listeners
                .first()
                .ok_or_else(|| String::from("listener set was empty"))?
                .local_addr()
                .map_err(|error| {
                    format!(
                        "cannot read the ephemeral {} listener address: {error}",
                        scope.bind_label()
                    )
                })?
                .port();
            Ok(BoundMixedListener {
                listeners,
                bind_label,
                port,
                fallback_from: Some(local_port),
                fallback_error: Some(first_error.to_string()),
            })
        }
        Err(error) => Err(format!(
            "cannot bind {}:{local_port}: {first_error}; no fallback port was available ({last_error}; ephemeral: {error})",
            scope.bind_label()
        )),
    }
}

/// Rebind the listener at exactly the port a live session already announced.
/// Route rebuilds must not move the proxy port: Direct L3 bridge, the LAN URL, and the
/// Android host keep targeting the port negotiated when the session started.
fn bind_mixed_listener_exact(
    scope: ListenerScope,
    local_port: u16,
) -> Result<BoundMixedListener, String> {
    if local_port == 0 {
        return Err(String::from(
            "cannot rebuild the route while the engine listener uses an ephemeral port",
        ));
    }
    match bind_mixed_listener_once(scope, local_port) {
        Ok((listeners, bind_label)) => Ok(BoundMixedListener {
            listeners,
            bind_label,
            port: local_port,
            fallback_from: None,
            fallback_error: None,
        }),
        Err(error) => Err(format!(
            "cannot rebind the engine listener on {}:{local_port}: {error}",
            scope.bind_label()
        )),
    }
}

fn fallback_eligible(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

fn bind_mixed_listener_once(
    scope: ListenerScope,
    local_port: u16,
) -> io::Result<(Vec<tokio::net::TcpListener>, &'static str)> {
    match scope {
        ListenerScope::Lan => {
            // A single dual-stack IPv6 wildcard accepts both IPv4-mapped and
            // native IPv6 LAN clients. Hosts without usable IPv6 fall back to
            // the IPv4 wildcard on the same candidate port.
            match bind_lan_dual_stack(local_port) {
                Ok(listener) => Ok((vec![listener], "[::]")),
                Err(ipv6_error) if ipv6_error.kind() == io::ErrorKind::AddrInUse => Err(ipv6_error),
                Err(_) => {
                    let listener = bind_tcp_listener(
                        socket2::Domain::IPV4,
                        SocketAddr::from((Ipv4Addr::UNSPECIFIED, local_port)),
                    )?;
                    Ok((vec![listener], "0.0.0.0"))
                }
            }
        }
        ListenerScope::Loopback => {
            let ipv4 = bind_tcp_listener(
                socket2::Domain::IPV4,
                SocketAddr::from((Ipv4Addr::LOCALHOST, local_port)),
            )?;
            let port = ipv4.local_addr()?.port();
            let mut listeners = vec![ipv4];
            if let Ok(ipv6) = bind_ipv6_loopback_listener(port) {
                listeners.push(ipv6);
            }
            Ok((listeners, "127.0.0.1"))
        }
    }
}

/// Bind `[::1]` with `IPV6_V6ONLY` so it never conflicts with the IPv4
/// loopback listener on hosts where dual-stack IPv6 sockets default to
/// accepting IPv4-mapped connections.
fn bind_ipv6_loopback_listener(port: u16) -> io::Result<tokio::net::TcpListener> {
    let address = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    let listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(listener)
}

fn bind_lan_dual_stack(local_port: u16) -> io::Result<tokio::net::TcpListener> {
    let address = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, local_port));
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_only_v6(false)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    let listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(listener)
}

fn bind_tcp_listener(
    domain: socket2::Domain,
    address: SocketAddr,
) -> io::Result<tokio::net::TcpListener> {
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    let listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(listener)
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

/// Build an independent connector for the secondary proxy listener.
pub(crate) fn build_secondary_connector(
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
        Protocol::Trojan => build_trojan_connector(profile, bind_ip),
        Protocol::Shadowsocks => build_shadowsocks_connector(profile, bind_ip)
            .map(|route| Arc::new(route) as Arc<dyn OutboundConnector>),
    }
}

/// Build the routed connector and DNS interceptor for the privileged worker
/// from the stdin JSON handshake.
pub(crate) fn build_bridge_context_from_config(
    config: &DirectBridgeConfig,
    events: EventSender,
    traffic: Arc<TrafficCounters>,
) -> Result<Arc<DirectBridgeContext>, String> {
    #[cfg(target_os = "linux")]
    if let Some(interface) = config.interface_name.as_deref() {
        outbound_iface::set_interface_name(interface)
            .map_err(|error| format!("cannot pin worker sockets to {interface}: {error}"))?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = config.interface_name.as_deref();
    let connector = build_connector_with(
        &config.profile,
        config.outbound_bind,
        Arc::clone(&traffic),
        None,
    )?;
    let policy =
        RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&config.routing)));
    let routed = wrap_with_routing(
        connector,
        policy.clone(),
        config.outbound_bind,
        events.clone(),
    );
    let dns = tun_dns::DnsIntercept {
        address: tun_mode::DNS_ADDRESS,
        upstream: config.dns_server,
        upstream_secondary: config.dns_server_secondary,
        policy,
        cache: Arc::new(DnsCache::new(1024)),
        upstream_pool: Arc::new(tun_dns::DnsUpstreamPool::new()),
        split_dns: config.split_dns_rules.clone(),
    };
    Ok(Arc::new(DirectBridgeContext::new(
        routed,
        dns,
        events,
        traffic,
        config.block_quic,
        config.block_ipv6,
    )))
}

/// Probe a node through its actual proxy transport using the same two-phase
/// latency measurement as Profiles and the Bulk Tester.
pub fn probe_proxy_profile(profile: &Profile) -> Result<u32, String> {
    probe_proxy_profile_metrics(profile, false).map(|metrics| metrics.latency_ms)
}

/// Named diagnostic for a Cloudflare origin-failure status (520-526). These
/// codes mean the CDN edge answered a handshake or probe but its origin
/// failed, so the node is unusable — never a local configuration fault.
fn cloudflare_diagnostic(code: u16) -> Option<String> {
    if code == 525 {
        return Some(String::from(
            "Origin SSL handshake failed (Cloudflare 525) — check server SSL/SNI or retry",
        ));
    }
    let label = match code {
        520 => "Unknown Error",
        521 => "Web Server Is Down",
        522 => "Origin Connection Timed Out",
        523 => "Origin Is Unreachable",
        524 => "A Timeout Occurred",
        526 => "Invalid SSL Certificate",
        _ => return None,
    };
    Some(format!(
        "Cloudflare {code} ({label}): the CDN front accepted the connection but the origin failed — this node/CDN is down"
    ))
}

/// Extract a Cloudflare 520-526 status from an error string, requiring an
/// HTTP-ish context so port numbers or byte counts that merely contain those
/// digits (`52025`, `1520 ms`) never match.
fn cloudflare_status_in(message: &str) -> Option<u16> {
    const CONTEXTS: [&str; 4] = ["HTTP/", "HTTP error:", "status ", "Status "];
    for code in 520..=526u16 {
        let needle = code.to_string();
        let mut search_from = 0;
        while let Some(found) = message[search_from..].find(&needle) {
            let start = search_from + found;
            let end = start + needle.len();
            let before_ok = message[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_digit());
            let after_ok = message[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_digit());
            if before_ok && after_ok {
                // The status must sit close behind an HTTP context marker,
                // as in `HTTP/1.1 520 …` or `HTTP error: 521 …`.
                let window: String = message[..start]
                    .chars()
                    .rev()
                    .take(24)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                if CONTEXTS.iter().any(|context| window.contains(context)) {
                    return Some(code);
                }
            }
            search_from = end;
        }
    }
    None
}

/// Extract an HTTP status code (4xx/5xx) from a transport error string.
///
/// `h2` formats an unknown HTTP/2 response status as
/// `h2: unexpected response status 521 <unknown status code>`, while
/// WebSocket/HTTP layers use `HTTP/1.1 521` or `HTTP error: 521`. Requiring
/// an HTTP context and exactly three digits avoids matching ports, byte
/// counts, or elapsed milliseconds.
fn http_status_code_in(message: &str) -> Option<u16> {
    const CONTEXTS: [&str; 5] = ["HTTP/", "HTTP error:", "HTTP ", "status ", "Status "];
    let bytes = message.as_bytes();
    let mut index = 0;
    while index + 2 < bytes.len() {
        if !bytes[index].is_ascii_digit() || (index > 0 && bytes[index - 1].is_ascii_digit()) {
            index += 1;
            continue;
        }
        let mut end = index;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end - index == 3
            && (end == bytes.len() || !bytes[end].is_ascii_digit())
            && let Ok(code) = message[index..end].parse::<u16>()
            && (400..=599).contains(&code)
        {
            let window: String = message[..index]
                .chars()
                .rev()
                .take(24)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if CONTEXTS.iter().any(|context| window.contains(context)) {
                return Some(code);
            }
        }
        index = end;
    }
    None
}

/// Origin-side HTTP statuses that should be treated as an origin/tunnel
/// failure rather than a local routing failure.
fn origin_http_status_in(message: &str) -> Option<u16> {
    http_status_code_in(message).filter(|code| matches!(code, 404 | 500..=526))
}

/// Whether an error string is an origin-side HTTP failure (Cloudflare
/// 520-526, HTTP 500, or HTTP 404) rather than a local routing failure.
fn error_text_is_origin_http_failure(message: &str) -> bool {
    if cloudflare_status_in(message).is_some() || origin_http_status_in(message).is_some() {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    lower.contains("http error: 500")
        || lower.contains("http/1.1 500")
        || lower.contains("500 internal server error")
        || lower.contains("http/1.1 404")
        || lower.contains("404 not found")
}

/// Actionable hint for an origin-side HTTP failure, without discarding the
/// safe host/path/ALPN diagnostics already present in the raw error.
fn origin_http_hint(message: &str) -> Option<String> {
    if let Some(code) = cloudflare_status_in(message).or(origin_http_status_in(message)) {
        if code == 404 {
            return Some(String::from(
                "Server/origin returned 404 Not Found — check the profile path/Host or switch node",
            ));
        }
        if code == 500 {
            return Some(String::from(
                "Server/origin returned 500 Internal Server Error — retry later or switch node",
            ));
        }
        if code == 502 {
            return Some(String::from(
                "Server/proxy returned 502 Bad Gateway — check WS Host/Path or server status",
            ));
        }
        if code == 503 || code == 504 {
            return Some(format!(
                "Server/origin returned {code} — retry later or switch node"
            ));
        }
        return cloudflare_diagnostic(code);
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("http error: 500")
        || lower.contains("http/1.1 500")
        || lower.contains("500 internal server error")
    {
        return Some(String::from(
            "Server/origin returned 500 Internal Server Error — retry later or switch node",
        ));
    }
    None
}

/// Whether a tunneled-DNS exchange failed because the upstream proxy tunnel
/// itself is broken (origin HTTP error, handshake failure, closed h2 stream,
/// or reset connection), rather than because the DNS resolver answered with
/// NXDOMAIN/SERVFAIL or a timeout.
pub(crate) fn error_text_is_upstream_transport_failure(message: &str) -> bool {
    if http_status_code_in(message).is_some_and(|code| (400..=599).contains(&code)) {
        return true;
    }
    let lower = message.to_ascii_lowercase();
    error_text_is_h2_stream_closed(message)
        || lower.contains("unexpected response status")
        || lower.contains("connection reset")
        || lower.contains("reset by peer")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("handshake")
        || lower.contains("bad gateway")
        || lower.contains("service unavailable")
        || lower.contains("cloudflare ")
}

fn error_text_is_h2_stream_closed(message: &str) -> bool {
    message
        .to_ascii_lowercase()
        .contains("h2 send stream closed")
}

/// Record an error observed after a connector returned a stream (gRPC/h2
/// resolves its response headers lazily on the first read/write, so connect()
/// alone cannot see an origin 521). Returns true when the error is an origin
/// HTTP failure and the backoff was armed.
fn record_origin_stream_error(backoff: &OriginBackoff, message: &str) -> bool {
    if error_text_is_origin_http_failure(message) {
        if origin_http_status_in(message) == Some(525) || cloudflare_status_in(message) == Some(525)
        {
            note_cloudflare_525();
        } else {
            note_origin_http_failure();
        }
        backoff.note_origin_failure();
        true
    } else if error_text_is_h2_stream_closed(message) {
        note_origin_http_failure();
        backoff.note_origin_failure();
        true
    } else {
        backoff.note_other_failure();
        false
    }
}

fn annotate_stream_error(backoff: &OriginBackoff, error: io::Error) -> io::Error {
    let raw = error.to_string();
    let origin_failure = error_text_is_origin_http_failure(&raw);
    record_origin_stream_error(backoff, &raw);
    let message = if origin_failure {
        format_connect_error_message(&raw)
    } else if error_text_is_h2_stream_closed(&raw) {
        format!(
            "{raw} | gRPC/HTTP2 stream closed by the server; pooled session evicted and retry throttled"
        )
    } else {
        raw
    };
    io::Error::new(error.kind(), message)
}

/// Wraps a returned outbound stream so lazy gRPC/h2 response failures arm the
/// same origin cooldown and actionable hint as connect-time failures.
struct OriginAwareStream {
    inner: BoxedStream,
    backoff: Arc<OriginBackoff>,
}

impl AsyncRead for OriginAwareStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.backoff.note_success();
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(annotate_stream_error(&this.backoff, error)))
            }
            other => other,
        }
    }
}

impl AsyncWrite for OriginAwareStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(annotate_stream_error(&this.backoff, error)))
            }
            other => other,
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(annotate_stream_error(&this.backoff, error)))
            }
            other => other,
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(annotate_stream_error(&this.backoff, error)))
            }
            other => other,
        }
    }
}

/// Keep the raw WebSocket diagnostics and append the actionable origin hint
/// so engine error logs show both the HTTP status and what to do about it.
fn format_connect_error_message(message: &str) -> String {
    match origin_http_hint(message) {
        Some(hint) => format!("{message} | {hint}"),
        None if error_text_is_h2_stream_closed(message) => format!(
            "{message} | gRPC/HTTP2 stream closed by the server; pooled session evicted and retry throttled"
        ),
        None => message.to_owned(),
    }
}

/// Map a probe/connect error through the Cloudflare diagnostic table when it
/// carries a 520-526 status; otherwise return the message unchanged.
fn map_cloudflare_error(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("hostname mismatch")
        || lower.contains("certificate_verify_failed")
        || lower.contains("cert verification failed")
    {
        return String::from("TLS hostname mismatch — enable Insecure or check SNI");
    }
    if lower.contains("502 bad gateway") || lower.contains("http error: 502") {
        return String::from(
            "Server/proxy returned 502 Bad Gateway — check WS Host/Path or server status",
        );
    }
    origin_http_hint(message).unwrap_or_else(|| message.to_owned())
}

fn probe_failure_message(label: &str, message: String) -> String {
    let lower = message.to_ascii_lowercase();
    let rejected = lower.contains("10054")
        || lower.contains("10061")
        || lower.contains("connection reset")
        || lower.contains("connection refused")
        || lower.contains("forcibly closed");
    if label.starts_with("Shadowsocks") && rejected {
        format!(
            "Shadowsocks server rejected or closed the stream — cipher/password mismatch or expired node: {message}"
        )
    } else {
        message
    }
}

/// Trojan owns its TLS handshake inside the adapter for plain `tcp`. XHTTP and
/// WebSocket use the shared transport chain plus a hand-built Trojan header.
fn build_trojan_connector(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
) -> Result<Arc<dyn OutboundConnector>, String> {
    if matches!(profile.transport, Transport::Xhttp | Transport::Ws) {
        return build_trojan_xhttp_connector(profile, bind_ip);
    }
    if profile.transport != Transport::Tcp {
        return Err(format!(
            "Trojan only supports the tcp, ws, or xhttp transport; {} is not supported",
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
        dialer_for(bind_ip, fragment_tls_client_hello(profile)),
    );
    if let Some(options) = mux_options_for(profile) {
        adapter = adapter.with_mux(options);
    }
    Ok(Arc::new(MeowRoute {
        adapter: Arc::new(adapter),
        label: String::from("Trojan tcp tls"),
        handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
        origin_backoff: Arc::new(OriginBackoff::default()),
        lazy_response: false,
    }))
}

/// Trojan over XHTTP or WebSocket. The adapter has no pluggable transport chain,
/// so this route dials the server, applies TLS/REALITY plus the shared HTTP
/// transport layer, then writes the
/// standard Trojan request header (SHA-224 password hex, CRLF, SOCKS5 target).
fn build_trojan_xhttp_connector(
    profile: &Profile,
    bind_ip: Option<Ipv4Addr>,
) -> Result<Arc<dyn OutboundConnector>, String> {
    let password = profile.credential.trim();
    if password.is_empty() {
        return Err(String::from("Trojan requires a password"));
    }
    let chain = build_transport_chain(profile)?;
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let hex_password = hex_encode(&hasher.finalize());
    Ok(Arc::new(TrojanChainRoute {
        chain,
        server: profile.address.clone(),
        port: profile.port,
        hex_password,
        dialer: dialer_for(bind_ip, fragment_tls_client_hello(profile)),
        handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
        origin_backoff: Arc::new(OriginBackoff::default()),
        lazy_response: matches!(profile.transport, Transport::Grpc | Transport::Http2),
        label: format!(
            "Trojan {} {}",
            profile.transport.display(),
            profile.security.display()
        ),
    }))
}

struct TrojanChainRoute {
    chain: TransportChain,
    server: String,
    port: u16,
    hex_password: String,
    dialer: Arc<dyn TcpDialer>,
    handshake_limiter: Arc<Semaphore>,
    origin_backoff: Arc<OriginBackoff>,
    lazy_response: bool,
    label: String,
}

impl TrojanChainRoute {
    fn header(&self, target: &Target) -> Result<Vec<u8>, ConnectError> {
        let mut header = Vec::with_capacity(self.hex_password.len() + 18 + target.host.len());
        header.extend_from_slice(self.hex_password.as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(0x01);
        match target.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => {
                header.push(0x01);
                header.extend_from_slice(&address.octets());
            }
            Ok(IpAddr::V6(address)) => {
                header.push(0x04);
                header.extend_from_slice(&address.octets());
            }
            Err(_) => {
                let host = target.host.as_bytes();
                let length = u8::try_from(host.len()).map_err(|_| {
                    ConnectError::new(
                        "protocol handshake",
                        "Trojan target hostname exceeds 255 bytes",
                    )
                })?;
                header.push(0x03);
                header.push(length);
                header.extend_from_slice(host);
            }
        }
        header.extend_from_slice(&target.port.to_be_bytes());
        header.extend_from_slice(b"\r\n");
        Ok(header)
    }
}

#[async_trait]
impl OutboundConnector for TrojanChainRoute {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        let dial = timeout(CONNECT_TIMEOUT, async {
            let permit = self
                .handshake_limiter
                .acquire()
                .await
                .map_err(|_| String::from("handshake limiter closed"))?;
            self.origin_backoff.wait().await;
            let raw = self
                .dialer
                .dial(&self.server, self.port, false)
                .await
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((permit, raw))
        })
        .await;
        let (_permit, raw) = match dial {
            Ok(Ok((permit, raw))) => (permit, raw),
            Ok(Err(message)) => {
                self.origin_backoff.note_other_failure();
                return Err(ConnectError::new("protocol handshake", message));
            }
            Err(_) => {
                self.origin_backoff.note_other_failure();
                return Err(ConnectError::new(
                    "protocol handshake",
                    format!("timed out after {}s", CONNECT_TIMEOUT.as_secs()),
                ));
            }
        };
        let stream = self.chain.connect(raw).await.map_err(|error| {
            let raw_message = error.to_string();
            let origin_http = error_text_is_origin_http_failure(&raw_message);
            if origin_http || error_text_is_h2_stream_closed(&raw_message) {
                if origin_http && cloudflare_status_in(&raw_message) == Some(525) {
                    note_cloudflare_525();
                } else {
                    note_origin_http_failure();
                }
                self.origin_backoff.note_origin_failure();
            } else {
                self.origin_backoff.note_other_failure();
            }
            ConnectError::new(
                "protocol handshake",
                format_connect_error_message(&raw_message),
            )
        })?;
        let mut stream: BoxedStream = Box::new(OriginAwareStream {
            inner: Box::new(stream),
            backoff: Arc::clone(&self.origin_backoff),
        });
        let header = self.header(target)?;
        stream
            .write_all(&header)
            .await
            .map_err(|error| ConnectError::new("protocol handshake", error.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|error| ConnectError::new("protocol handshake", error.to_string()))?;
        if !self.lazy_response {
            self.origin_backoff.note_success();
        }
        Ok(stream)
    }

    fn describe(&self) -> String {
        self.label.clone()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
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
        dialer_for(bind_ip, fragment_tls_client_hello(profile)),
    )
    .map_err(|error| format!("Shadowsocks adapter: {error}"))?;
    if let Some(options) = mux_options_for(profile) {
        adapter = adapter.with_mux(options);
    }
    Ok(MeowRoute {
        adapter: Arc::new(adapter),
        label: format!("Shadowsocks tcp {method}"),
        handshake_limiter: Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY)),
        origin_backoff: Arc::new(OriginBackoff::default()),
        lazy_response: false,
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
    if matches!(
        profile.transport,
        Transport::Grpc | Transport::Http2 | Transport::Xhttp
    ) {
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

/// Physical-interface dialer while TUN mode is active, otherwise the same
/// dialer without a bind so every transport socket still gets the shared
/// `TCP_NODELAY`/keepalive policy and the mobile socket-protection hook.
fn dialer_for(bind_ip: Option<Ipv4Addr>, fragment_client_hello: bool) -> Arc<dyn TcpDialer> {
    match bind_ip {
        Some(address) => Arc::new(PhysicalDialer::new(address, fragment_client_hello)),
        None => Arc::new(PhysicalDialer::unbound(fragment_client_hello)),
    }
}

/// Opt-in TLS ClientHello splitting only applies to an outer TLS/REALITY
/// handshake; plain-TCP transports ignore the toggle.
fn fragment_tls_client_hello(profile: &Profile) -> bool {
    profile.tls_client_hello_fragment
        && matches!(profile.security, Security::Tls | Security::Reality)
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
        Transport::Tcp | Transport::Ws | Transport::Grpc | Transport::Http2 | Transport::Xhttp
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
    let dialer: Arc<dyn TcpDialer> = dialer_for(bind_ip, fragment_tls_client_hello(profile));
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
            origin_backoff: Arc::new(OriginBackoff::default()),
            lazy_response: matches!(profile.transport, Transport::Grpc | Transport::Http2),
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
            origin_backoff: Arc::new(OriginBackoff::default()),
            lazy_response: matches!(profile.transport, Transport::Grpc | Transport::Http2),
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
    format_authority(host)
}

/// HTTP `Host` for the WebSocket upgrade.
///
/// The configured `host` wins, then `sni`, then the server address. The
/// standard ports are never appended, and an explicit `:80`/`:443` that
/// matches the dial port is dropped because a CDN virtual host matches the
/// bare name. A non-standard port is included unless `host` already carries
/// one, and a bare IPv6 literal is bracketed.
fn ws_host_header(profile: &Profile) -> String {
    let raw = if !profile.host.trim().is_empty() {
        profile.host.trim()
    } else if !profile.sni.trim().is_empty() {
        profile.sni.trim()
    } else {
        profile.address.trim()
    };
    let (host, explicit_port) = split_authority_port(raw);
    let host = format_authority(host);
    match explicit_port {
        Some(port) if matches!(port, 80 | 443) && port == profile.port => host,
        Some(port) => format!("{host}:{port}"),
        None if matches!(profile.port, 80 | 443) => host,
        None => format!("{host}:{}", profile.port),
    }
}

/// Split an authority into its host and explicit port, keeping IPv6 brackets.
fn split_authority_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return (authority, None);
        };
        let host = &authority[..end + 2];
        let port = authority[end + 2..]
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok());
        return (host, port);
    }
    if authority.parse::<IpAddr>().is_ok() {
        return (authority, None);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => match port.parse::<u16>() {
            Ok(port) => (host, Some(port)),
            Err(_) => (authority, None),
        },
        _ => (authority, None),
    }
}

/// Format a host as an HTTP authority, bracketing a bare IPv6 literal.
fn format_authority(host: &str) -> String {
    if host.starts_with('[') {
        return host.to_owned();
    }
    match host.parse::<IpAddr>() {
        Ok(address) if address.is_ipv6() => format!("[{host}]"),
        _ => host.to_owned(),
    }
}

/// Strip any `:port` from an authority so `:authority` carries the bare
/// hostname. Bracketed IPv6 literals keep their brackets (HTTP/2 requires
/// them); a bare IPv6 literal is detected before the `rsplit_once(':')` split
/// so its colons are never mistaken for a port separator.
fn host_without_port(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return format!("[{}]", &rest[..end]);
    }
    if authority.parse::<IpAddr>().is_ok() {
        return authority.to_owned();
    }
    match authority.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            host.to_owned()
        }
        _ => authority.to_owned(),
    }
}

/// Xray gun service name: `serviceName=` (stored in `path`) with its leading
/// slashes removed, defaulting to `GunService` for a bare `type=grpc`.
fn grpc_service_name(profile: &Profile) -> String {
    let service_name = profile.path.trim().trim_matches('/');
    if service_name.is_empty() {
        String::from("GunService")
    } else {
        service_name.to_owned()
    }
}

/// Exact Xray gun HTTP/2 `:path`: `/{service}/Tun`, or `/TunMulti` when the
/// profile carries `mode=multi`. The method name is case-sensitive.
fn grpc_path(profile: &Profile) -> String {
    let method = if profile.grpc_mode.trim().eq_ignore_ascii_case("multi") {
        "TunMulti"
    } else {
        "Tun"
    };
    format!("/{}/{method}", grpc_service_name(profile))
}

/// HTTP/2 `:authority` for the gRPC transport: bare hostname only (no
/// `:port`), from a non-empty `authority=`, then `sni`, then `address`.
///
/// Xray sends `sni` here for a CDN-fronted server; the edge routes the HTTP/2
/// stream to the origin by `:authority`, while a `:port` or the CDN address
/// itself makes Cloudflare answer an origin error (403/521).
fn grpc_authority(profile: &Profile) -> String {
    let authority = [&profile.grpc_authority, &profile.sni, &profile.address]
        .into_iter()
        .map(|value| value.trim())
        .find(|value| !value.is_empty())
        .unwrap_or_default();
    format_authority(&host_without_port(authority))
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
        // WebSocket uses an HTTP/1.1 Upgrade request. Offering h2 here lets a
        // CDN select HTTP/2 at the ALPN layer, after which the HTTP/1.1
        // upgrade is rejected with 502. The WS layer is HTTP/1.1-only.
        if profile.transport == Transport::Ws {
            config.alpn = vec![String::from("http/1.1")];
        }
        // Xray's XHTTP client offers h2 first and falls back to HTTP/1.1;
        // without an explicit ALPN list the TLS layer advertises nothing and
        // the h2 handshake would fail even though both peers support it.
        if profile.transport == Transport::Xhttp && config.alpn.is_empty() {
            config.alpn = vec![String::from("h2"), String::from("http/1.1")];
        }
        let fingerprint = profile.fingerprint.trim();
        config.fingerprint = if !fingerprint.is_empty() {
            Some(fingerprint.to_owned())
        } else if profile.security == Security::Reality {
            Some(String::from("chrome"))
        } else {
            None
        };

        if profile.security == Security::Reality {
            validate_reality_profile(profile)?;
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
        let authority = grpc_authority(profile);
        chain.push(Box::new(GrpcLayer::new(GrpcConfig {
            service_name: grpc_service_name(profile),
            authority,
            path: Some(grpc_path(profile)),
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
        // Early data is opt-in through the parsed `?ed=` profile field.
        // Profiles without the field keep `max_early_data: 0`, so CDN fronts
        // that reject the early-data header stay on the safe upgrade path.
        // The request path and its query are always preserved byte-for-byte.
        let layer = WsLayer::new(WsConfig {
            path: normalize_ws_path(&profile.path),
            host_header: Some(ws_host_header(profile)),
            // Xray-core's Go websocket dialer sends this UA. Matching it keeps
            // ISP DPI from treating the upgrade as a generic Rust client.
            extra_headers: vec![(
                String::from("User-Agent"),
                String::from("Go-http-client/1.1"),
            )],
            max_early_data: ws_early_data_for_transport(profile),
            diagnostic_alpn: Some(
                if matches!(profile.security, Security::Tls | Security::Reality) {
                    String::from("http/1.1")
                } else {
                    String::from("none")
                },
            ),
            ..WsConfig::default()
        })
        .map_err(|error| format!("WS layer: {error}"))?;
        chain.push(Box::new(layer));
    }

    if profile.transport == Transport::Xhttp {
        let extra = parse_xhttp_extra(profile.xhttp_extra.as_deref())?;
        let path = {
            let path = profile.path.trim();
            if path.is_empty() {
                String::from("/")
            } else if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            }
        };
        let scheme = if profile.security == Security::None {
            "http"
        } else {
            "https"
        };
        chain.push(Box::new(XhttpLayer::new(XhttpConfig {
            path,
            hosts: vec![transport_authority(profile)],
            scheme: String::from(scheme),
            extra_headers: Vec::new(),
            mode: profile.xhttp_mode_value().to_owned(),
            no_grpc_header: false,
            x_padding_bytes: extra.padding,
            http1: xhttp_uses_http1(profile),
            max_post_bytes: extra.max_post_bytes,
            min_post_interval_ms: extra.min_post_interval_ms,
        })));
    }

    Ok(chain)
}

#[derive(Clone, Copy)]
struct XhttpExtraParams {
    padding: Option<(usize, usize)>,
    max_post_bytes: usize,
    min_post_interval_ms: u64,
}

impl Default for XhttpExtraParams {
    fn default() -> Self {
        Self {
            padding: Some((100, 1000)),
            max_post_bytes: 1_000_000,
            min_post_interval_ms: 30,
        }
    }
}

/// Parse the XHTTP `extra=` JSON. Unknown keys are ignored, matching Xray;
/// malformed JSON is a profile error so the UI shows the bad field instead of
/// silently using defaults.
fn parse_xhttp_extra(raw: Option<&str>) -> Result<XhttpExtraParams, String> {
    let mut params = XhttpExtraParams::default();
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(params);
    };
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|error| format!("XHTTP extra is not valid JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| String::from("XHTTP extra must be a JSON object"))?;
    if let Some(value) = object.get("xPaddingBytes").and_then(json_range) {
        let max = value.1.min(meow_transport::xhttp::MAX_X_PADDING_BYTES);
        let min = value.0.min(max);
        params.padding = Some((min, max));
    }
    if let Some(value) = object.get("scMaxEachPostBytes").and_then(json_range) {
        params.max_post_bytes = value.1.clamp(
            meow_transport::xhttp::MIN_POST_BYTES,
            meow_transport::xhttp::MAX_POST_BYTES,
        );
    }
    if let Some(value) = object.get("scMinPostsIntervalMs").and_then(json_range) {
        params.min_post_interval_ms = value.0.min(5_000) as u64;
    }
    Ok(params)
}

fn json_range(value: &serde_json::Value) -> Option<(usize, usize)> {
    match value {
        serde_json::Value::Number(number) => {
            let value = usize::try_from(number.as_u64()?).ok()?;
            Some((value, value))
        }
        serde_json::Value::String(text) => {
            let text = text.trim();
            if let Some((from, to)) = text.split_once('-') {
                let from = from.trim().parse::<usize>().ok()?;
                let to = to.trim().parse::<usize>().ok()?;
                Some((from.min(to), from.max(to)))
            } else {
                let value = text.parse::<usize>().ok()?;
                Some((value, value))
            }
        }
        serde_json::Value::Object(object) => {
            let from = object.get("from").and_then(json_usize)?;
            let to = object.get("to").and_then(json_usize).unwrap_or(from);
            Some((from.min(to), from.max(to)))
        }
        _ => None,
    }
}

fn json_usize(value: &serde_json::Value) -> Option<usize> {
    match value {
        serde_json::Value::Number(number) => usize::try_from(number.as_u64()?).ok(),
        serde_json::Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// Xray uses HTTP/2 whenever TLS/REALITY is present unless ALPN explicitly
/// offers only HTTP/1.1; plain h2c profiles stay on HTTP/1.1.
fn xhttp_uses_http1(profile: &Profile) -> bool {
    match profile.security {
        Security::None => true,
        Security::Tls | Security::Reality => {
            let mut has_h2 = false;
            let mut has_h1 = false;
            for protocol in profile.alpn.split(',') {
                let protocol = protocol.trim();
                if protocol.eq_ignore_ascii_case("h2") {
                    has_h2 = true;
                } else if protocol.eq_ignore_ascii_case("http/1.1") {
                    has_h1 = true;
                }
            }
            has_h1 && !has_h2
        }
    }
}

/// Per-session cache of the resolved proxy-server addresses.
///
/// Android has no desktop-style pre-route server pin, so without this cache
/// every VLESS/VMess flow resolves the server hostname again. A failed lookup
/// is not cached, which made each flow wait on the fallback DNS race again.
#[derive(Default)]
struct ServerAddressPin {
    state: std::sync::Mutex<ServerAddressPinState>,
}

#[derive(Default)]
struct ServerAddressPinState {
    host: String,
    addresses: Vec<IpAddr>,
    expires_at: Option<Instant>,
    consecutive_failures: u32,
}

impl ServerAddressPin {
    fn new() -> Self {
        Self::default()
    }

    fn cached(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.host.eq_ignore_ascii_case(host)
            && !state.addresses.is_empty()
            && state.consecutive_failures < SERVER_ADDRESS_PIN_REFRESH_FAILURES
            && state.expires_at.is_some_and(|expires| now < expires)
        {
            Some(state.addresses.clone())
        } else {
            None
        }
    }

    fn store(&self, host: &str, addresses: Vec<IpAddr>, now: Instant) {
        if addresses.is_empty() {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.host = host.to_owned();
        state.addresses = addresses;
        state.expires_at = Some(now + SERVER_ADDRESS_PIN_TTL);
        state.consecutive_failures = 0;
        SERVER_PINNED.store(true, Ordering::Relaxed);
    }

    fn note_success(&self, host: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.host.eq_ignore_ascii_case(host) {
            state.consecutive_failures = 0;
        }
    }

    fn note_failure(&self, host: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.host.eq_ignore_ascii_case(host) {
            return;
        }
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if state.consecutive_failures >= SERVER_ADDRESS_PIN_REFRESH_FAILURES {
            state.addresses.clear();
            state.expires_at = None;
            state.consecutive_failures = 0;
            SERVER_PINNED.store(false, Ordering::Relaxed);
        }
    }

    fn invalidate(&self, host: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.host.eq_ignore_ascii_case(host) {
            state.addresses.clear();
            state.expires_at = None;
            state.consecutive_failures = 0;
            SERVER_PINNED.store(false, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    fn clear(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.host.clear();
        state.addresses.clear();
        state.expires_at = None;
        state.consecutive_failures = 0;
        SERVER_PINNED.store(false, Ordering::Relaxed);
    }
}

/// Direct dialer that pins every outbound TCP/UDP socket to the physical
/// interface address. Without the bind, Windows may source a tunnel socket
/// from Wintun even though the server bypass route itself is correct.
///
/// An `unbound` instance carries no bind; it still applies the shared socket
/// options and the mobile [`SocketProtector`] hook, so meow-transport sockets
/// are protected before `connect` instead of following the VPN route back into
/// the TUN.
struct PhysicalDialer {
    local_ip: Option<Ipv4Addr>,
    server_pin: ServerAddressPin,
    fragment_client_hello: bool,
}

impl PhysicalDialer {
    fn new(local_ip: Ipv4Addr, fragment_client_hello: bool) -> Self {
        Self {
            local_ip: Some(local_ip),
            server_pin: ServerAddressPin::new(),
            fragment_client_hello,
        }
    }

    fn unbound(fragment_client_hello: bool) -> Self {
        Self {
            local_ip: None,
            server_pin: ServerAddressPin::new(),
            fragment_client_hello,
        }
    }

    fn binds_ipv4(&self) -> bool {
        self.local_ip.is_some() || outbound_iface::local_ipv4().is_some()
    }

    fn bind_addr(&self) -> Option<SocketAddr> {
        self.local_ip
            .or_else(outbound_iface::local_ipv4)
            .map(|address| SocketAddr::new(IpAddr::V4(address), 0))
    }
}

#[async_trait]
impl TcpDialer for PhysicalDialer {
    async fn dial(&self, host: &str, port: u16, _internal: bool) -> io::Result<Box<dyn Stream>> {
        let bind_ip = self.local_ip.or_else(outbound_iface::local_ipv4);
        let stream =
            dial_host_pinned(host, port, bind_ip, DialKind::Proxy, &self.server_pin).await?;
        Ok(self.wrap_stream(stream))
    }

    async fn dial_addr(&self, address: SocketAddr, _internal: bool) -> io::Result<Box<dyn Stream>> {
        let stream = connect_address(address, self.local_ip, DialKind::Proxy).await?;
        Ok(self.wrap_stream(stream))
    }

    async fn dial_udp_conn(
        &self,
        remote: UdpTarget,
        _internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        let (candidates, host) = match &remote {
            UdpTarget::Addr(address) => (vec![*address], None),
            UdpTarget::Name { host, port } => (
                dns::resolve(host.as_str(), *port).await?,
                Some(host.to_string()),
            ),
        };
        note_dial_stage(1);
        let result = self.dial_udp_candidates(candidates, host.as_deref()).await;
        match result {
            Ok(conn) => Ok(conn),
            Err(error) => {
                if let Some(host) = host.as_deref()
                    && is_unreachable_error(&error)
                {
                    dns::invalidate_host(host);
                    note_dial_stage(1);
                    if let UdpTarget::Name { host, port } = &remote {
                        let fresh = dns::resolve(host.as_str(), *port).await?;
                        return self.dial_udp_candidates(fresh, Some(host.as_str())).await;
                    }
                }
                Err(error)
            }
        }
    }

    fn supports_udp(&self) -> bool {
        true
    }
}

impl PhysicalDialer {
    fn wrap_stream(&self, stream: TcpStream) -> Box<dyn Stream> {
        if self.fragment_client_hello {
            Box::new(ClientHelloFragmentStream::new(stream))
        } else {
            Box::new(stream)
        }
    }

    async fn dial_udp_candidates(
        &self,
        candidates: Vec<SocketAddr>,
        host: Option<&str>,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        let mut last_error = None;
        for remote in candidates {
            let loopback = !outbound_iface::should_pin_destination(remote.ip());
            if !loopback && self.binds_ipv4() && !remote.is_ipv4() {
                continue;
            }
            let local = if loopback {
                if remote.is_ipv4() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
                }
            } else if remote.is_ipv4() {
                self.bind_addr()
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            } else {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            };
            let socket = match UdpSocket::bind(local).await {
                Ok(socket) => socket,
                Err(error) => {
                    note_bind_failure();
                    last_error = Some(error);
                    continue;
                }
            };
            if let Err(error) = socket_protect::guard_socket(&socket) {
                note_protect_result(false);
                last_error = Some(error);
                continue;
            }
            note_protect_result(true);
            socket_config::configure_udp_best_effort(&socket);
            if remote.is_ipv4() {
                if let Err(error) = outbound_iface::pin_ipv4(&socket, remote.ip()) {
                    last_error = Some(error);
                    continue;
                }
            } else if let Err(error) = outbound_iface::pin_ipv6(&socket, remote.ip()) {
                last_error = Some(error);
                continue;
            }
            note_dial_context(Some(remote), 4);
            match socket.connect(remote).await {
                Ok(()) => {
                    return Ok(Arc::new(BoundUdpConn { socket, remote }));
                }
                Err(error) => {
                    if error.raw_os_error() == Some(101) {
                        note_enetunreach(Some(remote));
                    }
                    if is_unreachable_error(&error)
                        && let Some(host) = host
                    {
                        dns::demote_address(host, remote.ip());
                    }
                    last_error = Some(error);
                }
            }
        }
        Err(last_error
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no UDP dial candidates")))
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
    origin_backoff: Arc<OriginBackoff>,
    lazy_response: bool,
}

/// Encode a literal destination as an address rather than a domain.
///
/// The meow encoders prefer a non-empty `host` and emit it as a domain name.
/// Sending `2001:db8::6810:84e5` that way would make the upstream server
/// resolve a bogus domain, so literal IPv4 and IPv6 targets populate `dst_ip`
/// and leave `host` empty; real domains keep the host-only form.
fn meow_metadata(target: &Target, network: Network) -> Metadata {
    let mut metadata = Metadata {
        network,
        dst_port: target.port,
        ..Metadata::default()
    };
    match target.host.parse::<IpAddr>() {
        Ok(address) => metadata.dst_ip = Some(address),
        Err(_) => metadata.host = target.host.as_str().into(),
    }
    metadata
}

#[async_trait]
impl OutboundConnector for MeowRoute {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        socket_protect::with_dial_bind_outcome(async {
            let metadata = meow_metadata(target, Network::Tcp);
            let dial = timeout(CONNECT_TIMEOUT, async {
                let _permit = self
                    .handshake_limiter
                    .acquire()
                    .await
                    .map_err(|_| HandshakeAttemptError::LimiterClosed)?;
                self.origin_backoff.wait().await;
                self.adapter
                    .dial_tcp(&metadata)
                    .await
                    .map_err(|error| HandshakeAttemptError::Dial(error.to_string()))
            })
            .await;
            let dial = match dial {
                Ok(Ok(dial)) => dial,
                Ok(Err(HandshakeAttemptError::LimiterClosed)) => {
                    self.origin_backoff.note_other_failure();
                    return Err(ConnectError::new(
                        "protocol handshake",
                        "handshake limiter closed",
                    ));
                }
                Ok(Err(HandshakeAttemptError::Dial(raw_message))) => {
                    let origin_http = error_text_is_origin_http_failure(&raw_message);
                    if origin_http || error_text_is_h2_stream_closed(&raw_message) {
                        if origin_http && cloudflare_status_in(&raw_message) == Some(525) {
                            note_cloudflare_525();
                        } else {
                            note_origin_http_failure();
                        }
                        self.origin_backoff.note_origin_failure();
                    } else {
                        self.origin_backoff.note_other_failure();
                    }
                    let mut message = format_connect_error_message(&raw_message);
                    if error_text_is_enetunreach(&message) {
                        let family = match DIAL_FAMILY.load(Ordering::Relaxed) {
                            1 => "v4",
                            2 => "v6",
                            _ => "unknown",
                        };
                        let stage = match DIAL_STAGE.load(Ordering::Relaxed) {
                            1 => "resolve",
                            2 => "protect",
                            3 => "bind",
                            4 => "connect",
                            5 => "handshake",
                            _ => "unknown",
                        };
                        let protect = if LAST_PROTECT_OK.load(Ordering::Relaxed) {
                            "ok"
                        } else {
                            "fail"
                        };
                        let bind = crate::core::socket_protect::last_bind_outcome();
                        message.push_str(&format!(
                            " [stage=dial:{stage} family={family} net_err=101 protect={protect} bind={bind}]"
                        ));
                    }
                    let message = if self.label.starts_with("Shadowsocks") {
                        probe_failure_message(&self.label, message)
                    } else {
                        message
                    };
                    return Err(ConnectError::new("protocol handshake", message));
                }
                Err(_) => {
                    self.origin_backoff.note_other_failure();
                    return Err(ConnectError::new(
                        "protocol handshake",
                        format!("timed out after {}s", CONNECT_TIMEOUT.as_secs()),
                    ));
                }
            };
            if !self.lazy_response {
                self.origin_backoff.note_success();
            }
            Ok::<BoxedStream, ConnectError>(Box::new(OriginAwareStream {
                inner: Box::new(dial),
                backoff: Arc::clone(&self.origin_backoff),
            }))
        })
        .await
    }

    fn supports_udp(&self) -> bool {
        self.adapter.support_udp()
    }

    async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
        socket_protect::with_dial_bind_outcome(async {
            if !self.adapter.support_udp() {
                return Err(ConnectError::new(
                    "udp",
                    format!(
                        "{} does not support UDP with the selected flow or transport",
                        self.label
                    ),
                ));
            }
            let metadata = meow_metadata(target, Network::Udp);
            let conn = timeout(UDP_CONNECT_TIMEOUT, self.adapter.dial_udp(&metadata))
                .await
                .map_err(|_| {
                    ConnectError::new(
                        "udp handshake",
                        format!("timed out after {}s", UDP_CONNECT_TIMEOUT.as_secs()),
                    )
                })?
                .map_err(|error| ConnectError::new("udp handshake", error.to_string()))?;
            Ok::<BoxedUdp, ConnectError>(Box::new(MeowUdp {
                conn,
                target: target.clone(),
            }))
        })
        .await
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

/// Whether a dial belongs to the proxy/upstream path or a routing-rule direct
/// destination. Direct failures must not feed proxy stall counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DialKind {
    Proxy,
    Direct,
}

/// IPv4-first, duplicate-free dial order. Resolver order is preserved within
/// each family because the system resolver may already rank the fastest edge
/// first. When a physical IPv4 bind is in use (TUN mode), IPv6 candidates
/// cannot be bound and are dropped.
fn dial_candidates(
    addresses: impl IntoIterator<Item = SocketAddr>,
    bind_ip: Option<Ipv4Addr>,
) -> Vec<SocketAddr> {
    let mut candidates = Vec::new();
    for address in addresses {
        if bind_ip.is_some()
            && !address.is_ipv4()
            && outbound_iface::should_pin_destination(address.ip())
        {
            continue;
        }
        if !candidates.contains(&address) {
            candidates.push(address);
        }
    }
    candidates.sort_by_key(|address| !address.is_ipv4());
    candidates
}

fn direct_dial_candidates(mut candidates: Vec<SocketAddr>, kind: DialKind) -> Vec<SocketAddr> {
    if kind == DialKind::Direct && !direct_ipv6_usable() {
        candidates.retain(|address| {
            address.is_ipv4() || !outbound_iface::should_pin_destination(address.ip())
        });
    }
    candidates
}

/// Create, protect, bind, and pin one socket before connecting. The stream is
/// returned with `TCP_NODELAY` set so the protocol handshake and relay never
/// sit in Nagle's queue on a proxy hop.
async fn connect_address(
    address: SocketAddr,
    bind_ip: Option<Ipv4Addr>,
    kind: DialKind,
) -> io::Result<TcpStream> {
    // The explicit physical bind wins, except for loopback destinations, which
    // must stay on the local stack so loopback DNS resolvers and upstream
    // proxies keep working under TUN mode. If a TUN session pinned the physical
    // interface but a caller did not thread its address through, recover it
    // from the shared pin state: setting IP_UNICAST_IF on an unbound socket
    // lets Windows source the SYN from Wintun's lower-metric 198.19.255.1.
    let bind_ip = if !outbound_iface::should_pin_destination(address.ip()) {
        None
    } else {
        bind_ip.or_else(outbound_iface::local_ipv4)
    };
    if bind_ip.is_some() && !address.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            String::from("the physical dialer cannot bind an IPv6 socket"),
        ));
    }
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // A mobile VPN must protect the descriptor before it can route.
    if kind == DialKind::Proxy {
        note_dial_context(Some(address), 2);
    }
    if let Err(error) = socket_protect::guard_socket(&socket) {
        note_protect_result(false);
        return Err(error);
    }
    note_protect_result(true);
    if kind == DialKind::Proxy {
        note_dial_stage(3);
    }
    if let Some(bind_ip) = bind_ip {
        socket
            .bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
            .inspect_err(|_| note_bind_failure())?;
    }
    // In Windows TUN mode the source bind is not enough; the unicast
    // interface option forces the physical NIC even when Wintun owns a
    // matching route. Outside TUN mode both helpers are no-ops.
    if address.is_ipv4() {
        outbound_iface::pin_ipv4(&socket, address.ip())?;
    } else {
        outbound_iface::pin_ipv6(&socket, address.ip())?;
    }
    if kind == DialKind::Proxy {
        note_dial_stage(4);
    }
    let stream = socket.connect(address).await.map_err(|error| {
        if error.raw_os_error() == Some(101) {
            match kind {
                DialKind::Proxy => note_enetunreach(Some(address)),
                DialKind::Direct => note_direct_enetunreach(address),
            }
        }
        if kind == DialKind::Direct && address.is_ipv6() && error.raw_os_error() == Some(101) {
            io::Error::new(error.kind(), format!("IPv6 direct connect: {error}"))
        } else {
            error
        }
    })?;
    stream.set_nodelay(true)?;
    socket_config::configure_tcp_best_effort(&stream);
    Ok(stream)
}

/// Per-attempt budget: fast failover for every raced candidate, but a full
/// 12 s for the only address or the final fallback.
fn dial_attempt_timeout(index: usize, total: usize) -> Duration {
    if index + 1 >= total {
        DIAL_FINAL_ATTEMPT_TIMEOUT
    } else {
        DIAL_ATTEMPT_TIMEOUT
    }
}

/// Happy-eyeballs dial: start the IPv4-first list with a 250 ms stagger. The
/// first success wins and the remaining tasks are aborted, so a blocked CDN
/// edge cannot hold the whole dial. Raced attempts use 4 s; the last
/// candidate gets 12 s so a single-IP or final fallback server is not cut off
/// prematurely.
async fn race_addresses(
    addresses: Vec<SocketAddr>,
    bind_ip: Option<Ipv4Addr>,
    host: Option<&str>,
    kind: DialKind,
) -> io::Result<TcpStream> {
    let mut tasks = tokio::task::JoinSet::new();
    let total = addresses.len();
    let host = host.map(str::to_owned);
    let bind_outcome = socket_protect::current_dial_bind_outcome();
    for (index, address) in addresses.into_iter().enumerate() {
        let attempt_timeout = dial_attempt_timeout(index, total);
        let host = host.clone();
        let bind_outcome = bind_outcome.clone();
        tasks.spawn(async move {
            let attempt = async move {
                if index > 0 {
                    tokio::time::sleep(DIAL_STAGGER * index as u32).await;
                }
                let attempt = timeout(attempt_timeout, connect_address(address, bind_ip, kind));
                let result = match attempt.await {
                    Ok(result) => result,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "connect to {address} timed out after {}s",
                            attempt_timeout.as_secs()
                        ),
                    )),
                };
                if let Err(error) = &result
                    && is_unreachable_error(error)
                    && let Some(host) = host.as_deref()
                {
                    dns::demote_address(host, address.ip());
                }
                result
            };
            socket_protect::scope_dial_bind_outcome(bind_outcome, attempt).await
        });
    }
    let mut last_error = None;
    let mut unreachable_error = None;
    let mut direct_ipv4_unreachable = None;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(stream)) => {
                tasks.abort_all();
                return Ok(stream);
            }
            Ok(Err(error)) => {
                if is_unreachable_error(&error) {
                    if kind == DialKind::Direct
                        && !error.to_string().contains("IPv6 direct connect")
                    {
                        direct_ipv4_unreachable = Some(error);
                    } else {
                        unreachable_error = Some(error);
                    }
                } else {
                    last_error = Some(error);
                }
            }
            Err(error) => {
                last_error = Some(io::Error::other(format!("dial task failed: {error}")));
            }
        }
    }
    // For proxy dials, surface a routing-family error so dial_host performs
    // its bounded re-resolve. For direct dials, prefer a real IPv4 failure
    // over an expected IPv6 ENETUNREACH so IPv4 errors are never hidden.
    let error = if kind == DialKind::Direct {
        last_error.or(direct_ipv4_unreachable).or(unreachable_error)
    } else {
        unreachable_error.or(last_error)
    };
    Err(error
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no dial address available")))
}

/// Resolve, race both families, demote unreachable families, and on a total
/// routing-family failure invalidate the cache and re-resolve once.
async fn dial_host(
    host: &str,
    port: u16,
    bind_ip: Option<Ipv4Addr>,
    kind: DialKind,
) -> io::Result<TcpStream> {
    if kind == DialKind::Proxy {
        note_dial_stage(1);
    }
    let resolved = dns::resolve(host, port).await?;
    let mut candidates = direct_dial_candidates(dial_candidates(resolved, bind_ip), kind);
    if candidates.is_empty() {
        if kind == DialKind::Direct && !direct_ipv6_usable() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "IPv6 is unavailable on the physical network",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address available for {host}:{port}"),
        ));
    }
    prioritize_demoted_families(&mut candidates, &dns::demoted_addresses(host));
    let first = race_addresses(candidates, bind_ip, Some(host), kind).await;
    if let Err(error) = &first
        && is_unreachable_error(error)
    {
        if kind == DialKind::Direct && direct_ipv6_unavailable(activity_clock_ms()) {
            return first;
        }
        dns::invalidate_host(host);
        if kind == DialKind::Proxy {
            note_dial_stage(1);
        }
        let fresh = dns::resolve(host, port).await?;
        let fresh_candidates = direct_dial_candidates(dial_candidates(fresh, bind_ip), kind);
        if !fresh_candidates.is_empty() {
            return race_addresses(fresh_candidates, bind_ip, Some(host), kind).await;
        }
    }
    first
}

/// Resolve the proxy server once per session, reuse the pinned addresses for
/// every flow, and refresh only on TTL expiry, an unreachable-family failure,
/// or repeated connect failures. A network-handle change rebuilds the route
/// (and therefore this dialer/pin), so handoffs resolve cleanly.
async fn dial_host_pinned(
    host: &str,
    port: u16,
    bind_ip: Option<Ipv4Addr>,
    kind: DialKind,
    pin: &ServerAddressPin,
) -> io::Result<TcpStream> {
    if kind == DialKind::Proxy {
        note_dial_stage(1);
    }
    let now = Instant::now();
    let (resolved, from_pin) = match pin.cached(host, now) {
        Some(addresses) => (
            addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect::<Vec<_>>(),
            true,
        ),
        None => (dns::resolve(host, port).await?, false),
    };
    if !from_pin {
        pin.store(host, resolved.iter().map(SocketAddr::ip).collect(), now);
    }
    let mut candidates = direct_dial_candidates(dial_candidates(resolved, bind_ip), kind);
    if candidates.is_empty() {
        if kind == DialKind::Direct && !direct_ipv6_usable() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "IPv6 is unavailable on the physical network",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address available for {host}:{port}"),
        ));
    }
    prioritize_demoted_families(&mut candidates, &dns::demoted_addresses(host));
    let first = race_addresses(candidates, bind_ip, Some(host), kind).await;
    if let Err(error) = &first
        && is_unreachable_error(error)
    {
        if kind == DialKind::Direct && direct_ipv6_unavailable(activity_clock_ms()) {
            return first;
        }
        pin.invalidate(host);
        dns::invalidate_host(host);
        if kind == DialKind::Proxy {
            note_dial_stage(1);
        }
        let fresh = dns::resolve(host, port).await?;
        pin.store(
            host,
            fresh.iter().map(SocketAddr::ip).collect(),
            Instant::now(),
        );
        let fresh_candidates = direct_dial_candidates(dial_candidates(fresh, bind_ip), kind);
        if !fresh_candidates.is_empty() {
            let result = race_addresses(fresh_candidates, bind_ip, Some(host), kind).await;
            match &result {
                Ok(_) => pin.note_success(host),
                Err(_) => pin.note_failure(host),
            }
            return result;
        }
    }
    match &first {
        Ok(_) => pin.note_success(host),
        Err(_) => pin.note_failure(host),
    }
    first
}

/// Resolve and dial with IPv4-first failover.
async fn connect_tcp(
    host: &str,
    port: u16,
    bind_ip: Option<Ipv4Addr>,
    kind: DialKind,
) -> io::Result<TcpStream> {
    let bind_ip = bind_ip.or_else(outbound_iface::local_ipv4);
    dial_host(host, port, bind_ip, kind).await
}

/// Keep IPv4-first ordering among healthy candidates, but move families that
/// recently returned ENETUNREACH/EHOSTUNREACH behind the working family.
fn prioritize_demoted_families(candidates: &mut [SocketAddr], demoted: &[IpAddr]) {
    if !demoted.is_empty() {
        candidates.sort_by_key(|address| (demoted.contains(&address.ip()), !address.is_ipv4()));
    }
}

fn direct_connect_error(error: io::Error) -> ConnectError {
    let message = error.to_string();
    if message.contains("IPv6 is unavailable")
        || (message.contains("IPv6 direct connect") && error_text_is_enetunreach(&message))
    {
        ConnectError::expected("direct connect", message)
    } else {
        ConnectError::new("direct connect", message)
    }
}

/// Dial one destination without the tunnel.
///
/// `bind_ip` is the physical interface address of a TUN session: a direct
/// socket must leave through the physical NIC, otherwise the TUN adapter that
/// carries the tunnel would capture it and loop it back into the listener.
async fn direct_connect(
    target: &Target,
    bind_ip: Option<Ipv4Addr>,
) -> Result<BoxedStream, ConnectError> {
    let literal_loopback = target
        .host
        .parse::<IpAddr>()
        .is_ok_and(|address| !outbound_iface::should_pin_destination(address));
    if !literal_loopback
        && target.host.parse::<std::net::Ipv6Addr>().is_ok()
        && !direct_ipv6_usable()
    {
        return Err(ConnectError::expected(
            "direct connect",
            "IPv6 is unavailable on the physical network (cached)",
        ));
    }
    let stream = timeout(
        CONNECT_TIMEOUT,
        connect_tcp(target.host.as_str(), target.port, bind_ip, DialKind::Direct),
    )
    .await
    .map_err(|_| {
        ConnectError::new(
            "direct connect",
            format!("timed out after {}s", CONNECT_TIMEOUT.as_secs()),
        )
    })?
    .map_err(direct_connect_error)?;
    socket_config::configure_tcp_best_effort(&stream);
    Ok(Box::new(stream))
}

/// One direct UDP association: a connected socket plus the target it was bound
/// to, so the bridge can report the source address the tunnel would have
/// carried.
struct DirectUdp {
    socket: UdpSocket,
    target: Target,
}

#[async_trait]
impl OutboundUdp for DirectUdp {
    async fn send(&self, payload: &[u8]) -> Result<(), ConnectError> {
        self.socket
            .send(payload)
            .await
            .map(|_| ())
            .map_err(|error| ConnectError::new("direct udp", error.to_string()))
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError> {
        let read = self
            .socket
            .recv(buffer)
            .await
            .map_err(|error| ConnectError::new("direct udp", error.to_string()))?;
        Ok((read, self.target.clone()))
    }
}

/// Open a direct UDP association for a `Direct` rule.
async fn direct_udp(target: &Target, bind_ip: Option<Ipv4Addr>) -> Result<BoxedUdp, ConnectError> {
    let bind_ip = bind_ip.or_else(outbound_iface::local_ipv4);
    let literal_loopback = target
        .host
        .parse::<IpAddr>()
        .is_ok_and(|address| !outbound_iface::should_pin_destination(address));
    if !literal_loopback
        && target.host.parse::<std::net::Ipv6Addr>().is_ok()
        && !direct_ipv6_usable()
    {
        return Err(ConnectError::expected(
            "direct udp connect",
            "IPv6 is unavailable on the physical network (cached)",
        ));
    }
    let remote = match target.host.parse::<IpAddr>() {
        Ok(address) => SocketAddr::new(address, target.port),
        Err(_) => {
            let addresses = dns::resolve(target.host.as_str(), target.port)
                .await
                .map_err(|error| {
                    ConnectError::new(
                        "direct udp resolve",
                        format!("cannot resolve {}: {error}", target.host),
                    )
                })?;
            let mut chosen = None;
            for address in addresses {
                // A physical bind can only carry IPv4, so skip non-loopback
                // IPv6 candidates when TUN mode pinned the source address.
                // Direct IPv6 is also skipped while the physical network is
                // known IPv4-only; loopback always keeps its local stack.
                if outbound_iface::should_pin_destination(address.ip())
                    && (bind_ip.is_some() || !direct_ipv6_usable())
                    && !address.is_ipv4()
                {
                    continue;
                }
                chosen = Some(address);
                break;
            }
            chosen.ok_or_else(|| {
                if !direct_ipv6_usable() {
                    ConnectError::expected(
                        "direct udp resolve",
                        "IPv6 is unavailable on the physical network",
                    )
                } else {
                    ConnectError::new(
                        "direct udp resolve",
                        format!("{} has no usable address", target.host),
                    )
                }
            })?
        }
    };
    direct_udp_remote(target, remote, bind_ip).await
}

async fn direct_udp_remote(
    target: &Target,
    remote: SocketAddr,
    bind_ip: Option<Ipv4Addr>,
) -> Result<BoxedUdp, ConnectError> {
    let loopback = !outbound_iface::should_pin_destination(remote.ip());
    let physical_bind = if loopback { None } else { bind_ip };
    if physical_bind.is_some() && remote.is_ipv6() {
        return Err(ConnectError::new(
            "direct udp bind",
            "physical IPv4 bind cannot carry IPv6 UDP",
        ));
    }
    let local = match remote {
        SocketAddr::V4(_) => SocketAddr::new(
            physical_bind
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            0,
        ),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(local).await.map_err(|error| {
        note_bind_failure();
        ConnectError::new("direct udp bind", error.to_string())
    })?;
    socket_protect::guard_socket(&socket)
        .map_err(|error| ConnectError::new("direct udp protect", error.to_string()))?;
    socket_config::configure_udp_best_effort(&socket);
    if remote.is_ipv4() {
        outbound_iface::pin_ipv4(&socket, remote.ip())
            .map_err(|error| ConnectError::new("direct udp interface", error.to_string()))?;
    } else {
        outbound_iface::pin_ipv6(&socket, remote.ip())
            .map_err(|error| ConnectError::new("direct udp interface", error.to_string()))?;
    }
    if let Err(error) = socket.connect(remote).await {
        if error.raw_os_error() == Some(101) {
            note_direct_enetunreach(remote);
        }
        return Err(if remote.is_ipv6() && error.raw_os_error() == Some(101) {
            ConnectError::expected(
                "direct udp connect",
                format!("IPv6 direct connect: {error}"),
            )
        } else {
            ConnectError::new("direct udp connect", error.to_string())
        });
    }
    Ok(Box::new(DirectUdp {
        socket,
        target: Target::new(remote.ip().to_string(), target.port)?,
    }))
}

/// Resolve a Direct-matched destination through configured local/direct DNS
/// (never the OS resolver), then dial the resulting addresses with the normal
/// Happy-Eyeballs race and one bounded retry on an unreachable family.
async fn direct_connect_configured(
    target: &Target,
    bind_ip: Option<Ipv4Addr>,
    resolver: &dns::ConfiguredResolver,
) -> Result<BoxedStream, ConnectError> {
    if target.host.parse::<IpAddr>().is_ok() {
        return direct_connect(target, bind_ip).await;
    }
    let bind_ip = bind_ip.or_else(outbound_iface::local_ipv4);
    let stream = timeout(CONNECT_TIMEOUT, async {
        let addresses = resolver.resolve_direct(&target.host, target.port).await?;
        let mut candidates =
            direct_dial_candidates(dial_candidates(addresses, bind_ip), DialKind::Direct);
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no usable direct address for {}:{}",
                    target.host, target.port
                ),
            ));
        }
        prioritize_demoted_families(&mut candidates, &dns::demoted_addresses(&target.host));
        let first = race_addresses(candidates, bind_ip, Some(&target.host), DialKind::Direct).await;
        if let Err(error) = &first
            && is_unreachable_error(error)
        {
            if direct_ipv6_unavailable(activity_clock_ms()) {
                return Err(io::Error::new(error.kind(), error.to_string()));
            }
            resolver.invalidate(&target.host);
            let fresh = resolver.resolve_direct(&target.host, target.port).await?;
            let fresh_candidates =
                direct_dial_candidates(dial_candidates(fresh, bind_ip), DialKind::Direct);
            if !fresh_candidates.is_empty() {
                return race_addresses(
                    fresh_candidates,
                    bind_ip,
                    Some(&target.host),
                    DialKind::Direct,
                )
                .await;
            }
        }
        first
    })
    .await
    .map_err(|_| {
        ConnectError::new(
            "direct connect",
            format!("timed out after {}s", CONNECT_TIMEOUT.as_secs()),
        )
    })?
    .map_err(direct_connect_error)?;
    socket_config::configure_tcp_best_effort(&stream);
    Ok(Box::new(stream))
}

async fn direct_udp_configured(
    target: &Target,
    bind_ip: Option<Ipv4Addr>,
    resolver: &dns::ConfiguredResolver,
) -> Result<BoxedUdp, ConnectError> {
    if target.host.parse::<IpAddr>().is_ok() {
        return direct_udp(target, bind_ip).await;
    }
    let bind_ip = bind_ip.or_else(outbound_iface::local_ipv4);
    let addresses = resolver
        .resolve_direct(&target.host, target.port)
        .await
        .map_err(|error| {
            ConnectError::new(
                "direct udp resolve",
                format!(
                    "cannot resolve {} through configured DNS: {error}",
                    target.host
                ),
            )
        })?;
    let mut chosen = None;
    for address in addresses {
        if outbound_iface::should_pin_destination(address.ip())
            && (bind_ip.is_some() || !direct_ipv6_usable())
            && !address.is_ipv4()
        {
            continue;
        }
        chosen = Some(address);
        break;
    }
    let remote = chosen.ok_or_else(|| {
        if !direct_ipv6_usable() {
            ConnectError::expected(
                "direct udp resolve",
                "IPv6 is unavailable on the physical network",
            )
        } else {
            ConnectError::new(
                "direct udp resolve",
                format!("{} has no usable address", target.host),
            )
        }
    })?;
    direct_udp_remote(target, remote, bind_ip).await
}

/// Per-destination routing decisions layered over one tunnel.
///
/// The wrapper always holds a live [`RoutingPolicyHandle`], so an update sent
/// while connected can enable rules without rebuilding the route. An empty
/// `ProxyAuto` plan still skips destination sniffing and takes the proxy fast
/// path.
struct RoutingRoute {
    inner: Arc<dyn OutboundConnector>,
    policy: RoutingPolicyHandle,
    /// Physical IPv4 address of a TUN session, reused for direct dials.
    direct_bind: Option<Ipv4Addr>,
    /// Present in Proxy mode: Direct rules use configured local DNS and
    /// family-pinned Proxy rules resolve remotely through the tunnel.
    proxy_dns: Option<dns::ConfiguredResolver>,
    events: EventSender,
}

impl RoutingRoute {
    fn note(&self, level: LogLevel, message: String) {
        log(&self.events, level, "ROUTING", message);
    }

    /// Name the rule a decision came from, or the fallback policy.
    fn rule_label(&self, policy: &CompiledRoutingPolicy, index: Option<usize>) -> String {
        policy.rule_label(index)
    }

    fn blocked(
        &self,
        policy: &CompiledRoutingPolicy,
        target: &Target,
        index: Option<usize>,
    ) -> ConnectError {
        let message = format!(
            "{} blocked by {}",
            target.authority(),
            self.rule_label(policy, index)
        );
        self.note(LogLevel::Warn, message.clone());
        ConnectError::new("routing", message)
    }

    /// Resolve a family-pinned Proxy rule through the tunnel to the configured
    /// remote resolver (or the matching Split DNS override). The local OS
    /// resolver is never consulted when `proxy_dns` is active.
    async fn pinned_remote(
        &self,
        policy: &CompiledRoutingPolicy,
        target: &Target,
        family: AddressFamily,
        index: Option<usize>,
        resolver: &dns::ConfiguredResolver,
    ) -> Result<Target, ConnectError> {
        if target.host.parse::<IpAddr>().is_ok() {
            return pin_to_family(target, family).await;
        }
        let (primary, secondary) = resolver.servers_for(&target.host);
        let qtype = match family {
            AddressFamily::V4 => tun_dns::TYPE_A,
            AddressFamily::V6 => tun_dns::TYPE_AAAA,
        };
        let mut servers = vec![primary];
        if secondary != primary {
            servers.push(secondary);
        }
        let mut last_error = None;
        for server in servers {
            match tun_dns::resolve_via_connector(
                &self.inner,
                &target.host,
                server,
                qtype,
                Duration::from_millis(900),
            )
            .await
            {
                Ok(addresses) => {
                    if let Some(address) =
                        addresses.into_iter().find(|address| family.wants(*address))
                    {
                        let pinned = Target::new(address.to_string(), target.port)
                            .map_err(|error| ConnectError::new("routing resolve", error.message))?;
                        self.note(
                            LogLevel::Debug,
                            format!(
                                "{} pinned to {} {} via {} (remote DNS {server}).",
                                target.authority(),
                                family.socket_label(),
                                pinned.host,
                                self.rule_label(policy, index)
                            ),
                        );
                        return Ok(pinned);
                    }
                    last_error = Some(format!(
                        "configured remote resolver {server} returned no {} answer",
                        family.record_label()
                    ));
                }
                Err(error) => last_error = Some(error),
            }
        }
        let message = format!(
            "cannot resolve {} through configured remote DNS: {}",
            target.host,
            last_error.unwrap_or_else(|| String::from("no resolver answered"))
        );
        self.note(LogLevel::Warn, message.clone());
        Err(ConnectError::new("routing resolve", message))
    }

    /// Resolve the family-restricted target, logging the pinned literal.
    async fn pinned(
        &self,
        policy: &CompiledRoutingPolicy,
        target: &Target,
        family: AddressFamily,
        index: Option<usize>,
    ) -> Result<Target, ConnectError> {
        let pinned = match pin_to_family(target, family).await {
            Ok(pinned) => pinned,
            Err(error) => {
                self.note(
                    LogLevel::Warn,
                    format!("{} refused: {}", target.authority(), error.message),
                );
                return Err(error);
            }
        };
        if pinned.host != target.host {
            self.note(
                LogLevel::Debug,
                format!(
                    "{} pinned to {} {} via {}.",
                    target.authority(),
                    family.socket_label(),
                    pinned.host,
                    self.rule_label(policy, index)
                ),
            );
        }
        Ok(pinned)
    }

    async fn connect_inner(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedStream, ConnectError> {
        let policy = self.policy.current();
        let (action, index) = policy.action_for_target(&target.host, process);
        match action {
            RouteAction::ProxyAuto => self.inner.connect_with_process(target, process).await,
            RouteAction::ProxyIpv4Only | RouteAction::ProxyIpv6Only => {
                let family = if action == RouteAction::ProxyIpv4Only {
                    AddressFamily::V4
                } else {
                    AddressFamily::V6
                };
                let pinned = match self.proxy_dns.as_ref() {
                    Some(resolver) => {
                        self.pinned_remote(&policy, target, family, index, resolver)
                            .await?
                    }
                    None => self.pinned(&policy, target, family, index).await?,
                };
                self.inner.connect_with_process(&pinned, process).await
            }
            RouteAction::Direct => {
                self.note(
                    LogLevel::Debug,
                    format!(
                        "{} dialed directly by {}.",
                        target.authority(),
                        self.rule_label(&policy, index)
                    ),
                );
                match self.proxy_dns.as_ref() {
                    Some(resolver) => {
                        direct_connect_configured(target, self.direct_bind, resolver).await
                    }
                    None => direct_connect(target, self.direct_bind).await,
                }
            }
            RouteAction::Block => Err(self.blocked(&policy, target, index)),
        }
    }

    async fn connect_udp_inner(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedUdp, ConnectError> {
        let policy = self.policy.current();
        let (action, index) = policy.action_for_target(&target.host, process);
        match action {
            RouteAction::ProxyAuto => self.inner.connect_udp_with_process(target, process).await,
            RouteAction::ProxyIpv4Only | RouteAction::ProxyIpv6Only => {
                let family = if action == RouteAction::ProxyIpv4Only {
                    AddressFamily::V4
                } else {
                    AddressFamily::V6
                };
                let pinned = match self.proxy_dns.as_ref() {
                    Some(resolver) => {
                        self.pinned_remote(&policy, target, family, index, resolver)
                            .await?
                    }
                    None => self.pinned(&policy, target, family, index).await?,
                };
                self.inner.connect_udp_with_process(&pinned, process).await
            }
            RouteAction::Direct => match self.proxy_dns.as_ref() {
                Some(resolver) => direct_udp_configured(target, self.direct_bind, resolver).await,
                None => direct_udp(target, self.direct_bind).await,
            },
            RouteAction::Block => Err(self.blocked(&policy, target, index)),
        }
    }
}

#[async_trait]
impl OutboundConnector for RoutingRoute {
    fn needs_process_lookup(&self) -> bool {
        self.policy.current().has_process_rules()
    }

    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.connect_inner(target, None).await
    }

    async fn connect_with_process(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedStream, ConnectError> {
        self.connect_inner(target, process).await
    }

    async fn connect_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        self.inner.connect(target).await
    }

    async fn connect_direct_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        direct_connect(target, self.direct_bind).await
    }

    fn supports_udp(&self) -> bool {
        let policy = self.policy.current();
        self.inner.supports_udp()
            || policy.default_action == RouteAction::Direct
            || policy.has_direct_rule()
    }

    fn needs_domain_sniff(&self) -> bool {
        self.policy.current().needs_domain_sniff()
    }

    async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
        self.connect_udp_inner(target, None).await
    }

    async fn connect_udp_with_process(
        &self,
        target: &Target,
        process: Option<&ProcessIdentity>,
    ) -> Result<BoxedUdp, ConnectError> {
        self.connect_udp_inner(target, process).await
    }

    fn counts_traffic(&self) -> bool {
        self.inner.counts_traffic()
    }

    async fn shutdown(&self) {
        self.inner.shutdown().await;
    }

    fn describe(&self) -> String {
        format!("{} (routing rules)", self.inner.describe())
    }
}

/// Layer the saved routing policy over the live connector.
fn wrap_with_routing(
    connector: Arc<dyn OutboundConnector>,
    policy: RoutingPolicyHandle,
    direct_bind: Option<Ipv4Addr>,
    events: EventSender,
) -> Arc<dyn OutboundConnector> {
    wrap_with_routing_and_dns(connector, policy, direct_bind, events, None)
}

fn wrap_with_routing_and_dns(
    connector: Arc<dyn OutboundConnector>,
    policy: RoutingPolicyHandle,
    direct_bind: Option<Ipv4Addr>,
    events: EventSender,
    proxy_dns: Option<dns::ConfiguredResolver>,
) -> Arc<dyn OutboundConnector> {
    Arc::new(RoutingRoute {
        inner: connector,
        policy,
        direct_bind,
        proxy_dns,
        events,
    })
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
            connect_tcp(self.host.as_str(), self.port, self.bind_ip, DialKind::Proxy),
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
            connect_tcp(self.host.as_str(), self.port, self.bind_ip, DialKind::Proxy),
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

        let bind_ip = if !outbound_iface::should_pin_destination(endpoint.ip()) {
            None
        } else {
            self.bind_ip.or_else(outbound_iface::local_ipv4)
        };
        if endpoint.is_ipv6() && bind_ip.is_some() {
            return Err(ConnectError::new(
                "socks5 udp socket",
                "physical IPv4 bind cannot carry an IPv6 UDP relay endpoint",
            ));
        }
        let bind = match (endpoint.is_ipv4(), bind_ip) {
            (true, Some(address)) => SocketAddr::new(IpAddr::V4(address), 0),
            (true, None) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            (false, _) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind).await.map_err(|error| {
            note_bind_failure();
            ConnectError::new("socks5 udp socket", error.to_string())
        })?;
        socket_protect::guard_socket(&socket)
            .map_err(|error| ConnectError::new("socks5 udp protect", error.to_string()))?;
        socket_config::configure_udp_best_effort(&socket);
        if bind.is_ipv4() {
            outbound_iface::pin_ipv4(&socket, endpoint.ip())
                .map_err(|error| ConnectError::new("socks5 udp interface", error.to_string()))?;
        } else if let Err(error) = outbound_iface::pin_ipv6(&socket, endpoint.ip()) {
            return Err(ConnectError::new("socks5 udp interface", error.to_string()));
        }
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
            connect_tcp(self.host.as_str(), self.port, self.bind_ip, DialKind::Proxy),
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

/// Effective WebSocket early-data byte limit for the vendored transport.
///
/// The parsed profile field is clamped to `0..=4096`; the transport itself
/// caps the header payload at its own `MAX_WS_EARLY_DATA` (2048), so clamp
/// here as well to avoid a per-connection warning.
fn ws_early_data_for_transport(profile: &Profile) -> usize {
    usize::from(
        profile
            .ws_early_data
            .min(crate::models::MAX_WS_EARLY_DATA_BYTES),
    )
    .min(meow_transport::ws::MAX_WS_EARLY_DATA)
}

/// Normalize the HTTP request path for WebSocket transports.
///
/// Decode the path component once (the URI query parser has already decoded
/// the share-link value once) while preserving the query string byte-for-byte,
/// including Xray's `?ed=<n>` early-data hint. Early data is driven by the
/// additive profile field, while stripping `ed` would change CDN cache keys
/// and can trigger 502 responses.
/// Ensure a leading slash and no surrounding whitespace or repeated leading
/// slashes; never decode the query as part of path normalization.
fn normalize_ws_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let (path, query) = match trimmed.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (trimmed, None),
    };
    let decoded = percent_decode_str(path).decode_utf8_lossy().into_owned();
    let path = decoded.trim();
    let mut normalized = if path.is_empty() {
        String::from("/")
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    while normalized.starts_with("//") {
        normalized.remove(0);
    }
    if let Some(query) = query {
        if !query.is_empty() {
            normalized.push('?');
            normalized.push_str(query);
        }
    }
    normalized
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

/// Validate the REALITY parameters a profile carries before it is dialed or
/// persisted. Shared by the URI parser (import time) and the connector build
/// (defense in depth).
pub(crate) fn validate_reality_profile(profile: &Profile) -> Result<(), String> {
    if profile.security != Security::Reality {
        return Ok(());
    }
    decode_reality_key(&profile.reality_public_key)?;
    decode_short_id(&profile.reality_short_id)?;
    if profile.sni.trim().is_empty() {
        return Err(String::from(
            "REALITY requires a non-empty TLS server name (sni)",
        ));
    }
    Ok(())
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
        dns::resolve(bound.host.as_str(), bound.port),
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

    static DIRECT_IPV6_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
        for host in [
            "ff02::fb",
            "ff02::1",
            "fe80::1",
            "::1",
            "::",
            // IPv4-mapped forms of the same blocked destinations.
            "::ffff:127.0.0.1",
            "::ffff:224.0.0.251",
            "::ffff:169.254.1.1",
        ] {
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
            "203.0.113.53",
            "203.0.113.10",
            "2001:db8::1111",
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
        let uuid = resolve_xray_uuid("00000000-0000-4000-8000-000000000004");
        assert_eq!(uuid[0], 0x00);
        assert_eq!(uuid[15], 0x04);

        let compact = resolve_xray_uuid("00000000000040008000000000000004");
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
        assert_eq!(normalize_ws_path("/ws?ED=2048"), "/ws?ED=2048");
        assert_eq!(
            normalize_ws_path("/ws?ed=2048&token=abc"),
            "/ws?ed=2048&token=abc"
        );
        assert_eq!(
            normalize_ws_path("/ws?token=abc&ed=1"),
            "/ws?token=abc&ed=1"
        );
        assert_eq!(
            normalize_ws_path("/ws?token=%252Fdef"),
            "/ws?token=%252Fdef"
        );
        assert_eq!(normalize_ws_path("//ws"), "/ws");
        // The path is decoded exactly once; query bytes are never decoded.
        assert_eq!(normalize_ws_path("%2Fvless"), "/vless");
        assert_eq!(normalize_ws_path("%252fvless"), "/%2fvless");
        assert_eq!(normalize_ws_path("%252Fvless"), "/%2Fvless");
        assert_eq!(
            normalize_ws_path("%252fvless?token=%252f"),
            "/%2fvless?token=%252f"
        );
        assert_eq!(normalize_ws_path("%2Fws%3Fed%3D2048"), "/ws?ed=2048");
    }

    #[test]
    fn dial_candidates_prefer_ipv4_and_drop_ipv6_when_bound() {
        let v4_fast: SocketAddr = "203.0.113.21:443".parse().expect("v4 fast");
        let v4_slow: SocketAddr = "203.0.113.52:443".parse().expect("v4 slow");
        let v6: SocketAddr = "[2001:db8::1]:443".parse().expect("v6");
        let candidates = dial_candidates(vec![v6, v4_fast, v4_slow, v4_fast], None);
        assert_eq!(candidates, vec![v4_fast, v4_slow, v6]);
        let bound = dial_candidates(
            vec![v6, v4_slow, v4_fast],
            Some(Ipv4Addr::new(192, 0, 2, 10)),
        );
        assert_eq!(bound, vec![v4_slow, v4_fast], "resolver order is preserved");
    }

    #[test]
    fn direct_ipv6_enetunreach_does_not_poison_proxy_stall_detection() {
        let _guard = DIRECT_IPV6_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        reset_direct_ipv6_cooldown();
        PHYSICAL_IPV6_HINT.store(0, Ordering::Relaxed);
        let proxy_before = ENETUNREACH_COUNT.load(Ordering::Relaxed);
        let direct_before = DIRECT_V6_UNREACH_COUNT.load(Ordering::Relaxed);
        let ipv6: SocketAddr = "[2001:db8::1]:443".parse().expect("v6");
        note_direct_enetunreach(ipv6);
        assert_eq!(
            ENETUNREACH_COUNT.load(Ordering::Relaxed),
            proxy_before,
            "direct IPv6 failure must not increment the proxy stall counter"
        );
        assert_eq!(
            DIRECT_V6_UNREACH_COUNT.load(Ordering::Relaxed),
            direct_before + 1
        );
        assert!(direct_ipv6_unavailable(activity_clock_ms()));
        assert!(!should_confirm_enetunreach_storm(
            Some("Network is unreachable (os error 101)"),
            true,
            ENETUNREACH_COUNT.load(Ordering::Relaxed),
        ));
        assert!(should_confirm_enetunreach_storm(
            Some("Network is unreachable (os error 101)"),
            true,
            3,
        ));
        reset_direct_ipv6_cooldown();
    }

    #[tokio::test]
    async fn direct_ipv6_cooldown_skips_repeated_dials_and_resets_on_network_change() {
        let _guard = DIRECT_IPV6_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        reset_direct_ipv6_cooldown();
        PHYSICAL_IPV6_HINT.store(0, Ordering::Relaxed);
        let v4: SocketAddr = "203.0.113.21:443".parse().expect("v4");
        let v6: SocketAddr = "[2001:db8::1]:443".parse().expect("v6");
        let target = Target::new("2001:db8::1", 443).expect("target");

        let before = direct_dial_candidates(dial_candidates(vec![v6, v4], None), DialKind::Direct);
        assert_eq!(before, vec![v4, v6]);

        note_direct_enetunreach(v6);
        let after = direct_dial_candidates(dial_candidates(vec![v6, v4], None), DialKind::Direct);
        assert_eq!(after, vec![v4]);
        let proxy = direct_dial_candidates(dial_candidates(vec![v6, v4], None), DialKind::Proxy);
        assert_eq!(proxy, vec![v4, v6]);

        let error = direct_connect(&target, None)
            .await
            .err()
            .expect("cached IPv6 failure");
        assert!(error.expected);
        assert!(error.message.contains("IPv6 is unavailable"));

        reset_direct_ipv6_cooldown();
        assert!(!direct_ipv6_unavailable(activity_clock_ms()));
        let reset = direct_dial_candidates(dial_candidates(vec![v6, v4], None), DialKind::Direct);
        assert_eq!(reset, vec![v4, v6]);

        set_physical_ipv6_available(false);
        assert!(!direct_ipv6_usable());
        let hinted = direct_dial_candidates(dial_candidates(vec![v6, v4], None), DialKind::Direct);
        assert_eq!(hinted, vec![v4]);
        set_physical_ipv6_available(true);
        assert!(direct_ipv6_usable());

        PHYSICAL_IPV6_HINT.store(0, Ordering::Relaxed);
        reset_direct_ipv6_cooldown();
    }

    #[test]
    fn direct_enetunreach_never_sets_last_err_class_and_has_own_counter() {
        let _guard = DIRECT_IPV6_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        reset_direct_ipv6_cooldown();
        PHYSICAL_IPV6_HINT.store(0, Ordering::Relaxed);
        let direct_v6_before = DIRECT_V6_UNREACH_COUNT.load(Ordering::Relaxed);
        let proxy_enet_before = ENETUNREACH_COUNT.load(Ordering::Relaxed);
        let v6: SocketAddr = "[2001:db8::9]:443".parse().expect("v6");
        let v4: SocketAddr = "203.0.113.9:443".parse().expect("v4");

        note_direct_enetunreach(v6);
        note_direct_enetunreach(v4);

        let traffic = TrafficCounters::default();
        let snapshot = traffic.stability_snapshot();
        assert_ne!(snapshot.last_err_class, "direct_v6_unreach");
        assert_eq!(
            DIRECT_V6_UNREACH_COUNT.load(Ordering::Relaxed),
            direct_v6_before + 1,
            "only IPv6 direct ENETUNREACH increments the dedicated counter"
        );
        assert!(snapshot.direct_v6_unreach >= direct_v6_before + 1);
        assert!(direct_ipv6_unavailable(activity_clock_ms()));
        assert!(!should_confirm_enetunreach_storm(
            Some("Network is unreachable (os error 101)"),
            true,
            2,
        ));
        assert!(should_confirm_enetunreach_storm(
            Some("Network is unreachable (os error 101)"),
            true,
            3,
        ));

        LAST_GLOBAL_ERR_CLASS.store(ERR_ENETUNREACH, Ordering::Relaxed);
        assert_eq!(
            TrafficCounters::default()
                .stability_snapshot()
                .last_err_class,
            "enetunreach"
        );
        assert_eq!(
            ENETUNREACH_COUNT.load(Ordering::Relaxed),
            proxy_enet_before,
            "direct dial never incremented the proxy ENETUNREACH counter"
        );

        LAST_GLOBAL_ERR_CLASS.store(ERR_NONE, Ordering::Relaxed);
        reset_direct_ipv6_cooldown();
        PHYSICAL_IPV6_HINT.store(0, Ordering::Relaxed);
    }

    #[test]
    fn direct_connect_error_marks_only_expected_ipv6_failures() {
        let expected = direct_connect_error(io::Error::new(
            io::ErrorKind::Other,
            "IPv6 direct connect: Network is unreachable (os error 101)",
        ));
        assert!(expected.expected);
        let cached = direct_connect_error(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "IPv6 is unavailable on the physical network",
        ));
        assert!(cached.expected);
        let ipv4 = direct_connect_error(io::Error::new(
            io::ErrorKind::Other,
            "Network is unreachable (os error 101)",
        ));
        assert!(!ipv4.expected);
        let proxy = ConnectError::new(
            "protocol handshake",
            "Network is unreachable (os error 101)",
        );
        assert!(!proxy.expected);
    }

    #[test]
    fn dial_timeout_is_longer_for_the_only_or_final_candidate() {
        assert_eq!(dial_attempt_timeout(0, 1), DIAL_FINAL_ATTEMPT_TIMEOUT);
        assert_eq!(dial_attempt_timeout(0, 3), DIAL_ATTEMPT_TIMEOUT);
        assert_eq!(dial_attempt_timeout(1, 3), DIAL_ATTEMPT_TIMEOUT);
        assert_eq!(dial_attempt_timeout(2, 3), DIAL_FINAL_ATTEMPT_TIMEOUT);
    }

    #[test]
    fn websocket_host_header_uses_configured_name_and_standard_port() {
        let mut profile = Profile::new(7, Protocol::Vless, "test", "server.example", 443);
        profile.credential = String::from("test");
        profile.sni = String::from("cdn.example");
        assert_eq!(ws_host_header(&profile), "cdn.example");
        profile.port = 8443;
        assert_eq!(ws_host_header(&profile), "cdn.example:8443");
        profile.host = String::from("front.example:2053");
        assert_eq!(ws_host_header(&profile), "front.example:2053");
        profile.host = String::new();
        profile.sni = String::from("2001:db8::1");
        profile.port = 443;
        assert_eq!(ws_host_header(&profile), "[2001:db8::1]");
        profile.port = 80;
        assert_eq!(ws_host_header(&profile), "[2001:db8::1]");
        profile.sni = String::from("[2001:db8::1]:8443");
        assert_eq!(ws_host_header(&profile), "[2001:db8::1]:8443");
        // Standard ports are never appended, and an explicit matching
        // standard port is dropped.
        profile.host = String::from("cdn.example");
        profile.sni = String::new();
        profile.port = 80;
        assert_eq!(ws_host_header(&profile), "cdn.example");
        profile.host = String::from("cdn.example:80");
        assert_eq!(ws_host_header(&profile), "cdn.example");
        profile.port = 443;
        profile.host = String::from("cdn.example:443");
        assert_eq!(ws_host_header(&profile), "cdn.example");
    }

    #[test]
    fn alpn_filters_empty_entries() {
        assert_eq!(
            parse_alpn("h2, http/1.1,,").expect("alpn"),
            vec![String::from("h2"), String::from("http/1.1")]
        );
    }

    #[test]
    fn ws_early_data_is_clamped_to_the_transport_ceiling() {
        let mut profile = Profile::new(1, Protocol::Vless, "test", "example.com", 443);
        assert_eq!(ws_early_data_for_transport(&profile), 0);
        profile.ws_early_data = 4;
        assert_eq!(ws_early_data_for_transport(&profile), 4);
        profile.ws_early_data = 2048;
        assert_eq!(ws_early_data_for_transport(&profile), 2048);
        profile.ws_early_data = crate::models::MAX_WS_EARLY_DATA_BYTES;
        assert_eq!(
            ws_early_data_for_transport(&profile),
            meow_transport::ws::MAX_WS_EARLY_DATA
        );
    }

    #[test]
    fn reality_ws_profile_builds_a_two_layer_chain() {
        let mut profile = Profile::new(1, Protocol::Vless, "test", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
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
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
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
        let mut profile = Profile::new(5, Protocol::Vless, "test-profile", "edge.example.com", 443);
        profile.credential = String::from("test");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.sni = String::from("cdn.example.com");
        profile.host = String::from("cdn.example.com");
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
    fn websocket_path_percent_escapes_are_decoded() {
        // The path is decoded once; the share-link query parser handles the
        // outer layer. Query strings stay byte-for-byte intact.
        assert_eq!(normalize_ws_path("%2Fasta"), "/asta");
        assert_eq!(normalize_ws_path("%2Fws%3Fed%3D2048"), "/ws?ed=2048");
        assert_eq!(normalize_ws_path("/asta"), "/asta");
        assert_eq!(normalize_ws_path("asta"), "/asta");
        assert_eq!(normalize_ws_path(""), "/");
    }

    #[test]
    fn vless_none_and_empty_flow_build_standard_adapters() {
        for flow in ["none", "NONE", " none ", ""] {
            let mut profile = Profile::new(6, Protocol::Vless, "test", "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000004");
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
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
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

    /// A keep-alive HTTP/1.1 server that answers every request with a 204 and
    /// reports each request line over the returned channel.
    async fn mock_keepalive_204() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::Receiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock server bind");
        let address = listener.local_addr().expect("mock server address");
        let (requests, received) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let requests = requests.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let read = match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => read,
                        };
                        buffer.extend_from_slice(&chunk[..read]);
                        while let Some(position) =
                            buffer.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            let request = String::from_utf8_lossy(&buffer[..position]).into_owned();
                            buffer.drain(..position + 4);
                            let _ = requests.try_send(request);
                            if socket
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (address, received, task)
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
    async fn rtt_probe_times_the_second_request_and_excludes_the_handshake() {
        let (address, mut requests, server) = mock_keepalive_204().await;
        struct SlowHandshake(LocalHttpConnector);

        #[async_trait]
        impl OutboundConnector for SlowHandshake {
            async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
                // Stands in for TCP + TLS + protocol setup: it must not appear
                // in the reported latency.
                tokio::time::sleep(Duration::from_millis(900)).await;
                self.0.connect(target).await
            }

            fn describe(&self) -> String {
                String::from("slow handshake tunnel")
            }
        }

        let delay = measure_tunnel_rtt(
            &SlowHandshake(LocalHttpConnector(address)),
            DELAY_HANDSHAKE_TIMEOUT,
            DELAY_RTT_TIMEOUT,
        )
        .await
        .expect("a 204 reply must count as a successful measurement");
        assert!(
            delay < 600,
            "the 900 ms handshake must not be part of the RTT: {delay} ms"
        );

        let warmup = requests.recv().await.expect("warm-up request");
        assert!(warmup.starts_with("GET /generate_204"), "{warmup}");
        assert!(
            warmup.contains("Connection: keep-alive"),
            "the warm-up request must keep the stream open: {warmup}"
        );
        let timed = requests.recv().await.expect("timed request");
        assert!(timed.starts_with("GET /generate_204"), "{timed}");
        server.abort();
    }

    #[test]
    fn probe_response_parses_content_length_and_chunked_bodies() {
        let response = parse_probe_response(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
            .expect("parsed response");
        assert_eq!(response.status, 200);
        assert_eq!(response.content_length, Some(12));
        assert!(!response.chunked);

        let response =
            parse_probe_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .expect("parsed response");
        assert!(response.chunked);
        assert!(parse_probe_response(b"not http").is_err());
    }

    #[test]
    fn cloudflare_statuses_map_to_named_diagnostics() {
        assert_eq!(
            cloudflare_status_in("HTTP error: 520 Unknown Error"),
            Some(520)
        );
        assert_eq!(
            cloudflare_status_in("websocket handshake: HTTP/1.1 525 SSL Handshake Failed"),
            Some(525)
        );
        assert_eq!(cloudflare_status_in("status 522"), Some(522));
        assert_eq!(cloudflare_status_in("dial port 52025 refused"), None);
        assert_eq!(cloudflare_status_in("handshake took 1520 ms"), None);
        assert_eq!(
            cloudflare_status_in("unexpected HTTP probe response: HTTP/1.1 503"),
            None
        );
        let diagnostic = cloudflare_diagnostic(521).expect("521 is a Cloudflare code");
        assert!(diagnostic.contains("Cloudflare 521"), "{diagnostic}");
        assert!(diagnostic.contains("Web Server Is Down"), "{diagnostic}");
        assert!(cloudflare_diagnostic(503).is_none());
        let mapped = map_cloudflare_error("HTTP error: 526 Invalid SSL Certificate");
        assert!(mapped.contains("Cloudflare 526"), "{mapped}");
    }

    #[test]
    fn cloudflare_525_has_concise_hint_and_probe_cooldown() {
        assert_eq!(
            map_cloudflare_error("HTTP error: 525 SSL Handshake Failed"),
            "Origin SSL handshake failed (Cloudflare 525) — check server SSL/SNI or retry"
        );
        note_cloudflare_525();
        let now = activity_clock_ms();
        let last = CLOUDFLARE_525_AT_MS.load(Ordering::Relaxed);
        assert!(!health_probe_allowed_at(now, last, 0));
        assert!(health_probe_allowed_at(
            now + CLOUDFLARE_525_PROBE_COOLDOWN_MS + 1,
            last,
            0
        ));
    }

    #[test]
    fn origin_http_hint_preserves_ws_diagnostics_and_maps_500() {
        let raw = "websocket handshake: HTTP error: 525 [host_header=ws.example.test:443 path=/ws alpn=http/1.1 server=cloudflare cf-ray=present]";
        assert!(error_text_is_origin_http_failure(raw));
        let formatted = format_connect_error_message(raw);
        assert!(
            formatted.contains("HTTP error: 525 [host_header="),
            "{formatted}"
        );
        assert!(
            formatted.contains("Origin SSL handshake failed (Cloudflare 525)"),
            "{formatted}"
        );
        assert_eq!(
            map_cloudflare_error("HTTP error: 500 Internal Server Error"),
            "Server/origin returned 500 Internal Server Error — retry later or switch node"
        );
        assert!(error_text_is_origin_http_failure(
            "HTTP error: 500 Internal Server Error"
        ));
        assert!(!error_text_is_origin_http_failure(
            "dial port 50025 refused"
        ));
    }

    #[test]
    fn origin_http_failures_are_bounded_and_do_not_confirm_watchdog_stall() {
        let backoff = OriginBackoff::default();
        for _ in 0..10 {
            backoff.note_origin_failure();
        }
        let delay = backoff.next_delay();
        assert!(!delay.is_zero());
        assert!(
            delay <= ORIGIN_BACKOFF_MAX,
            "delay must stay bounded: {delay:?}"
        );
        backoff.note_success();
        assert!(backoff.next_delay().is_zero());

        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        assert_eq!(
            watchdog.check(start, 0, 0, 1),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        watchdog.on_origin_failure(start, 0, 0, 1);
        assert!(watchdog.candidate_kind.is_none());
        assert_eq!(
            watchdog.check(start + Duration::from_secs(1), 0, 0, 1),
            UpstreamWatchdogAction::None
        );
    }

    #[test]
    fn grpc_origin_statuses_are_classified_and_arm_origin_backoff() {
        let grpc_521 = "h2: unexpected response status 521 <unknown status code>";
        assert_eq!(http_status_code_in(grpc_521), Some(521));
        assert!(error_text_is_origin_http_failure(grpc_521));
        let formatted = format_connect_error_message(grpc_521);
        assert!(formatted.contains("Cloudflare 521"), "{formatted}");
        assert!(formatted.contains("Web Server Is Down"), "{formatted}");
        assert!(error_text_is_upstream_transport_failure(grpc_521));

        for raw in [
            "h2: unexpected response status 525 <unknown status code>",
            "h2: unexpected response status 500 <unknown status code>",
            "h2: unexpected response status 404 <unknown status code>",
            "HTTP/1.1 521",
        ] {
            assert!(
                error_text_is_origin_http_failure(raw),
                "origin status must classify: {raw}"
            );
            assert!(origin_http_hint(raw).is_some(), "hint missing for: {raw}");
        }
        let not_found = origin_http_hint("HTTP/1.1 404 Not Found").expect("404 hint");
        assert!(not_found.contains("404"), "{not_found}");

        let backoff = OriginBackoff::default();
        assert!(record_origin_stream_error(&backoff, grpc_521));
        assert!(!backoff.next_delay().is_zero());
        assert!(record_origin_stream_error(
            &backoff,
            "grpc: h2 send stream closed"
        ));
        assert!(
            format_connect_error_message("grpc: h2 send stream closed")
                .contains("pooled session evicted")
        );
        backoff.note_success();
        assert!(backoff.next_delay().is_zero());

        assert!(!error_text_is_origin_http_failure("dns resolver NXDOMAIN"));
        assert!(!error_text_is_origin_http_failure(
            "dial port 52100 refused"
        ));
        assert!(!error_text_is_upstream_transport_failure(
            "upstream resolver returned an unusable response"
        ));
        assert!(!error_text_is_upstream_transport_failure(
            "upstream resolver timed out"
        ));
        assert!(error_text_is_upstream_transport_failure(
            "protocol handshake: TLS handshake failed"
        ));
        assert!(error_text_is_upstream_transport_failure(
            "upstream resolver exchange failed: connection reset by peer"
        ));
    }

    #[test]
    fn cloudflare_525_cooldown_allows_enetunreach_storm_probe() {
        let now = 1_000_000;
        let last = now - 1_000;
        assert!(!health_probe_allowed_at(now, last, 2));
        assert!(health_probe_allowed_at(now, last, 3));
        assert!(health_probe_allowed_at(
            now + CLOUDFLARE_525_PROBE_COOLDOWN_MS,
            last,
            0
        ));
        assert!(should_confirm_enetunreach_storm(
            Some("Network is unreachable (os error 101)"),
            true,
            3
        ));
    }

    #[test]
    fn enetunreach_is_classified_and_demoted_family_moves_last() {
        assert!(is_unreachable_error(&io::Error::from_raw_os_error(101)));
        assert!(!is_unreachable_error(&io::Error::from_raw_os_error(111)));
        assert!(error_text_is_enetunreach(
            "VMESS WS TLS: protocol handshake: IO error: Network is unreachable (os error 101)"
        ));
        let v4 = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 443));
        let v6 = SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
            443,
        );
        let mut candidates = dial_candidates(vec![v6, v4], None);
        assert_eq!(candidates, vec![v4, v6]);
        prioritize_demoted_families(&mut candidates, &[v4.ip()]);
        assert_eq!(candidates, vec![v6, v4]);
    }

    #[test]
    fn probe_budget_expiry_reports_a_timeout() {
        let error = probe_budget(Instant::now() - Duration::from_millis(1), "response")
            .expect_err("an expired budget must fail");
        assert!(error.contains("timed out"), "{error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtt_probe_reports_http_status_and_handshake_failures() {
        let address =
            mock_http_server(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        let error = measure_tunnel_rtt(
            &LocalHttpConnector(address),
            DELAY_HANDSHAKE_TIMEOUT,
            DELAY_RTT_TIMEOUT,
        )
        .await
        .expect_err("a 503 reply must not count as latency");
        assert!(error.contains("503"), "{error}");

        let address =
            mock_http_server(b"HTTP/1.1 522 Connection Timed Out\r\nContent-Length: 0\r\n\r\n")
                .await;
        let error = measure_tunnel_rtt(
            &LocalHttpConnector(address),
            DELAY_HANDSHAKE_TIMEOUT,
            DELAY_RTT_TIMEOUT,
        )
        .await
        .expect_err("a Cloudflare 522 reply must not count as latency");
        assert!(error.contains("Cloudflare 522"), "{error}");
        assert!(error.contains("Origin Connection Timed Out"), "{error}");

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

        let error = measure_tunnel_rtt(
            &FailingConnector,
            DELAY_HANDSHAKE_TIMEOUT,
            DELAY_RTT_TIMEOUT,
        )
        .await
        .expect_err("a failed handshake must not report a delay");
        assert!(error.contains("handshake"), "{error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtt_probe_falls_back_when_the_origin_closes_the_connection() {
        let address = mock_http_server(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let delay = measure_tunnel_rtt(
            &LocalHttpConnector(address),
            DELAY_HANDSHAKE_TIMEOUT,
            DELAY_RTT_TIMEOUT,
        )
        .await
        .expect("a close-after-warm-up origin must still report a delay");
        assert!(delay < 2_000, "warm-up fallback latency was {delay} ms");
    }

    /// A loopback HTTP proxy that accepts one CONNECT and then answers every
    /// following request with 204, reporting each request line.
    async fn mock_connect_proxy() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::Receiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy bind");
        let address = listener.local_addr().expect("proxy address");
        let (requests, received) = tokio::sync::mpsc::channel(16);
        let task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut connected = false;
            loop {
                let read = match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => read,
                };
                buffer.extend_from_slice(&chunk[..read]);
                while let Some(position) =
                    buffer.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    let request = String::from_utf8_lossy(&buffer[..position]).into_owned();
                    buffer.drain(..position + 4);
                    let _ = requests.try_send(request);
                    let reply: &[u8] = if !connected {
                        connected = true;
                        b"HTTP/1.1 200 Connection Established\r\n\r\n"
                    } else {
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
                    };
                    if socket.write_all(reply).await.is_err() {
                        return;
                    }
                }
            }
        });
        (address, received, task)
    }

    #[tokio::test]
    async fn listener_falls_back_when_the_configured_port_is_occupied() {
        let occupied =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("occupy a loopback port");
        let requested = occupied.local_addr().expect("occupied address").port();
        let bound = bind_mixed_listener(ListenerScope::Loopback, requested)
            .expect("a nearby port must be available");
        assert_eq!(bound.fallback_from, Some(requested));
        assert_ne!(bound.port, requested);
        assert_eq!(
            bound.listeners[0]
                .local_addr()
                .expect("bound address")
                .port(),
            bound.port
        );
    }

    #[tokio::test]
    async fn lan_listener_prefers_dual_stack_with_ipv4_fallback() {
        let bound = bind_mixed_listener(ListenerScope::Lan, 0)
            .expect("a LAN listener must bind an ephemeral port");
        assert!(bound.port != 0);
        assert!(!bound.listeners.is_empty());
        assert!(
            bound.bind_label == "[::]" || bound.bind_label == "0.0.0.0",
            "unexpected bind label {}",
            bound.bind_label
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listener_rtt_reuses_the_loopback_proxy_and_times_the_second_request() {
        let (address, mut requests, server) = mock_connect_proxy().await;
        let delay = measure_listener_rtt(address.port())
            .await
            .expect("a live listener must answer the timed request");
        assert!(delay < 2_000, "listener RTT was {delay} ms");

        let connect = requests.recv().await.expect("CONNECT request");
        assert!(
            connect.starts_with("CONNECT www.gstatic.com:80"),
            "{connect}"
        );
        let warmup = requests.recv().await.expect("warm-up request");
        assert!(warmup.starts_with("GET /generate_204"), "{warmup}");
        assert!(
            warmup.contains("Connection: keep-alive"),
            "the warm-up must reuse the tunnel stream: {warmup}"
        );
        let timed = requests.recv().await.expect("timed request");
        assert!(timed.starts_with("GET /generate_204"), "{timed}");
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listener_rtt_reports_a_missing_listener() {
        // Reserve a port and release it, so the probe hits a closed listener.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve a port");
        let port = listener.local_addr().expect("reserved address").port();
        drop(listener);
        let error = measure_listener_rtt(port)
            .await
            .expect_err("a closed listener must not report a delay");
        assert!(
            error.contains("timed out") || error.contains("not reachable"),
            "{error}"
        );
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
        trojan.transport = Transport::Grpc;
        let error = build_connector(&trojan, None)
            .err()
            .expect("trojan over grpc must be rejected");
        assert!(error.contains("tcp"), "{error}");
        assert!(error.contains("ws"), "{error}");

        trojan.transport = Transport::Ws;
        trojan.security = Security::None;
        let ws = build_connector(&trojan, None).expect("trojan over ws must be supported");
        assert!(ws.describe().contains("Trojan"), "{}", ws.describe());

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
        vless.credential = String::from("00000000-0000-4000-8000-000000000004");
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
            (Protocol::Vmess, "00000000-0000-4000-8000-000000000001"),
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
    fn tun_options_and_network_snapshot_use_configured_custom_mtu() {
        for mtu in [1280_u16, 1420, 1500] {
            let settings = crate::models::AppSettings {
                tun_mtu: mtu,
                ..crate::models::AppSettings::default()
            };
            let network = crate::models::NetworkOptions::from_settings(&settings);
            assert_eq!(network.tun_mtu, mtu);
            let options = tun_options(&network);
            assert_eq!(options.mtu, mtu);
            assert_eq!(options.dns_server, network.tun_dns);
            assert_eq!(options.block_quic, network.block_quic);
        }
    }

    #[test]
    fn reality_requires_a_valid_public_key() {
        let mut profile = Profile::new(4, Protocol::Vless, "test", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
        profile.security = Security::Reality;
        profile.reality_public_key = String::from("not-a-key");

        let error = build_transport_chain(&profile)
            .err()
            .expect("bad reality key");
        assert!(error.contains("REALITY public key"));
    }

    use crate::models::{RoutingPolicy, RoutingRule, RuleMatchType, SplitDnsRule};

    /// Tunnel stub that fails loudly: a routing decision that reaches it by
    /// mistake fails the test instead of silently succeeding.
    struct TunnelNeverUsed;

    #[async_trait]
    impl OutboundConnector for TunnelNeverUsed {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            Err(ConnectError::new("test", "the tunnel must not be used"))
        }

        fn describe(&self) -> String {
            String::from("unused tunnel")
        }
    }

    /// Tunnel stub that records what the routing layer handed it and then
    /// fails, so forwarded destinations can be asserted without a socket.
    struct RecordingTunnel {
        dialed: std::sync::Mutex<Vec<Target>>,
    }

    impl RecordingTunnel {
        fn new() -> Self {
            Self {
                dialed: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn dialed(&self) -> Vec<Target> {
            self.dialed.lock().expect("recording lock").clone()
        }
    }

    #[async_trait]
    impl OutboundConnector for RecordingTunnel {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dialed
                .lock()
                .expect("recording lock")
                .push(target.clone());
            Err(ConnectError::new("recording", "the dial was recorded"))
        }

        fn describe(&self) -> String {
            String::from("recording tunnel")
        }
    }

    fn recording_guarded_route(
        policy: RoutingPolicy,
    ) -> (
        RoutingRoute,
        Arc<RecordingTunnel>,
        mpsc::Receiver<EngineEvent>,
    ) {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let tunnel = Arc::new(RecordingTunnel::new());
        (
            RoutingRoute {
                inner: tunnel.clone(),
                policy: RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&policy))),
                direct_bind: None,
                proxy_dns: None,
                events: EventSender::new(tx),
            },
            tunnel,
            rx,
        )
    }

    fn routing_rule(pattern: &str, match_type: RuleMatchType, action: RouteAction) -> RoutingRule {
        RoutingRule {
            id: 1,
            enabled: true,
            name: String::from("test rule"),
            match_type,
            pattern: String::from(pattern),
            action,
        }
    }

    fn routing_policy(rules: Vec<RoutingRule>, default_action: RouteAction) -> RoutingPolicy {
        RoutingPolicy {
            default_action,
            rules,
        }
    }

    /// Build a routing layer over the never-called tunnel stub.
    fn guarded_route(policy: RoutingPolicy) -> (RoutingRoute, mpsc::Receiver<EngineEvent>) {
        // Above the droppable headroom: `EventSender` drops log events when the
        // queue is nearly full, and the assertions below read them back.
        let (tx, rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        (
            RoutingRoute {
                inner: Arc::new(TunnelNeverUsed),
                policy: RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&policy))),
                direct_bind: None,
                proxy_dns: None,
                events: EventSender::new(tx),
            },
            rx,
        )
    }

    #[test]
    fn server_address_pin_reuses_resolution_until_ttl_or_repeated_failure() {
        let pin = ServerAddressPin::new();
        let now = Instant::now();
        let resolved = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))];
        assert!(pin.cached("edge.example.com", now).is_none());
        pin.store("edge.example.com", resolved.clone(), now);
        assert_eq!(
            pin.cached("EDGE.example.com", now + Duration::from_secs(1)),
            Some(resolved.clone())
        );
        assert!(
            pin.cached(
                "edge.example.com",
                now + SERVER_ADDRESS_PIN_TTL + Duration::from_millis(1)
            )
            .is_none(),
            "expired pin must be re-resolved"
        );

        pin.note_failure("edge.example.com");
        assert!(
            pin.cached("edge.example.com", now + Duration::from_secs(2))
                .is_some(),
            "one failure keeps the pinned address"
        );
        pin.note_failure("edge.example.com");
        assert!(
            pin.cached("edge.example.com", now + Duration::from_secs(2))
                .is_none(),
            "repeated failures force a fresh lookup"
        );

        pin.store("edge.example.com", resolved.clone(), now);
        pin.note_success("edge.example.com");
        pin.note_failure("edge.example.com");
        assert!(
            pin.cached("edge.example.com", now + Duration::from_secs(2))
                .is_some()
        );
        pin.invalidate("edge.example.com");
        assert!(
            pin.cached("edge.example.com", now + Duration::from_secs(2))
                .is_none()
        );
        pin.store("edge.example.com", resolved, now);
        pin.clear();
        assert!(
            pin.cached("edge.example.com", now + Duration::from_secs(2))
                .is_none()
        );
    }

    #[test]
    fn same_handle_retries_only_when_resolution_is_stalled_or_route_missing() {
        assert!(!should_retry_same_network_handle(7, 7, true, 0, 4, true));
        assert!(
            should_retry_same_network_handle(7, 7, true, 1, 4, true),
            "a previous resolve failure must not be ignored for the same handle"
        );
        assert!(
            should_retry_same_network_handle(7, 7, true, 0, 1, true),
            "a dial stuck at the resolve stage must retry"
        );
        assert!(
            should_retry_same_network_handle(7, 7, false, 0, 0, false),
            "no active route means the server pin is missing"
        );
        assert!(
            should_retry_same_network_handle(7, 7, true, 0, 4, false),
            "a live route without a pinned server address must retry"
        );
        assert!(should_retry_same_network_handle(8, 7, true, 0, 4, true));
        assert!(should_retry_same_network_handle(0, 7, true, 0, 4, true));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ipv4_only_route_rejects_an_ipv6_literal() {
        let target = Target::new("2001:db8::1", 443).expect("target");
        let error = pin_to_family(&target, AddressFamily::V4)
            .await
            .expect_err("an IPv6 literal must be refused by an IPv4-only route");
        assert_eq!(error.stage, "routing");
        assert!(
            error.message.contains("IPv6"),
            "the message names the rejected family: {}",
            error.message
        );

        let (route, mut events) = guarded_route(routing_policy(
            vec![routing_rule(
                "2001:db8::/32",
                RuleMatchType::IpCidr,
                RouteAction::ProxyIpv4Only,
            )],
            RouteAction::ProxyAuto,
        ));
        let Err(error) = route.connect(&target).await else {
            panic!("the routing layer must reject before dialing");
        };
        assert_eq!(error.stage, "routing");
        let logged = events.try_recv().expect("the rejection is logged");
        match logged {
            EngineEvent::Log { level, target, .. } => {
                assert_eq!(level, LogLevel::Warn);
                assert_eq!(target, "ROUTING");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ipv4_only_route_keeps_ipv4_and_maps_mapped_literals() {
        let plain = Target::new("203.0.113.7", 443).expect("target");
        let pinned = pin_to_family(&plain, AddressFamily::V4)
            .await
            .expect("an IPv4 literal needs no resolution");
        assert_eq!(pinned.host, "203.0.113.7");
        assert_eq!(pinned.port, 443);

        let mapped = Target::new("::ffff:203.0.113.7", 443).expect("target");
        let pinned = pin_to_family(&mapped, AddressFamily::V4)
            .await
            .expect("an IPv4-mapped literal is an IPv4 destination");
        assert_eq!(pinned.host, "203.0.113.7");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ipv6_only_route_rejects_ipv4_and_keeps_ipv6() {
        let v4 = Target::new("203.0.113.7", 443).expect("target");
        let error = pin_to_family(&v4, AddressFamily::V6)
            .await
            .expect_err("an IPv4 literal must be refused by an IPv6-only route");
        assert!(
            error.message.contains("IPv4"),
            "the message names the rejected family: {}",
            error.message
        );

        let v6 = Target::new("2001:db8::1", 443).expect("target");
        let pinned = pin_to_family(&v6, AddressFamily::V6)
            .await
            .expect("an IPv6 literal is allowed");
        assert_eq!(pinned.host, "2001:db8::1");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_auto_forwards_ipv6_literals_and_domains() {
        let (route, tunnel, _events) =
            recording_guarded_route(routing_policy(Vec::new(), RouteAction::ProxyAuto));
        let literal = Target::new("[2001:db8::1111]", 443).expect("target");
        let Err(error) = route.connect(&literal).await else {
            panic!("the recording tunnel is only reached, never returned");
        };
        assert_eq!(error.stage, "recording");
        assert_eq!(literal.host, "2001:db8::1111");

        let domain = Target::new("ipv6.example", 8443).expect("target");
        let Err(error) = route.connect(&domain).await else {
            panic!("the recording tunnel is only reached, never returned");
        };
        assert_eq!(error.stage, "recording");
        assert_eq!(tunnel.dialed(), vec![literal, domain]);
    }

    #[test]
    fn meow_metadata_encodes_ip_literals_as_addresses() {
        let v6 = Target::new("2001:db8::1111", 443).expect("target");
        let metadata = meow_metadata(&v6, Network::Tcp);
        assert_eq!(
            metadata.dst_ip,
            Some("2001:db8::1111".parse().unwrap()),
            "an IPv6 literal must travel as ATYP 0x04, not as a bogus domain"
        );
        assert!(metadata.host.is_empty());
        assert_eq!(metadata.dst_port, 443);

        let v4 = Target::new("203.0.113.7", 53).expect("target");
        let metadata = meow_metadata(&v4, Network::Tcp);
        assert_eq!(metadata.dst_ip, Some("203.0.113.7".parse().unwrap()));
        assert!(metadata.host.is_empty());

        let domain = Target::new("ipv6.example", 8443).expect("target");
        let metadata = meow_metadata(&domain, Network::Udp);
        assert_eq!(metadata.host.as_str(), "ipv6.example");
        assert_eq!(metadata.dst_ip, None);
        assert!(matches!(metadata.network, Network::Udp));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ipv4_only_route_resolves_a_name_to_its_a_record() {
        // `localhost` comes from the hosts file, so this never touches DNS.
        let target = Target::new("localhost", 8080).expect("target");
        let pinned = pin_to_family(&target, AddressFamily::V4)
            .await
            .expect("localhost has an IPv4 answer");
        assert!(
            pinned
                .host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_ipv4()),
            "the pinned target must be an IPv4 literal, got {}",
            pinned.host
        );
        assert_eq!(pinned.port, 8080);
    }

    /// The TUN DNS upstream must reach the raw tunnel even when every
    /// destination is blocked: a rule list that cuts the resolver would make
    /// every lookup (and therefore every connection) fail.
    #[tokio::test(flavor = "current_thread")]
    async fn service_dials_bypass_the_rule_list() {
        let (route, _events) = guarded_route(routing_policy(
            vec![routing_rule(
                "0.0.0.0/0",
                RuleMatchType::IpCidr,
                RouteAction::Block,
            )],
            RouteAction::Block,
        ));
        let resolver = Target::new("203.0.113.53", 53).expect("target");
        let Err(blocked) = route.connect(&resolver).await else {
            panic!("a Block policy must reject the dial");
        };
        assert_eq!(blocked.stage, "routing");

        let Err(error) = route.connect_service(&resolver).await else {
            panic!("the stub tunnel is only reached, never returned");
        };
        assert_eq!(error.stage, "test", "the dial skipped the rule list");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn block_rule_rejects_and_logs_without_dialing() {
        let (route, mut events) = guarded_route(routing_policy(
            vec![routing_rule(
                "blocked.test",
                RuleMatchType::DomainExact,
                RouteAction::Block,
            )],
            RouteAction::ProxyAuto,
        ));
        let target = Target::new("blocked.test", 443).expect("target");
        let Err(error) = route.connect(&target).await else {
            panic!("a Block rule must reject the connection");
        };
        assert_eq!(error.stage, "routing");
        assert!(
            error.message.contains("blocked.test:443") && error.message.contains("test rule"),
            "{}",
            error.message
        );
        match events.try_recv().expect("the block is logged") {
            EngineEvent::Log {
                level,
                target,
                message,
            } => {
                assert_eq!(level, LogLevel::Warn);
                assert_eq!(target, "ROUTING");
                assert!(message.contains("blocked.test:443"));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_rule_dials_without_the_tunnel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let (route, _events) = guarded_route(routing_policy(
            vec![routing_rule(
                "127.0.0.1",
                RuleMatchType::IpCidr,
                RouteAction::Direct,
            )],
            RouteAction::ProxyAuto,
        ));
        let target = Target::new("127.0.0.1", port).expect("target");
        let stream = route
            .connect(&target)
            .await
            .expect("a Direct rule must reach the listener without the tunnel");
        drop(stream);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .is_ok(),
            "the direct dial must actually reach the local listener"
        );
    }

    #[tokio::test]
    async fn loopback_destination_skips_physical_bind_and_pin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let physical = Ipv4Addr::new(192, 0, 2, 10);
        let stream = connect_address(address, Some(physical), DialKind::Direct)
            .await
            .expect("loopback destination must skip physical bind and pin");
        drop(stream);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .is_ok(),
            "the loopback dial must reach the local listener"
        );
    }

    #[tokio::test]
    async fn passthrough_policy_keeps_live_routing_wrapper() {
        let (tx, _rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let events = EventSender::new(tx);
        let plain: Arc<dyn OutboundConnector> = Arc::new(TunnelNeverUsed);
        let live = RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(
            &RoutingPolicy::default(),
        )));
        let wrapped = wrap_with_routing(Arc::clone(&plain), live.clone(), None, events.clone());
        assert_eq!(wrapped.describe(), "unused tunnel (routing rules)");

        // A disabled rule cannot fire, but the wrapper stays in place so a
        // live policy update can enable rules without rebuilding the route.
        let mut disabled = routing_rule(
            "example.com",
            RuleMatchType::DomainSuffix,
            RouteAction::Block,
        );
        disabled.enabled = false;
        let policy = routing_policy(vec![disabled], RouteAction::ProxyAuto);
        assert!(policy.is_passthrough());
        live.replace(Arc::new(CompiledRoutingPolicy::compile(&policy)));
        assert_eq!(wrapped.describe(), "unused tunnel (routing rules)");
        let disabled_target = Target::new("example.com", 443).expect("target");
        assert!(
            wrapped.connect(&disabled_target).await.is_err(),
            "the disabled rule must not block, so the tunnel stub still errors"
        );

        // The same wrapper picks up a newly enabled rule immediately.
        live.replace(Arc::new(CompiledRoutingPolicy::compile(&routing_policy(
            vec![routing_rule(
                "blocked.example.com",
                RuleMatchType::DomainExact,
                RouteAction::Block,
            )],
            RouteAction::ProxyAuto,
        ))));
        let blocked = Target::new("blocked.example.com", 443).expect("target");
        let error = match wrapped.connect(&blocked).await {
            Ok(_) => panic!("a live policy update must block new connections"),
            Err(error) => error,
        };
        assert!(error.message.contains("blocked by"));

        let enabled = wrap_with_routing(
            Arc::clone(&plain),
            RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&policy))),
            None,
            events.clone(),
        );
        assert_eq!(enabled.describe(), "unused tunnel (routing rules)");

        let policy = routing_policy(
            vec![routing_rule(
                "example.com",
                RuleMatchType::DomainSuffix,
                RouteAction::ProxyIpv4Only,
            )],
            RouteAction::ProxyAuto,
        );
        assert!(!policy.is_passthrough());
        let wrapped = wrap_with_routing(
            plain,
            RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&policy))),
            None,
            events,
        );
        assert_eq!(wrapped.describe(), "unused tunnel (routing rules)");
    }

    struct CannedRemoteDnsTunnel {
        dialed: std::sync::Mutex<Vec<Target>>,
        dns_dialed: std::sync::Mutex<Vec<Target>>,
        answer: [u8; 4],
    }

    #[async_trait]
    impl OutboundConnector for CannedRemoteDnsTunnel {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dialed.lock().expect("dial lock").push(target.clone());
            Err(ConnectError::new("recording", "the dial was recorded"))
        }

        async fn connect_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dns_dialed
                .lock()
                .expect("dns dial lock")
                .push(target.clone());
            let answer = self.answer;
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut length = [0u8; 2];
                if server.read_exact(&mut length).await.is_err() {
                    return;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if server.read_exact(&mut query).await.is_err() {
                    return;
                }
                let mut response = query.clone();
                response[2] = 0x81;
                response[3] = 0x80;
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
                response[8..12].fill(0);
                response.extend_from_slice(&[0xC0, 0x0C]);
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&60u32.to_be_bytes());
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&answer);
                let frame_len = (response.len() as u16).to_be_bytes();
                let _ = server.write_all(&frame_len).await;
                let _ = server.write_all(&response).await;
                let _ = server.flush().await;
            });
            Ok(Box::new(client))
        }

        fn describe(&self) -> String {
            String::from("canned remote DNS tunnel")
        }
    }

    #[tokio::test]
    async fn proxy_mode_direct_rule_uses_configured_direct_dns_not_tunnel() {
        let dns_socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind canned direct DNS");
        let dns_port = dns_socket.local_addr().expect("DNS addr").port();
        let dns_task = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for _ in 0..2 {
                let (length, source) = dns_socket
                    .recv_from(&mut buffer)
                    .await
                    .expect("configured direct DNS query");
                let query = &buffer[..length];
                let mut cursor = 12;
                while query[cursor] != 0 {
                    cursor += 1 + usize::from(query[cursor]);
                }
                let qtype = u16::from_be_bytes([query[cursor + 1], query[cursor + 2]]);
                let mut answer = query.to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                let answer_count: u16 = if qtype == 1 { 1 } else { 0 };
                answer[6..8].copy_from_slice(&answer_count.to_be_bytes());
                answer[8..12].fill(0);
                if qtype == 1 {
                    answer.extend_from_slice(&[0xC0, 0x0C]);
                    answer.extend_from_slice(&1u16.to_be_bytes());
                    answer.extend_from_slice(&1u16.to_be_bytes());
                    answer.extend_from_slice(&60u32.to_be_bytes());
                    answer.extend_from_slice(&4u16.to_be_bytes());
                    answer.extend_from_slice(&[127, 0, 0, 1]);
                }
                dns_socket
                    .send_to(&answer, source)
                    .await
                    .expect("configured direct DNS answer");
            }
        });
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind direct destination");
        let port = listener.local_addr().expect("listener addr").port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let (tx, _rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let tunnel = Arc::new(RecordingTunnel::new());
        let policy = routing_policy(
            vec![routing_rule(
                "direct.example",
                RuleMatchType::DomainSuffix,
                RouteAction::Direct,
            )],
            RouteAction::ProxyAuto,
        );
        let resolver = dns::ConfiguredResolver::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
            Vec::new(),
        )
        .with_resolver_port(dns_port);
        let route = RoutingRoute {
            inner: tunnel.clone(),
            policy: RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&policy))),
            direct_bind: None,
            proxy_dns: Some(resolver),
            events: EventSender::new(tx),
        };
        let stream = timeout(
            Duration::from_secs(3),
            route.connect(&Target::new("direct.example", port).expect("target")),
        )
        .await
        .expect("direct DNS lookup timeout")
        .expect("Direct rule must connect through the configured local DNS answer");
        drop(stream);
        assert!(
            tunnel.dialed().is_empty(),
            "a Direct rule must never dial the tunnel"
        );
        timeout(Duration::from_secs(2), accept)
            .await
            .expect("listener accept timeout")
            .expect("listener accept");
        dns_task.await.expect("canned direct DNS task");
    }

    #[tokio::test]
    async fn proxy_mode_pinned_rule_uses_remote_configured_dns_and_split_dns() {
        let (tx, _rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let tunnel = Arc::new(CannedRemoteDnsTunnel {
            dialed: std::sync::Mutex::new(Vec::new()),
            dns_dialed: std::sync::Mutex::new(Vec::new()),
            answer: [192, 0, 2, 55],
        });
        let policy = routing_policy(
            vec![routing_rule(
                "pinned.example",
                RuleMatchType::DomainExact,
                RouteAction::ProxyIpv4Only,
            )],
            RouteAction::ProxyAuto,
        );
        let resolver = dns::ConfiguredResolver::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 54)),
            vec![SplitDnsRule {
                enabled: true,
                pattern: String::from("pinned.example"),
                server: String::from("203.0.113.53"),
            }],
        );
        let route = RoutingRoute {
            inner: tunnel.clone(),
            policy: RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(&policy))),
            direct_bind: None,
            proxy_dns: Some(resolver),
            events: EventSender::new(tx),
        };
        let error = match route
            .connect(&Target::new("pinned.example", 443).expect("target"))
            .await
        {
            Ok(_) => panic!("the recording tunnel must report the dial"),
            Err(error) => error,
        };
        assert!(error.message.contains("the dial was recorded"));
        assert_eq!(
            tunnel
                .dns_dialed
                .lock()
                .expect("dns dial lock")
                .iter()
                .map(Target::authority)
                .collect::<Vec<_>>(),
            vec![String::from("203.0.113.53:53")],
            "the Proxy rule must resolve through the tunnel to the Split DNS server"
        );
        assert_eq!(
            tunnel
                .dialed
                .lock()
                .expect("dial lock")
                .iter()
                .map(Target::authority)
                .collect::<Vec<_>>(),
            vec![String::from("192.0.2.55:443")],
            "the tunnel must receive the pinned remote-DNS answer"
        );

        // ProxyAuto forwards the hostname to the upstream so remote
        // resolution happens there, never through local/OS DNS first.
        let passthrough = RoutingRoute {
            inner: tunnel.clone(),
            policy: RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::compile(
                &RoutingPolicy::default(),
            ))),
            direct_bind: None,
            proxy_dns: Some(dns::ConfiguredResolver::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 54)),
                Vec::new(),
            )),
            events: EventSender::new(mpsc::channel(EVENT_QUEUE_CAPACITY).0),
        };
        let _ = passthrough
            .connect(&Target::new("forward.example", 443).expect("target"))
            .await;
        assert_eq!(
            tunnel
                .dialed
                .lock()
                .expect("dial lock")
                .last()
                .map(Target::authority),
            Some(String::from("forward.example:443")),
            "ProxyAuto must keep the hostname for remote resolution"
        );
    }

    fn grpc_test_profile() -> Profile {
        crate::parser::parse_uri(
            "vless://00000000-0000-4000-8000-000000000001@edge.example.com:8443\
             ?encryption=none&security=tls&sni=cdn.example.com\
             &type=grpc&authority=&serviceName=GunService#edge",
        )
        .expect("VLESS gRPC URI parses")
    }

    #[test]
    fn grpc_authority_falls_back_from_empty_authority_to_sni() {
        let profile = grpc_test_profile();
        assert_eq!(profile.transport, Transport::Grpc);
        assert!(profile.grpc_authority.is_empty());
        assert_eq!(
            grpc_authority(&profile),
            "cdn.example.com",
            "the CDN edge routes the HTTP/2 stream by :authority, so it must name the origin SNI"
        );
    }

    #[test]
    fn grpc_authority_prefers_explicit_value_and_strips_any_port() {
        let mut profile = grpc_test_profile();
        profile.grpc_authority = String::from("origin.example.net:443");
        assert_eq!(grpc_authority(&profile), "origin.example.net");
        profile.grpc_authority = String::from("[2001:db8::10]:443");
        assert_eq!(grpc_authority(&profile), "[2001:db8::10]");
        profile.grpc_authority = String::from("origin.example.net:8443");
        assert_eq!(grpc_authority(&profile), "origin.example.net");
        profile.grpc_authority = String::from("2001:db8::20");
        assert_eq!(grpc_authority(&profile), "[2001:db8::20]");
    }

    #[tokio::test]
    async fn grpc_outbound_sends_xray_compatible_headers() {
        let profile = grpc_test_profile();
        assert_eq!(grpc_authority(&profile), "cdn.example.com");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local h2 server");
        let address = listener.local_addr().expect("local addr");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept gRPC client");
            let mut connection = h2::server::handshake(socket)
                .await
                .expect("h2 server handshake");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("request stream")
                .expect("request head");
            let authority = request
                .uri()
                .authority()
                .map(ToString::to_string)
                .unwrap_or_default();
            let headers = request.headers().clone();
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())
                .expect("response");
            let _ = respond.send_response(response, true);
            let _ = seen_tx.send((authority, headers));
        });

        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .expect("dial local h2 server");
        let layer = GrpcLayer::new(GrpcConfig {
            service_name: grpc_service_name(&profile),
            authority: grpc_authority(&profile),
            path: Some(grpc_path(&profile)),
        });
        use meow_transport::Transport as _;

        let _stream = layer.connect(Box::new(tcp)).await.expect("gRPC connect");
        let (authority, headers) =
            tokio::time::timeout(std::time::Duration::from_secs(10), seen_rx)
                .await
                .expect("server saw the request")
                .expect("headers delivered");
        server.await.expect("server task");

        assert_eq!(authority, "cdn.example.com");
        assert_eq!(
            headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/grpc")
        );
        assert_eq!(
            headers.get("te").and_then(|value| value.to_str().ok()),
            Some("trailers")
        );
        assert_eq!(
            headers
                .get(http::header::USER_AGENT)
                .and_then(|value| value.to_str().ok()),
            Some("grpc-go/1.65.0"),
            "Cloudflare rejects gRPC HTTP/2 streams without the grpc-go user agent"
        );
    }

    #[test]
    fn grpc_uri_resolves_exact_xray_gun_path_and_hostname_authority() {
        let profile = crate::parser::parse_uri(
            "vless://00000000-0000-4000-8000-000000000001@edge.example.com:8443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=test-service&mode=gun&authority=#Edge",
        )
        .expect("VLESS gRPC URI parses");
        assert_eq!(grpc_path(&profile), "/test-service/Tun");
        assert_eq!(grpc_authority(&profile), "example.com");

        // `multi` switches the method path, and an explicit authority still
        // loses its port while winning over sni.
        let multi = crate::parser::parse_uri(
            "vless://00000000-0000-4000-8000-000000000001@edge.example.com:8443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=/test-service/&mode=multi&authority=origin.example.net:8443#Edge",
        )
        .expect("multi-mode profile parses");
        assert_eq!(grpc_path(&multi), "/test-service/TunMulti");
        assert_eq!(grpc_authority(&multi), "origin.example.net");
    }

    #[tokio::test]
    async fn grpc_stream_keeps_data_open_until_shutdown() {
        use meow_transport::grpc::encode_gun_frame;
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local h2 server");
        let address = listener.local_addr().expect("local addr");
        let (first_ready_tx, first_ready_rx) = tokio::sync::oneshot::channel();
        let (second_ready_tx, second_ready_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept gRPC client");
            let mut connection = h2::server::handshake(socket)
                .await
                .expect("h2 server handshake");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("request stream")
                .expect("request head");
            let mut body = request.into_body();
            let driver = tokio::spawn(async move {
                while let Some(accepted) = connection.accept().await {
                    if accepted.is_err() {
                        break;
                    }
                }
            });
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())
                .expect("response");
            respond
                .send_response(response, false)
                .expect("response headers must leave the stream open");

            let first = tokio::time::timeout(std::time::Duration::from_secs(10), body.data())
                .await
                .expect("first Hunk arrives")
                .expect("the request stream is still open")
                .expect("first Hunk bytes");
            assert_eq!(
                first.as_ref(),
                encode_gun_frame(b"abc").as_slice(),
                "one Hunk write must be one gRPC message"
            );
            assert!(
                !body.is_end_stream(),
                "a Hunk write must not send END_STREAM; only an explicit shutdown may"
            );
            first_ready_tx.send(()).expect("signal first Hunk");

            let second = tokio::time::timeout(std::time::Duration::from_secs(10), body.data())
                .await
                .expect("second Hunk arrives")
                .expect("the request stream is still open")
                .expect("second Hunk bytes");
            assert_eq!(second.as_ref(), encode_gun_frame(b"def").as_slice());
            assert!(!body.is_end_stream());
            second_ready_tx.send(()).expect("signal second Hunk");

            let end = tokio::time::timeout(std::time::Duration::from_secs(10), body.data())
                .await
                .expect("explicit shutdown is observed");
            match end {
                // Depending on how h2 coalesces frames, the empty
                // END_STREAM DATA may surface as one empty chunk or not at
                // all; both are the clean shutdown path. A reset is an error.
                None => {}
                Some(Ok(bytes)) => assert!(bytes.is_empty(), "END_STREAM must carry no data"),
                Some(Err(error)) => {
                    panic!("shutdown must be a clean END_STREAM, not a reset: {error}")
                }
            }
            assert!(body.is_end_stream());
            driver.abort();
        });

        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .expect("dial local h2 server");
        let layer = GrpcLayer::new(GrpcConfig {
            service_name: String::from("GunService"),
            authority: String::from("edge.example.com"),
            path: Some(String::from("/GunService/Tun")),
        });
        use meow_transport::Transport as _;
        let mut stream = layer.connect(Box::new(tcp)).await.expect("gRPC connect");

        stream
            .write_all(b"abc")
            .await
            .expect("the first Hunk write must not close the stream");
        tokio::time::timeout(std::time::Duration::from_secs(10), first_ready_rx)
            .await
            .expect("server saw the first Hunk")
            .expect("first signal");
        stream
            .write_all(b"def")
            .await
            .expect("later Hunk writes keep flowing on the same stream");
        tokio::time::timeout(std::time::Duration::from_secs(10), second_ready_rx)
            .await
            .expect("server saw the second Hunk")
            .expect("second signal");
        stream.shutdown().await.expect("graceful client shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("server task finished")
            .expect("server task");
    }

    #[test]
    fn gun_frames_match_xray_hunk_wire_layout() {
        use meow_transport::grpc::{decode_gun_frame, encode_gun_frame};

        // Exact Xray gun layout: 00 | BE32(inner) | 0a | varint | payload.
        let frame = encode_gun_frame(b"abc");
        assert_eq!(
            frame,
            vec![0x00, 0x00, 0x00, 0x00, 0x05, 0x0A, 0x03, b'a', b'b', b'c']
        );
        assert_eq!(decode_gun_frame(&frame).expect("decode"), b"abc");

        // A >127-byte payload pushes the proto length into a two-byte varint;
        // inner = 0x0a + 0x82 0x01 + 130 bytes = 133.
        let payload = vec![0xABu8; 130];
        let frame = encode_gun_frame(&payload);
        assert_eq!(
            &frame[..8],
            &[0x00, 0x00, 0x00, 0x00, 0x85, 0x0A, 0x82, 0x01]
        );
        assert_eq!(
            decode_gun_frame(&frame).expect("decode"),
            payload.as_slice()
        );
    }

    #[test]
    fn engine_shutdown_flushes_the_dns_cache() {
        let mut handle = EngineHandle::spawn();
        let cache = Arc::clone(handle.dns_cache());
        cache.insert(
            crate::core::dns_cache::CacheKey {
                name: String::from("shutdown.example"),
                query_type: 1,
                query_class: 1,
            },
            vec![0u8; 12],
            std::time::Duration::from_secs(60),
            std::time::Instant::now(),
        );
        assert!(!cache.is_empty());
        handle.shutdown();
        assert!(
            cache.is_empty(),
            "EngineHandle::shutdown must flush session DNS answers"
        );
    }

    #[tokio::test]
    async fn proxy_listener_reports_connected_before_a_slow_upstream_probe() {
        let upstream = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("upstream listener");
        let upstream_address = upstream.local_addr().expect("upstream address");
        let (accepted, mut accepted_rx) = tokio::sync::mpsc::channel(2);
        let (closed, mut closed_rx) = tokio::sync::mpsc::channel(2);
        let upstream_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = upstream.accept().await.expect("probe accept");
                let _ = accepted.send(()).await;
                let mut buffer = [0u8; 512];
                while matches!(socket.read(&mut buffer).await, Ok(length) if length > 0) {}
                let _ = closed.send(()).await;
            }
        });

        let mut engine = EngineHandle::spawn();
        let profile = Profile::new(
            1,
            Protocol::Http,
            "slow upstream",
            upstream_address.ip().to_string(),
            upstream_address.port(),
        );
        assert!(engine.connect(
            profile.clone(),
            ConnectionMode::Proxy,
            NetworkOptions {
                local_port: 0,
                ..NetworkOptions::default()
            },
            Arc::new(CompiledRoutingPolicy::compile(&RoutingPolicy::default())),
            None,
        ));

        let connected = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                match engine.try_event() {
                    Some(EngineEvent::Connected { local_port }) => break local_port,
                    Some(EngineEvent::Failed(message)) => panic!("startup failed: {message}"),
                    _ => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
        })
        .await
        .expect("proxy readiness must not wait for the upstream handshake");
        assert_ne!(connected, 0, "the local proxy must have a bound port");
        tokio::time::timeout(Duration::from_secs(1), accepted_rx.recv())
            .await
            .expect("background probe should start after Connected")
            .expect("the upstream should accept the background probe");

        assert!(engine.disconnect());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if matches!(engine.try_event(), Some(EngineEvent::Disconnected)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("disconnect should cancel the in-flight probe");
        tokio::time::timeout(Duration::from_secs(1), closed_rx.recv())
            .await
            .expect("probe socket should close during disconnect")
            .expect("the upstream should observe the closed probe socket");

        assert!(engine.connect(
            profile,
            ConnectionMode::Proxy,
            NetworkOptions {
                local_port: connected,
                ..NetworkOptions::default()
            },
            Arc::new(CompiledRoutingPolicy::compile(&RoutingPolicy::default())),
            None,
        ));
        let reconnected = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                match engine.try_event() {
                    Some(EngineEvent::Connected { local_port }) => break local_port,
                    Some(EngineEvent::Failed(message)) => panic!("reconnect failed: {message}"),
                    _ => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
        })
        .await
        .expect("a replacement listener should bind without waiting for stale sockets");
        assert_eq!(reconnected, connected, "the local port should be reusable");
        tokio::time::timeout(Duration::from_secs(1), accepted_rx.recv())
            .await
            .expect("replacement probe should start")
            .expect("the upstream should accept the replacement probe");
        assert!(engine.disconnect());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if matches!(engine.try_event(), Some(EngineEvent::Disconnected)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("replacement disconnect should complete");
        tokio::time::timeout(Duration::from_secs(1), closed_rx.recv())
            .await
            .expect("replacement probe socket should close")
            .expect("the upstream should observe the replacement socket close");
        engine.shutdown();
        upstream_task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn active_route_stop_flushes_the_dns_cache() {
        let cache = Arc::new(DnsCache::new(8));
        cache.insert(
            crate::core::dns_cache::CacheKey {
                name: String::from("stop.example"),
                query_type: 1,
                query_class: 1,
            },
            vec![0u8; 12],
            std::time::Duration::from_secs(60),
            std::time::Instant::now(),
        );
        let (shutdown, _receiver) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async {});
        let route = ActiveRoute {
            shutdown,
            task,
            live_connector: Arc::new(LiveConnector::new(Arc::new(TunnelNeverUsed))),
            traffic: Arc::new(TrafficCounters::default()),
            probe_task: None,
            health_probe: None,
            health_seq: 0,
            health_connector: Arc::new(TunnelNeverUsed),
            health_target: Err(String::from("unused in this test")),
            tun: None,
            dns_cache: Arc::clone(&cache),
            bridge_context: None,
        };
        route.stop().await;
        assert!(
            cache.is_empty(),
            "stopping a route must flush its DNS answers"
        );
    }

    #[test]
    fn upstream_watchdog_requires_three_failed_probes_for_a_tx_stall() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        let mut now = start;
        assert_eq!(watchdog.check(now, 0, 0, 0), UpstreamWatchdogAction::None);
        // Outbound payload is sent, but nothing comes back.
        assert_eq!(watchdog.check(now, 512, 0, 0), UpstreamWatchdogAction::None);
        now += Duration::from_secs(10);
        assert_eq!(
            watchdog.check(now, 1024, 0, 0),
            UpstreamWatchdogAction::None
        );
        now += Duration::from_secs(5);
        assert_eq!(
            watchdog.check(now, 1536, 0, 0),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        assert!(
            watchdog
                .on_probe_result(now, 1536, 0, 0, Err(String::from("probe one")))
                .is_none()
        );

        let retry = now + WATCHDOG_PROBE_RETRY;
        assert_eq!(
            watchdog.check(now + Duration::from_secs(5), 1536, 0, 0),
            UpstreamWatchdogAction::None,
            "the retry must wait for the spaced retry window"
        );
        assert_eq!(
            watchdog.check(retry, 1536, 0, 0),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        assert!(
            watchdog
                .on_probe_result(retry, 1536, 0, 0, Err(String::from("probe two")))
                .is_none(),
            "two failed probes are still within transient-jitter tolerance"
        );
        let final_retry = retry + WATCHDOG_PROBE_RETRY;
        assert_eq!(
            watchdog.check(final_retry, 1536, 0, 0),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        let confirmed = watchdog
            .on_probe_result(final_retry, 1536, 0, 0, Err(String::from("probe three")))
            .expect("third failed probe must confirm the stall");
        assert_eq!(confirmed.reason, LifecycleReason::WatchdogStallConfirmed);
        assert!(confirmed.detail.contains("probe_failures=3"));
    }

    #[test]
    fn upstream_watchdog_resets_its_window_when_rx_resumes() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        assert_eq!(
            watchdog.check(start, 256, 0, 0),
            UpstreamWatchdogAction::None
        );
        let resumed = start + Duration::from_secs(10);
        assert_eq!(
            watchdog.check(resumed, 512, 128, 0),
            UpstreamWatchdogAction::None
        );
        // Ten more seconds of TX without RX are still inside the reset window.
        assert_eq!(
            watchdog.check(resumed + Duration::from_secs(5), 768, 128, 0),
            UpstreamWatchdogAction::None
        );
        assert_eq!(
            watchdog.check(resumed + Duration::from_secs(10), 1024, 128, 0),
            UpstreamWatchdogAction::None
        );
        // Fifteen seconds after the last RX progress, the watchdog only arms a
        // probe; it never tears down a route immediately.
        assert_eq!(
            watchdog.check(resumed + Duration::from_secs(20), 2048, 128, 0),
            UpstreamWatchdogAction::ProbeRequired
        );
    }

    #[test]
    fn upstream_watchdog_probe_success_clears_a_suspected_stall() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        assert_eq!(
            watchdog.check(start, 512, 0, 0),
            UpstreamWatchdogAction::None
        );
        // The production route-health timer ticks every five seconds. Advance
        // the clock in those same steps so this test exercises a TX stall
        // rather than the wake-gap grace path.
        assert_eq!(
            watchdog.check(start + Duration::from_secs(5), 768, 0, 0),
            UpstreamWatchdogAction::None
        );
        assert_eq!(
            watchdog.check(start + Duration::from_secs(10), 1024, 0, 0),
            UpstreamWatchdogAction::None
        );
        let stalled = start + Duration::from_secs(15);
        assert_eq!(
            watchdog.check(stalled, 1280, 0, 0),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        assert!(
            watchdog
                .on_probe_result(stalled, 1280, 0, 0, Ok(()))
                .is_none()
        );
        assert_eq!(
            watchdog.check(stalled + Duration::from_secs(5), 1280, 0, 0),
            UpstreamWatchdogAction::None
        );
    }

    #[test]
    fn upstream_watchdog_confirms_transport_failure_only_after_three_probes() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        assert_eq!(
            watchdog.check(start, 0, 0, 1),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        assert!(
            watchdog
                .on_probe_result(start, 0, 0, 1, Err(String::from("handshake")))
                .is_none()
        );
        let retry = start + WATCHDOG_PROBE_RETRY;
        assert_eq!(
            watchdog.check(retry, 0, 0, 1),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        assert!(
            watchdog
                .on_probe_result(retry, 0, 0, 1, Err(String::from("handshake")))
                .is_none(),
            "two failures must not rebuild the route yet"
        );
        let final_retry = retry + WATCHDOG_PROBE_RETRY;
        assert_eq!(
            watchdog.check(final_retry, 0, 0, 1),
            UpstreamWatchdogAction::ProbeRequired
        );
        watchdog.probe_started();
        let confirmed = watchdog
            .on_probe_result(final_retry, 0, 0, 1, Err(String::from("handshake")))
            .expect("third failed probe must confirm the failure");
        assert_eq!(confirmed.reason, LifecycleReason::UpstreamError);
        // A later change in counters alone must not re-fire the same failure.
        assert_eq!(
            watchdog.check(final_retry + Duration::from_secs(1), 0, 0, 1),
            UpstreamWatchdogAction::None
        );
    }

    #[test]
    fn upstream_watchdog_treats_a_wake_or_doze_timer_gap_as_grace() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 512, 64, 0);
        let wake = start + Duration::from_secs(3600);
        assert_eq!(
            watchdog.check(wake, 1024, 64, 0),
            UpstreamWatchdogAction::WakeGrace {
                gap: Duration::from_secs(3600)
            }
        );
        // A failure reported right after wake is not proof while the grace
        // window is active.
        let mut now = wake;
        for _ in 0..4 {
            now += Duration::from_secs(5);
            assert_eq!(
                watchdog.check(now, 2048, 64, 1),
                UpstreamWatchdogAction::None
            );
        }
    }

    #[test]
    fn upstream_watchdog_never_restarts_an_idle_route() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        let mut now = start;
        // Six quiet hours without TX or RX. An idle route must not be treated
        // as a stall, even with a continuously running (non-Doze) timer.
        for _ in 0..(6 * 60 * 60 / 5) {
            now += Duration::from_secs(5);
            assert_eq!(
                watchdog.check(now, 0, 0, 0),
                UpstreamWatchdogAction::None,
                "idle silence must never arm a reconnect"
            );
        }
    }

    #[test]
    fn lifecycle_events_survive_a_full_or_closed_ui_event_queue() {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let events = EventSender::new(tx);
        loop {
            if events
                .send(EngineEvent::Log {
                    level: LogLevel::Info,
                    target: "TEST",
                    message: String::from("queue fill"),
                })
                .is_err()
            {
                break;
            }
        }
        assert!(
            events
                .send(EngineEvent::Lifecycle {
                    reason: LifecycleReason::NetworkCallbackIgnored,
                    detail: String::from("same handle"),
                })
                .is_ok(),
            "lifecycle events keep reserved headroom above droppable UI logs"
        );
        drop(rx);
        assert!(
            events
                .send(EngineEvent::Lifecycle {
                    reason: LifecycleReason::NetworkCallbackIgnored,
                    detail: String::from("receiver gone"),
                })
                .is_err(),
            "a dropped UI receiver must surface as a lossy event send, not a panic"
        );
        // The sink is independent of the tunnel; dropping the UI receiver does
        // not stop the supervisor or mutate any route state.
        assert!(events.tx.is_closed());
    }

    #[test]
    fn traffic_activity_timestamps_track_arrival_without_rx() {
        let traffic = TrafficCounters::default();
        traffic.reset();
        assert_eq!(traffic.activity_snapshot(), (0, 0, 0, 0, 0));
        traffic.note_tx(128);
        let (tx, rx, last_tx, last_rx, _) = traffic.activity_snapshot();
        assert_eq!((tx, rx, last_rx), (128, 0, 0));
        assert!(
            last_tx > 0,
            "TX bytes must stamp the outbound activity clock"
        );
        traffic.note_rx(64);
        let (tx, rx, _, last_rx, _) = traffic.activity_snapshot();
        assert_eq!((tx, rx), (128, 64));
        assert!(
            last_rx > 0,
            "RX bytes must stamp the inbound activity clock"
        );
    }

    #[test]
    fn traffic_snapshot_and_connection_gauge_stay_nonblocking_under_load() {
        use std::sync::atomic::AtomicBool;

        let traffic = Arc::new(TrafficCounters::default());
        let writer_traffic = Arc::clone(&traffic);
        let done = Arc::new(AtomicBool::new(false));
        let writer_done = Arc::clone(&done);
        let ready = Arc::new(AtomicBool::new(false));
        let writer_ready = Arc::clone(&ready);
        let writer = std::thread::spawn(move || {
            while !writer_done.load(Ordering::Relaxed) {
                writer_traffic.note_tx(64);
                writer_traffic.note_rx(128);
                let connection = writer_traffic.connection_guard();
                writer_ready.store(true, Ordering::Release);
                std::hint::spin_loop();
                drop(connection);
            }
        });
        while !ready.load(Ordering::Acquire) {
            std::thread::yield_now();
        }

        let started = Instant::now();
        let mut previous_tx = 0;
        let mut previous_rx = 0;
        for _ in 0..50_000 {
            let (tx, rx) = traffic.snapshot();
            assert!(tx >= previous_tx);
            assert!(rx >= previous_rx);
            previous_tx = tx;
            previous_rx = rx;
            assert!(traffic.active_connections() <= 1);
            assert!(traffic.activity_snapshot().0 >= tx);
        }
        let elapsed = started.elapsed();
        done.store(true, Ordering::Relaxed);
        writer.join().expect("traffic writer thread");

        assert!(previous_tx > 0);
        assert!(previous_rx > 0);
        assert_eq!(traffic.active_connections(), 0);
        assert!(
            elapsed < Duration::from_secs(5),
            "lock-free snapshots stalled under concurrent traffic for {elapsed:?}"
        );
    }

    #[test]
    fn stability_snapshot_counts_route_events_and_resets_with_the_route() {
        let traffic = TrafficCounters::default();
        traffic.note_stream_timeout();
        traffic.note_stream_timeout();
        traffic.note_half_open_reset();
        traffic.note_dropped_flow_full();
        traffic.note_reconnect(2_000);
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.stream_timeout, 2);
        assert_eq!(snapshot.half_open_reset, 1);
        assert_eq!(snapshot.dropped_flows_full, 1);
        assert_eq!(snapshot.reconnect_count, 1);
        assert_eq!(snapshot.backoff_ms, 2_000);
        assert_eq!(snapshot.mtu, crate::core::tun_mode::TUN_MTU);
        assert_eq!(snapshot.mtu, 1380);

        traffic.reset();
        let cleared = traffic.stability_snapshot();
        assert_eq!(cleared.stream_timeout, 0);
        assert_eq!(cleared.half_open_reset, 0);
        assert_eq!(cleared.dropped_flows_full, 0);
        assert_eq!(cleared.reconnect_count, 0);
        assert_eq!(cleared.backoff_ms, 0);
    }

    /// Parse the first X25519 key share out of a TLS ClientHello handshake
    /// message (without the 5-byte record header).
    fn reality_client_hello_x25519(hello: &[u8]) -> [u8; 32] {
        let body = &hello[4..];
        let session_id_len = body[34] as usize;
        let mut offset = 35 + session_id_len;
        let cipher_suites = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2 + cipher_suites;
        let compression = body[offset] as usize;
        offset += 1 + compression;
        let extensions_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;
        let extensions_end = offset + extensions_len;
        assert!(
            extensions_end <= body.len(),
            "extension list overruns hello"
        );
        while offset + 4 <= extensions_end {
            let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let length = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            let value = &body[offset + 4..offset + 4 + length];
            if kind == 51 {
                let list_len = u16::from_be_bytes([value[0], value[1]]) as usize;
                let mut cursor = 2;
                while cursor + 4 <= 2 + list_len {
                    let group = u16::from_be_bytes([value[cursor], value[cursor + 1]]);
                    let key_len =
                        u16::from_be_bytes([value[cursor + 2], value[cursor + 3]]) as usize;
                    if group == 29 && key_len == 32 {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&value[cursor + 4..cursor + 4 + key_len]);
                        return key;
                    }
                    cursor += 4 + key_len;
                }
                panic!("no X25519 key share in the ClientHello");
            }
            offset += 4 + length;
        }
        panic!("key_share extension missing");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reality_handshake_embeds_a_verifiable_auth_payload() {
        use meow_transport::Transport as _;
        use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
        use ring::hkdf::{self, KeyType};

        let server_key = EphemeralPrivateKey::generate(&X25519, &ring::rand::SystemRandom::new())
            .expect("server key");
        let server_public: [u8; 32] = server_key
            .compute_public_key()
            .expect("X25519 public key")
            .as_ref()
            .try_into()
            .expect("X25519 key bytes");
        let short_id = [0x6b, 0xa7, 0xb8, 0x10, 0, 0, 0, 0];
        let mut config = TlsConfig::new("reality.example.com");
        config.fingerprint = Some(String::from("chrome"));
        config.reality = Some(RealityConfig {
            public_key: server_public,
            short_id,
            support_x25519_mlkem768: false,
            protocol_clock: None,
        });
        let tls = TlsLayer::new(&config).expect("reality TLS layer");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let capture = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut record = [0u8; 5];
            socket.read_exact(&mut record).await.expect("record");
            assert_eq!(record[0], 0x16, "a handshake record is expected");
            let length = u16::from_be_bytes([record[3], record[4]]) as usize;
            let mut hello = vec![0u8; length];
            socket.read_exact(&mut hello).await.expect("client hello");
            assert_eq!(hello[0], 0x01, "ClientHello handshake type");
            hello
        });

        let stream = TcpStream::connect(address).await.expect("connect");
        // The capture peer closes after the hello; the handshake itself is
        // expected to fail, only its first flight is under test.
        let _ = tls.connect(Box::new(stream)).await;
        let hello = capture.await.expect("capture task");

        let key_share = reality_client_hello_x25519(&hello);
        let peer = UnparsedPublicKey::new(&X25519, &key_share);
        let shared =
            agree_ephemeral(server_key, &peer, |shared| shared.to_vec()).expect("x25519 agreement");

        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &hello[6..26]);
        let prk = salt.extract(&shared);
        struct KeyLen(usize);
        impl KeyType for KeyLen {
            fn len(&self) -> usize {
                self.0
            }
        }
        let info = [b"REALITY".as_slice()];
        let okm = prk.expand(&info, KeyLen(32)).expect("hkdf expand");
        let mut key = [0u8; 32];
        okm.fill(&mut key).expect("hkdf fill");

        let mut aad = hello.clone();
        aad[39..71].fill(0);
        let mut sealed = hello[39..71].to_vec();
        let open = |key: &[u8; 32], sealed: &mut Vec<u8>| {
            let nonce_bytes: [u8; 12] = hello[26..38].try_into().expect("nonce");
            let unbound = UnboundKey::new(&AES_256_GCM, key).expect("AES key");
            let key = LessSafeKey::new(unbound);
            key.open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad[..]),
                sealed.as_mut_slice(),
            )
            .map(|plain| plain.to_vec())
        };
        let plain = open(&key, &mut sealed).expect("auth payload decrypts");
        assert_eq!(&plain[..3], &[26, 10, 31], "Reality version marker");
        assert_eq!(plain[3], 0, "reserved byte");
        let timestamp = u32::from_be_bytes(plain[4..8].try_into().expect("timestamp"));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs() as u32;
        assert!(
            now.abs_diff(timestamp) < 300,
            "timestamp {timestamp} is not fresh (now {now})"
        );
        assert_eq!(&plain[8..16], &short_id, "short id is authenticated");

        // A server with the wrong private key derives a different key and
        // cannot open the payload; a tampered tag must fail as well.
        let wrong = EphemeralPrivateKey::generate(&X25519, &ring::rand::SystemRandom::new())
            .expect("wrong server key");
        let wrong_shared =
            agree_ephemeral(wrong, &peer, |shared| shared.to_vec()).expect("wrong agreement");
        let wrong_prk =
            hkdf::Salt::new(hkdf::HKDF_SHA256, &hello[6..26]).extract(wrong_shared.as_ref());
        let wrong_okm = wrong_prk.expand(&info, KeyLen(32)).expect("wrong hkdf");
        let mut wrong_key = [0u8; 32];
        wrong_okm.fill(&mut wrong_key).expect("wrong hkdf fill");
        let mut wrong_sealed = hello[39..71].to_vec();
        assert!(
            open(&wrong_key, &mut wrong_sealed).is_err(),
            "a different server key must not authenticate"
        );
        let mut tampered = hello[39..71].to_vec();
        *tampered.last_mut().expect("tag") ^= 0x01;
        assert!(
            open(&key, &mut tampered).is_err(),
            "a tampered tag must not authenticate"
        );

        // The configured SNI must be the one carried in the hello.
        assert!(
            hello
                .windows(b"reality.example.com".len())
                .any(|window| window == b"reality.example.com"),
            "configured sni missing from the ClientHello"
        );
    }

    struct MuxTrackingConn {
        inner: tokio::io::DuplexStream,
        closed: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl tokio::io::AsyncRead for MuxTrackingConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for MuxTrackingConn {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl meow_common::ProxyConn for MuxTrackingConn {}

    impl Drop for MuxTrackingConn {
        fn drop(&mut self) {
            self.closed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Minimal sing-smux server: echoes PSH payloads after skipping the
    /// per-stream request prefix (`[flags u16][socksaddr]`, 9 bytes for IPv4).
    async fn smux_echo_server(mut io: tokio::io::DuplexStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // sing-mux writes a `[version, protocol]` request header before the
        // frame stream. The test client uses version 0 (padding off) and
        // protocol 0 (smux), so exactly two bytes are consumed here.
        let mut request = [0u8; 2];
        io.read_exact(&mut request)
            .await
            .expect("mux request header");
        assert_eq!(request, [0, 0], "smux request header");

        // sing-mux streams start with a status byte: 0x00 means the request
        // was accepted. The client consumes it before the first data byte.
        let mut responded: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
        let mut prefixed: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
        let mut header = [0u8; 8];
        loop {
            if io.read_exact(&mut header).await.is_err() {
                break;
            }
            let command = header[1];
            let length = u16::from_le_bytes([header[2], header[3]]) as usize;
            let stream_id = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let mut payload = vec![0u8; length];
            if io.read_exact(&mut payload).await.is_err() {
                break;
            }
            if command != 2 {
                continue;
            }
            let seen = prefixed.entry(stream_id).or_insert(0);
            let prefix = 9usize;
            let drop = (prefix - *seen).min(payload.len());
            *seen += drop;
            let rest = &payload[drop..];
            let needs_status = !responded.get(&stream_id).copied().unwrap_or(false);
            if rest.is_empty() && !needs_status {
                continue;
            }
            let mut body = Vec::with_capacity(1 + rest.len());
            if needs_status {
                body.push(0u8);
                responded.insert(stream_id, true);
            }
            body.extend_from_slice(rest);
            let mut frame = Vec::with_capacity(8 + body.len());
            frame.push(1);
            frame.push(2);
            frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
            frame.extend_from_slice(&stream_id.to_le_bytes());
            frame.extend_from_slice(&body);
            if io.write_all(&frame).await.is_err() {
                break;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mux_streams_share_a_connection_and_close_within_the_bound() {
        use meow_common::ProxyConn;
        use meow_proxy::mux::client::IDLE_TIMEOUT;
        use meow_proxy::mux::{DialFn, MuxClient, MuxOptions, Protocol};
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(IDLE_TIMEOUT, std::time::Duration::from_secs(60));

        let dials = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let dial: DialFn = {
            let dials = Arc::clone(&dials);
            let closed = Arc::clone(&closed);
            Arc::new(move || {
                dials.fetch_add(1, Ordering::SeqCst);
                let closed = Arc::clone(&closed);
                Box::pin(async move {
                    let (client, server) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(smux_echo_server(server));
                    Ok(Box::new(MuxTrackingConn {
                        inner: client,
                        closed,
                    }) as Box<dyn ProxyConn>)
                })
            })
        };
        let options = MuxOptions {
            protocol: Protocol::Smux,
            padding: false,
            max_connections: 1,
            min_streams: 1,
            max_streams: 8,
            only_tcp: true,
            brutal: None,
        };
        let client = MuxClient::new(dial, options);

        let mut first = client
            .open_stream("203.0.113.1", 80)
            .await
            .expect("first stream");
        let mut second = client
            .open_stream("203.0.113.2", 80)
            .await
            .expect("second stream");
        let (a, b) = tokio::join!(
            async {
                first.write_all(b"AAA").await.expect("write A");
                let mut echoed = [0u8; 3];
                first.read_exact(&mut echoed).await.expect("read A");
                echoed
            },
            async {
                second.write_all(b"BBB").await.expect("write B");
                let mut echoed = [0u8; 3];
                second.read_exact(&mut echoed).await.expect("read B");
                echoed
            }
        );
        assert_eq!(&a, b"AAA");
        assert_eq!(&b, b"BBB");
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "both streams must share one physical connection"
        );

        drop(first);
        drop(second);
        drop(client);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        while closed.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            closed.load(Ordering::SeqCst),
            1,
            "dropping the mux pool must close its physical connection within 1 s"
        );
    }

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read as StdRead, Write as StdWrite};
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};

    const WS_TEST_CERT_DER_B64: &str = "MIIC4jCCAcqgAwIBAgIUT6FzwUhAAz7mFa7Mb4ZAe8BA8SEwDQYJKoZIhvcNAQELBQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODA3MTI0MFoXDTM2MTIxNjA3MTI0MFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArW2uPaUtZZ0p3Zmo6rNGRG9Lou55N0SgROjmD+pPwMRFggPMgAv4UnYa+KwHZJm79WRWCI/pXliGvFJychsOHdEuMOef+Mevvf2LJUs1irAUUzM2LgGh7EHWeXGPNR4OeYIugUHD2y1EMjU/FVzjZb76+RdH28j5dD3Dqhs/TvOT46yJn38i7ioIqPCF+FNjibdXkZPG31ObqZbN81R808aDQBmunmmhc0q7A/T08b0+JNK7Vfq8Z/vyQFXMTpFdM0MBXQRTBcA3TVCd17clt7cO9LbrpRVklUrt1ErQwPTG9h6jxT9RNBb+Lz74HKmTav//sA5kTWnatKB3d6N5mQIDAQABoywwKjAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEALwwTJe3GTjau+Hkf9BfhyZfZrwUHhkruRDm1iLl5Fk/Kq2l6svXNtQ7zdl/C0u4e8pHt8k49iSUoNV6fDZf6rciMKSQZxsq60UG/5TI+sBubPub0H68xoa4+aEvJclKYtjiz72/wPCVNXrEbtrcqsIwm7F6SAETpj/4DnYA8t27r/36zeXzN1o5gayX75roHkP5BP8ZbPSvZhZ/MAuIE1nSqZGe5wT9vkEUAAoFF4mtioZ1NYeWbtbKqDFyO6KxxWDXm8A12YKx2flFxrFqN7fuiR+jXlqRqakBRByn5aECTgsRp9b10lZbjpC03z2wANdIPWskkbEKpZee3mKUI4g==";
    const WS_TEST_KEY_PKCS8_B64: &str = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCtba49pS1lnSndmajqs0ZEb0ui7nk3RKBE6OYP6k/AxEWCA8yAC/hSdhr4rAdkmbv1ZFYIj+leWIa8UnJyGw4d0S4w55/4x6+9/YslSzWKsBRTMzYuAaHsQdZ5cY81Hg55gi6BQcPbLUQyNT8VXONlvvr5F0fbyPl0PcOqGz9O85PjrImffyLuKgio8IX4U2OJt1eRk8bfU5upls3zVHzTxoNAGa6eaaFzSrsD9PTxvT4k0rtV+rxn+/JAVcxOkV0zQwFdBFMFwDdNUJ3XtyW3tw70tuulFWSVSu3UStDA9Mb2HqPFP1E0Fv4vPvgcqZNq//+wDmRNadq0oHd3o3mZAgMBAAECggEAAnBn/88zG3T0Rfz0y0Hkn46v/JgYGEBEykSlxAHJPRvC4qnDw6XCHcPHjD7cIZddar2OYwiwxn5I0nzM21YOKDpyc5GLC7b1kxQYqRhnkH5P4jMr+bCVcB2QGFgR5JRPgw3jB6JEMJtl1Fhwx+UXwCJeryfmCh087+b0pGTwH8pnLWLOopYUSNri1jJw8By8Ih359mT9tGuWRMxpqmSb6dD/JDESuO29crQAt0QM1VnnV022u9qZ+f5hiYbnWByKDCMQxpPVnT15b4YbISa2rGXr+RqxYNILo+ofkaQ7z5k20Cxy5Qi6W1kL8HOgSQyGF4tW+MJI8mLdT8myYIaVUQKBgQDbPAdIVMAI3RrsdY4pKtUiypp8ourTptC0yBgQbSlTZUsz9bZX8x9UXeNC5+54BoHZexhzAKvb16V4bS+NSgi8dhQa9uipA+FGwc99aVgo9jTEh+Z841I6ThEBcRaA/4zkeVsU9p/8JxlzbccmkPey03oAdKIAhelXMVVum6cZMQKBgQDKgyZF/EI4yYzUQ8leU7kusxHctzF7BDbW/RSPIAtMTy3pXRlyjxAxrAxbRtQPrT2VvkEGXI1WABymZ8JrxtlKt2N8ze5WoNr3uHPtCOMggfixNOgXlmW/4NO9rQkFB+Nj3ePuT1Wzw5Cwue14aQqQ8O4W0CR6RoHQEgFl3YNM6QKBgGm3DoPwahFcHQl8vipXvyLhs5D6NmYNAILMId555P2T0KmjiGPslmTmSRoQIMu7x42JcAa0giqmV+I0NEPbOU83WQaPnS0y88Rc3KLK03odDuDd72S1cQcwcb7SO1nE4LmjUypOqmK6r+kbPHb6XJbcpu3lT+EUsaob3ehSIkdhAoGAFW+GaJgIBmzHHFzEftiL3HaV6G/3q9bJWz5Uo8W3jG9BI9d37xlXlHpqoGrB3Zrvzt7hkSPQzg6a+b435SKaM39v53EAzmieZORAWRG8wN8hDNjVzFFeGc5Ze1VKhB7Ooe6Fxt7c6ndD5ID5suojdS4bdYy4n7zA1t5hCYBF+qkCgYBiHglvH/cuEMAsJKHRc8PiS5qNAyxx+LX4e5jCTrZDOriOpt+jQL+j6qHmhUwjT1te1mbWjqBhtyZrDoEBHKiCnHD2lEGaW6EN41uDC96N7EpSxeykCFk8kVAllBtEd8GJBOSlpqAN7rlfBFyJRetSUkrNMImr34S5/vxdkjej/Q==";

    #[derive(Debug)]
    struct WsMockCapture {
        request_line: String,
        headers: Vec<(String, String)>,
        alpn: String,
    }

    impl WsMockCapture {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }

        fn header_count(&self, name: &str) -> usize {
            self.headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .count()
        }
    }

    #[derive(Clone, Copy)]
    enum WsMockReply {
        Upgrade,
        BadGateway,
    }

    fn ws_test_server_config() -> rustls::ServerConfig {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = base64::engine::general_purpose::STANDARD
            .decode(WS_TEST_CERT_DER_B64)
            .expect("test cert DER");
        let key = base64::engine::general_purpose::STANDARD
            .decode(WS_TEST_KEY_PKCS8_B64)
            .expect("test key DER");
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .expect("test server config");
        // Server preference is h2 first: a buggy client advertising h2 will
        // negotiate HTTP/2 and be caught by the captured ALPN assertion.
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config
    }

    fn ws_mock_request(
        tls: &mut rustls::StreamOwned<rustls::ServerConnection, StdTcpStream>,
    ) -> Option<(String, Vec<(String, String)>)> {
        let mut raw = Vec::new();
        let mut buf = [0u8; 2048];
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = tls.read(&mut buf).ok()?;
            if read == 0 {
                return None;
            }
            raw.extend_from_slice(&buf[..read]);
            if raw.len() > 32 * 1024 {
                return None;
            }
        }
        let text = String::from_utf8_lossy(&raw);
        let mut lines = text.split("\r\n");
        let request_line = lines.next()?.to_owned();
        let headers = lines
            .take_while(|line| !line.is_empty())
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            })
            .collect();
        Some((request_line, headers))
    }

    fn spawn_ws_tls_mock(
        reply: WsMockReply,
    ) -> (u16, tokio::sync::oneshot::Receiver<WsMockCapture>) {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock TLS listener");
        let port = listener.local_addr().expect("mock addr").port();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(8)));
            let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(8)));
            let Ok(connection) = rustls::ServerConnection::new(Arc::new(ws_test_server_config()))
            else {
                return;
            };
            let mut tls = rustls::StreamOwned::new(connection, tcp);
            let Some((request_line, headers)) = ws_mock_request(&mut tls) else {
                return;
            };
            let alpn = tls
                .conn
                .alpn_protocol()
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .unwrap_or_default();
            let capture = WsMockCapture {
                request_line,
                headers: headers.clone(),
                alpn,
            };
            let _ = sender.send(capture);

            if matches!(reply, WsMockReply::BadGateway) {
                let response = "HTTP/1.1 502 Bad Gateway\r\nServer: cloudflare\r\nCF-RAY: 8abc1234-LOCAL\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = tls.write_all(response.as_bytes());
                let _ = tls.flush();
                return;
            }

            let Some(key) = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, value)| value.as_str())
            else {
                return;
            };
            use sha1::Digest as _;
            let mut hasher = sha1::Sha1::new();
            hasher.update(key.as_bytes());
            hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if tls.write_all(response.as_bytes()).is_err() || tls.flush().is_err() {
                return;
            }
            for _ in 0..24 {
                let mut head = [0u8; 2];
                if tls.read_exact(&mut head).is_err() {
                    break;
                }
                let opcode = head[0] & 0x0f;
                let masked = head[1] & 0x80 != 0;
                let mut length = usize::from(head[1] & 0x7f);
                if length == 126 {
                    let mut extended = [0u8; 2];
                    if tls.read_exact(&mut extended).is_err() {
                        break;
                    }
                    length = usize::from(u16::from_be_bytes(extended));
                } else if length == 127 {
                    let mut extended = [0u8; 8];
                    if tls.read_exact(&mut extended).is_err() {
                        break;
                    }
                    let Ok(parsed) = usize::try_from(u64::from_be_bytes(extended)) else {
                        break;
                    };
                    length = parsed;
                }
                if length > 1024 * 1024 {
                    break;
                }
                let mut mask = [0u8; 4];
                if masked && tls.read_exact(&mut mask).is_err() {
                    break;
                }
                let mut payload = vec![0u8; length];
                if length > 0 && tls.read_exact(&mut payload).is_err() {
                    break;
                }
                if masked {
                    for (index, byte) in payload.iter_mut().enumerate() {
                        *byte ^= mask[index % 4];
                    }
                }
                if opcode == 0x8 {
                    break;
                }
                if opcode == 0x2 {
                    let reply = b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n";
                    let mut frame = Vec::with_capacity(reply.len() + 2);
                    frame.push(0x82);
                    frame.push(reply.len() as u8);
                    frame.extend_from_slice(reply);
                    if tls.write_all(&frame).is_err() || tls.flush().is_err() {
                        break;
                    }
                }
            }
        });
        (port, receiver)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trojan_ws_tls_live_and_probe_share_http11_transport_with_insecure_tls() {
        let (port, capture) = spawn_ws_tls_mock(WsMockReply::Upgrade);
        let mut profile = Profile::new(901, Protocol::Trojan, "Trojan WS", "127.0.0.1", port);
        profile.credential = String::from("secret-password");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.sni = String::from("wrong.example.test");
        profile.host = String::from("ws.example.test");
        profile.path = String::from("/trojan?ed=2048");
        profile.allow_insecure = true;

        let connector = build_connector(&profile, None).expect("Trojan WS TLS connector");
        let target = Target::new("example.com", 80).expect("target");
        let mut stream = match timeout(Duration::from_secs(5), connector.connect(&target)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => panic!("Trojan WS TLS live connect failed: {error}"),
            Err(_) => panic!("Trojan WS TLS live connect timed out"),
        };
        stream
            .write_all(b"hello trojan")
            .await
            .expect("write through Trojan WS");
        let captured = timeout(Duration::from_secs(2), capture)
            .await
            .expect("capture timeout")
            .expect("capture dropped");
        assert_eq!(captured.alpn, "http/1.1");
        assert_eq!(captured.request_line, "GET /trojan?ed=2048 HTTP/1.1");
        let expected_host = format!("ws.example.test:{port}");
        assert_eq!(captured.header("host"), Some(expected_host.as_str()));
        assert_eq!(captured.header_count("host"), 1);
        assert_eq!(captured.header("sec-websocket-protocol"), None);
        drop(stream);

        let (probe_port, probe_capture) = spawn_ws_tls_mock(WsMockReply::Upgrade);
        profile.port = probe_port;
        let latency = match timeout(
            Duration::from_secs(8),
            probe_profile_latency_with_log(&profile, None, None),
        )
        .await
        {
            Ok(Ok(latency)) => latency,
            Ok(Err(error)) => panic!("Trojan WS TLS probe failed: {error}"),
            Err(_) => panic!("Trojan WS TLS probe timed out"),
        };
        assert!(latency < 5_000, "unexpected probe latency {latency}");
        let probe_capture = timeout(Duration::from_secs(2), probe_capture)
            .await
            .expect("probe capture timeout")
            .expect("probe capture dropped");
        assert_eq!(probe_capture.alpn, "http/1.1");
        assert_eq!(probe_capture.request_line, "GET /trojan?ed=2048 HTTP/1.1");
        let expected_probe_host = format!("ws.example.test:{probe_port}");
        assert_eq!(
            probe_capture.header("host"),
            Some(expected_probe_host.as_str())
        );
        assert_eq!(probe_capture.header_count("host"), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vless_ws_tls_forces_http11_preserves_query_and_uses_single_host() {
        let (port, capture) = spawn_ws_tls_mock(WsMockReply::Upgrade);
        let mut profile = Profile::new(902, Protocol::Vless, "VLESS WS", "127.0.0.1", port);
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.sni = String::from("wrong.example.test");
        profile.host = format!(" ws.example.test:{port} ");
        profile.path = String::from("/ws?ed=2048&token=super-secret-token");
        profile.alpn = String::from("h2,http/1.1");
        profile.allow_insecure = true;

        let mut header_probe = profile.clone();
        header_probe.port = 443;
        header_probe.host = String::from(" ws.example.test:443 ");
        assert_eq!(ws_host_header(&header_probe), "ws.example.test");
        header_probe.host.clear();
        assert_eq!(ws_host_header(&header_probe), "wrong.example.test");
        header_probe.sni.clear();
        assert_eq!(ws_host_header(&header_probe), "127.0.0.1");

        let chain = build_transport_chain(&profile).expect("VLESS WS TLS chain");
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect mock WS TLS server");
        let raw: Box<dyn Stream> = Box::new(tcp);
        let mut stream = chain
            .connect(raw)
            .await
            .expect("VLESS WS TLS chain connect");
        let captured = timeout(Duration::from_secs(2), capture)
            .await
            .expect("capture timeout")
            .expect("capture dropped");
        assert_eq!(
            captured.alpn, "http/1.1",
            "WS over TLS must never negotiate h2 from profile.alpn"
        );
        assert_eq!(
            captured.request_line,
            "GET /ws?ed=2048&token=super-secret-token HTTP/1.1"
        );
        let expected_host = format!("ws.example.test:{port}");
        assert_eq!(captured.header("host"), Some(expected_host.as_str()));
        assert_eq!(captured.header_count("host"), 1);
        assert_eq!(captured.header("connection"), Some("Upgrade"));
        assert_eq!(captured.header("upgrade"), Some("websocket"));
        assert_eq!(captured.header("sec-websocket-version"), Some("13"));
        assert!(captured.header("sec-websocket-key").is_some());
        assert_eq!(captured.header("sec-websocket-protocol"), None);
        let _ = stream.write_all(b"ping").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ws_early_data_is_forwarded_when_profile_field_is_nonzero() {
        let (port, capture) = spawn_ws_tls_mock(WsMockReply::Upgrade);
        let mut profile = Profile::new(904, Protocol::Vless, "VLESS WS", "127.0.0.1", port);
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.sni = String::from("wrong.example.test");
        profile.host = String::from("ws.example.test");
        profile.path = String::from("/ws?ed=4");
        profile.ws_early_data = 4;
        profile.allow_insecure = true;

        let chain = build_transport_chain(&profile).expect("VLESS WS TLS chain");
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect mock WS TLS server");
        let raw: Box<dyn Stream> = Box::new(tcp);
        let mut stream = chain
            .connect(raw)
            .await
            .expect("VLESS WS TLS chain connect");
        stream.write_all(b"ping").await.expect("write early data");
        let captured = timeout(Duration::from_secs(2), capture)
            .await
            .expect("capture timeout")
            .expect("capture dropped");
        assert_eq!(captured.request_line, "GET /ws?ed=4 HTTP/1.1");
        assert_eq!(
            captured.header("sec-websocket-protocol"),
            Some("cGluZw"),
            "early data must be forwarded in the upgrade header"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ws_tls_502_reports_safe_context_and_maps_to_actionable_hint() {
        let (port, capture) = spawn_ws_tls_mock(WsMockReply::BadGateway);
        let mut profile = Profile::new(903, Protocol::Vless, "VLESS WS", "127.0.0.1", port);
        profile.credential = String::from("00000000-0000-4000-8000-000000000004");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.sni = String::from("wrong.example.test");
        profile.host = String::from("ws.example.test");
        profile.path = String::from("/ws?ed=2048&token=super-secret-token");
        profile.alpn = String::from("h2,http/1.1");
        profile.allow_insecure = true;

        let chain = build_transport_chain(&profile).expect("VLESS WS TLS chain");
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect 502 mock server");
        let raw: Box<dyn Stream> = Box::new(tcp);
        let error = match chain.connect(raw).await {
            Ok(_) => panic!("502 upgrade unexpectedly succeeded"),
            Err(error) => error.to_string(),
        };
        let captured = timeout(Duration::from_secs(2), capture)
            .await
            .expect("capture timeout")
            .expect("capture dropped");
        assert!(
            captured
                .request_line
                .contains("GET /ws?ed=2048&token=super-secret-token HTTP/1.1"),
            "request target was not preserved: {}",
            captured.request_line
        );
        assert_eq!(captured.alpn, "http/1.1");
        assert!(error.contains("HTTP error: 502 Bad Gateway"), "{error}");
        assert!(
            error.contains(&format!("host_header=ws.example.test:{port}")),
            "{error}"
        );
        assert!(
            error.contains("path=/ws?ed=2048&token=<redacted>"),
            "{error}"
        );
        assert!(error.contains("alpn=http/1.1"), "{error}");
        assert!(error.contains("server=cloudflare"), "{error}");
        assert!(error.contains("cf-ray=present"), "{error}");
        assert!(!error.contains("super-secret-token"), "{error}");
        assert!(
            !error.contains("00000000-0000-4000-8000-000000000004"),
            "{error}"
        );

        let hint = String::from(
            "Server/proxy returned 502 Bad Gateway — check WS Host/Path or server status",
        );
        assert_eq!(map_cloudflare_error(&error), hint);

        let (probe_port, _) = spawn_ws_tls_mock(WsMockReply::BadGateway);
        profile.port = probe_port;
        let probe_error = match timeout(
            Duration::from_secs(8),
            probe_profile_latency_with_log(&profile, None, None),
        )
        .await
        {
            Ok(Err(error)) => error,
            Ok(Ok(_)) => panic!("502 probe unexpectedly succeeded"),
            Err(_) => panic!("502 probe timed out"),
        };
        assert_eq!(probe_error, hint);
    }

    async fn accept_duplex_ws(server: &mut tokio::io::DuplexStream) -> std::io::Result<()> {
        use sha1::Digest as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = server.read(&mut buf).await?;
            if read == 0 || raw.len() > 32 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "incomplete ws upgrade",
                ));
            }
            raw.extend_from_slice(&buf[..read]);
        }
        let text = String::from_utf8_lossy(&raw);
        let key = text
            .split("\r\n")
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim().to_owned())
            })
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "missing ws key")
            })?;
        let mut hasher = sha1::Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        server.write_all(response.as_bytes()).await?;
        server.flush().await
    }

    async fn read_duplex_ws_frame(
        server: &mut tokio::io::DuplexStream,
    ) -> std::io::Result<(u8, Vec<u8>)> {
        use tokio::io::AsyncReadExt as _;

        let mut head = [0u8; 2];
        server.read_exact(&mut head).await?;
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let mut length = usize::from(head[1] & 0x7f);
        if length == 126 {
            let mut extended = [0u8; 2];
            server.read_exact(&mut extended).await?;
            length = usize::from(u16::from_be_bytes(extended));
        } else if length == 127 {
            let mut extended = [0u8; 8];
            server.read_exact(&mut extended).await?;
            length = usize::try_from(u64::from_be_bytes(extended))
                .map_err(|_| std::io::Error::other("frame too large"))?;
        }
        if length > 64 * 1024 {
            return Err(std::io::Error::other("frame too large"));
        }
        let mut mask = [0u8; 4];
        if masked {
            server.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0u8; length];
        if length > 0 {
            server.read_exact(&mut payload).await?;
        }
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        Ok((opcode, payload))
    }

    async fn write_duplex_ws_frame(
        server: &mut tokio::io::DuplexStream,
        opcode: u8,
        payload: &[u8],
    ) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt as _;

        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.push(0x80 | opcode);
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        server.write_all(&frame).await?;
        server.flush().await
    }

    fn ws_liveness_test_layer() -> WsLayer {
        WsLayer::new(WsConfig {
            host_header: Some("example.com".into()),
            ping_interval: Duration::from_millis(30),
            pong_timeout: Duration::from_millis(40),
            ..WsConfig::default()
        })
        .expect("valid WS liveness config")
    }

    #[tokio::test]
    async fn ws_delayed_pong_arriving_during_scheduler_stall_beats_expired_deadline() {
        use meow_transport::Transport as _;
        use tokio::io::AsyncReadExt as _;

        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            accept_duplex_ws(&mut server).await.expect("ws upgrade");
            let (opcode, payload) = read_duplex_ws_frame(&mut server)
                .await
                .expect("client ping");
            assert_eq!(opcode, 0x9);
            // Hold the only runtime worker past the client's 40 ms deadline
            // while the valid Pong is already sitting in the socket buffer.
            std::thread::sleep(Duration::from_millis(55));
            write_duplex_ws_frame(&mut server, 0xA, &payload)
                .await
                .expect("pong write");
            std::thread::sleep(Duration::from_millis(30));
            // Keep answering so the connection stays healthy after the stall.
            while let Ok(Ok((opcode, payload))) = tokio::time::timeout(
                Duration::from_millis(300),
                read_duplex_ws_frame(&mut server),
            )
            .await
            {
                if opcode == 0x9 {
                    write_duplex_ws_frame(&mut server, 0xA, &payload)
                        .await
                        .expect("pong write");
                }
            }
        });
        let layer = ws_liveness_test_layer();
        let mut stream = layer
            .connect(Box::new(client))
            .await
            .expect("WS client upgrade");
        let mut buf = [0u8; 16];
        let outer = tokio::time::timeout(Duration::from_millis(230), stream.read(&mut buf)).await;
        assert!(
            outer.is_err(),
            "a valid Pong buffered before the deadline must clear it even after a stall: {outer:?}"
        );
        drop(stream);
        server_task.abort();
    }

    #[tokio::test]
    async fn ws_active_inbound_frame_beats_expired_pong_deadline() {
        use meow_transport::Transport as _;
        use tokio::io::AsyncReadExt as _;

        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            accept_duplex_ws(&mut server).await.expect("ws upgrade");
            let (opcode, _) = read_duplex_ws_frame(&mut server)
                .await
                .expect("client ping");
            assert_eq!(opcode, 0x9);
            std::thread::sleep(Duration::from_millis(55));
            write_duplex_ws_frame(&mut server, 0x2, b"still-alive")
                .await
                .expect("binary frame write");
            std::thread::sleep(Duration::from_millis(30));
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
        let layer = ws_liveness_test_layer();
        let mut stream = layer
            .connect(Box::new(client))
            .await
            .expect("WS client upgrade");
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf))
            .await
            .expect("active inbound frame must be delivered, not timed out")
            .expect("read active frame");
        assert_eq!(&buf[..read], b"still-alive");
        drop(stream);
        server_task.abort();
    }

    #[tokio::test]
    async fn ws_ping_pong_keeps_idle_transport_alive() {
        use meow_transport::Transport as _;
        use tokio::io::AsyncReadExt as _;

        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            accept_duplex_ws(&mut server).await.expect("ws upgrade");
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            let mut pings = 0usize;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, read_duplex_ws_frame(&mut server)).await {
                    Ok(Ok((0x9, payload))) => {
                        pings += 1;
                        write_duplex_ws_frame(&mut server, 0xA, &payload)
                            .await
                            .expect("pong write");
                    }
                    Ok(Ok(_)) => {}
                    _ => break,
                }
            }
            pings
        });
        let layer = ws_liveness_test_layer();
        let mut stream = layer
            .connect(Box::new(client))
            .await
            .expect("WS client upgrade");
        let mut buf = [0u8; 16];
        // No payload is sent by the server: Pong replies alone must keep the
        // connection alive past several ping intervals.
        let outer = tokio::time::timeout(Duration::from_millis(180), stream.read(&mut buf)).await;
        assert!(
            outer.is_err(),
            "an idle connection answered with Pongs must not fail: {outer:?}"
        );
        drop(stream);
        let pings = tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("server task timeout")
            .expect("server task join");
        assert!(pings >= 2, "expected periodic client pings, saw {pings}");
    }

    #[tokio::test]
    async fn ws_dead_peer_fails_after_pong_timeout() {
        use meow_transport::Transport as _;
        use tokio::io::AsyncReadExt as _;

        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            accept_duplex_ws(&mut server).await.expect("ws upgrade");
            // Accept the upgrade but stop reading/writing: the peer never
            // answers the Ping, like a half-open LTE/NAT socket.
            tokio::time::sleep(Duration::from_millis(400)).await;
        });
        let layer = ws_liveness_test_layer();
        let mut stream = layer
            .connect(Box::new(client))
            .await
            .expect("WS client upgrade");
        let mut buf = [0u8; 16];
        let started = tokio::time::Instant::now();
        let error = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf))
            .await
            .expect("dead WS peer must not leave read pending")
            .expect_err("silent WS peer must fail liveness");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("pong timeout"), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_millis(220));
        drop(stream);
        server_task.abort();
    }

    #[tokio::test]
    async fn health_probe_uses_raw_upstream_handshake_only() {
        struct RecordingOk {
            dialed: std::sync::Mutex<Vec<Target>>,
        }

        #[async_trait]
        impl OutboundConnector for RecordingOk {
            async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
                self.dialed
                    .lock()
                    .expect("recording lock")
                    .push(target.clone());
                let (stream, _peer) = tokio::io::duplex(64);
                Ok(Box::new(stream))
            }

            fn describe(&self) -> String {
                String::from("recording-ok")
            }
        }

        let connector = Arc::new(RecordingOk {
            dialed: std::sync::Mutex::new(Vec::new()),
        });
        let target = Target::new("127.0.0.1", 8443).expect("target");
        let (tx, mut rx) = mpsc::channel(4);
        spawn_health_probe(
            Arc::clone(&connector) as Arc<dyn OutboundConnector>,
            Ok(target.clone()),
            7,
            tx,
        )
        .await
        .expect("probe task");
        let (seq, result) = rx.recv().await.expect("probe result");
        assert_eq!(seq, 7);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            connector.dialed.lock().expect("recording lock").as_slice(),
            &[target]
        );
    }

    #[test]
    fn proxy_rejection_proves_transport_alive_for_health_probe() {
        assert!(probe_error_proves_transport_alive(&ConnectError::new(
            "socks5 reply",
            "proxy returned status 0x05",
        )));
        assert!(probe_error_proves_transport_alive(&ConnectError::new(
            "http reply",
            "proxy returned HTTP/1.1 502 Bad Gateway",
        )));
        assert!(probe_error_proves_transport_alive(&ConnectError::new(
            "socks5 greeting",
            "proxy requires an unsupported authentication method",
        )));
        assert!(probe_error_proves_transport_alive(&ConnectError::new(
            "socks5 auth",
            "proxy rejected the credentials",
        )));
        assert!(!probe_error_proves_transport_alive(&ConnectError::new(
            "protocol handshake",
            "timed out after 10s",
        )));
    }

    #[test]
    fn watchdog_discards_destination_failures_when_rx_progress_arrives() {
        let start = Instant::now();
        let mut watchdog = UpstreamWatchdog::new(start, 0, 0, 0);
        let now = start + Duration::from_secs(5);
        assert_eq!(
            watchdog.check(now, 100, 200, 1),
            UpstreamWatchdogAction::None
        );
        assert_eq!(
            watchdog.check(now + Duration::from_secs(1), 100, 200, 1),
            UpstreamWatchdogAction::None
        );
    }

    #[test]
    fn stability_snapshot_reports_new_flow_and_error_counters() {
        let traffic = Arc::new(TrafficCounters::default());
        let tcp = traffic.tcp_flow_guard();
        let udp = traffic.udp_flow_guard();
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.active_tcp, 1);
        assert_eq!(snapshot.active_udp, 1);
        drop(tcp);
        drop(udp);
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.active_tcp, 0);
        assert_eq!(snapshot.active_udp, 0);

        traffic.note_quic_drop();
        traffic.note_udp_error();
        traffic.note_route_rebuild();
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.quic_drop, 1);
        assert_eq!(snapshot.udp_err, 1);
        assert_eq!(snapshot.route_rebuild_count, 1);
        assert_eq!(snapshot.last_err_class, "route_rebuild");
        assert_eq!(snapshot.dns_timeout, crate::core::dns::timeout_count());
        assert_eq!(
            snapshot.tun_write_err,
            crate::core::tun_mode::tun_write_error_count()
        );

        traffic.reset();
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.quic_drop, 0);
        assert_eq!(snapshot.udp_err, 0);
        assert_eq!(snapshot.route_rebuild_count, 0);
    }

    #[test]
    fn session_reset_clears_process_wide_diagnostics_between_sessions() {
        let traffic = TrafficCounters::default();
        traffic.note_stream_timeout();
        traffic.note_half_open_reset();
        traffic.note_udp_error();
        traffic.note_reconnect(1_000);
        note_enetunreach(Some(SocketAddr::from(([127, 0, 0, 1], 443))));
        note_direct_enetunreach(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            443,
        ));
        note_bind_failure();
        crate::core::dns::seed_session_counters_for_test();
        crate::core::tun_mode::seed_session_counters_for_test();
        crate::core::socket_protect::seed_session_counters_for_test();
        meow_transport::ws::record_ping_timeout_for_diagnostics();

        let stale = traffic.stability_snapshot();
        assert!(stale.dns_err > 0);
        assert!(stale.dns_timeout > 0);
        assert!(stale.ws_ping_timeout > 0);
        assert!(stale.tun_write_err > 0);
        assert!(stale.protect_fail > 0);
        assert!(stale.bind_fail > 0);
        assert!(stale.enetunreach_count > 0);
        assert!(stale.direct_v6_unreach > 0);

        traffic.reset();
        let fresh = traffic.stability_snapshot();
        assert_eq!(fresh.dns_err, 0);
        assert_eq!(fresh.dns_timeout, 0);
        assert_eq!(fresh.ws_ping_timeout, 0);
        assert_eq!(fresh.tun_write_err, 0);
        assert_eq!(fresh.protect_fail, 0);
        assert_eq!(fresh.bind_fail, 0);
        assert_eq!(fresh.enetunreach_count, 0);
        assert_eq!(fresh.direct_v6_unreach, 0);
        assert_eq!(fresh.stream_timeout, 0);
        assert_eq!(fresh.half_open_reset, 0);
        assert_eq!(fresh.udp_err, 0);
        assert_eq!(fresh.reconnect_count, 0);
        assert_eq!(fresh.backoff_ms, 0);
        assert_eq!(fresh.dial_family, "unknown");
        assert_eq!(fresh.dial_stage, "unknown");
        assert_eq!(fresh.last_err_class, "none");
    }

    #[test]
    fn xhttp_uses_http1_honors_reality_alpn() {
        let mut profile = Profile::new(5, Protocol::Vless, "test", "edge.example.com", 443);
        profile.security = Security::Reality;
        profile.alpn = String::from("http/1.1");
        assert!(xhttp_uses_http1(&profile));
        profile.alpn = String::from("h2,http/1.1");
        assert!(!xhttp_uses_http1(&profile));
        profile.alpn = String::from("h2");
        assert!(!xhttp_uses_http1(&profile));
        profile.security = Security::None;
        assert!(xhttp_uses_http1(&profile));
    }

    #[tokio::test]
    async fn close_delimited_probe_body_is_not_reused() {
        let (mut stream, _server) = tokio::io::duplex(64);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut response = ProbeResponse {
            status: 200,
            content_length: None,
            chunked: false,
            connection_close: false,
        };
        assert!(
            !drain_probe_body(&mut stream, &response, 0, deadline)
                .await
                .expect("close-delimited body")
        );
        response.status = 204;
        assert!(
            drain_probe_body(&mut stream, &response, 0, deadline)
                .await
                .expect("204 has no body")
        );
    }
}
