//! L3 TUN-to-SOCKS5 bridge and route lifecycle for TUN mode.
//!
//! The ordinary loopback SOCKS5 listener is still owned by the engine. TUN
//! mode creates a TUN device, pins the tunnel server to the physical gateway
//! with a /32 host route, and then
//! points the two /1 halves of the IPv4 default range at the TUN device. Windows also installs an on-link /24 for the virtual
//! peer gateway and a physical multicast bypass. When IPv6 leak blocking is
//! enabled (the default) the two IPv6 /1 halves are pointed at the TUN device
//! and Direct L3 bridge drops IPv6, so nothing escapes; when it is disabled the TUN
//! device also gets a ULA address and Direct L3 bridge forwards IPv6 through the local
//! listener just like IPv4. Direct L3 bridge bridges those packets back into the local
//! listener, with virtual DNS interception enabled.
//!
//! The `0.0.0.0/0` route is intentionally left alone. A drop guard removes only
//! the routes installed here, so STOP, startup failure, or a dropped engine
//! restores the physical network.

use std::ffi::OsString;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::process::Command;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::core::direct_bridge::{self, DirectBridgeContext};
use crate::core::xray_engine::{TrafficCounters, WorkerStats, WorkerStatsForwarder};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command as TokioCommand};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;

use crate::models::{LogLevel, Profile, normalize_tun_mtu};

/// Minimal cloneable cancellation token used by the TUN bridge and tests.
#[derive(Clone)]
pub(crate) struct CancellationToken {
    sender: Arc<tokio::sync::watch::Sender<bool>>,
}

impl CancellationToken {
    pub(crate) fn new() -> Self {
        let (sender, _receiver) = tokio::sync::watch::channel(false);
        Self {
            sender: Arc::new(sender),
        }
    }

    pub(crate) fn cancel(&self) {
        self.sender.send_replace(true);
    }

    #[allow(dead_code)]
    pub(crate) async fn cancelled(&self) {
        let mut receiver = self.sender.subscribe();
        if *receiver.borrow() {
            return;
        }
        while receiver.changed().await.is_ok() {
            if *receiver.borrow() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }

    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.sender.subscribe()
    }
}

/// MTU used by the TUN interface and Direct L3 bridge's userspace IP stack.
///
/// 1380 leaves room for the outer TCP/IP headers plus TLS and WebSocket
/// framing on PPPoE, mobile-hotspot, and Wi-Fi links. The matching MSS clamp
/// in [`tcp_mss_for`] keeps the inner TCP segments below the physical MTU even
/// when the link is narrower than a full 1500-byte Ethernet frame.
pub const TUN_MTU: u16 = crate::models::DEFAULT_TUN_MTU;
/// Hard ceiling for route/DNS restoration after Disconnect. Route deletions run
/// concurrently, so this only trips on a wedged platform command.
const TUN_ROUTE_STOP_TIMEOUT: Duration = Duration::from_millis(1_500);
/// One selectable address plan for the TUN device. `subnet` is the on-link
/// route that makes the virtual peer gateway reachable, and `address`/`peer`
/// both live inside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TunLayout {
    pub subnet: &'static str,
    pub address: Ipv4Addr,
    pub peer: Ipv4Addr,
}

/// Default plan: the RFC 2544 benchmarking range (`198.18.0.0/15`). No home
/// router, VPN pool, or public prefix uses it, so the on-link subnet cannot
/// collide with a LAN that the user actually has; the previous
/// `10.0.0.0/24` default collided with the common `10.0.0.0/8` home router
/// range and shadowed the `10.0.0.0/8` LAN bypass.
pub(crate) const PREFERRED_LAYOUT: TunLayout = TunLayout {
    subnet: "198.19.255.0/24",
    address: Ipv4Addr::new(198, 19, 255, 1),
    peer: Ipv4Addr::new(198, 19, 255, 2),
};

/// Legacy plan, used when the route table already owns the preferred subnet.
/// Keeping it available means a host with a pinned `198.19.255.0/24` route (a
/// test VM or CI runner) still gets a working tunnel instead of failing.
pub(crate) const FALLBACK_LAYOUT: TunLayout = TunLayout {
    subnet: "10.0.0.0/24",
    address: Ipv4Addr::new(10, 0, 0, 1),
    peer: Ipv4Addr::new(10, 0, 0, 2),
};

/// A /32 netmask keeps the automatically-created connected route narrow.
/// Windows gets an explicit on-link subnet route plus peer-gateway split
/// routes instead of a wide connected route that would shadow LAN bypasses.
pub const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);
/// Reserved range that stays unassigned on the host, so packets sent to the
/// interception address enter the TUN instead of being delivered locally.
pub const VIRTUAL_DNS_POOL: &str = "198.18.0.0/15";
/// Interception address handed to the OS resolver and to Direct L3 bridge. It must
/// stay inside the reserved range and outside the TUN subnet; an address
/// assigned to the TUN would be delivered locally instead of entering the
/// device.
pub const DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// Linux TUN device name.
#[cfg(target_os = "linux")]
pub const TUN_NAME: &str = "tun0";
/// Wintun adapter name.
#[cfg(target_os = "windows")]
pub const TUN_NAME: &str = "netrust0";
/// Informational name for the external descriptor; Android names the interface
/// through `VpnService.Builder`, not through the `tun` crate.
#[cfg(target_os = "android")]
pub const TUN_NAME: &str = "netrust0";
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
pub const TUN_NAME: &str = "netrust0";

const SPLIT_LOW: &str = "0.0.0.0/1";
const SPLIT_HIGH: &str = "128.0.0.0/1";
const MULTICAST_BYPASS: &str = "224.0.0.0/4";
const IPV6_SPLIT_LOW: &str = "::/1";
const IPV6_SPLIT_HIGH: &str = "8000::/1";
const LAN_BYPASS: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
const DNS_PORT: u16 = 53;

/// Unique-local address assigned to the TUN interface when IPv6 is forwarded.
///
/// The kernel needs a global-scope source address on the outgoing interface
/// before it can send a proxied IPv6 packet, otherwise `connect` fails with
/// `ENETUNREACH`. `fd00::/8` never appears on a physical link, so the address
/// cannot collide with the host's LAN.
pub(crate) const TUN_IPV6_ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
/// Prefix length for [`TUN_IPV6_ADDRESS`]; also creates its on-link route.
pub(crate) const TUN_IPV6_PREFIX_LEN: u8 = 64;

/// What the route guard does with the IPv6 half of the TUN session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ipv6Plan {
    /// Address assigned to the TUN interface. `None` when IPv6 is a blackhole
    /// and the host must not be given a usable IPv6 source address.
    address: Option<Ipv6Addr>,
    /// The two `/1` halves cover the whole IPv6 space without touching `::/0`.
    routes: [&'static str; 2],
    /// Whether Direct L3 bridge should forward IPv6 to the local listener.
    forwards: bool,
}

impl Ipv6Plan {
    /// The leak-block switch decides between forwarding and blackholing.
    const fn for_leak_block(block_ipv6: bool) -> Self {
        Self {
            address: if block_ipv6 {
                None
            } else {
                Some(TUN_IPV6_ADDRESS)
            },
            routes: [IPV6_SPLIT_LOW, IPV6_SPLIT_HIGH],
            forwards: !block_ipv6,
        }
    }
}

/// Callback used to publish TUN lifecycle and routing steps to the Logs tab.
pub type LogSink = Arc<dyn Fn(LogLevel, String) + Send + Sync>;

static TUN_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Monotonic owner of the active direct TUN session. A late stop from an old
/// session must never clear the flag belonging to its replacement.
static TUN_SESSION_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Serializes route-table installation and teardown. A cleanup that exceeds
/// the stop bound keeps running in the background; this gate makes a fast
/// Start wait for it instead of letting the old delete race the new install.
static ROUTE_LIFECYCLE: Mutex<()> = Mutex::new(());
thread_local! {
    /// True while this thread owns `ROUTE_LIFECYCLE`. A guard dropped during
    /// unwinding from `install` must clean up without re-locking the same
    /// non-reentrant mutex.
    static ROUTE_LIFECYCLE_OWNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
const BRIDGE_START_TIMEOUT: Duration = Duration::from_secs(3);

struct RouteLifecycleGuard {
    gate: Option<std::sync::MutexGuard<'static, ()>>,
}

impl RouteLifecycleGuard {
    fn acquire() -> Self {
        if ROUTE_LIFECYCLE_OWNED.with(std::cell::Cell::get) {
            return Self { gate: None };
        }
        let gate = ROUTE_LIFECYCLE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ROUTE_LIFECYCLE_OWNED.with(|owned| owned.set(true));
        Self { gate: Some(gate) }
    }
}

impl Drop for RouteLifecycleGuard {
    fn drop(&mut self) {
        if self.gate.is_some() {
            ROUTE_LIFECYCLE_OWNED.with(|owned| owned.set(false));
        }
    }
}

/// Whether the desktop or Android TUN bridge is currently up.
pub(crate) fn is_active() -> bool {
    TUN_ACTIVE.load(Ordering::Relaxed)
}

/// Claim the direct-session slot and remember which session owns it.
fn begin_session() -> u64 {
    let epoch = TUN_SESSION_EPOCH
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    TUN_ACTIVE.store(true, Ordering::Release);
    epoch
}

/// Release the slot only when `epoch` is still the newest session.
fn end_session(epoch: u64) {
    if TUN_SESSION_EPOCH.load(Ordering::Acquire) == epoch {
        TUN_ACTIVE.store(false, Ordering::Release);
    }
}

/// TUN device wrapper that reports the first time Direct L3 bridge actually polls it.
///
/// Direct L3 bridge has no readiness callback. Its userspace stack is live once it
/// reads from (or writes to) the device, so the first poll is a deterministic
/// readiness edge: no fixed startup sleep is needed, and a stack that fails
/// before that edge still surfaces its task error immediately.
pub(crate) struct ReadyDevice<D> {
    device: D,
    ready: Option<oneshot::Sender<()>>,
}

static TUN_WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Failed writes/flushes back into the TUN device (diagnostics only).
pub(crate) fn tun_write_error_count() -> u64 {
    TUN_WRITE_ERRORS.load(Ordering::Relaxed)
}

/// Reset the per-session TUN write diagnostic counter on route start.
pub(crate) fn reset_session_counters() {
    TUN_WRITE_ERRORS.store(0, Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn seed_session_counters_for_test() {
    TUN_WRITE_ERRORS.fetch_add(1, Ordering::Relaxed);
}

fn note_tun_write_error() {
    TUN_WRITE_ERRORS.fetch_add(1, Ordering::Relaxed);
    crate::core::xray_engine::note_global_error_class(crate::core::xray_engine::ERR_TUN_WRITE);
}

impl<D> ReadyDevice<D> {
    pub(crate) fn new(device: D, ready: oneshot::Sender<()>) -> Self {
        Self {
            device,
            ready: Some(ready),
        }
    }

    fn signal_ready(&mut self) {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(());
        }
    }
}

// Both fields are Unpin; this keeps the projection below explicit.
impl<D: Unpin> Unpin for ReadyDevice<D> {}

impl<D: AsyncRead + Unpin> AsyncRead for ReadyDevice<D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.signal_ready();
        Pin::new(&mut self.device).poll_read(context, buffer)
    }
}

impl<D: AsyncWrite + Unpin> AsyncWrite for ReadyDevice<D> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.signal_ready();
        match Pin::new(&mut self.device).poll_write(context, bytes) {
            Poll::Ready(Err(error)) => {
                note_tun_write_error();
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.device).poll_flush(context) {
            Poll::Ready(Err(error)) => {
                note_tun_write_error();
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.device).poll_shutdown(context)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PhysicalRoute {
    gateway: Ipv4Addr,
    interface: String,
    interface_index: Option<u32>,
    local_ip: Ipv4Addr,
}

impl PhysicalRoute {
    fn describe(&self) -> String {
        let base = match self.interface_index {
            Some(index) => format!(
                "gateway {} on {} (IF {index})",
                self.gateway, self.interface
            ),
            None => format!("gateway {} on {}", self.gateway, self.interface),
        };
        if self.local_ip.is_unspecified() {
            base
        } else {
            format!("{base}, local {}", self.local_ip)
        }
    }
}

/// Detect the physical IPv4 address the OS would use to reach `server_ip`.
///
/// A UDP `connect` does not send a packet; it only asks the routing table for
/// the route (and therefore the preferred source address) that TCP would use.
/// Call this before TUN routes are installed so it cannot select the Wintun
/// adapter. The address is stored with the Windows interface pin and must be
/// bound on every upstream socket: `IP_UNICAST_IF` chooses the NIC but does
/// not override Windows source-address selection.
pub(crate) fn physical_local_ipv4(server_ip: Ipv4Addr) -> Result<Ipv4Addr, String> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|error| format!("cannot create a route-probe socket: {error}"))?;
    socket
        .connect((server_ip, 443))
        .map_err(|error| format!("cannot probe the route to {server_ip}: {error}"))?;
    match socket
        .local_addr()
        .map_err(|error| format!("cannot read the local address for {server_ip}: {error}"))?
        .ip()
    {
        IpAddr::V4(address) if !address.is_unspecified() => Ok(address),
        address => Err(format!(
            "route probe to {server_ip} selected unusable local address {address}"
        )),
    }
}

/// Windows interface index the OS would use to reach `server_ip` before the
/// TUN routes are installed. The engine pairs it with
/// [`physical_local_ipv4`] and passes both to `IP_UNICAST_IF` plus an explicit
/// source bind, so an upstream socket cannot be sourced from Wintun.
#[cfg(target_os = "windows")]
pub(crate) fn physical_interface_index(server_ip: Ipv4Addr) -> Result<u32, String> {
    windows_best_interface_index(server_ip)
}

/// Linux interface name the OS would use to reach `server_ip` before the TUN
/// split-default routes are installed. The default route is preferred because
/// TUN mode never replaces `0.0.0.0/0`; a route lookup is only a fallback for
/// hosts without a default route.
#[cfg(target_os = "linux")]
pub(crate) fn physical_interface_name(server_ip: Ipv4Addr) -> Result<String, String> {
    let default_error = match platform_detect_physical_route(server_ip) {
        Ok(route) if !route.interface.is_empty() => return Ok(route.interface),
        Ok(_) => String::from("the physical default route has no interface"),
        Err(error) => error,
    };
    let output = run_linux_command(&["route", "get", &server_ip.to_string()])
        .map_err(|error| format!("{default_error}; route lookup failed: {error}"))?;
    parse_linux_route_get_interface(&output)
        .ok_or_else(|| format!("{default_error}; route lookup did not report a device"))
}

/// Extract the device from `ip route get <address>` output, e.g.
/// `203.0.113.7 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 1000`.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_route_get_interface(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields
            .iter()
            .position(|field| *field == "dev")
            .and_then(|index| fields.get(index + 1))
            .map(|interface| (*interface).to_owned())
    })
}

/// Privilege guidance shown when TUN is selected or setup is denied.
pub const fn privilege_guidance() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "TUN Mode requires CAP_NET_ADMIN. Run: sudo setcap cap_net_admin+ep ./target/debug/netrust (or launch with sudo -E)"
    }
    #[cfg(target_os = "windows")]
    {
        "TUN Mode requires Administrator privileges (and wintun.dll next to the executable)."
    }
    #[cfg(target_os = "android")]
    {
        "TUN Mode uses the descriptor returned by VpnService.establish(); no sudo or wintun is involved."
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
    {
        "TUN Mode is not supported on this operating system."
    }
}

/// Resolve the active profile's server to an IPv4 address while the physical
/// network is still the only route.
pub async fn resolve_server_ipv4(profile: &Profile) -> Result<Ipv4Addr, String> {
    let host = unbracket(profile.address.trim());
    if host.is_empty() {
        return Err(String::from("TUN mode requires a server address"));
    }
    resolve_host_ipv4(host, profile.port).await
}

async fn resolve_host_ipv4(host: &str, port: u16) -> Result<Ipv4Addr, String> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(address);
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err(String::from(
            "TUN mode currently requires an IPv4 tunnel server; IPv6-only endpoints are not supported",
        ));
    }
    let addresses = tokio::time::timeout(
        Duration::from_secs(15),
        crate::core::dns::resolve(host, port),
    )
    .await
    .map_err(|_| format!("timed out resolving the tunnel server {host}"))?
    .map_err(|error| format!("cannot resolve tunnel server {host}: {error}"))?;
    addresses
        .into_iter()
        .filter_map(|address| match address.ip() {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .next()
        .ok_or_else(|| format!("tunnel server {host} has no IPv4 address"))
}

/// Pin the connector to the resolved IP while keeping the original hostname
/// for TLS SNI and WebSocket Host headers.
pub fn pin_server_ip(profile: &Profile, server_ip: Ipv4Addr) -> Profile {
    let mut pinned = profile.clone();
    let original_host = profile.address.trim().to_owned();
    if pinned.sni.trim().is_empty() {
        pinned.sni = original_host.clone();
    }
    if pinned.host.trim().is_empty() {
        pinned.host = original_host;
    }
    pinned.address = server_ip.to_string();
    pinned
}

/// A `/32` bypass route owned by the secondary proxy while TUN is active.
///
/// The route is only installed when a TUN session is already up. If the
/// address already had a bypass (for example the primary server), this lease
/// reports no ownership and leaves removal to the TUN route guard.
pub(crate) struct SecondaryBypass {
    server_ip: Ipv4Addr,
    physical: PhysicalRoute,
    owned: bool,
}

impl SecondaryBypass {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub(crate) fn local_ip(&self) -> Ipv4Addr {
        self.physical.local_ip
    }

    pub(crate) fn remove(&mut self) {
        if !self.owned {
            return;
        }
        let _lifecycle = RouteLifecycleGuard::acquire();
        self.owned = false;
        if let Err(error) = platform_remove_bypass(self.server_ip, &self.physical) {
            eprintln!(
                "[SECONDARY] could not remove bypass route {}: {error}",
                self.server_ip
            );
        }
    }
}

/// Install the secondary server's host route through the physical gateway.
/// Call only while [`is_active`] is true; ordinary Proxy mode needs no route.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) fn install_secondary_bypass(server_ip: Ipv4Addr) -> Result<SecondaryBypass, String> {
    let _lifecycle = RouteLifecycleGuard::acquire();
    let physical = platform_detect_physical_route(server_ip)?;
    #[cfg(target_os = "linux")]
    {
        // The GUI process usually does not hold CAP_NET_ADMIN for the `/32`
        // route. Pin its sockets to the physical NIC as well, so the secondary
        // transport still leaves outside netrust0 when the route add fails.
        let _ = crate::core::outbound_iface::set_interface_name(&physical.interface);
        let owned = match platform_add_bypass(server_ip, &physical) {
            Ok(owned) => owned,
            Err(error) => {
                eprintln!(
                    "[SECONDARY] bypass route {} unavailable; using the physical interface pin: {error}",
                    server_ip
                );
                false
            }
        };
        return Ok(SecondaryBypass {
            server_ip,
            physical,
            owned,
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let owned = platform_add_bypass(server_ip, &physical)?;
        Ok(SecondaryBypass {
            server_ip,
            physical,
            owned,
        })
    }
}

fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
}

/// Build the final bypass list with the server first and every duplicate
/// removed, so the same address never receives two `/32` routes.
fn normalise_bypass_ips(server_ip: Ipv4Addr, bypass_ips: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut addresses = vec![server_ip];
    for ip in bypass_ips {
        if !addresses.contains(ip) {
            addresses.push(*ip);
        }
    }
    addresses
}

/// Run independent route operations concurrently.
///
/// Route and netsh commands dominate connect time on Windows, and each one is
/// an independent process. Keeping the synchronous platform helpers but
/// joining them here removes the serial subprocess latency without adding an
/// async dependency to the route code. Operations that must stay ordered
/// (bypasses before split defaults, DNS before device teardown) are grouped by
/// the callers instead of being scheduled through this helper.
fn parallel_route_map<T, F>(count: usize, operation: F) -> Result<Vec<T>, String>
where
    T: Send,
    F: Fn(usize) -> T + Sync,
{
    std::thread::scope(|scope| {
        let operation = &operation;
        let handles: Vec<_> = (0..count)
            .map(|index| scope.spawn(move || operation(index)))
            .collect();
        let mut results = Vec::with_capacity(count);
        let mut panicked = false;
        for handle in handles {
            match handle.join() {
                Ok(value) => results.push(value),
                // Every handle must be joined before returning, otherwise the
                // scope re-raises the panic while unwinding the remaining
                // handles.
                Err(_) => panicked = true,
            }
        }
        if panicked {
            Err(String::from("a TUN route operation worker panicked"))
        } else {
            Ok(results)
        }
    })
}

/// Command line for the process that runs as root and owns only the TUN bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerOptions {
    pub socks_port: u16,
    pub server_host: String,
    /// IPv4 endpoints whose traffic must bypass the TUN. The worker prepends
    /// the resolved server and drops duplicates, so this may repeat the server
    /// address.
    pub bypass_ips: Vec<Ipv4Addr>,
    pub dns_server: IpAddr,
    pub bypass_lan: bool,
    pub block_ipv6: bool,
    pub block_quic: bool,
    pub mtu: u16,
}

/// Network choices the engine snapshots for one TUN start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunOptions {
    pub socks_port: u16,
    /// Primary upstream resolver the interceptor forwards to.
    pub dns_server: IpAddr,
    /// Keep the private-range LAN bypass routes.
    pub bypass_lan: bool,
    /// Blackhole IPv6 into the TUN device.
    pub block_ipv6: bool,
    /// Drop UDP port 443 (QUIC/HTTP3) so a TCP-only outbound is not left with a
    /// half-working browser transport.
    pub block_quic: bool,
    /// TUN interface MTU, clamped to `1280..=1500`.
    pub mtu: u16,
}

impl Default for TunOptions {
    fn default() -> Self {
        Self {
            socks_port: crate::models::SOCKS5_PORT,
            dns_server: IpAddr::V4(DNS_ADDRESS),
            bypass_lan: true,
            block_ipv6: true,
            block_quic: false,
            mtu: TUN_MTU,
        }
    }
}

/// Parse `--tun-worker --socks-port <port> --server-host <host> --dns-server <ip>
/// --bypass-ip <ipv4>... --bypass-lan <bool> --block-ipv6 <bool>`.
///
/// `Ok(None)` means the ordinary GUI should start. Arguments are only
/// validated when the worker flag is present so a desktop launcher can pass
/// unrelated platform arguments.
pub fn worker_options_from_env() -> Result<Option<WorkerOptions>, String> {
    let args = std::env::args_os()
        .skip(1)
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| String::from("TUN worker arguments must be valid UTF-8"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    parse_worker_args(args)
}

/// Parse worker arguments from an already-collected command line.
pub fn parse_worker_args<I, S>(args: I) -> Result<Option<WorkerOptions>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args
        .into_iter()
        .map(|argument| argument.as_ref().to_owned())
        .collect();
    if !args.iter().any(|argument| argument == "--tun-worker") {
        return Ok(None);
    }

    let mut worker = false;
    let mut socks_port = None;
    let mut server_host = None;
    let mut bypass_ips = Vec::new();
    let mut dns_server = None;
    let mut bypass_lan = None;
    let mut block_ipv6 = None;
    let mut block_quic = None;
    let mut mtu = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--tun-worker" => {
                if worker {
                    return Err(String::from("--tun-worker was supplied more than once"));
                }
                worker = true;
            }
            "--socks-port" => {
                if socks_port.is_some() {
                    return Err(String::from("--socks-port was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--socks-port requires a value"))?;
                let port = value
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --socks-port value: {value}"))?;
                if port == 0 {
                    return Err(String::from("--socks-port must be between 1 and 65535"));
                }
                socks_port = Some(port);
            }
            "--dns-server" => {
                if dns_server.is_some() {
                    return Err(String::from("--dns-server was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--dns-server requires a value"))?;
                dns_server = Some(
                    value
                        .parse::<IpAddr>()
                        .map_err(|_| format!("invalid --dns-server value: {value}"))?,
                );
            }
            "--bypass-lan" => {
                if bypass_lan.is_some() {
                    return Err(String::from("--bypass-lan was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--bypass-lan requires a value"))?;
                bypass_lan = Some(parse_worker_bool("--bypass-lan", value)?);
            }
            "--block-ipv6" => {
                if block_ipv6.is_some() {
                    return Err(String::from("--block-ipv6 was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--block-ipv6 requires a value"))?;
                block_ipv6 = Some(parse_worker_bool("--block-ipv6", value)?);
            }
            "--block-quic" => {
                if block_quic.is_some() {
                    return Err(String::from("--block-quic was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--block-quic requires a value"))?;
                block_quic = Some(parse_worker_bool("--block-quic", value)?);
            }
            "--mtu" => {
                if mtu.is_some() {
                    return Err(String::from("--mtu was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--mtu requires a value"))?;
                let parsed = value
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --mtu value: {value}"))?;
                mtu = Some(normalize_tun_mtu(parsed));
            }
            "--bypass-ip" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--bypass-ip requires a value"))?;
                bypass_ips.push(
                    value
                        .parse::<Ipv4Addr>()
                        .map_err(|_| format!("invalid --bypass-ip value: {value}"))?,
                );
            }
            "--server-host" => {
                if server_host.is_some() {
                    return Err(String::from("--server-host was supplied more than once"));
                }
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("--server-host requires a value"))?;
                let value = value.trim();
                if value.is_empty() || value.chars().any(char::is_whitespace) {
                    return Err(String::from("invalid --server-host value"));
                }
                server_host = Some(value.to_owned());
            }
            argument => {
                return Err(format!("unknown TUN worker argument: {argument}"));
            }
        }
        index += 1;
    }

    if !worker {
        return Ok(None);
    }

    Ok(Some(WorkerOptions {
        socks_port: socks_port.ok_or_else(|| String::from("--tun-worker requires --socks-port"))?,
        server_host: server_host
            .ok_or_else(|| String::from("--tun-worker requires --server-host"))?,
        bypass_ips,
        dns_server: dns_server.unwrap_or(IpAddr::V4(DNS_ADDRESS)),
        bypass_lan: bypass_lan.unwrap_or(true),
        block_ipv6: block_ipv6.unwrap_or(true),
        block_quic: block_quic.unwrap_or(false),
        mtu: mtu.unwrap_or(TUN_MTU),
    }))
}

/// Parse the `true`/`false` values the GUI passes for routing switches.
fn parse_worker_bool(flag: &str, value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!("invalid {flag} value: {other}")),
    }
}

/// Marker that distinguishes the bridge-config line from a sudo password line
/// left unconsumed by a valid sudo timestamp cache.
const WORKER_BRIDGE_CONFIG_PREFIX: &str = "NETRUST_BRIDGE_CONFIG_V1 ";
const WORKER_BRIDGE_UPDATE_PREFIX: &str = "NETRUST_BRIDGE_UPDATE_V1 ";
const WORKER_BRIDGE_BYPASS_PREFIX: &str = "NETRUST_BRIDGE_BYPASS_V1 ";
const WORKER_LOG_PREFIX: &str = "NETRUST_WORKER_LOG_V1 ";
const WORKER_STATS_PREFIX: &str = "NETRUST_WORKER_STATS_V1 ";
const WORKER_STATS_INTERVAL: Duration = Duration::from_millis(500);

struct WorkerLogSink {
    ready: Mutex<bool>,
}

impl WorkerLogSink {
    fn new() -> Self {
        Self {
            ready: Mutex::new(false),
        }
    }

    fn emit(&self, level: LogLevel, message: &str) {
        let ready = *self
            .ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !ready {
            eprintln!("[TUN] {message}");
            return;
        }
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        let _ = writeln!(
            out,
            "{WORKER_LOG_PREFIX}{}\t{}",
            level.label(),
            sanitize_worker_log_message(message)
        );
        let _ = out.flush();
    }

    fn mark_ready(&self) {
        *self
            .ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
    }
}

fn sanitize_worker_log_message(message: &str) -> String {
    message
        .chars()
        .map(|ch| {
            if matches!(ch, '\n' | '\r' | '\t') {
                ' '
            } else {
                ch
            }
        })
        .take(2048)
        .collect()
}

fn parse_worker_log_line(line: &str) -> Option<(LogLevel, String)> {
    let payload = line.strip_prefix(WORKER_LOG_PREFIX)?;
    let (level, message) = payload.split_once('\t')?;
    let level = match level.trim() {
        "ERROR" => LogLevel::Error,
        "WARN" => LogLevel::Warn,
        "OK" => LogLevel::Success,
        "DEBUG" => LogLevel::Debug,
        _ => LogLevel::Info,
    };
    let message = message.trim();
    if message.is_empty() {
        return None;
    }
    Some((level, message.to_owned()))
}

fn encode_worker_stats_line(stats: &WorkerStats) -> Result<String, String> {
    let json = serde_json::to_string(stats)
        .map_err(|error| format!("cannot serialize TUN worker stats: {error}"))?;
    Ok(format!("{WORKER_STATS_PREFIX}{json}\n"))
}

fn parse_worker_stats_line(line: &str) -> Option<WorkerStats> {
    let json = line.strip_prefix(WORKER_STATS_PREFIX)?;
    serde_json::from_str(json.trim()).ok()
}

async fn forward_worker_stdout(
    stdout: BufReader<ChildStdout>,
    logs: LogSink,
    traffic: Arc<TrafficCounters>,
) {
    let mut lines = stdout.lines();
    let mut forwarder = WorkerStatsForwarder::default();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Some(stats) = parse_worker_stats_line(&line) {
            forwarder.apply(&traffic, &stats);
        } else if let Some((level, message)) = parse_worker_log_line(&line) {
            logs(level, message);
        }
    }
    traffic.clear_worker_gauges();
}

fn encode_worker_bridge_update(
    config: &direct_bridge::DirectBridgeConfig,
) -> Result<String, String> {
    let json = serde_json::to_string(config)
        .map_err(|error| format!("cannot serialize TUN worker bridge update: {error}"))?;
    Ok(format!("{WORKER_BRIDGE_UPDATE_PREFIX}{json}\n"))
}

fn decode_worker_bridge_update_line(
    line: &str,
) -> Result<Option<direct_bridge::DirectBridgeConfig>, String> {
    let Some(json) = line.strip_prefix(WORKER_BRIDGE_UPDATE_PREFIX) else {
        return Ok(None);
    };
    serde_json::from_str(json)
        .map(Some)
        .map_err(|error| format!("invalid TUN worker bridge update: {error}"))
}

fn encode_worker_bypass_line(action: &str, server_ip: Ipv4Addr) -> String {
    format!("{WORKER_BRIDGE_BYPASS_PREFIX}{action} {server_ip}\n")
}

fn decode_worker_bypass_line(line: &str) -> Option<(&str, Ipv4Addr)> {
    let rest = line.strip_prefix(WORKER_BRIDGE_BYPASS_PREFIX)?;
    let mut parts = rest.split_whitespace();
    let action = parts.next()?;
    let ip = parts.next()?.parse::<Ipv4Addr>().ok()?;
    Some((action, ip))
}

fn encode_worker_bridge_config(
    config: &direct_bridge::DirectBridgeConfig,
) -> Result<String, String> {
    let json = serde_json::to_string(config)
        .map_err(|error| format!("cannot serialize TUN worker bridge config: {error}"))?;
    Ok(format!("{WORKER_BRIDGE_CONFIG_PREFIX}{json}\n"))
}

fn decode_worker_bridge_config_line(
    line: &str,
) -> Result<Option<direct_bridge::DirectBridgeConfig>, String> {
    let Some(json) = line.strip_prefix(WORKER_BRIDGE_CONFIG_PREFIX) else {
        return Ok(None);
    };
    serde_json::from_str(json)
        .map(Some)
        .map_err(|error| format!("invalid TUN worker bridge config: {error}"))
}

/// Read the marked bridge-config line from the worker's stdin.
///
/// When sudo has a valid timestamp cache it does not prompt and does not
/// consume the password line, so the worker sees that unmarked line first.
/// Skip at most one leading unmarked line and require the marked config line.
async fn read_worker_bridge_config<R>(
    lines: &mut tokio::io::Lines<R>,
) -> Result<direct_bridge::DirectBridgeConfig, String>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut skipped_unmarked_line = false;
    loop {
        let line = lines
            .next_line()
            .await
            .map_err(|error| format!("cannot read TUN worker bridge config: {error}"))?
            .ok_or_else(|| String::from("TUN worker stdin closed before bridge config"))?;
        if let Some(config) = decode_worker_bridge_config_line(&line)? {
            return Ok(config);
        }
        if skipped_unmarked_line {
            return Err(String::from(
                "invalid TUN worker bridge config: missing protocol marker",
            ));
        }
        skipped_unmarked_line = true;
    }
}

/// Run the privileged half of TUN mode: create the bridge, report readiness on
/// stdout, and keep running until stdin receives `STOP` or reaches EOF.
pub async fn run_worker(options: WorkerOptions) -> Result<(), String> {
    let worker_log = Arc::new(WorkerLogSink::new());
    let logs: LogSink = {
        let worker_log = Arc::clone(&worker_log);
        Arc::new(move |level, message| worker_log.emit(level, &message))
    };
    emit(
        &logs,
        LogLevel::Info,
        format!(
            "Privileged TUN worker starting Direct L3 Bridge (legacy port hint {}).",
            options.socks_port
        ),
    );
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let config = read_worker_bridge_config(&mut stdin_lines).await?;
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(64);
    let events = crate::core::xray_engine::EventSender::new(events_tx);
    let event_logs = logs.clone();
    let event_task = tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if let crate::core::xray_engine::EngineEvent::Log {
                level,
                target,
                message,
            } = event
            {
                event_logs(level, format!("{target}: {message}"));
            }
        }
    });
    let traffic = Arc::new(crate::core::xray_engine::TrafficCounters::default());
    let bridge = crate::core::xray_engine::build_bridge_context_from_config(
        &config,
        events.clone(),
        Arc::clone(&traffic),
    )?;
    direct_bridge::set_active_context(Arc::clone(&bridge));
    let server_ip = resolve_host_ipv4(options.server_host.trim(), 443).await?;
    let mut runtime = start_inner(
        server_ip,
        &options.bypass_ips,
        TunOptions {
            socks_port: options.socks_port,
            dns_server: options.dns_server,
            bypass_lan: options.bypass_lan,
            block_ipv6: options.block_ipv6,
            block_quic: options.block_quic,
            mtu: options.mtu,
        },
        logs.clone(),
        Some(bridge),
    )
    .await?;

    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "TUN_READY").and_then(|()| stdout.flush()) {
        runtime.stop().await;
        return Err(format!("cannot report TUN readiness on stdout: {error}"));
    }
    drop(stdout);
    worker_log.mark_ready();
    let stats_traffic = Arc::clone(&traffic);
    let stats_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(WORKER_STATS_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let Ok(line) = encode_worker_stats_line(&stats_traffic.worker_stats()) else {
                continue;
            };
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            if out
                .write_all(line.as_bytes())
                .and_then(|()| out.flush())
                .is_err()
            {
                break;
            }
        }
    });
    emit(
        &logs,
        LogLevel::Success,
        "TUN_READY written; waiting for STOP or EOF on stdin.",
    );

    let wait_result = loop {
        tokio::select! {
            line = stdin_lines.next_line() => {
                let line = line
                    .map_err(|error| format!("cannot read TUN worker stdin: {error}"))?;
                match line {
                    None => break Ok::<(), String>(()),
                    Some(line) if line.trim().eq_ignore_ascii_case("STOP") => {
                        break Ok(());
                    }
                    Some(line) if line.starts_with(WORKER_BRIDGE_BYPASS_PREFIX) => {
                        match decode_worker_bypass_line(&line) {
                            Some(("add", server_ip)) => {
                                if let Some(routes) = runtime.routes.as_mut()
                                    && let Err(error) = routes.add_bypass_live(server_ip)
                                {
                                    emit(
                                        &logs,
                                        LogLevel::Warn,
                                        format!(
                                            "Could not add hot-switch bypass for {server_ip}: {error}"
                                        ),
                                    );
                                }
                            }
                            Some(("remove", server_ip)) => {
                                if let Some(routes) = runtime.routes.as_mut()
                                    && let Err(error) = routes.remove_bypass_live(server_ip)
                                {
                                    emit(
                                        &logs,
                                        LogLevel::Warn,
                                        format!(
                                            "Could not remove old hot-switch bypass for {server_ip}: {error}"
                                        ),
                                    );
                                }
                            }
                            _ => emit(
                                &logs,
                                LogLevel::Warn,
                                "Ignoring malformed privileged bridge bypass command.",
                            ),
                        }
                    }
                    Some(line) => match decode_worker_bridge_update_line(&line) {
                        Ok(Some(update)) => {
                            match crate::core::xray_engine::build_bridge_context_from_config(
                                &update,
                                events.clone(),
                                Arc::clone(&traffic),
                            ) {
                                Ok(new_context) => {
                                    if let Some(server_ip) = update.server_ip
                                        && let Some(routes) = runtime.routes.as_mut()
                                        && let Err(error) = routes.add_bypass_live(server_ip)
                                    {
                                        emit(
                                            &logs,
                                            LogLevel::Warn,
                                            format!(
                                                "Could not add hot-switch bypass for {server_ip}: {error}"
                                            ),
                                        );
                                    }
                                    direct_bridge::set_active_context(Arc::clone(&new_context));
                                    emit(
                                        &logs,
                                        LogLevel::Info,
                                        format!(
                                            "Hot-switched privileged bridge upstream ({}); existing flows drain on the previous upstream.",
                                            update.profile.protocol.label()
                                        ),
                                    );
                                }
                                Err(error) => emit(
                                    &logs,
                                    LogLevel::Error,
                                    format!("Privileged bridge hot switch rejected: {error}"),
                                ),
                            }
                        }
                        Ok(None) => {}
                        Err(error) => emit(&logs, LogLevel::Warn, error),
                    },
                }
            }
            _ = worker_signal_wait() => break Ok::<(), String>(()),
        }
    };
    stats_task.abort();
    runtime.stop().await;
    event_task.abort();
    // Reclaim our own staged copy even if the GUI exited via SIGTERM/SIGKILL
    // without running StagedExecutable::drop (which is idempotent on retry).
    cleanup_own_staged_dir();
    wait_result
}

#[cfg(target_os = "linux")]
static WORKER_SIGNAL_PIPE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

#[cfg(target_os = "linux")]
extern "C" fn worker_signal_handler(_signal: libc::c_int) {
    let fd = WORKER_SIGNAL_PIPE_FD.load(Ordering::Relaxed);
    if fd < 0 {
        return;
    }
    let byte: u8 = 1;
    // SAFETY: write(2) is async-signal-safe. The pipe write end is closed only
    // after the previous sigaction dispositions are restored in Drop, and the
    // fd is nonblocking so a full pipe leaves an existing wakeup byte queued.
    unsafe {
        let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
    }
}

#[cfg(target_os = "linux")]
struct WorkerSignalPipe {
    reader: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
    writer: Option<std::os::fd::OwnedFd>,
    saved: Vec<(libc::c_int, libc::sigaction)>,
}

#[cfg(target_os = "linux")]
impl WorkerSignalPipe {
    fn install() -> Option<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two fresh descriptors into `fds`. Both are
        // immediately wrapped in OwnedFd so every return path closes them.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return None;
        }
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let mut pipe = Self {
            reader: None,
            writer: Some(write_fd),
            saved: Vec::new(),
        };
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = worker_signal_handler as *const () as usize;
        // SAFETY: action.sa_mask is a valid sigset_t field in our stack struct.
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        action.sa_flags = 0;
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let mut old = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            // SAFETY: action and old point to valid sigaction storage; old is
            // initialized by sigaction on success before assume_init below.
            if unsafe { libc::sigaction(signal, &action, old.as_mut_ptr()) } != 0 {
                return None;
            }
            pipe.saved.push((signal, unsafe { old.assume_init() }));
        }
        // SAFETY: `read_fd` is an owned pipe descriptor held by OwnedFd inside
        // the returned AsyncFd for its whole lifetime; nothing else closes it.
        let reader = match unsafe { tokio::io::unix::AsyncFd::register(read_fd) } {
            Ok(reader) => reader,
            Err(_) => return None,
        };
        pipe.reader = Some(reader);
        let fd = pipe.writer.as_ref().map_or(-1, |writer| writer.as_raw_fd());
        WORKER_SIGNAL_PIPE_FD.store(fd, Ordering::Relaxed);
        Some(pipe)
    }
}

#[cfg(target_os = "linux")]
impl Drop for WorkerSignalPipe {
    fn drop(&mut self) {
        WORKER_SIGNAL_PIPE_FD.store(-1, Ordering::Relaxed);
        for (signal, action) in &self.saved {
            // SAFETY: each action was returned by sigaction for this signal
            // number, so restoring it before closing pipe fds is always valid.
            unsafe {
                libc::sigaction(*signal, action, std::ptr::null_mut());
            }
        }
        self.saved.clear();
        drop(self.reader.take());
        drop(self.writer.take());
    }
}

#[cfg(target_os = "linux")]
async fn wait_worker_signal_pipe(reader: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>) {
    use std::os::fd::AsRawFd as _;

    loop {
        let mut ready = match reader.readable().await {
            Ok(ready) => ready,
            Err(_) => {
                std::future::pending::<()>().await;
                continue;
            }
        };
        let mut buf = [0u8; 64];
        // SAFETY: buf has 64 writable bytes and the pipe fd is nonblocking.
        let read = unsafe {
            libc::read(
                reader.get_ref().as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        ready.clear_ready();
        if read > 0 {
            return;
        }
    }
}

#[cfg(target_os = "linux")]
async fn worker_signal_wait() {
    let Some(pipe) = WorkerSignalPipe::install() else {
        std::future::pending::<()>().await;
        return;
    };
    if let Some(reader) = pipe.reader.as_ref() {
        wait_worker_signal_pipe(reader).await;
    }
    drop(pipe);
}

#[cfg(not(target_os = "linux"))]
async fn worker_signal_wait() {
    std::future::pending::<()>().await;
}

#[cfg(target_os = "linux")]
fn staged_cleanup_dir_for_exe(executable: &Path) -> Option<PathBuf> {
    if executable.file_name()? != std::ffi::OsStr::new("netrust") {
        return None;
    }
    let parent = executable.parent()?;
    let name = parent.file_name()?.to_str()?;
    let suffix = name.strip_prefix(STAGING_DIR_PREFIX)?;
    if suffix.len() != 16 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(parent.to_path_buf())
}

#[cfg(target_os = "linux")]
fn cleanup_own_staged_dir() {
    let Ok(executable) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = staged_cleanup_dir_for_exe(&executable) else {
        return;
    };
    let Ok(metadata) = std::fs::symlink_metadata(&dir) else {
        return;
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(target_os = "linux"))]
fn cleanup_own_staged_dir() {}

/// Whether the GUI must launch a privileged worker instead of creating the TUN
/// device in this process.
#[cfg(target_os = "linux")]
pub fn sudo_required() -> bool {
    // SAFETY: geteuid has no preconditions and only returns the process
    // effective user id.
    unsafe { libc::geteuid() != 0 }
}

/// Android and Windows never spawn a sudo worker: the VPN service or the
/// elevated process owns device creation.
#[cfg(not(target_os = "linux"))]
pub fn sudo_required() -> bool {
    false
}

/// Errors that can happen before the privileged worker becomes ready.
#[derive(Debug)]
pub enum TunWorkerError {
    /// sudo rejected the supplied password.
    Authentication,
    /// The worker or sudo failed for any other reason.
    Failed(String),
}

impl std::fmt::Display for TunWorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authentication => formatter.write_str("sudo rejected the password"),
            Self::Failed(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for TunWorkerError {}

/// A TUN bridge that can be either in-process or owned by a sudo worker.
pub enum TunSession {
    Direct(TunRuntime),
    Privileged(SudoTunRuntime),
}

impl TunSession {
    pub fn failure_receiver(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        match self {
            Self::Direct(runtime) => runtime.failure_receiver(),
            Self::Privileged(runtime) => runtime.failure_receiver(),
        }
    }

    pub(crate) async fn hot_switch(
        &mut self,
        config: &direct_bridge::DirectBridgeConfig,
    ) -> Result<(), String> {
        match self {
            Self::Direct(runtime) => {
                if let Some(server_ip) = config.server_ip
                    && let Some(routes) = runtime.routes.as_mut()
                {
                    routes.add_bypass_live(server_ip)?;
                }
                Ok(())
            }
            Self::Privileged(runtime) => runtime.hot_switch(config).await,
        }
    }

    pub(crate) async fn add_bypass(&mut self, server_ip: Ipv4Addr) -> Result<(), String> {
        match self {
            Self::Direct(runtime) => runtime.add_bypass_live(server_ip),
            Self::Privileged(runtime) => {
                runtime
                    .send_worker_line(&encode_worker_bypass_line("add", server_ip))
                    .await
            }
        }
    }

    pub(crate) async fn remove_bypass(&mut self, server_ip: Ipv4Addr) -> Result<(), String> {
        match self {
            Self::Direct(runtime) => runtime.remove_bypass_live(server_ip),
            Self::Privileged(runtime) => {
                runtime
                    .send_worker_line(&encode_worker_bypass_line("remove", server_ip))
                    .await
            }
        }
    }

    pub async fn stop(self) {
        match self {
            Self::Direct(runtime) => runtime.stop().await,
            Self::Privileged(runtime) => runtime.stop().await,
        }
    }
}

/// A sudo child that owns the TUN bridge. Its stdin remains open as the
/// lifecycle pipe; closing it is the worker's EOF cleanup path.
pub struct SudoTunRuntime {
    stdin: Option<ChildStdin>,
    pid: u32,
    task: Option<JoinHandle<Result<(), String>>>,
    /// Monotonic direct-session owner shared with the in-process paths.
    epoch: u64,
    failure: tokio::sync::watch::Receiver<Option<String>>,
    _failure_tx: tokio::sync::watch::Sender<Option<String>>,
    stopping: Arc<std::sync::atomic::AtomicBool>,
    /// Private copy of an AppImage executable used to launch the worker.
    /// Dropping it removes the staging directory after the worker exits.
    staged: Option<StagedExecutable>,
    logs: LogSink,
    worker_log_task: Option<JoinHandle<()>>,
    traffic: Arc<TrafficCounters>,
}

impl SudoTunRuntime {
    pub fn failure_receiver(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.failure.clone()
    }

    pub(crate) async fn hot_switch(
        &mut self,
        config: &direct_bridge::DirectBridgeConfig,
    ) -> Result<(), String> {
        let line = encode_worker_bridge_update(config)?;
        self.send_worker_line(&line).await
    }

    async fn send_worker_line(&mut self, line: &str) -> Result<(), String> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| String::from("privileged TUN worker stdin is closed"))?;
        stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|error| format!("cannot send control command to TUN worker: {error}"))?;
        stdin
            .flush()
            .await
            .map_err(|error| format!("cannot flush control command to TUN worker: {error}"))?;
        Ok(())
    }

    pub async fn stop(mut self) {
        end_session(self.epoch);
        emit(
            &self.logs,
            LogLevel::Info,
            "Stopping the privileged TUN worker and restoring physical routes.",
        );
        self.stopping
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(mut stdin) = self.stdin.take() {
            if let Err(error) = stdin.write_all(b"STOP\n").await {
                emit(
                    &self.logs,
                    LogLevel::Warn,
                    format!("Could not send STOP to the TUN worker: {error}"),
                );
            }
            let _ = stdin.flush().await;
        }
        let Some(mut task) = self.task.take() else {
            self.pid = 0;
            let _ = self.staged.take();
            if let Some(handle) = self.worker_log_task.take() {
                handle.abort();
            }
            self.traffic.clear_worker_gauges();
            return;
        };
        match tokio::time::timeout(WORKER_STOP_GRACE, &mut task).await {
            Ok(Ok(Ok(()))) => emit(
                &self.logs,
                LogLevel::Success,
                "Privileged TUN worker stopped and routes were restored.",
            ),
            Ok(Ok(Err(message))) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("TUN worker stopped with an error: {message}"),
            ),
            Ok(Err(error)) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("TUN worker task failed: {error}"),
            ),
            Err(_) => {
                kill_process_group(self.pid);
                let _ = tokio::time::timeout(WORKER_KILL_GRACE, &mut task).await;
                task.abort();
                emit(
                    &self.logs,
                    LogLevel::Warn,
                    format!(
                        "TUN worker did not stop within {} ms; the sudo process group was killed.",
                        WORKER_STOP_GRACE.as_millis()
                    ),
                );
            }
        }
        self.pid = 0;
        let _ = self.staged.take();
        if let Some(handle) = self.worker_log_task.take() {
            handle.abort();
        }
        self.traffic.clear_worker_gauges();
    }
}

const WORKER_EOF_GRACE: Duration = Duration::from_millis(1_500);
// The worker's own route teardown is bounded at 1.5 s, so keep a little
// headroom for process exit before killing its group.
const WORKER_STOP_GRACE: Duration = Duration::from_millis(2_000);
const WORKER_KILL_GRACE: Duration = Duration::from_millis(500);
const WORKER_EOF_POLL: Duration = Duration::from_millis(10);

/// Run a blocking cleanup (`ip`/`netsh` subprocesses or a bounded wait) from
/// `Drop` without stalling the multi-thread engine runtime. `block_in_place`
/// hands the worker's queued tasks to a replacement worker; outside a runtime
/// the cleanup simply runs inline.
fn run_blocking_cleanup<R>(cleanup: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(cleanup)
        }
        _ => cleanup(),
    }
}

fn wait_for_worker_exit(task: &Option<JoinHandle<Result<(), String>>>) -> bool {
    let deadline = Instant::now() + WORKER_EOF_GRACE;
    let mut finished = task.as_ref().is_none_or(JoinHandle::is_finished);
    while !finished && Instant::now() < deadline {
        std::thread::sleep(WORKER_EOF_POLL);
        finished = task.as_ref().is_some_and(JoinHandle::is_finished);
    }
    finished
}

impl Drop for SudoTunRuntime {
    fn drop(&mut self) {
        end_session(self.epoch);
        if self.pid == 0 && self.task.is_none() {
            self.stdin.take();
            if let Some(handle) = self.worker_log_task.take() {
                handle.abort();
            }
            self.traffic.clear_worker_gauges();
            return;
        }
        self.stopping
            .store(true, std::sync::atomic::Ordering::Release);
        // Closing the pipe asks a still-running worker to take its EOF cleanup
        // path. Give it a bounded window to delete its /1 and /32 routes before
        // falling back to killing the whole sudo process group.
        self.stdin.take();
        let finished = run_blocking_cleanup(|| wait_for_worker_exit(&self.task));
        if !finished {
            kill_process_group(self.pid);
            emit(
                &self.logs,
                LogLevel::Warn,
                "TUN worker did not exit within 1500 ms; the sudo process group was killed.",
            );
        }
        self.pid = 0;
        if let Some(task) = self.task.take()
            && !finished
        {
            task.abort();
        }
        if let Some(handle) = self.worker_log_task.take() {
            handle.abort();
        }
        self.traffic.clear_worker_gauges();
        let _ = self.staged.take();
    }
}

const WORKER_START_TIMEOUT: Duration = Duration::from_secs(30);

/// Launch this executable through sudo and wait for its `TUN_READY` line.
pub(crate) async fn start_privileged_worker(
    server_ip: Ipv4Addr,
    bypass_ips: &[Ipv4Addr],
    options: TunOptions,
    bridge_config: &direct_bridge::DirectBridgeConfig,
    password: &str,
    logs: LogSink,
    traffic: Arc<TrafficCounters>,
) -> Result<SudoTunRuntime, TunWorkerError> {
    if password.is_empty() {
        return Err(TunWorkerError::Failed(String::from(
            "sudo password is empty",
        )));
    }
    if password.contains('\n') || password.contains('\r') {
        return Err(TunWorkerError::Failed(String::from(
            "sudo password must not contain a newline",
        )));
    }
    let sudo = sudo_program().map_err(TunWorkerError::Failed)?;
    let executable = std::env::current_exe().map_err(|error| {
        TunWorkerError::Failed(format!("cannot locate the netrust executable: {error}"))
    })?;
    let launch = resolve_privileged_launch(&executable).map_err(TunWorkerError::Failed)?;
    let PrivilegedLaunch {
        prefix_args,
        staged,
    } = launch;

    emit(
        &logs,
        LogLevel::Info,
        format!("Starting privileged TUN worker through sudo for server {server_ip}."),
    );
    let mut command = TokioCommand::new(&sudo);
    command.arg("-S").arg("-p").arg("");
    for argument in &prefix_args {
        command.arg(argument);
    }
    command
        .arg("--tun-worker")
        .arg("--socks-port")
        .arg(options.socks_port.to_string())
        .arg("--server-host")
        .arg(server_ip.to_string());
    for ip in bypass_ips {
        command.arg("--bypass-ip").arg(ip.to_string());
    }
    command
        .arg("--dns-server")
        .arg(options.dns_server.to_string())
        .arg("--bypass-lan")
        .arg(options.bypass_lan.to_string())
        .arg("--block-ipv6")
        .arg(options.block_ipv6.to_string())
        .arg("--block-quic")
        .arg(options.block_quic.to_string())
        .arg("--mtu")
        .arg(options.mtu.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("LC_ALL", "C")
        .env("LANG", "C");
    #[cfg(target_os = "linux")]
    command.process_group(0);
    let mut child = command
        .spawn()
        .map_err(|error| TunWorkerError::Failed(format!("cannot launch sudo: {error}")))?;
    let pid = child.id().unwrap_or_default();
    // If this future is aborted while reading TUN_READY, kill the whole process
    // group rather than only the sudo parent. Otherwise the privileged worker
    // could survive as an orphan.
    let mut group_guard = ProcessGroupGuard::new(pid);
    let Some(mut stdin) = child.stdin.take() else {
        terminate_child(&mut child).await;
        group_guard.disarm();
        return Err(TunWorkerError::Failed(String::from(
            "sudo child did not expose stdin",
        )));
    };
    let Some(stdout) = child.stdout.take() else {
        terminate_child(&mut child).await;
        group_guard.disarm();
        return Err(TunWorkerError::Failed(String::from(
            "sudo child did not expose stdout",
        )));
    };
    let Some(stderr) = child.stderr.take() else {
        terminate_child(&mut child).await;
        group_guard.disarm();
        return Err(TunWorkerError::Failed(String::from(
            "sudo child did not expose stderr",
        )));
    };
    let stderr_task = tokio::spawn(async move {
        let mut text = String::new();
        let mut stderr = stderr;
        let _ = tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut text).await;
        text
    });
    let mut stdout = BufReader::new(stdout);

    let mut write_result = stdin.write_all(password.as_bytes()).await;
    if write_result.is_ok() {
        write_result = stdin.write_all(b"\n").await;
    }
    if write_result.is_ok() {
        write_result = stdin.flush().await;
    }
    if write_result.is_ok() {
        match encode_worker_bridge_config(bridge_config) {
            Ok(line) => {
                write_result = stdin.write_all(line.as_bytes()).await;
                if write_result.is_ok() {
                    write_result = stdin.flush().await;
                }
            }
            Err(error) => {
                write_result = Err(std::io::Error::other(error));
            }
        }
    }
    if let Err(error) = write_result {
        terminate_child(&mut child).await;
        group_guard.disarm();
        return Err(TunWorkerError::Failed(format!(
            "cannot send the privileged worker handshake: {error}"
        )));
    }

    let ready = tokio::time::timeout(WORKER_START_TIMEOUT, read_worker_ready(&mut stdout)).await;
    match ready {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            terminate_child(&mut child).await;
            group_guard.disarm();
            let stderr = collect_stderr(stderr_task).await;
            if stderr_indicates_auth_failure(&stderr) {
                return Err(TunWorkerError::Authentication);
            }
            return Err(TunWorkerError::Failed(with_worker_detail(error, &stderr)));
        }
        Err(_) => {
            terminate_child(&mut child).await;
            group_guard.disarm();
            let stderr = collect_stderr(stderr_task).await;
            if stderr_indicates_auth_failure(&stderr) {
                return Err(TunWorkerError::Authentication);
            }
            return Err(TunWorkerError::Failed(with_worker_detail(
                format!(
                    "timed out after {}s waiting for TUN_READY",
                    WORKER_START_TIMEOUT.as_secs()
                ),
                &stderr,
            )));
        }
    }

    group_guard.disarm();
    let worker_log_task = Some(tokio::spawn(forward_worker_stdout(
        stdout,
        logs.clone(),
        Arc::clone(&traffic),
    )));
    let (failure_tx, failure) = tokio::sync::watch::channel(None);
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task = spawn_worker_monitor(
        child,
        stderr_task,
        failure_tx.clone(),
        stopping.clone(),
        logs.clone(),
    );
    emit(
        &logs,
        LogLevel::Success,
        "Privileged TUN worker reported readiness.",
    );
    let epoch = begin_session();
    Ok(SudoTunRuntime {
        stdin: Some(stdin),
        pid,
        task: Some(task),
        epoch,
        failure,
        _failure_tx: failure_tx,
        stopping,
        staged,
        logs,
        worker_log_task,
        traffic,
    })
}

async fn read_worker_ready(stdout: &mut BufReader<ChildStdout>) -> Result<(), String> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = stdout
            .read_line(&mut line)
            .await
            .map_err(|error| format!("cannot read TUN worker stdout: {error}"))?;
        if read == 0 {
            return Err(String::from("TUN worker exited before reporting readiness"));
        }
        let trimmed = line.trim();
        if trimmed == "TUN_READY" {
            return Ok(());
        }
        if !trimmed.is_empty() {
            return Err(format!("unexpected TUN worker output: {trimmed}"));
        }
    }
}

fn spawn_worker_monitor(
    mut child: Child,
    stderr_task: JoinHandle<String>,
    failure_tx: tokio::sync::watch::Sender<Option<String>>,
    stopping: Arc<std::sync::atomic::AtomicBool>,
    logs: LogSink,
) -> JoinHandle<Result<(), String>> {
    tokio::spawn(async move {
        let status = child.wait().await;
        let stderr = match stderr_task.await {
            Ok(text) => text,
            Err(error) => format!("could not collect TUN worker stderr: {error}"),
        };
        let was_stopping = stopping.load(std::sync::atomic::Ordering::Acquire);
        if status.as_ref().is_ok_and(std::process::ExitStatus::success) {
            emit(
                &logs,
                LogLevel::Info,
                "Privileged TUN worker exited; its route cleanup has completed.",
            );
            return Ok(());
        }
        let exit = match &status {
            Ok(status) => status.to_string(),
            Err(error) => format!("wait failed: {error}"),
        };
        let message = with_worker_detail(
            format!("privileged TUN worker exited unexpectedly ({exit})"),
            &stderr,
        );
        if !was_stopping {
            let _ = failure_tx.send(Some(message.clone()));
        }
        emit(&logs, LogLevel::Warn, message.clone());
        Err(message)
    })
}

#[cfg(target_os = "linux")]
fn kill_process_group(pid: u32) {
    if pid == 0 {
        return;
    }
    // SAFETY: kill(2) has no memory-safety preconditions. A negative pid
    // targets the process group created for this sudo child; failure (for
    // example ESRCH after a normal exit) is intentionally ignored.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

#[cfg(not(target_os = "linux"))]
fn kill_process_group(_pid: u32) {}

struct ProcessGroupGuard {
    pid: u32,
    armed: bool,
}

impl ProcessGroupGuard {
    fn new(pid: u32) -> Self {
        Self { pid, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if self.armed {
            kill_process_group(self.pid);
        }
    }
}

async fn terminate_child(child: &mut Child) {
    kill_process_group(child.id().unwrap_or_default());
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

async fn collect_stderr(mut task: JoinHandle<String>) -> String {
    match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
        Ok(Ok(text)) => text,
        _ => {
            task.abort();
            String::new()
        }
    }
}

fn with_worker_detail(message: String, stderr: &str) -> String {
    let detail = last_worker_detail(stderr);
    if detail.is_empty() {
        message
    } else {
        format!("{message}: {detail}")
    }
}

fn last_worker_detail(stderr: &str) -> String {
    let detail = stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    detail.chars().take(400).collect()
}

fn stderr_indicates_auth_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("sorry, try again") || lower.contains("incorrect password")
}

fn sudo_program() -> Result<std::path::PathBuf, String> {
    for candidate in ["/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo"] {
        if Path::new(candidate).is_file() {
            return Ok(std::path::PathBuf::from(candidate));
        }
    }
    Err(String::from(
        "sudo was not found at /usr/bin/sudo, /bin/sudo, or /usr/local/bin/sudo",
    ))
}

/// Executable and leading arguments passed to the privileged launcher.
#[derive(Debug)]
struct PrivilegedLaunch {
    prefix_args: Vec<OsString>,
    staged: Option<StagedExecutable>,
}

impl PrivilegedLaunch {
    fn direct(executable: PathBuf) -> Self {
        Self {
            prefix_args: vec![executable.into_os_string()],
            staged: None,
        }
    }
}

/// A copied executable inside a private staging directory. Dropping it removes
/// the binary and its directory.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
struct StagedExecutable {
    dir: PathBuf,
}

impl Drop for StagedExecutable {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
const APPIMAGE_FUSE_PREFIX: &str = "/tmp/.mount_";
#[cfg(target_os = "linux")]
const STAGING_DIR_PREFIX: &str = "netrust-tun-";
#[cfg(target_os = "linux")]
const STAGING_STALE_AGE: Duration = Duration::from_secs(24 * 60 * 60);

fn resolve_privileged_launch(executable: &Path) -> Result<PrivilegedLaunch, String> {
    #[cfg(target_os = "linux")]
    {
        let appdir = std::env::var_os("APPDIR").map(PathBuf::from);
        let appimage = std::env::var_os("APPIMAGE").map(PathBuf::from);
        let source = if Path::new("/proc/self/exe").exists() {
            Path::new("/proc/self/exe")
        } else {
            executable
        };
        let candidates = staging_candidates();
        resolve_privileged_launch_with(
            executable,
            source,
            appdir.as_deref(),
            appimage.as_deref(),
            &candidates,
            mount_point_is_noexec,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(PrivilegedLaunch::direct(executable.to_path_buf()))
    }
}

#[cfg(target_os = "linux")]
fn is_appimage_fuse_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text.starts_with(APPIMAGE_FUSE_PREFIX) || text.contains("/.mount_")
}

#[cfg(target_os = "linux")]
fn is_appimage_launch(executable: &Path, appdir: Option<&Path>, appimage: Option<&Path>) -> bool {
    if is_appimage_fuse_path(executable) {
        return true;
    }
    let appdir = appdir
        .filter(|dir| !dir.as_os_str().is_empty() && dir.as_os_str() != std::ffi::OsStr::new("/"));
    if let Some(appdir) = appdir
        && executable.starts_with(appdir)
    {
        return true;
    }
    appimage.is_some_and(|path| !path.as_os_str().is_empty())
}

#[cfg(target_os = "linux")]
fn is_usable_appimage_fallback(path: &Path) -> bool {
    path.is_absolute()
        && !is_appimage_fuse_path(path)
        && std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

#[cfg(target_os = "linux")]
fn resolve_privileged_launch_with(
    executable: &Path,
    source: &Path,
    appdir: Option<&Path>,
    appimage: Option<&Path>,
    candidates: &[PathBuf],
    is_noexec: impl Fn(&Path) -> bool,
) -> Result<PrivilegedLaunch, String> {
    if !is_appimage_launch(executable, appdir, appimage) {
        return Ok(PrivilegedLaunch::direct(executable.to_path_buf()));
    }
    match stage_executable_with(source, candidates, is_noexec) {
        Ok(staged) => {
            let staged_path = staged.dir.join("netrust");
            Ok(PrivilegedLaunch {
                prefix_args: vec![staged_path.into_os_string()],
                staged: Some(staged),
            })
        }
        Err(stage_error) => {
            if let Some(appimage) = appimage.filter(|path| is_usable_appimage_fallback(*path)) {
                return Ok(PrivilegedLaunch {
                    prefix_args: vec![
                        OsString::from("env"),
                        OsString::from("APPIMAGE_EXTRACT_AND_RUN=1"),
                        appimage.as_os_str().to_os_string(),
                    ],
                    staged: None,
                });
            }
            Err(format!(
                "cannot stage the AppImage TUN worker in an executable directory ({stage_error}); \
                 run the portable Linux .zip build or extract the AppImage with --appimage-extract and run squashfs-root/AppRun"
            ))
        }
    }
}

#[cfg(target_os = "linux")]
fn staging_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let runtime_dir = PathBuf::from(runtime_dir);
        if runtime_dir.is_absolute() {
            candidates.push(runtime_dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        let home = PathBuf::from(home);
        if home.is_absolute() {
            candidates.push(home.join(".local/share/netrust"));
            candidates.push(home.join(".cache/netrust"));
        }
    }
    let temp = std::env::temp_dir();
    if temp.is_absolute() {
        candidates.push(temp);
    } else {
        candidates.push(PathBuf::from("/tmp"));
    }
    candidates
}

#[cfg(target_os = "linux")]
fn stage_executable_with(
    source: &Path,
    candidates: &[PathBuf],
    is_noexec: impl Fn(&Path) -> bool,
) -> Result<StagedExecutable, String> {
    // Prune stale copies across every candidate base, not just the first base
    // that happens to accept this session's staged binary.
    prune_stale_staging_in_bases(candidates);
    let mut errors = Vec::new();
    for base in candidates {
        if is_noexec(base) {
            errors.push(format!("{} is mounted noexec", base.display()));
            continue;
        }
        let dir = match create_private_staging_dir(base) {
            Ok(dir) => dir,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let destination = dir.join("netrust");
        match copy_executable_exclusive(source, &destination) {
            Ok(_) => return Ok(StagedExecutable { dir }),
            Err(error) => {
                let _ = std::fs::remove_dir_all(&dir);
                errors.push(error);
            }
        }
    }
    if errors.is_empty() {
        Err(String::from(
            "no staging directory candidates were available",
        ))
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(target_os = "linux")]
fn prune_stale_staging_in_bases(candidates: &[PathBuf]) {
    for base in candidates {
        prune_stale_staging_dirs(base);
    }
}

#[cfg(target_os = "linux")]
fn create_private_staging_dir(base: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    std::fs::create_dir_all(base)
        .map_err(|error| format!("cannot create {}: {error}", base.display()))?;
    let base_metadata = std::fs::symlink_metadata(base)
        .map_err(|error| format!("cannot inspect {}: {error}", base.display()))?;
    if base_metadata.file_type().is_symlink() || !base_metadata.is_dir() {
        return Err(format!("{} is not a real directory", base.display()));
    }
    let euid = unsafe { libc::geteuid() };
    for _ in 0..32 {
        let suffix = format!("{:016x}", rand::random::<u64>());
        let dir = base.join(format!("{STAGING_DIR_PREFIX}{suffix}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                let metadata = std::fs::symlink_metadata(&dir)
                    .map_err(|error| format!("cannot inspect {}: {error}", dir.display()))?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != euid
                {
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(format!(
                        "staging directory {} is not a private directory owned by the current user",
                        dir.display()
                    ));
                }
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(
                    |error| format!("cannot set permissions on {}: {error}", dir.display()),
                )?;
                return Ok(dir);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create a staging directory in {}: {error}",
                    base.display()
                ));
            }
        }
    }
    Err(format!(
        "cannot allocate a unique staging directory in {}",
        base.display()
    ))
}

#[cfg(target_os = "linux")]
fn copy_executable_exclusive(source: &Path, destination: &Path) -> Result<u64, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut source_file = std::fs::File::open(source)
        .map_err(|error| format!("cannot open {}: {error}", source.display()))?;
    let expected = source_file.metadata().ok().map(|metadata| metadata.len());
    let mut destination_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(destination)
        .map_err(|error| format!("cannot create {}: {error}", destination.display()))?;
    let copied = std::io::copy(&mut source_file, &mut destination_file).map_err(|error| {
        format!(
            "cannot copy {} to {}: {error}",
            source.display(),
            destination.display()
        )
    })?;
    destination_file
        .sync_all()
        .map_err(|error| format!("cannot sync {}: {error}", destination.display()))?;
    drop(destination_file);
    if let Some(expected) = expected
        && copied != expected
    {
        return Err(format!(
            "copied {copied} bytes from {} but expected {expected}",
            source.display()
        ));
    }
    let metadata = std::fs::symlink_metadata(destination)
        .map_err(|error| format!("cannot inspect {}: {error}", destination.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != copied {
        return Err(format!(
            "staged file {} is not a byte-accurate regular file",
            destination.display()
        ));
    }
    std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o700)).map_err(
        |error| {
            format!(
                "cannot set permissions on {}: {error}",
                destination.display()
            )
        },
    )?;
    Ok(copied)
}

#[cfg(target_os = "linux")]
fn prune_stale_staging_dirs(base: &Path) {
    use std::os::unix::fs::MetadataExt;

    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let euid = unsafe { libc::geteuid() };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(STAGING_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != euid {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if now
            .duration_since(modified)
            .is_ok_and(|age| age >= STAGING_STALE_AGE)
        {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

#[cfg(target_os = "linux")]
fn mount_point_is_noexec(path: &Path) -> bool {
    let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mountinfo_marks_noexec(&mountinfo, path).unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn mountinfo_marks_noexec(mountinfo: &str, path: &Path) -> Option<bool> {
    let path = path.to_string_lossy();
    let path: &str = path.as_ref();
    let mut best: Option<(usize, bool)> = None;
    for line in mountinfo.lines() {
        let Some((mount_point, options)) = parse_mountinfo_line(line) else {
            continue;
        };
        let matches = path == mount_point.as_str()
            || (path.starts_with(mount_point.as_str())
                && (mount_point.ends_with('/')
                    || path.as_bytes().get(mount_point.len()) == Some(&b'/')));
        if !matches {
            continue;
        }
        let noexec = options.split(',').any(|option| option == "noexec");
        let length = mount_point.len();
        if best.is_none_or(|(best_length, _)| length >= best_length) {
            best = Some((length, noexec));
        }
    }
    best.map(|(_, noexec)| noexec)
}

#[cfg(target_os = "linux")]
fn parse_mountinfo_line(line: &str) -> Option<(String, String)> {
    let mut fields = line.split(' ');
    let _mount_id = fields.next()?;
    let _parent_id = fields.next()?;
    let _device = fields.next()?;
    let _root = fields.next()?;
    let mount_point = unescape_mountinfo(fields.next()?);
    let mount_options = fields.next()?.to_owned();
    let rest: Vec<&str> = fields.collect();
    let super_options = rest
        .iter()
        .position(|field| *field == "-")
        .and_then(|separator| rest.get(separator + 3))
        .copied()
        .unwrap_or("");
    let options = if super_options.is_empty() {
        mount_options
    } else {
        format!("{mount_options},{super_options}")
    };
    Some((mount_point, options))
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// A running TUN bridge plus its route lease.
pub struct TunRuntime {
    cancel: CancellationToken,
    task: Option<JoinHandle<Result<(), String>>>,
    routes: Option<RouteGuard>,
    /// Monotonic direct-session owner; a late stop cannot clear a newer TUN.
    epoch: u64,
    /// Kernel descriptor handed in by the host (Android `VpnService`).
    ///
    /// The tun crate opens this descriptor with `close_fd_on_drop(false)`, so
    /// this guard is the one deterministic closer. Dropping it tears down
    /// `tun0` and the status-bar VPN key even if the Direct L3 bridge task leaks or
    /// ignores its abort.
    device_fd: Option<std::fs::File>,
    failure: tokio::sync::watch::Receiver<Option<String>>,
    _failure_tx: tokio::sync::watch::Sender<Option<String>>,
    logs: LogSink,
}

impl TunRuntime {
    fn add_bypass_live(&mut self, server_ip: Ipv4Addr) -> Result<(), String> {
        if let Some(routes) = self.routes.as_mut() {
            routes.add_bypass_live(server_ip)?;
        }
        Ok(())
    }

    fn remove_bypass_live(&mut self, server_ip: Ipv4Addr) -> Result<(), String> {
        if let Some(routes) = self.routes.as_mut() {
            routes.remove_bypass_live(server_ip)?;
        }
        Ok(())
    }

    /// Watch for a bridge that exits after startup. The engine turns this into
    /// a failed connection and tears down the split routes.
    pub fn failure_receiver(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.failure.clone()
    }

    /// Stop the bridge, then remove the route guard on the blocking pool.
    ///
    /// The device teardown is hard-bounded so Android can drop the `tun`
    /// descriptor long before the VpnService leaves the foreground: cancel the
    /// bridge, abort its task, and wait at most 200 ms for the aborted future
    /// (which owns the `AsyncDevice`) to be dropped. Route cleanup runs only
    /// after the descriptor is gone and keeps its own 1.5 s bound.
    pub async fn stop(mut self) {
        end_session(self.epoch);
        emit(
            &self.logs,
            LogLevel::Info,
            "Stopping the TUN bridge and restoring physical routes.",
        );
        // Close the host descriptor first. Android tears down the interface
        // (and removes the VPN key) as soon as the last descriptor closes, and
        // this does not depend on the Direct L3 bridge task observing its abort.
        drop(self.device_fd.take());
        // Stop the bridge before touching the route table so no packet is
        // written into a device whose routes are disappearing.
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
            if tokio::time::timeout(Duration::from_millis(200), task)
                .await
                .is_err()
            {
                emit(
                    &self.logs,
                    LogLevel::Warn,
                    "The TUN bridge ignored the abort for 200 ms; releasing it with the runtime.",
                );
            }
        }
        if let Some(mut routes) = self.routes.take() {
            match tokio::time::timeout(
                TUN_ROUTE_STOP_TIMEOUT,
                tokio::task::spawn_blocking(move || routes.teardown()),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => emit(
                    &self.logs,
                    LogLevel::Warn,
                    format!("Route teardown task failed: {error}"),
                ),
                Err(_) => emit(
                    &self.logs,
                    LogLevel::Warn,
                    format!(
                        "Route teardown exceeded its {} ms stop bound; the cleanup worker continues in the background.",
                        TUN_ROUTE_STOP_TIMEOUT.as_millis()
                    ),
                ),
            }
        }
    }
}

impl Drop for TunRuntime {
    fn drop(&mut self) {
        end_session(self.epoch);
        // Restore DNS and remove the split routes while the Wintun adapter is
        // still open. Closing the device first makes netsh resolve an invalid
        // interface and produces "The filename, directory name, or volume
        // label syntax is incorrect" warnings during teardown.
        if let Some(mut routes) = self.routes.take() {
            // Teardown shells out to ip/netsh; never let that block the engine
            // runtime worker that happened to drop this session.
            run_blocking_cleanup(move || routes.teardown());
        }
        drop(self.device_fd.take());
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct RouteGuard {
    bypass_ips: Vec<Ipv4Addr>,
    bypass_owned: Vec<bool>,
    layout: TunLayout,
    options: TunOptions,
    physical: PhysicalRoute,
    lan_owned: [bool; LAN_BYPASS.len()],
    subnet_owned: bool,
    multicast_owned: bool,
    low_owned: bool,
    high_owned: bool,
    ipv6_low_owned: bool,
    ipv6_high_owned: bool,
    ipv6_address_owned: bool,
    tun_if_index: Option<u32>,
    dns_override: bool,
    logs: LogSink,
}

#[derive(Clone, Copy)]
enum TeardownAction {
    Ipv6(&'static str),
    Ipv6Address,
    Split(&'static str),
    Multicast,
    Subnet,
    Lan(usize),
    Bypass(usize),
}

impl RouteGuard {
    fn install(
        bypass_ips: Vec<Ipv4Addr>,
        layout: TunLayout,
        options: TunOptions,
        physical: PhysicalRoute,
        logs: LogSink,
    ) -> Result<Self, String> {
        let lifecycle = RouteLifecycleGuard::acquire();
        let tun_if_index = platform_tun_interface_index(layout.address)?;
        if let Some(index) = tun_if_index {
            emit(
                &logs,
                LogLevel::Success,
                format!(
                    "Resolved Wintun interface index {index} for {TUN_NAME} ({}).",
                    layout.address
                ),
            );
            let mtu = normalize_tun_mtu(options.mtu);
            platform_set_tun_mtu(index, mtu)?;
            emit(
                &logs,
                LogLevel::Success,
                format!("Set {TUN_NAME} (IF {index}) IPv4 MTU to {mtu}."),
            );
        }
        let bypass_owned = vec![false; bypass_ips.len()];
        let mut guard = Self {
            bypass_ips,
            bypass_owned,
            layout,
            options,
            physical,
            lan_owned: [false; LAN_BYPASS.len()],
            subnet_owned: false,
            multicast_owned: false,
            low_owned: false,
            high_owned: false,
            ipv6_low_owned: false,
            ipv6_high_owned: false,
            ipv6_address_owned: false,
            tun_if_index,
            dns_override: false,
            logs,
        };
        let configured = (|| -> Result<(), String> {
            guard.add_bypasses()?;
            if options.bypass_lan {
                guard.add_lans()?;
            } else {
                emit(
                    &guard.logs,
                    LogLevel::Info,
                    "LAN bypass is disabled in Settings; private ranges are routed through the tunnel.",
                );
            }
            guard.add_device_routes()?;
            guard.add_splits()?;
            let ipv6 = Ipv6Plan::for_leak_block(options.block_ipv6);
            if let Some(address) = ipv6.address {
                guard.ipv6_address_owned = guard.add_ipv6_address(address);
            }
            guard.add_ipv6_splits(ipv6.routes);
            if ipv6.forwards {
                emit(
                    &guard.logs,
                    LogLevel::Info,
                    "IPv6 leak blocking is disabled in Settings; IPv6 traffic is forwarded through the tunnel.",
                );
            } else {
                emit(
                    &guard.logs,
                    LogLevel::Info,
                    "IPv6 leak blocking is enabled in Settings; IPv6 traffic is blackholed into the TUN.",
                );
            }
            Ok(())
        })();
        if let Err(error) = configured {
            // Roll back routes installed by earlier phases before releasing
            // the gate. The guard's Drop must not re-lock while we still hold
            // it, so clean here and leave every owned flag cleared.
            guard.teardown_locked();
            drop(lifecycle);
            return Err(error);
        }
        drop(lifecycle);
        Ok(guard)
    }

    /// Point the OS resolver at the intercepted DNS address. This runs after
    /// the bridge is alive so systemd-resolved and the Windows DNS client do not
    /// probe an address that has no responder yet: every query is routed into
    /// the TUN, turned back into DNS-over-TCP at [`DNS_ADDRESS`], and answered
    /// by the engine's interceptor.
    fn enable_dns(&mut self) {
        if self.dns_override {
            return;
        }
        emit(
            &self.logs,
            LogLevel::Info,
            format!(
                "OS resolver points at {DNS_ADDRESS}: every query is relayed as DNS-over-TCP and answered by the local interceptor (upstream {} through the tunnel).",
                self.options.dns_server
            ),
        );
        self.dns_override = platform_enable_dns(DNS_ADDRESS, &self.logs);
    }

    /// Pin the tunnel server to the physical gateway before the split defaults
    /// pull all other IPv4 traffic into the TUN. A server left without a /32
    /// would loop back into `netrust0` and its transport would time out.
    fn add_bypasses(&mut self) -> Result<(), String> {
        let bypass_ips = &self.bypass_ips;
        let physical = &self.physical;
        let results = match parallel_route_map(bypass_ips.len(), |index| {
            platform_add_bypass(bypass_ips[index], physical)
        }) {
            Ok(results) => results,
            Err(error) => {
                // A panicked worker may have installed its route before the
                // panic. Treat every bypass as owned so the guard's drop path
                // attempts removal; deleting an absent route is benign.
                self.bypass_owned.fill(true);
                return Err(error);
            }
        };
        let mut first_error = None;
        for (index, result) in results.into_iter().enumerate() {
            let ip = self.bypass_ips[index];
            match result {
                Ok(owned) => {
                    self.bypass_owned[index] = owned;
                    if owned {
                        emit(
                            &self.logs,
                            LogLevel::Success,
                            format!(
                                "Installed server bypass {ip}/32 via {}.",
                                self.physical.describe()
                            ),
                        );
                    } else {
                        emit(
                            &self.logs,
                            LogLevel::Info,
                            format!("Server route {ip}/32 already exists; leaving it untouched."),
                        );
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Add a physical /32 bypass for a profile switched live on TUN. Existing
    /// bypasses stay owned and are removed by the normal teardown path.
    fn add_bypass_live(&mut self, server_ip: Ipv4Addr) -> Result<(), String> {
        if self.bypass_ips.contains(&server_ip) {
            return Ok(());
        }
        let _lifecycle = RouteLifecycleGuard::acquire();
        let owned = platform_add_bypass(server_ip, &self.physical)?;
        self.bypass_ips.push(server_ip);
        self.bypass_owned.push(owned);
        if owned {
            emit(
                &self.logs,
                LogLevel::Success,
                format!(
                    "Installed hot-switch server bypass {server_ip}/32 via {}.",
                    self.physical.describe()
                ),
            );
        } else {
            emit(
                &self.logs,
                LogLevel::Info,
                format!("Server route {server_ip}/32 already exists; leaving it untouched."),
            );
        }
        Ok(())
    }

    fn remove_bypass_live(&mut self, server_ip: Ipv4Addr) -> Result<(), String> {
        let Some(index) = self.bypass_ips.iter().position(|ip| *ip == server_ip) else {
            return Ok(());
        };
        let owned = self.bypass_owned[index];
        self.bypass_ips.remove(index);
        self.bypass_owned.remove(index);
        if owned {
            let _lifecycle = RouteLifecycleGuard::acquire();
            platform_remove_bypass(server_ip, &self.physical)?;
            emit(
                &self.logs,
                LogLevel::Info,
                format!(
                    "Removed stale hot-switch server bypass {server_ip}/32 via {}.",
                    self.physical.describe()
                ),
            );
        }
        Ok(())
    }

    /// Keep private LAN traffic on the physical interface. Routes that already
    /// exist are left untouched and are not removed on teardown.
    fn add_lans(&mut self) -> Result<(), String> {
        let physical = &self.physical;
        let results = match parallel_route_map(LAN_BYPASS.len(), |index| {
            platform_add_lan_bypass(LAN_BYPASS[index], physical)
        }) {
            Ok(results) => results,
            Err(error) => {
                self.lan_owned.fill(true);
                return Err(error);
            }
        };
        let mut first_error = None;
        for (index, result) in results.into_iter().enumerate() {
            let cidr = LAN_BYPASS[index];
            match result {
                Ok(owned) => {
                    self.lan_owned[index] = owned;
                    if owned {
                        emit(
                            &self.logs,
                            LogLevel::Success,
                            format!(
                                "Installed LAN bypass {cidr} via {}.",
                                self.physical.describe()
                            ),
                        );
                    } else {
                        emit(
                            &self.logs,
                            LogLevel::Info,
                            format!(
                                "LAN bypass {cidr} already exists; leaving the existing route untouched."
                            ),
                        );
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Install the multicast bypass and the on-link TUN subnet together.
    ///
    /// Both are independent platform route probes/adds, and the split defaults
    /// must come after them. Joining the two avoids a serial subprocess pair
    /// on every connect.
    fn add_device_routes(&mut self) -> Result<(), String> {
        let physical = &self.physical;
        let subnet = self.layout.subnet;
        let if_index = self.tun_if_index;
        let results = match parallel_route_map(2, |index| {
            if index == 0 {
                platform_add_multicast_bypass(physical)
            } else {
                platform_add_tun_subnet(subnet, if_index)
            }
        }) {
            Ok(results) => results,
            Err(error) => {
                self.multicast_owned = true;
                self.subnet_owned = true;
                return Err(error);
            }
        };
        let mut results = results.into_iter();
        let multicast_result = results
            .next()
            .unwrap_or_else(|| Err(String::from("multicast bypass task did not run")));
        let subnet_result = results
            .next()
            .unwrap_or_else(|| Err(String::from("TUN subnet task did not run")));
        let mut first_error = None;
        match multicast_result {
            Ok(owned) => {
                self.multicast_owned = owned;
                if owned {
                    emit(
                        &self.logs,
                        LogLevel::Success,
                        format!(
                            "Installed multicast bypass {MULTICAST_BYPASS} via {}.",
                            self.physical.describe()
                        ),
                    );
                } else {
                    emit(
                        &self.logs,
                        LogLevel::Info,
                        format!(
                            "Multicast bypass {MULTICAST_BYPASS} is not required on this platform."
                        ),
                    );
                }
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
        match subnet_result {
            Ok(owned) => {
                self.subnet_owned = owned;
                if owned {
                    emit(
                        &self.logs,
                        LogLevel::Success,
                        format!(
                            "Installed on-link TUN subnet {} through {TUN_NAME}.",
                            self.layout.subnet
                        ),
                    );
                } else {
                    emit(
                        &self.logs,
                        LogLevel::Info,
                        format!(
                            "On-link TUN subnet {} is not required on this platform.",
                            self.layout.subnet
                        ),
                    );
                }
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn add_splits(&mut self) -> Result<(), String> {
        let detail = match self.tun_if_index {
            Some(index) => format!("{TUN_NAME} (IF {index})"),
            None => TUN_NAME.to_owned(),
        };
        let prefixes = [SPLIT_LOW, SPLIT_HIGH];
        let results = match parallel_route_map(prefixes.len(), |index| {
            platform_add_split(prefixes[index], self.tun_if_index, self.layout.peer)
        }) {
            Ok(results) => results,
            Err(error) => {
                self.low_owned = true;
                self.high_owned = true;
                return Err(error);
            }
        };
        let mut first_error = None;
        for (index, result) in results.into_iter().enumerate() {
            match result {
                Ok(()) => {
                    if index == 0 {
                        self.low_owned = true;
                    } else {
                        self.high_owned = true;
                    }
                    emit(
                        &self.logs,
                        LogLevel::Success,
                        format!(
                            "Installed split default {} through {detail}.",
                            prefixes[index]
                        ),
                    );
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Assign the ULA source address to the TUN interface before the IPv6
    /// split routes attract traffic. Without it the kernel refuses to send a
    /// proxied IPv6 packet (`ENETUNREACH`). The on-link route created by the address is
    /// removed with it; a failure is logged and the IPv4 tunnel keeps running.
    fn add_ipv6_address(&mut self, address: Ipv6Addr) -> bool {
        match platform_add_ipv6_address(address, self.tun_if_index) {
            Ok(owned) => {
                if owned {
                    emit(
                        &self.logs,
                        LogLevel::Success,
                        format!(
                            "Assigned IPv6 address {address}/{TUN_IPV6_PREFIX_LEN} to {TUN_NAME}."
                        ),
                    );
                } else {
                    emit(
                        &self.logs,
                        LogLevel::Info,
                        format!(
                            "IPv6 address {address} is already assigned to {TUN_NAME} or is not required on this platform."
                        ),
                    );
                }
                owned
            }
            Err(error) => {
                emit(
                    &self.logs,
                    LogLevel::Warn,
                    format!("Could not assign IPv6 address {address} to {TUN_NAME}: {error}"),
                );
                false
            }
        }
    }

    /// Point the IPv6 halves at the TUN device. When forwarding is enabled the
    /// traffic reaches Direct L3 bridge; when leak blocking is enabled the same route
    /// is a blackhole because Direct L3 bridge has IPv6 disabled.
    fn add_ipv6_splits(&mut self, prefixes: [&'static str; 2]) {
        let results = match parallel_route_map(prefixes.len(), |index| {
            platform_add_ipv6_split(prefixes[index], self.tun_if_index)
        }) {
            Ok(results) => results,
            Err(error) => {
                self.ipv6_low_owned = true;
                self.ipv6_high_owned = true;
                emit(
                    &self.logs,
                    LogLevel::Warn,
                    format!("Could not start the IPv6 split route tasks: {error}"),
                );
                return;
            }
        };
        for (index, result) in results.into_iter().enumerate() {
            let prefix = prefixes[index];
            let owned = match result {
                Ok(owned) => owned,
                Err(error) => {
                    emit(
                        &self.logs,
                        LogLevel::Warn,
                        format!("Could not install the IPv6 split route {prefix}: {error}"),
                    );
                    continue;
                }
            };
            if index == 0 {
                self.ipv6_low_owned = owned;
            } else {
                self.ipv6_high_owned = owned;
            }
            if owned {
                emit(
                    &self.logs,
                    LogLevel::Success,
                    format!("Installed IPv6 split route {prefix} through {TUN_NAME}."),
                );
            } else {
                emit(
                    &self.logs,
                    LogLevel::Info,
                    format!(
                        "IPv6 split route {prefix} already exists through {TUN_NAME} or is not required on this platform."
                    ),
                );
            }
        }
    }

    fn teardown(&mut self) {
        let _lifecycle = RouteLifecycleGuard::acquire();
        self.teardown_locked();
    }

    fn teardown_locked(&mut self) {
        if self.dns_override {
            self.dns_override = false;
            platform_disable_dns(&self.logs);
        }
        let mut actions = Vec::new();
        if self.ipv6_high_owned {
            self.ipv6_high_owned = false;
            actions.push(TeardownAction::Ipv6(IPV6_SPLIT_HIGH));
        }
        if self.ipv6_low_owned {
            self.ipv6_low_owned = false;
            actions.push(TeardownAction::Ipv6(IPV6_SPLIT_LOW));
        }
        if self.ipv6_address_owned {
            self.ipv6_address_owned = false;
            actions.push(TeardownAction::Ipv6Address);
        }
        if self.high_owned {
            self.high_owned = false;
            actions.push(TeardownAction::Split(SPLIT_HIGH));
        }
        if self.low_owned {
            self.low_owned = false;
            actions.push(TeardownAction::Split(SPLIT_LOW));
        }
        if self.multicast_owned {
            self.multicast_owned = false;
            actions.push(TeardownAction::Multicast);
        }
        if self.subnet_owned {
            self.subnet_owned = false;
            actions.push(TeardownAction::Subnet);
        }
        for index in 0..LAN_BYPASS.len() {
            if self.lan_owned[index] {
                self.lan_owned[index] = false;
                actions.push(TeardownAction::Lan(index));
            }
        }
        for index in 0..self.bypass_ips.len() {
            if self.bypass_owned[index] {
                self.bypass_owned[index] = false;
                actions.push(TeardownAction::Bypass(index));
            }
        }
        if actions.is_empty() {
            return;
        }
        // DNS has already been restored. Route deletions are independent, so
        // issue the whole batch concurrently and keep teardown inside the
        // engine's 1.5 s stop budget instead of paying one subprocess at a
        // time.
        if let Err(error) = parallel_route_map(actions.len(), |index| {
            self.remove_action(actions[index]);
        }) {
            emit(
                &self.logs,
                LogLevel::Warn,
                format!("A TUN route cleanup worker failed: {error}"),
            );
        }
        emit(
            &self.logs,
            LogLevel::Info,
            "TUN routes removed; the physical default route was untouched.",
        );
    }

    fn remove_action(&self, action: TeardownAction) {
        match action {
            TeardownAction::Ipv6(prefix) => self.remove_ipv6(prefix),
            TeardownAction::Ipv6Address => self.remove_ipv6_address(TUN_IPV6_ADDRESS),
            TeardownAction::Split(cidr) => self.remove_split(cidr),
            TeardownAction::Multicast => self.remove_multicast(),
            TeardownAction::Subnet => self.remove_subnet(),
            TeardownAction::Lan(index) => self.remove_lan(LAN_BYPASS[index]),
            TeardownAction::Bypass(index) => self.remove_bypass(index),
        }
    }

    fn remove_bypass(&self, index: usize) {
        let ip = self.bypass_ips[index];
        emit(
            &self.logs,
            LogLevel::Info,
            format!(
                "Removing server bypass {ip}/32 via {}.",
                self.physical.describe()
            ),
        );
        if let Err(error) = platform_remove_bypass(ip, &self.physical) {
            let level = if route_is_already_absent(&error) {
                LogLevel::Debug
            } else {
                LogLevel::Warn
            };
            emit(
                &self.logs,
                level,
                format!("Could not remove the server bypass {ip}: {error}"),
            );
        } else {
            emit(
                &self.logs,
                LogLevel::Success,
                format!("Server bypass route {ip} removed."),
            );
        }
    }

    fn remove_lan(&self, cidr: &str) {
        emit(
            &self.logs,
            LogLevel::Info,
            format!("Removing LAN bypass {cidr}."),
        );
        match platform_remove_lan_bypass(cidr, &self.physical) {
            Ok(()) => emit(
                &self.logs,
                LogLevel::Success,
                format!("Removed LAN bypass {cidr}."),
            ),
            Err(error) if route_is_already_absent(&error) => emit(
                &self.logs,
                LogLevel::Debug,
                format!("LAN bypass {cidr} was already absent."),
            ),
            Err(error) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("Could not remove LAN bypass {cidr}: {error}"),
            ),
        }
    }

    fn remove_multicast(&self) {
        emit(
            &self.logs,
            LogLevel::Info,
            format!("Removing multicast bypass {MULTICAST_BYPASS}."),
        );
        match platform_remove_multicast_bypass(&self.physical) {
            Ok(()) => emit(
                &self.logs,
                LogLevel::Success,
                format!("Removed multicast bypass {MULTICAST_BYPASS}."),
            ),
            Err(error) if route_is_already_absent(&error) => emit(
                &self.logs,
                LogLevel::Debug,
                format!("Multicast bypass {MULTICAST_BYPASS} was already absent."),
            ),
            Err(error) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("Could not remove multicast bypass {MULTICAST_BYPASS}: {error}"),
            ),
        }
    }

    fn remove_subnet(&self) {
        let subnet = self.layout.subnet;
        emit(
            &self.logs,
            LogLevel::Info,
            format!("Removing on-link TUN subnet {subnet}."),
        );
        match platform_remove_tun_subnet(subnet, self.tun_if_index) {
            Ok(()) => emit(
                &self.logs,
                LogLevel::Success,
                format!("Removed on-link TUN subnet {subnet}."),
            ),
            Err(error) if route_is_already_absent(&error) => emit(
                &self.logs,
                LogLevel::Debug,
                format!("On-link TUN subnet {subnet} was already absent."),
            ),
            Err(error) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("Could not remove on-link TUN subnet {subnet}: {error}"),
            ),
        }
    }

    fn remove_split(&self, cidr: &str) {
        emit(
            &self.logs,
            LogLevel::Info,
            format!("Removing split default {cidr} from {TUN_NAME}."),
        );
        match platform_remove_split(cidr, self.tun_if_index, self.layout.peer) {
            Ok(()) => emit(
                &self.logs,
                LogLevel::Success,
                format!("Removed split default {cidr}."),
            ),
            Err(error) if route_is_already_absent(&error) => emit(
                &self.logs,
                LogLevel::Debug,
                format!("Split default {cidr} was already absent."),
            ),
            Err(error) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("Could not remove split default {cidr}: {error}"),
            ),
        }
    }

    fn remove_ipv6(&self, prefix: &str) {
        emit(
            &self.logs,
            LogLevel::Info,
            format!("Removing IPv6 split route {prefix} from {TUN_NAME}."),
        );
        match platform_remove_ipv6_split(prefix, self.tun_if_index) {
            Ok(()) => emit(
                &self.logs,
                LogLevel::Success,
                format!("Removed IPv6 split route {prefix}."),
            ),
            Err(error) if route_is_already_absent(&error) => emit(
                &self.logs,
                LogLevel::Debug,
                format!("IPv6 split route {prefix} was already absent."),
            ),
            Err(error) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("Could not remove IPv6 split route {prefix}: {error}"),
            ),
        }
    }

    fn remove_ipv6_address(&self, address: Ipv6Addr) {
        emit(
            &self.logs,
            LogLevel::Info,
            format!("Removing IPv6 address {address}/{TUN_IPV6_PREFIX_LEN} from {TUN_NAME}."),
        );
        match platform_remove_ipv6_address(address, self.tun_if_index) {
            Ok(()) => emit(
                &self.logs,
                LogLevel::Success,
                format!("Removed IPv6 address {address}."),
            ),
            Err(error) if route_is_already_absent(&error) => emit(
                &self.logs,
                LogLevel::Debug,
                format!("IPv6 address {address} was already absent."),
            ),
            Err(error) => emit(
                &self.logs,
                LogLevel::Warn,
                format!("Could not remove IPv6 address {address}: {error}"),
            ),
        }
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

struct StartupGuard {
    cancel: Option<CancellationToken>,
    task: Option<JoinHandle<Result<(), String>>>,
}

enum BridgeStartup {
    Ready,
    Exited(Result<Result<(), String>, tokio::task::JoinError>),
    DeviceDropped,
    TimedOut,
}

impl StartupGuard {
    fn new(cancel: CancellationToken, task: JoinHandle<Result<(), String>>) -> Self {
        Self {
            cancel: Some(cancel),
            task: Some(task),
        }
    }

    /// Wait for Direct L3 bridge's first device poll without a fixed startup sleep.
    ///
    /// The task itself is the only other event: if it exits or drops its
    /// device before polling, startup fails immediately instead of waiting for
    /// an arbitrary delay. The timeout is a liveness guard for a wedged stack,
    /// not a normal latency path.
    async fn wait_started(&mut self, ready: oneshot::Receiver<()>) -> Result<(), String> {
        let Some(task) = self.task.as_mut() else {
            return Err(String::from("TUN bridge task disappeared during startup"));
        };
        let outcome = tokio::select! {
            biased;
            outcome = task => BridgeStartup::Exited(outcome),
            signal = ready => match signal {
                Ok(()) => BridgeStartup::Ready,
                Err(_) => BridgeStartup::DeviceDropped,
            },
            _ = tokio::time::sleep(BRIDGE_START_TIMEOUT) => BridgeStartup::TimedOut,
        };
        match outcome {
            BridgeStartup::Ready => Ok(()),
            BridgeStartup::Exited(outcome) => {
                self.task.take();
                let message = match outcome {
                    Ok(Err(message)) => message,
                    Ok(Ok(())) => String::from("Direct L3 bridge exited during startup."),
                    Err(error) => {
                        format!("Direct L3 bridge task failed during startup: {error}")
                    }
                };
                Err(message)
            }
            BridgeStartup::DeviceDropped => {
                if let Some(task) = self.task.take() {
                    task.abort();
                }
                Err(String::from(
                    "the TUN bridge dropped its device before reading it",
                ))
            }
            BridgeStartup::TimedOut => {
                if let Some(task) = self.task.take() {
                    task.abort();
                }
                Err(format!(
                    "Direct L3 bridge did not begin reading the TUN device within {} seconds",
                    BRIDGE_START_TIMEOUT.as_secs()
                ))
            }
        }
    }

    /// Hand ownership to a TunRuntime without canceling the bridge.
    fn disarm(mut self) -> Result<(CancellationToken, JoinHandle<Result<(), String>>), String> {
        let cancel = self
            .cancel
            .take()
            .ok_or_else(|| String::from("TUN startup guard lost its cancellation token"))?;
        let task = self
            .task
            .take()
            .ok_or_else(|| String::from("TUN startup guard lost its bridge task"))?;
        Ok((cancel, task))
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Choose the TUN address plan before the device exists. A route that already
/// owns the preferred subnet means installing it on-link would shadow traffic
/// for another interface, so the worker logs a warning and uses the legacy
/// plan; a probe that cannot run keeps the preferred plan.
fn select_layout(logs: &LogSink) -> TunLayout {
    select_layout_with(platform_subnet_conflict, logs)
}

/// Layout selection with an injectable route probe so the fallback can be
/// tested without touching a real route table.
fn select_layout_with(probe: impl Fn(&str) -> Result<bool, String>, logs: &LogSink) -> TunLayout {
    match probe(PREFERRED_LAYOUT.subnet) {
        Ok(false) => PREFERRED_LAYOUT,
        Ok(true) => {
            emit(
                logs,
                LogLevel::Warn,
                format!(
                    "Route table already owns {}; falling back to the {} TUN subnet.",
                    PREFERRED_LAYOUT.subnet, FALLBACK_LAYOUT.subnet
                ),
            );
            FALLBACK_LAYOUT
        }
        Err(error) => {
            emit(
                logs,
                LogLevel::Info,
                format!(
                    "Could not probe the route table for {} ({error}); using it anyway.",
                    PREFERRED_LAYOUT.subnet
                ),
            );
            PREFERRED_LAYOUT
        }
    }
}

/// Start the TUN device, install a /32 bypass for the tunnel server, then the
/// on-link subnet, multicast bypass and /1 split
/// routes, and finally run Direct L3 bridge into the already-bound loopback SOCKS5
/// port.
pub async fn start(
    server_ip: Ipv4Addr,
    bypass_ips: &[Ipv4Addr],
    options: TunOptions,
    logs: LogSink,
) -> Result<TunRuntime, String> {
    let bridge = direct_bridge::active_context();
    start_inner(server_ip, bypass_ips, options, logs, bridge).await
}

async fn start_inner(
    server_ip: Ipv4Addr,
    bypass_ips: &[Ipv4Addr],
    mut options: TunOptions,
    logs: LogSink,
    bridge: Option<Arc<DirectBridgeContext>>,
) -> Result<TunRuntime, String> {
    options.mtu = normalize_tun_mtu(options.mtu);
    let mtu = options.mtu;
    emit(
        &logs,
        LogLevel::Info,
        "Detecting the physical default gateway before changing routes.",
    );
    // Both probes only read the route table and must finish before any route
    // is changed. Keep them on the blocking pool: select_layout may spawn a
    // platform command, which must never run on an async engine worker.
    let detection_logs = logs.clone();
    let (physical, layout) = tokio::task::spawn_blocking(move || {
        let physical = platform_detect_physical_route(server_ip)?;
        let layout = select_layout(&detection_logs);
        Ok::<_, String>((physical, layout))
    })
    .await
    .map_err(|error| format!("physical route detection task failed: {error}"))??;
    emit(
        &logs,
        LogLevel::Info,
        format!("Physical route: {}.", physical.describe()),
    );
    emit(
        &logs,
        LogLevel::Info,
        format!(
            "TUN layout {}: address {} with virtual peer {}.",
            layout.subnet, layout.address, layout.peer
        ),
    );

    emit(
        &logs,
        LogLevel::Info,
        format!("Creating TUN interface {TUN_NAME} ({mtu} MTU)."),
    );
    let mut configuration = tun::Configuration::default();
    configuration
        .tun_name(TUN_NAME)
        .address(layout.address)
        .netmask(TUN_NETMASK)
        .mtu(mtu)
        .layer(tun::Layer::L3)
        .up();
    #[cfg(target_os = "windows")]
    {
        let executable = std::env::current_exe()
            .map_err(|error| format!("cannot locate the netrust executable: {error}"))?;
        let wintun = executable
            .parent()
            .ok_or_else(|| String::from("cannot locate the directory containing netrust"))?
            .join("wintun.dll");
        if !wintun.is_file() {
            return Err(format!(
                "wintun.dll is missing at {}. {}",
                wintun.display(),
                privilege_guidance()
            ));
        }
        configuration.platform_config(|platform| platform.wintun_file(wintun));
    }
    let device = tun::create_as_async(&configuration)
        .map_err(|error| tun_failure("cannot create the TUN device", &error))?;
    emit(
        &logs,
        LogLevel::Success,
        format!("TUN interface {TUN_NAME} is up."),
    );

    let route_logs = logs.clone();
    let bypass_ips = normalise_bypass_ips(server_ip, bypass_ips);
    let routes = tokio::task::spawn_blocking(move || {
        RouteGuard::install(bypass_ips, layout, options, physical, route_logs)
    })
    .await
    .map_err(|error| format!("TUN route setup task failed: {error}"))?
    .map_err(|error| tun_failure("cannot install the TUN routes", &error))?;
    emit(
        &logs,
        LogLevel::Info,
        format!(
            "DNS interception enabled: UDP port {DNS_PORT} reaches the TUN, is relayed as DNS-over-TCP to {DNS_ADDRESS}, and is answered by the local interceptor (upstream {}, split {VIRTUAL_DNS_POOL} reserved).",
            options.dns_server
        ),
    );
    let epoch = begin_session();
    match run_bridge(
        device,
        mtu,
        options,
        Some(routes),
        logs,
        None,
        epoch,
        bridge,
    )
    .await
    {
        Ok(runtime) => Ok(runtime),
        Err(error) => {
            end_session(epoch);
            Err(error)
        }
    }
}

/// Start Direct L3 bridge over an already-created device and own the bridge task.
///
/// Split from [`start`] so a mobile host can attach the engine to a device it
/// created itself (Android `VpnService.establish()`) without the desktop route
/// lease.
/// MSS advertised to the kernel-side TCP stack for one TUN MTU.
///
/// IPv4 uses a 40-byte IP+TCP header allowance. When IPv6 is enabled the
/// 60-byte IPv6+TCP allowance wins, because the same SYN-ACK value is used for
/// both families and the smaller segment is safe for either.
pub(crate) fn tcp_mss_for(mtu: u16, block_ipv6: bool) -> u16 {
    mtu.saturating_sub(if block_ipv6 { 40 } else { 60 })
}

async fn run_bridge(
    device: tun::AsyncDevice,
    mtu: u16,
    _options: TunOptions,
    routes: Option<RouteGuard>,
    logs: LogSink,
    device_fd: Option<std::fs::File>,
    epoch: u64,
    bridge: Option<Arc<DirectBridgeContext>>,
) -> Result<TunRuntime, String> {
    let bridge = bridge.ok_or_else(|| {
        String::from("Direct L3 Bridge context is unavailable for this TUN session")
    })?;
    emit(
        &logs,
        LogLevel::Info,
        String::from("UDP forwarding enabled for WebRTC and game traffic."),
    );

    let cancel = CancellationToken::new();
    let task_cancel = cancel.subscribe();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (failure_tx, failure) = tokio::sync::watch::channel(None);
    let task_failure = failure_tx.clone();
    let task_logs = logs.clone();
    let bridge_mtu = mtu;
    let task = tokio::spawn(async move {
        let device = ReadyDevice::new(device, ready_tx);
        let message = match direct_bridge::run(
            device,
            bridge_mtu,
            Arc::clone(&bridge),
            task_logs,
            task_cancel,
        )
        .await
        {
            Ok(()) => String::from("Direct L3 Bridge stopped unexpectedly."),
            Err(error) => format!("Direct L3 Bridge stopped with an error: {error}"),
        };
        let _ = task_failure.send(Some(message.clone()));
        Err(message)
    });
    let mut startup = StartupGuard::new(cancel, task);

    // The first device poll is the readiness edge. No fixed startup sleep: a
    // listener prepared before this call is already bound, and a bridge that
    // fails before polling reports its task error instead of waiting.
    if let Err(message) = startup.wait_started(ready_rx).await {
        emit(&logs, LogLevel::Error, message.clone());
        return Err(message);
    }

    let routes = match routes {
        Some(routes) => Some(
            tokio::task::spawn_blocking(move || {
                let mut routes = routes;
                routes.enable_dns();
                routes
            })
            .await
            .map_err(|error| format!("TUN DNS setup task failed: {error}"))?,
        ),
        None => None,
    };
    emit(
        &logs,
        LogLevel::Success,
        format!(
            "Direct L3 Bridge started: {TUN_NAME} -> netrust-core (TCP, UDP, DNS interception, no loopback SOCKS5 hop)."
        ),
    );
    let (cancel, task) = startup.disarm()?;
    Ok(TunRuntime {
        cancel,
        task: Some(task),
        routes,
        epoch,
        device_fd,
        failure,
        _failure_tx: failure_tx,
        logs,
    })
}

/// Start TUN mode over an externally owned device descriptor.
///
/// Android's `VpnService.establish()` returns a descriptor whose addresses,
/// routes, and DNS servers the platform already configured. The engine only
/// attaches Direct L3 bridge to it: no `sudo`, no `wintun`, and no route-table edits
/// are involved. The descriptor is owned from here on and is closed when the
/// bridge stops, so the host must detach its `ParcelFileDescriptor`.
#[cfg(target_os = "android")]
pub async fn start_with_fd(
    fd: std::os::fd::RawFd,
    mtu: u16,
    mut options: TunOptions,
    logs: LogSink,
) -> Result<TunRuntime, String> {
    if fd < 0 {
        return Err(format!(
            "VpnService returned an invalid TUN descriptor ({fd})"
        ));
    }
    // SAFETY: the descriptor is a valid, exclusively owned VpnService fd and
    // is wrapped before any fallible work, so every error path drops the
    // guard and closes it.
    let device_fd = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    if !(1280..=1500).contains(&mtu) {
        return Err(format!(
            "the VpnService MTU must be between 1280 and 1500, got {mtu}"
        ));
    }
    options.mtu = mtu;
    emit(
        &logs,
        LogLevel::Info,
        format!("Attaching to the externally owned TUN descriptor {fd}."),
    );
    // VpnService descriptors carry raw IP packets with no Linux PI header.
    // The `tun` crate's Android backend always constructs the device with
    // `packet_information = false`, so no explicit flag exists here.
    let mut configuration = tun::Configuration::default();
    // Keep the one deterministic closer in `TunRuntime`, not in Direct L3 bridge.
    // The `tun` crate must not close this descriptor itself
    // (`close_fd_on_drop(false)`) because an aborted or wedged Direct L3 bridge task
    // would otherwise leave the kernel fd open and the Android VPN key visible
    // after Disconnect. Callers detach their `ParcelFileDescriptor` exactly
    // once; this guard and nothing else closes the raw fd.
    configuration
        .raw_fd(fd)
        .close_fd_on_drop(false)
        .mtu(mtu)
        .layer(tun::Layer::L3);
    let device = tun::create_as_async(&configuration)
        .map_err(|error| tun_failure("cannot attach to the VpnService TUN descriptor", &error))?;
    emit(
        &logs,
        LogLevel::Success,
        format!("VpnService TUN descriptor is ready ({mtu} MTU)."),
    );
    let epoch = begin_session();
    let bridge = direct_bridge::active_context();
    match run_bridge(
        device,
        mtu,
        options,
        None,
        logs,
        Some(device_fd),
        epoch,
        bridge,
    )
    .await
    {
        Ok(runtime) => Ok(runtime),
        Err(error) => {
            end_session(epoch);
            Err(error)
        }
    }
}

fn emit(logs: &LogSink, level: LogLevel, message: impl Into<String>) {
    logs(level, message.into());
}

fn tun_failure(context: &str, error: &(impl std::fmt::Display + ?Sized)) -> String {
    let detail = error.to_string();
    if is_permission_error(&detail) {
        format!("{context}: {detail}. {}", privilege_guidance())
    } else {
        format!("{context}: {detail}")
    }
}

/// Recognize the common Linux and Windows privilege errors without relying on
/// localized command output.
pub fn is_permission_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "operation not permitted",
        "permission denied",
        "access is denied",
        "access denied",
        "requires elevation",
        "requested operation requires elevation",
        "os error 1",
        "os error 5",
        "os error 13",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn route_is_already_absent(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "cannot find device",
        "no such process",
        "not found",
        "element not found",
        "cannot find the file specified",
        "filename, directory name, or volume label syntax is incorrect",
        "interface not found",
        "the system cannot find the file specified",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(target_os = "linux")]
fn platform_enable_dns(dns_server: Ipv4Addr, logs: &LogSink) -> bool {
    let dns = dns_server.to_string();
    let dns_arguments = ["dns", TUN_NAME, dns.as_str()];
    let domain_arguments = ["domain", TUN_NAME, "~."];
    // Server assignment and the routing-domain change are independent
    // resolvectl transactions; run them together for a single connect step.
    let results = parallel_route_map(2, |index| {
        if index == 0 {
            run_resolvectl(&dns_arguments)
        } else {
            run_resolvectl(&domain_arguments)
        }
    });
    let mut results = match results {
        Ok(results) => results,
        Err(error) => {
            emit(
                logs,
                LogLevel::Warn,
                format!("Could not start the system resolver setup tasks: {error}"),
            );
            return false;
        }
    };
    let domain = results
        .pop()
        .unwrap_or_else(|| Err(String::from("routing-domain command did not run")));
    let resolver = results
        .pop()
        .unwrap_or_else(|| Err(String::from("resolver command did not run")));
    let mut changed = false;
    match resolver {
        Ok(_) => {
            changed = true;
            emit(
                logs,
                LogLevel::Success,
                format!("System resolver DNS for {TUN_NAME} set to {dns_server}."),
            );
        }
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!(
                "Could not point systemd-resolved at the TUN DNS: {error}. DNS may bypass TUN."
            ),
        ),
    }
    match domain {
        Ok(_) => {
            changed = true;
            emit(
                logs,
                LogLevel::Success,
                format!("System resolver routing domain for {TUN_NAME} set to all names."),
            );
        }
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!("Could not route system DNS through the TUN: {error}. DNS may bypass TUN."),
        ),
    }
    changed
}

#[cfg(target_os = "linux")]
fn platform_disable_dns(logs: &LogSink) {
    emit(
        logs,
        LogLevel::Info,
        "Restoring the system resolver configuration for the TUN link.",
    );
    let results = parallel_route_map(2, |index| {
        if index == 0 {
            run_resolvectl(&["revert", TUN_NAME])
        } else {
            // Flush cached answers so a name that resolved through the TUN is
            // not reused against the physical resolver after the routes are
            // gone. It is independent of the revert transaction.
            run_resolvectl(&["flush-caches"])
        }
    });
    let mut results = match results {
        Ok(results) => results,
        Err(error) => {
            emit(
                logs,
                LogLevel::Warn,
                format!("Could not start the system resolver restore tasks: {error}"),
            );
            return;
        }
    };
    let flush = results
        .pop()
        .unwrap_or_else(|| Err(String::from("DNS cache flush did not run")));
    let revert = results
        .pop()
        .unwrap_or_else(|| Err(String::from("resolver revert did not run")));
    match revert {
        Ok(_) => emit(
            logs,
            LogLevel::Success,
            "System resolver configuration restored.",
        ),
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!("Could not restore the system resolver configuration: {error}"),
        ),
    }
    match flush {
        Ok(_) => emit(logs, LogLevel::Success, "System DNS cache flushed."),
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!("Could not flush the system DNS cache: {error}"),
        ),
    }
}

#[cfg(target_os = "linux")]
fn run_resolvectl(arguments: &[&str]) -> Result<String, String> {
    let mut last_missing = None;
    for program in ["/usr/bin/resolvectl", "/bin/resolvectl"] {
        match Command::new(program)
            .args(arguments)
            .env("LC_ALL", "C")
            .output()
        {
            Ok(output) if output.status.success() => {
                return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("exit status {}", output.status)
                };
                return Err(format!(
                    "resolvectl {} failed: {detail}",
                    arguments.join(" ")
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                last_missing = Some(error);
            }
            Err(error) => {
                return Err(format!("cannot run {program}: {error}"));
            }
        }
    }
    Err(format!(
        "resolvectl was not found: {}",
        last_missing
            .map(|error| error.to_string())
            .unwrap_or_else(|| String::from("not installed"))
    ))
}

#[cfg(target_os = "windows")]
fn platform_enable_dns(dns_server: Ipv4Addr, logs: &LogSink) -> bool {
    let dns = dns_server.to_string();
    let address = format!("address={dns}");
    // Setting the resolver and its interface metric are independent netsh
    // calls. Issue them together so connect does not pay two process starts in
    // sequence. The resolver assignment remains the required command.
    let results = parallel_route_map(2, |index| {
        if index == 0 {
            run_windows_command(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    "name=netrust0",
                    "source=static",
                    &address,
                    "register=primary",
                    "validate=no",
                ],
            )
        } else {
            // The Windows DNS client prefers the interface with the lowest
            // metric. The Wintun adapter is ours, so no previous metric needs
            // restoring.
            run_windows_command(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "interface",
                    "name=netrust0",
                    "metric=1",
                ],
            )
        }
    });
    let mut results = match results {
        Ok(results) => results,
        Err(error) => {
            emit(
                logs,
                LogLevel::Warn,
                format!("Could not start the Wintun DNS setup tasks: {error}"),
            );
            return false;
        }
    };
    let metric = results
        .pop()
        .unwrap_or_else(|| Err(String::from("metric command did not run")));
    let resolver = results
        .pop()
        .unwrap_or_else(|| Err(String::from("resolver command did not run")));
    match resolver {
        Ok(_) => emit(
            logs,
            LogLevel::Success,
            format!("Wintun DNS set to {dns_server}."),
        ),
        Err(error) => {
            emit(
                logs,
                LogLevel::Warn,
                format!(
                    "Could not point the Wintun adapter at the TUN DNS: {error}. DNS may bypass TUN."
                ),
            );
            return false;
        }
    }
    match metric {
        Ok(_) => emit(
            logs,
            LogLevel::Success,
            "Wintun interface metric set to 1 for DNS preference.",
        ),
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!("Could not lower the Wintun interface metric: {error}"),
        ),
    }
    true
}

#[cfg(target_os = "windows")]
fn platform_disable_dns(logs: &LogSink) {
    emit(logs, LogLevel::Info, "Restoring Wintun DNS to DHCP.");
    // DNS restoration and the cache flush are independent. Run them together
    // so Disconnect does not serialize two Windows process starts.
    let results = parallel_route_map(2, |index| {
        if index == 0 {
            run_windows_command(
                "netsh.exe",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    "name=netrust0",
                    "source=dhcp",
                ],
            )
        } else {
            run_windows_command("ipconfig.exe", &["/flushdns"])
        }
    });
    let mut results = match results {
        Ok(results) => results,
        Err(error) => {
            emit(
                logs,
                LogLevel::Warn,
                format!("Could not start the Wintun DNS restore tasks: {error}"),
            );
            return;
        }
    };
    let flush = results
        .pop()
        .unwrap_or_else(|| Err(String::from("DNS cache flush did not run")));
    let restore = results
        .pop()
        .unwrap_or_else(|| Err(String::from("Wintun DNS restore did not run")));
    match restore {
        Ok(_) => emit(
            logs,
            LogLevel::Success,
            "Wintun DNS configuration restored.",
        ),
        Err(error) if route_is_already_absent(&error) => emit(
            logs,
            LogLevel::Debug,
            format!("Wintun adapter was already gone; DNS restore skipped: {error}"),
        ),
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!("Could not restore Wintun DNS: {error}"),
        ),
    }
    match flush {
        Ok(_) => emit(logs, LogLevel::Success, "Windows DNS cache flushed."),
        Err(error) => emit(
            logs,
            LogLevel::Warn,
            format!("Could not flush the Windows DNS cache: {error}"),
        ),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_enable_dns(_dns_server: Ipv4Addr, _logs: &LogSink) -> bool {
    false
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_disable_dns(_logs: &LogSink) {}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_default_route(output: &str) -> Option<PhysicalRoute> {
    let mut best: Option<(u32, PhysicalRoute)> = None;
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first().copied() != Some("default") {
            continue;
        }
        let mut gateway = None;
        let mut interface = None;
        let mut local_ip = Ipv4Addr::UNSPECIFIED;
        let mut metric = 0u32;
        let mut index = 1;
        while index < fields.len() {
            match fields[index] {
                "via" => {
                    gateway = fields.get(index + 1).and_then(|value| value.parse().ok());
                    index += 2;
                }
                "dev" => {
                    interface = fields.get(index + 1).map(|value| (*value).to_owned());
                    index += 2;
                }
                "src" => {
                    local_ip = fields
                        .get(index + 1)
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    index += 2;
                }
                "metric" => {
                    metric = fields
                        .get(index + 1)
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    index += 2;
                }
                _ => index += 1,
            }
        }
        let (Some(gateway), Some(interface)) = (gateway, interface) else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|(best_metric, _)| metric < *best_metric)
        {
            best = Some((
                metric,
                PhysicalRoute {
                    gateway,
                    interface,
                    interface_index: None,
                    local_ip,
                },
            ));
        }
    }
    best.map(|(_, route)| route)
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_default_route(output: &str) -> Option<PhysicalRoute> {
    let mut best: Option<(u32, PhysicalRoute)> = None;
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
            continue;
        }
        let Ok(gateway) = fields[2].parse::<Ipv4Addr>() else {
            continue;
        };
        if gateway.is_unspecified() {
            continue;
        }
        let metric = fields[4].parse::<u32>().unwrap_or(u32::MAX);
        if best
            .as_ref()
            .is_none_or(|(best_metric, _)| metric < *best_metric)
        {
            best = Some((
                metric,
                PhysicalRoute {
                    gateway,
                    interface: fields[3].to_owned(),
                    interface_index: None,
                    local_ip: Ipv4Addr::UNSPECIFIED,
                },
            ));
        }
    }
    best.map(|(_, route)| route)
}

#[cfg(target_os = "linux")]
fn platform_detect_physical_route(server_ip: Ipv4Addr) -> Result<PhysicalRoute, String> {
    let output = run_linux_command(&["route", "show", "default"])?;
    let mut route = parse_linux_default_route(&output).ok_or_else(|| {
        String::from("no IPv4 default gateway was found; connect to a physical network first")
    })?;
    if route.local_ip.is_unspecified() {
        route.local_ip = physical_local_ipv4(server_ip)?;
    }
    Ok(route)
}

#[cfg(target_os = "windows")]
fn platform_detect_physical_route(server_ip: Ipv4Addr) -> Result<PhysicalRoute, String> {
    let output = run_windows_command("route.exe", &["print", "-4", "0.0.0.0"])?;
    let mut route = parse_windows_default_route(&output).ok_or_else(|| {
        String::from("no IPv4 default gateway was found; connect to a physical network first")
    })?;
    route.interface_index = Some(windows_best_interface_index(route.gateway)?);
    route.local_ip = match route.interface.parse::<Ipv4Addr>() {
        Ok(address) => address,
        Err(_) => physical_local_ipv4(server_ip)?,
    };
    Ok(route)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_detect_physical_route(_server_ip: Ipv4Addr) -> Result<PhysicalRoute, String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "linux")]
fn platform_add_bypass(server: Ipv4Addr, physical: &PhysicalRoute) -> Result<bool, String> {
    let cidr = format!("{server}/32");
    if !run_linux_command(&["route", "show", "exact", &cidr])?
        .trim()
        .is_empty()
    {
        return Ok(false);
    }
    let gateway = physical.gateway.to_string();
    match run_linux_command(&[
        "route",
        "add",
        &cidr,
        "via",
        &gateway,
        "dev",
        &physical.interface,
        "metric",
        "50",
    ]) {
        Ok(_) => Ok(true),
        Err(error) if error.to_ascii_lowercase().contains("file exists") => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "windows")]
fn platform_add_bypass(server: Ipv4Addr, physical: &PhysicalRoute) -> Result<bool, String> {
    let destination = server.to_string();
    if windows_route_exists(&destination, "255.255.255.255")? {
        return Ok(false);
    }
    let gateway = physical.gateway.to_string();
    let index = physical
        .interface_index
        .ok_or_else(|| String::from("physical default interface index is unavailable"))?;
    windows_route_upsert(&destination, "255.255.255.255", &gateway, index)?;
    Ok(true)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_add_bypass(_server: Ipv4Addr, _physical: &PhysicalRoute) -> Result<bool, String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "linux")]
fn platform_add_lan_bypass(cidr: &str, physical: &PhysicalRoute) -> Result<bool, String> {
    let existing = run_linux_command(&["route", "show", "exact", cidr])?;
    if !existing.trim().is_empty() {
        return Ok(false);
    }
    let gateway = physical.gateway.to_string();
    match run_linux_command(&[
        "route",
        "add",
        cidr,
        "via",
        &gateway,
        "dev",
        &physical.interface,
        "metric",
        "50",
    ]) {
        Ok(_) => Ok(true),
        Err(error) if error.to_ascii_lowercase().contains("file exists") => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "windows")]
fn platform_add_lan_bypass(cidr: &str, physical: &PhysicalRoute) -> Result<bool, String> {
    let (destination, mask) = lan_destination_and_mask(cidr)?;
    if windows_route_exists(destination, mask)? {
        return Ok(false);
    }
    let index = physical
        .interface_index
        .ok_or_else(|| String::from("physical default interface index is unavailable"))?;
    windows_route_upsert(destination, mask, &physical.gateway.to_string(), index)?;
    Ok(true)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_add_lan_bypass(_cidr: &str, _physical: &PhysicalRoute) -> Result<bool, String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "linux")]
fn platform_remove_lan_bypass(cidr: &str, physical: &PhysicalRoute) -> Result<(), String> {
    let gateway = physical.gateway.to_string();
    run_linux_command(&[
        "route",
        "del",
        cidr,
        "via",
        &gateway,
        "dev",
        &physical.interface,
    ])
    .map(|_| ())
}

#[cfg(target_os = "windows")]
fn platform_remove_lan_bypass(cidr: &str, _physical: &PhysicalRoute) -> Result<(), String> {
    let (destination, mask) = lan_destination_and_mask(cidr)?;
    run_windows_command("route.exe", &["delete", destination, "mask", mask]).map(|_| ())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_remove_lan_bypass(_cidr: &str, _physical: &PhysicalRoute) -> Result<(), String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "windows")]
fn platform_set_tun_mtu(if_index: u32, mtu: u16) -> Result<(), String> {
    let index = if_index.to_string();
    let mtu = format!("mtu={mtu}");
    run_windows_command(
        "netsh.exe",
        &[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &index,
            &mtu,
            "store=active",
        ],
    )
    .map(|_| ())
}

#[cfg(not(target_os = "windows"))]
fn platform_set_tun_mtu(_if_index: u32, _mtu: u16) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_netsh_add_route(
    prefix: &str,
    index: u32,
    gateway: &str,
    metric: Option<u32>,
) -> Result<(), String> {
    let index_arg = index.to_string();
    let mut arguments = vec![
        "interface".to_owned(),
        "ipv4".to_owned(),
        "add".to_owned(),
        "route".to_owned(),
        prefix.to_owned(),
        index_arg,
        gateway.to_owned(),
    ];
    if let Some(metric) = metric {
        arguments.push(format!("metric={metric}"));
    }
    arguments.push("store=active".to_owned());
    let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
    run_windows_command("netsh.exe", &borrowed).map(|_| ())
}

#[cfg(target_os = "windows")]
fn windows_netsh_delete_route(prefix: &str, index: u32, gateway: &str) -> Result<(), String> {
    let index_arg = index.to_string();
    run_windows_command(
        "netsh.exe",
        &[
            "interface",
            "ipv4",
            "delete",
            "route",
            prefix,
            &index_arg,
            gateway,
            "store=active",
        ],
    )
    .map(|_| ())
}

#[cfg(target_os = "windows")]
fn platform_add_tun_subnet(subnet: &str, if_index: Option<u32>) -> Result<bool, String> {
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    let (destination, mask) = cidr_destination_and_mask(subnet)?;
    if windows_route_exists(destination, mask)? {
        return Err(format!(
            "refusing to replace existing route {subnet}; remove it or restore it manually"
        ));
    }
    windows_netsh_add_route(subnet, index, "0.0.0.0", None)?;
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
fn platform_add_tun_subnet(_subnet: &str, _if_index: Option<u32>) -> Result<bool, String> {
    Ok(false)
}

#[cfg(target_os = "windows")]
fn platform_remove_tun_subnet(subnet: &str, if_index: Option<u32>) -> Result<(), String> {
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    windows_netsh_delete_route(subnet, index, "0.0.0.0")
}

#[cfg(not(target_os = "windows"))]
fn platform_remove_tun_subnet(_subnet: &str, _if_index: Option<u32>) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn platform_add_multicast_bypass(physical: &PhysicalRoute) -> Result<bool, String> {
    let index = physical
        .interface_index
        .ok_or_else(|| String::from("physical default interface index is unavailable"))?;
    let output = run_windows_command("route.exe", &["print", "-4", "224.0.0.0"])?;
    if windows_route_uses_interface_ip(&output, "224.0.0.0", "240.0.0.0", physical.local_ip) {
        return Ok(false);
    }
    if windows_route_exists("224.0.0.0", "240.0.0.0")? {
        return Err(format!(
            "refusing to replace existing multicast route {MULTICAST_BYPASS} that is not bound to {}",
            physical.local_ip
        ));
    }
    windows_netsh_add_route(
        MULTICAST_BYPASS,
        index,
        &physical.gateway.to_string(),
        Some(1),
    )?;
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
fn platform_add_multicast_bypass(_physical: &PhysicalRoute) -> Result<bool, String> {
    Ok(false)
}

#[cfg(target_os = "windows")]
fn platform_remove_multicast_bypass(physical: &PhysicalRoute) -> Result<(), String> {
    let index = physical
        .interface_index
        .ok_or_else(|| String::from("physical default interface index is unavailable"))?;
    windows_netsh_delete_route(MULTICAST_BYPASS, index, &physical.gateway.to_string())
}

#[cfg(not(target_os = "windows"))]
fn platform_remove_multicast_bypass(_physical: &PhysicalRoute) -> Result<(), String> {
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn windows_route_uses_interface_ip(
    output: &str,
    destination: &str,
    mask: &str,
    local_ip: Ipv4Addr,
) -> bool {
    let local_ip = local_ip.to_string();
    output.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 4 && fields[0] == destination && fields[1] == mask && fields[3] == local_ip
    })
}

#[cfg(target_os = "linux")]
fn platform_add_split(cidr: &str, _if_index: Option<u32>, _peer: Ipv4Addr) -> Result<(), String> {
    let existing = run_linux_command(&["route", "show", "exact", cidr])?;
    if !existing.trim().is_empty() {
        if linux_route_uses_tun(&existing) {
            return Ok(());
        }
        return Err(format!(
            "refusing to replace existing route {cidr}: {}",
            existing.trim()
        ));
    }
    run_linux_command(&["route", "add", cidr, "dev", TUN_NAME]).map(|_| ())
}

/// Whether an `ip route` listing already sends the prefix through the TUN
/// device, in which case the guard leaves the route alone and does not own it.
#[cfg(any(target_os = "linux", test))]
fn linux_route_uses_tun(routes: &str) -> bool {
    routes.lines().any(|line| {
        let mut fields = line.split_whitespace();
        while let Some(field) = fields.next() {
            if field == "dev" && fields.next() == Some(TUN_NAME) {
                return true;
            }
        }
        false
    })
}

/// Probe for a route that already owns `cidr`. Installing the on-link TUN
/// subnet on a prefix another interface routes would shadow real traffic, so
/// the caller falls back to the legacy layout instead.
#[cfg(target_os = "linux")]
fn platform_subnet_conflict(cidr: &str) -> Result<bool, String> {
    let existing = run_linux_command(&["route", "show", "exact", cidr])?;
    Ok(!existing.trim().is_empty())
}

#[cfg(target_os = "windows")]
fn platform_subnet_conflict(cidr: &str) -> Result<bool, String> {
    let (destination, mask) = cidr_destination_and_mask(cidr)?;
    windows_route_exists(destination, mask)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_subnet_conflict(_cidr: &str) -> Result<bool, String> {
    Ok(false)
}

#[cfg(target_os = "windows")]
fn platform_add_split(cidr: &str, if_index: Option<u32>, peer: Ipv4Addr) -> Result<(), String> {
    let (destination, mask) = split_destination_and_mask(cidr)?;
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    if windows_route_exists(destination, mask)? {
        return Err(format!(
            "refusing to replace existing route {destination}/{mask}; remove it or restore it manually"
        ));
    }
    let gateway = peer.to_string();
    windows_netsh_add_route(cidr, index, &gateway, Some(1))
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_add_split(_cidr: &str, _if_index: Option<u32>, _peer: Ipv4Addr) -> Result<(), String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "linux")]
fn platform_remove_bypass(server: Ipv4Addr, physical: &PhysicalRoute) -> Result<(), String> {
    let cidr = format!("{server}/32");
    let gateway = physical.gateway.to_string();
    run_linux_command(&[
        "route",
        "del",
        &cidr,
        "via",
        &gateway,
        "dev",
        &physical.interface,
    ])
    .map(|_| ())
}

#[cfg(target_os = "windows")]
fn platform_remove_bypass(server: Ipv4Addr, _physical: &PhysicalRoute) -> Result<(), String> {
    let destination = server.to_string();
    run_windows_command(
        "route.exe",
        &["delete", &destination, "mask", "255.255.255.255"],
    )
    .map(|_| ())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_remove_bypass(_server: Ipv4Addr, _physical: &PhysicalRoute) -> Result<(), String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "linux")]
fn platform_remove_split(
    cidr: &str,
    _if_index: Option<u32>,
    _peer: Ipv4Addr,
) -> Result<(), String> {
    run_linux_command(&["route", "del", cidr, "dev", TUN_NAME]).map(|_| ())
}

#[cfg(target_os = "windows")]
fn platform_remove_split(cidr: &str, if_index: Option<u32>, peer: Ipv4Addr) -> Result<(), String> {
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    windows_netsh_delete_route(cidr, index, &peer.to_string())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_remove_split(
    _cidr: &str,
    _if_index: Option<u32>,
    _peer: Ipv4Addr,
) -> Result<(), String> {
    Err(String::from(
        "TUN mode is not supported on this operating system",
    ))
}

#[cfg(target_os = "linux")]
/// True when `ip -6 addr show dev <tun>` already lists `address`.
fn linux_ipv6_address_exists(output: &str, address: Ipv6Addr) -> bool {
    output.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("inet6")
            && fields
                .next()
                .and_then(|cidr| cidr.split('/').next())
                .and_then(|value| value.parse::<Ipv6Addr>().ok())
                == Some(address)
    })
}

#[cfg(target_os = "linux")]
fn platform_add_ipv6_address(address: Ipv6Addr, _if_index: Option<u32>) -> Result<bool, String> {
    let existing = run_linux_command_family("-6", &["addr", "show", "dev", TUN_NAME])?;
    if linux_ipv6_address_exists(&existing, address) {
        return Ok(false);
    }
    let cidr = format!("{address}/{TUN_IPV6_PREFIX_LEN}");
    run_linux_command_family("-6", &["addr", "add", &cidr, "dev", TUN_NAME])?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn platform_remove_ipv6_address(address: Ipv6Addr, _if_index: Option<u32>) -> Result<(), String> {
    let existing = run_linux_command_family("-6", &["addr", "show", "dev", TUN_NAME])?;
    if !linux_ipv6_address_exists(&existing, address) {
        return Ok(());
    }
    let cidr = format!("{address}/{TUN_IPV6_PREFIX_LEN}");
    run_linux_command_family("-6", &["addr", "del", &cidr, "dev", TUN_NAME]).map(|_| ())
}

#[cfg(target_os = "windows")]
fn platform_add_ipv6_address(address: Ipv6Addr, if_index: Option<u32>) -> Result<bool, String> {
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    let interface_arg = format!("interface={index}");
    let address_arg = format!("address={address}");
    let prefix_arg = format!("prefix={TUN_IPV6_PREFIX_LEN}");
    match run_windows_command(
        "netsh.exe",
        &[
            "interface",
            "ipv6",
            "add",
            "address",
            &interface_arg,
            &address_arg,
            &prefix_arg,
            "store=active",
        ],
    ) {
        Ok(_) => Ok(true),
        // netsh reports an existing address as a failure; it is not ours to
        // delete, so the guard must remember that it did not install it.
        Err(error) if error.to_ascii_lowercase().contains("already exists") => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "windows")]
fn platform_remove_ipv6_address(address: Ipv6Addr, if_index: Option<u32>) -> Result<(), String> {
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    let interface_arg = format!("interface={index}");
    let address_arg = format!("address={address}");
    run_windows_command(
        "netsh.exe",
        &[
            "interface",
            "ipv6",
            "delete",
            "address",
            &interface_arg,
            &address_arg,
            "store=active",
        ],
    )
    .map(|_| ())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_add_ipv6_address(_address: Ipv6Addr, _if_index: Option<u32>) -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_remove_ipv6_address(_address: Ipv6Addr, _if_index: Option<u32>) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform_add_ipv6_split(prefix: &str, _if_index: Option<u32>) -> Result<bool, String> {
    let existing = run_linux_command_family("-6", &["route", "show", "exact", prefix])?;
    if !existing.trim().is_empty() {
        if linux_route_uses_tun(&existing) {
            return Ok(false);
        }
        return Err(format!(
            "refusing to replace existing IPv6 route {prefix}: {}",
            existing.trim()
        ));
    }
    run_linux_command_family("-6", &["route", "add", prefix, "dev", TUN_NAME])?;
    Ok(true)
}

#[cfg(target_os = "windows")]
fn platform_add_ipv6_split(prefix: &str, if_index: Option<u32>) -> Result<bool, String> {
    let if_index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    let output = run_windows_command("netsh.exe", &["interface", "ipv6", "show", "route"])?;
    if parse_windows_ipv6_route_exists(&output, prefix, if_index) {
        return Ok(false);
    }
    let prefix_arg = format!("prefix={prefix}");
    let interface_arg = format!("interface={if_index}");
    run_windows_command(
        "netsh.exe",
        &[
            "interface",
            "ipv6",
            "add",
            "route",
            &prefix_arg,
            &interface_arg,
            "metric=1",
            "store=active",
        ],
    )?;
    Ok(true)
}

#[cfg(target_os = "windows")]
fn platform_remove_ipv6_split(prefix: &str, if_index: Option<u32>) -> Result<(), String> {
    let index = if_index.ok_or_else(|| String::from("Wintun interface index is unavailable"))?;
    let prefix_arg = format!("prefix={prefix}");
    let interface_arg = format!("interface={index}");
    run_windows_command(
        "netsh.exe",
        &[
            "interface",
            "ipv6",
            "delete",
            "route",
            &prefix_arg,
            &interface_arg,
            "store=active",
        ],
    )
    .map(|_| ())
}

#[cfg(target_os = "linux")]
fn platform_remove_ipv6_split(prefix: &str, _if_index: Option<u32>) -> Result<(), String> {
    run_linux_command_family("-6", &["route", "del", prefix, "dev", TUN_NAME]).map(|_| ())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_add_ipv6_split(_prefix: &str, _if_index: Option<u32>) -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_remove_ipv6_split(_prefix: &str, _if_index: Option<u32>) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn platform_tun_interface_index(address: Ipv4Addr) -> Result<Option<u32>, String> {
    let mut last_error = String::new();
    let mut delay = Duration::from_millis(5);
    // A freshly created Wintun adapter usually appears on the first probe.
    // Back off from 5 ms to 50 ms and remain bounded: the old fixed 100 ms
    // cadence added up to two seconds before any route could be installed.
    for attempt in 0..40 {
        let name_error = match windows_interface_index(TUN_NAME) {
            Ok(index) => return Ok(Some(index)),
            Err(error) => error,
        };
        match windows_interface_index_for_ipv4(address) {
            Ok(index) => return Ok(Some(index)),
            Err(error) => last_error = format!("{name_error}; {error}"),
        }
        if attempt < 39 {
            std::thread::sleep(delay);
            delay = (delay * 2).min(Duration::from_millis(50));
        }
    }
    Err(last_error)
}

#[cfg(not(target_os = "windows"))]
fn platform_tun_interface_index(_address: Ipv4Addr) -> Result<Option<u32>, String> {
    Ok(None)
}

#[cfg(target_os = "windows")]
fn lan_destination_and_mask(cidr: &str) -> Result<(&'static str, &'static str), String> {
    match cidr {
        "10.0.0.0/8" => Ok(("10.0.0.0", "255.0.0.0")),
        "172.16.0.0/12" => Ok(("172.16.0.0", "255.240.0.0")),
        "192.168.0.0/16" => Ok(("192.168.0.0", "255.255.0.0")),
        other => Err(format!("unexpected LAN bypass route {other}")),
    }
}

#[cfg(target_os = "windows")]
fn cidr_destination_and_mask(cidr: &str) -> Result<(&'static str, &'static str), String> {
    match cidr {
        "198.19.255.0/24" => Ok(("198.19.255.0", "255.255.255.0")),
        "10.0.0.0/24" => Ok(("10.0.0.0", "255.255.255.0")),
        other => Err(format!("unexpected TUN subnet route {other}")),
    }
}

#[cfg(target_os = "windows")]
fn split_destination_and_mask(cidr: &str) -> Result<(&'static str, &'static str), String> {
    match cidr {
        SPLIT_LOW => Ok(("0.0.0.0", "128.0.0.0")),
        SPLIT_HIGH => Ok(("128.0.0.0", "128.0.0.0")),
        other => Err(format!("unexpected split route {other}")),
    }
}

#[cfg(target_os = "linux")]
fn run_linux_command(arguments: &[&str]) -> Result<String, String> {
    run_linux_command_family("-4", arguments)
}

/// Run the `ip` utility with an explicit address family. IPv6 blackhole
/// routes need `ip -6`, so the family is a parameter instead of a constant.
#[cfg(target_os = "linux")]
fn run_linux_command_family(family: &str, arguments: &[&str]) -> Result<String, String> {
    let mut last_missing = None;
    for program in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"] {
        match Command::new(program)
            .arg(family)
            .args(arguments)
            .env("LC_ALL", "C")
            .output()
        {
            Ok(output) if output.status.success() => {
                return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("exit status {}", output.status)
                };
                return Err(format!(
                    "ip {family} {} failed: {detail}",
                    arguments.join(" ")
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                last_missing = Some(error);
            }
            Err(error) => {
                return Err(format!("cannot run {program}: {error}"));
            }
        }
    }
    Err(format!(
        "the ip command was not found: {}",
        last_missing
            .map(|error| error.to_string())
            .unwrap_or_else(|| String::from("not installed"))
    ))
}

#[cfg(target_os = "windows")]
fn windows_system32(program: &str) -> std::path::PathBuf {
    let root =
        std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    std::path::PathBuf::from(root)
        .join("System32")
        .join(program)
}

#[cfg(target_os = "windows")]
fn run_windows_command(program: &str, arguments: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let program = windows_system32(program);
    let output = Command::new(&program)
        .args(arguments)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("cannot run {}: {error}", program.display()))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit status {}", output.status)
        };
        Err(format!(
            "{} {} failed: {detail}",
            program.display(),
            arguments.join(" ")
        ))
    }
}

#[cfg(target_os = "windows")]
fn windows_route_upsert(
    destination: &str,
    mask: &str,
    gateway: &str,
    interface_index: u32,
) -> Result<(), String> {
    let mut failures = Vec::new();
    for verb in ["change", "add"] {
        let mut arguments = vec![
            verb.to_owned(),
            destination.to_owned(),
            "mask".to_owned(),
            mask.to_owned(),
            gateway.to_owned(),
            "metric".to_owned(),
            "1".to_owned(),
        ];
        arguments.push("if".to_owned());
        arguments.push(interface_index.to_string());
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        match run_windows_command("route.exe", &borrowed) {
            Ok(_) => return Ok(()),
            Err(error) => failures.push(error),
        }
    }
    Err(failures.join("; "))
}

#[cfg(target_os = "windows")]
fn windows_route_exists(destination: &str, mask: &str) -> Result<bool, String> {
    let output = run_windows_command("route.exe", &["print", "-4", destination])?;
    Ok(output.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 3 && fields[0] == destination && fields[1] == mask
    }))
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_interface_index(output: &str, name: &str) -> Option<u32> {
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let Ok(index) = fields[0].parse::<u32>() else {
            continue;
        };
        if fields[4..].join(" ") == name {
            return Some(index);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_interface_index(name: &str) -> Result<u32, String> {
    let output = run_windows_command("netsh.exe", &["interface", "ipv4", "show", "interfaces"])?;
    parse_windows_interface_index(&output, name).ok_or_else(|| {
        format!("cannot find the Windows interface index for {name}; is the Wintun adapter up?")
    })
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_interface_name_for_ipv4(output: &str, address: Ipv4Addr) -> Option<String> {
    let needle = address.to_string();
    let mut current = None;
    for line in output.lines() {
        if let Some(start) = line.find('"')
            && let Some(end) = line[start + 1..].find('"')
        {
            current = Some(line[start + 1..start + 1 + end].to_owned());
        }
        if current.is_some()
            && line
                .split_whitespace()
                .any(|field| field.trim_end_matches(',') == needle)
        {
            return current;
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_interface_index_for_ipv4(address: Ipv4Addr) -> Result<u32, String> {
    let output = run_windows_command("netsh.exe", &["interface", "ipv4", "show", "addresses"])?;
    let name = parse_windows_interface_name_for_ipv4(&output, address).ok_or_else(|| {
        format!("cannot find the Windows interface assigned IPv4 address {address}")
    })?;
    windows_interface_index(&name)
}

#[cfg(target_os = "windows")]
fn windows_best_interface_index(destination: Ipv4Addr) -> Result<u32, String> {
    let mut index = 0u32;
    // GetBestInterface takes the destination in network byte order.
    // SAFETY: `index` is a valid, writable u32 for the duration of the call.
    let status = unsafe {
        GetBestInterface(
            u32::from_le_bytes(destination.octets()),
            std::ptr::addr_of_mut!(index),
        )
    };
    if status != 0 {
        return Err(format!(
            "GetBestInterface({destination}) failed: {}",
            std::io::Error::from_raw_os_error(status as i32)
        ));
    }
    if index == 0 {
        return Err(format!(
            "GetBestInterface({destination}) returned interface index 0"
        ));
    }
    Ok(index)
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_ipv6_route_exists(output: &str, prefix: &str, index: u32) -> bool {
    output.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 5
            && fields[3].eq_ignore_ascii_case(prefix)
            && fields[4].parse::<u32>() == Ok(index)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, Security, Transport};

    fn sample_bridge_config() -> direct_bridge::DirectBridgeConfig {
        direct_bridge::DirectBridgeConfig {
            profile: Profile::new(1, Protocol::Vless, "Example", "edge.example.com", 443),
            routing: crate::models::RoutingPolicy::default(),
            dns_server: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
            dns_server_secondary: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 54)),
            block_quic: false,
            block_ipv6: false,
            mtu: 1380,
            outbound_bind: None,
            interface_name: None,
            split_dns_rules: Vec::new(),
            server_ip: None,
        }
    }

    #[test]
    fn worker_log_protocol_parses_levels_and_sanitizes_control_characters() {
        let line = format!(
            "{WORKER_LOG_PREFIX}WARN\tDirect bridge TCP edge.example:443 failed: refused\n"
        );
        let (level, message) = parse_worker_log_line(line.trim_end()).expect("parse log line");
        assert!(matches!(level, LogLevel::Warn));
        assert_eq!(
            message,
            "Direct bridge TCP edge.example:443 failed: refused"
        );
        assert!(parse_worker_log_line("unrelated worker output").is_none());
        assert!(parse_worker_log_line(&format!("{WORKER_LOG_PREFIX}INFO\t")).is_none());
        let sanitized = sanitize_worker_log_message("line one\nline\ttwo");
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\t'));
    }

    #[test]
    fn worker_stats_protocol_round_trips_numbers_only() {
        let stats = WorkerStats {
            up: 1_234,
            down: 5_678,
            active_tcp: 2,
            active_udp: 3,
            udp_errors: 4,
            quic_drops: 5,
            dropped_flows_full: 6,
            stream_timeouts: 7,
            half_open_resets: 8,
        };
        let line = encode_worker_stats_line(&stats).expect("encode worker stats");
        assert!(line.starts_with(WORKER_STATS_PREFIX));
        assert!(line.ends_with('\n'));
        assert_eq!(parse_worker_stats_line(line.trim_end()), Some(stats));
        assert!(!line.contains("example") && !line.contains("://"));
        assert!(parse_worker_stats_line("unrelated worker output").is_none());
        assert!(parse_worker_stats_line(&format!("{WORKER_STATS_PREFIX}{{")).is_none());
        assert!(parse_worker_log_line(line.trim_end()).is_none());
    }

    #[test]
    fn worker_stats_forwarder_updates_parent_counters_and_activity() {
        let traffic = TrafficCounters::default();
        let mut forwarder = WorkerStatsForwarder::default();
        let first = WorkerStats {
            up: 1_000,
            down: 2_000,
            active_tcp: 3,
            active_udp: 2,
            udp_errors: 4,
            quic_drops: 1,
            dropped_flows_full: 2,
            stream_timeouts: 1,
            half_open_resets: 1,
        };
        forwarder.apply(&traffic, &first);
        let (tx, rx, last_tx, last_rx, _) = traffic.activity_snapshot();
        assert_eq!((tx, rx), (1_000, 2_000));
        assert!(last_tx > 0 && last_rx > 0);
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.active_tcp, 3);
        assert_eq!(snapshot.active_udp, 2);
        assert_eq!(snapshot.udp_err, 4);
        assert_eq!(snapshot.quic_drop, 1);
        assert_eq!(snapshot.dropped_flows_full, 2);
        assert_eq!(snapshot.stream_timeout, 1);
        assert_eq!(snapshot.half_open_reset, 1);
        assert_eq!(snapshot.last_err_class, "quic_drop");

        let second = WorkerStats {
            up: 1_500,
            down: 2_700,
            active_tcp: 1,
            active_udp: 0,
            udp_errors: 6,
            quic_drops: 3,
            ..first
        };
        forwarder.apply(&traffic, &second);
        assert_eq!(traffic.snapshot(), (1_500, 2_700));
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.active_tcp, 1);
        assert_eq!(snapshot.active_udp, 0);
        assert_eq!(snapshot.udp_err, 6);
        assert_eq!(snapshot.quic_drop, 3);

        traffic.clear_worker_gauges();
        let snapshot = traffic.stability_snapshot();
        assert_eq!(snapshot.active_tcp, 0);
        assert_eq!(snapshot.active_udp, 0);
    }

    #[test]
    fn worker_bridge_update_round_trips_and_rejects_bad_json() {
        let config = sample_bridge_config();
        let line = encode_worker_bridge_update(&config).expect("encode update");
        assert!(line.starts_with(WORKER_BRIDGE_UPDATE_PREFIX));
        assert!(line.ends_with('\n'));
        let decoded = decode_worker_bridge_update_line(line.trim_end())
            .expect("decode update")
            .expect("marked update");
        assert_eq!(decoded.profile.address, config.profile.address);
        assert!(
            decode_worker_bridge_update_line(&format!("{WORKER_BRIDGE_UPDATE_PREFIX}{{")).is_err()
        );
        assert!(
            decode_worker_bridge_update_line("STOP")
                .expect("unmarked")
                .is_none()
        );
    }

    #[tokio::test]
    async fn worker_bridge_config_survives_a_cached_sudo_password_line() {
        let config = sample_bridge_config();
        let marked = encode_worker_bridge_config(&config).expect("encode config");
        assert!(marked.starts_with(WORKER_BRIDGE_CONFIG_PREFIX));
        assert!(marked.ends_with('\n'));

        // First stream: sudo consumed the password line after prompting.
        // Second stream: sudo's timestamp cache left the password line in stdin.
        for input in [marked.clone(), format!("example-sudo-password\n{marked}")] {
            let (mut writer, reader) = tokio::io::duplex(64 * 1024);
            tokio::io::AsyncWriteExt::write_all(&mut writer, input.as_bytes())
                .await
                .expect("write worker stdin");
            drop(writer);
            let mut lines = tokio::io::AsyncBufReadExt::lines(BufReader::new(reader));
            let parsed = read_worker_bridge_config(&mut lines)
                .await
                .expect("marked config should parse");
            assert_eq!(parsed.profile.address, "edge.example.com");
            assert_eq!(parsed.dns_server, config.dns_server);
            assert_eq!(parsed.mtu, 1380);
        }
    }

    #[tokio::test]
    async fn worker_bridge_config_rejects_unmarked_lines_without_echoing_password() {
        let (mut writer, reader) = tokio::io::duplex(1024);
        tokio::io::AsyncWriteExt::write_all(
            &mut writer,
            b"example-sudo-password\nextra-unmarked-line\n",
        )
        .await
        .expect("write worker stdin");
        drop(writer);
        let mut lines = tokio::io::AsyncBufReadExt::lines(BufReader::new(reader));
        let error = match read_worker_bridge_config(&mut lines).await {
            Ok(_) => panic!("missing marked config must fail"),
            Err(error) => error,
        };
        assert!(error.contains("missing protocol marker"));
        assert!(!error.contains("example-sudo-password"));
    }

    #[test]
    fn parses_worker_arguments() {
        let options = parse_worker_args([
            "--tun-worker",
            "--socks-port",
            "10808",
            "--server-host",
            "203.0.113.7",
            "--bypass-ip",
            "203.0.113.8",
            "--bypass-ip",
            "203.0.113.9",
        ])
        .expect("worker arguments should parse")
        .expect("worker mode should be selected");
        assert_eq!(options.socks_port, 10808);
        assert_eq!(options.server_host, "203.0.113.7");
        assert_eq!(
            options.bypass_ips,
            vec![Ipv4Addr::new(203, 0, 113, 8), Ipv4Addr::new(203, 0, 113, 9)]
        );
    }

    #[test]
    fn normalise_bypass_ips_deduplicates_and_keeps_the_server_first() {
        let server = Ipv4Addr::new(203, 0, 113, 7);
        assert_eq!(
            normalise_bypass_ips(
                server,
                &[
                    Ipv4Addr::new(203, 0, 113, 9),
                    server,
                    Ipv4Addr::new(203, 0, 113, 9),
                ]
            ),
            vec![server, Ipv4Addr::new(203, 0, 113, 9)]
        );
    }

    #[test]
    fn ignores_gui_arguments_without_the_worker_flag() {
        assert_eq!(parse_worker_args(["--some-desktop-flag"]), Ok(None));
        assert_eq!(
            parse_worker_args(["--server-host", "--tun-worker"]),
            Ok(None)
        );
    }

    #[test]
    fn rejects_incomplete_worker_arguments() {
        assert!(parse_worker_args(["--tun-worker"]).is_err());
        assert!(
            parse_worker_args(["--tun-worker", "--socks-port", "0", "--server-host", "x"]).is_err()
        );
        assert!(
            parse_worker_args(["--tun-worker", "--socks-port", "1080", "--server-host", " "])
                .is_err()
        );
        assert!(
            parse_worker_args([
                "--tun-worker",
                "--socks-port",
                "1080",
                "--server-host",
                "x",
                "--extra",
            ])
            .is_err()
        );
    }

    #[test]
    fn recognizes_sudo_authentication_failures() {
        assert!(stderr_indicates_auth_failure("Sorry, try again."));
        assert!(stderr_indicates_auth_failure(
            "sudo: 1 incorrect password attempt"
        ));
        assert!(!stderr_indicates_auth_failure(
            "sudo: a terminal is required"
        ));
    }

    #[test]
    fn parses_windows_interface_indexes() {
        let output = "\
Idx     Met         MTU          State                Name\n\
---  ----------  ----------  ------------  ---------------------------\n\
  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n\
 12          25        1500  connected     Wi-Fi\n\
 22           5        1500  connected     netrust0\n";
        assert_eq!(parse_windows_interface_index(output, "netrust0"), Some(22));
        assert_eq!(parse_windows_interface_index(output, "Wi-Fi"), Some(12));
        assert_eq!(parse_windows_interface_index(output, "Ethernet 2"), None);
    }

    #[test]
    fn parses_windows_interface_name_for_ipv4() {
        let output = "\
Configuration for interface \"netrust0\"\n\
    DHCP enabled:                         No\n\
    IP Address:                           198.19.255.1\n\
    Subnet Prefix:                        198.19.255.1/32 (mask 255.255.255.255)\n\n\
Configuration for interface \"Wi-Fi\"\n\
    IP Address:                           192.168.1.20\n";
        assert_eq!(
            parse_windows_interface_name_for_ipv4(output, PREFERRED_LAYOUT.address),
            Some(String::from("netrust0"))
        );
        assert_eq!(
            parse_windows_interface_name_for_ipv4(output, Ipv4Addr::new(192, 168, 1, 20)),
            Some(String::from("Wi-Fi"))
        );
        assert_eq!(
            parse_windows_interface_name_for_ipv4(output, Ipv4Addr::new(192, 168, 1, 99)),
            None
        );
    }

    #[test]
    fn parses_windows_ipv6_routes() {
        let output = "\
Publish  Type      Met  Prefix                    Idx  Interface Name\n\
-------  --------  ---  ------------------------  ---  ----------------\n\
No       Manual    256  ::/1                       22  netrust0\n\
No       Manual    256  8000::/1                   22  netrust0\n\
No       Manual    256  ::1/128                     1  Loopback Pseudo-Interface 1\n";
        assert!(parse_windows_ipv6_route_exists(output, IPV6_SPLIT_LOW, 22));
        assert!(parse_windows_ipv6_route_exists(output, IPV6_SPLIT_HIGH, 22));
        assert!(!parse_windows_ipv6_route_exists(output, IPV6_SPLIT_LOW, 12));
    }

    #[test]
    fn identifies_multicast_routes_on_the_physical_interface() {
        let output = concat!(
            "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.20 25\n",
            "224.0.0.0 240.0.0.0 192.168.1.6 192.168.1.6 26\n",
            "224.0.0.0 240.0.0.0 On-link 10.0.0.1 261\n",
        );
        let physical = Ipv4Addr::new(192, 168, 1, 6);
        let unreferenced = Ipv4Addr::new(192, 168, 1, 99);
        assert!(windows_route_uses_interface_ip(
            output,
            "224.0.0.0",
            "240.0.0.0",
            physical
        ));
        assert!(!windows_route_uses_interface_ip(
            output,
            "224.0.0.0",
            "240.0.0.0",
            unreferenced
        ));
    }

    #[test]
    fn parses_linux_default_route_with_lowest_metric() {
        let output = "default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.20 metric 600";
        let route = parse_linux_default_route(output).expect("route should parse");
        assert_eq!(route.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(route.interface, "wlp2s0");
        assert_eq!(route.local_ip, Ipv4Addr::new(192, 168, 1, 20));
    }

    #[test]
    fn parses_linux_route_get_interface() {
        let output = "203.0.113.7 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 1000\n    cache";
        assert_eq!(
            parse_linux_route_get_interface(output).as_deref(),
            Some("eth0")
        );
        assert_eq!(parse_linux_route_get_interface("unreachable"), None);
        assert_eq!(
            parse_linux_route_get_interface("local 203.0.113.7 dev lo table local").as_deref(),
            Some("lo")
        );
    }

    #[test]
    fn parses_windows_default_route() {
        let output = "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.20 25";
        let route = parse_windows_default_route(output).expect("route should parse");
        assert_eq!(route.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(route.interface, "192.168.1.20");
    }

    #[test]
    fn recognizes_permission_failures() {
        assert!(is_permission_error("Operation not permitted (os error 1)"));
        assert!(is_permission_error("Access is denied."));
        assert!(!is_permission_error("No such device"));
        assert!(route_is_already_absent("Cannot find device \"tun0\""));
        assert!(route_is_already_absent(
            "RTNETLINK answers: No such process"
        ));
        assert!(route_is_already_absent(
            "The system cannot find the file specified."
        ));
        assert!(!route_is_already_absent("Permission denied"));
    }

    #[test]
    fn pinning_keeps_original_sni_and_websocket_host() {
        let mut profile = Profile::new(1, Protocol::Vless, "CDN", "edge.example.com", 443);
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.host = String::from("edge.example.com");
        profile.sni.clear();

        let pinned = pin_server_ip(&profile, Ipv4Addr::new(203, 0, 113, 10));
        assert_eq!(pinned.address, "203.0.113.10");
        assert_eq!(pinned.sni, "edge.example.com");
        assert_eq!(pinned.host, "edge.example.com");
        assert_eq!(profile.address, "edge.example.com");
    }

    #[test]
    fn tun_layouts_keep_address_and_peer_inside_their_own_subnet() {
        assert_eq!(PREFERRED_LAYOUT.subnet, "198.19.255.0/24");
        assert_eq!(PREFERRED_LAYOUT.peer, Ipv4Addr::new(198, 19, 255, 2));
        assert_eq!(FALLBACK_LAYOUT.subnet, "10.0.0.0/24");
        for layout in [PREFERRED_LAYOUT, FALLBACK_LAYOUT] {
            let network = layout.subnet.trim_end_matches("/24");
            let octets = network.rsplit_once('.').expect("network has four octets");
            let prefix = format!("{}.", octets.0);
            assert!(layout.address.to_string().starts_with(&prefix));
            assert!(layout.peer.to_string().starts_with(&prefix));
            assert_ne!(layout.address, layout.peer);
        }
        // The default must not sit inside a LAN bypass or the LAN bypass
        // would shadow it, and it must stay outside the virtual DNS address.
        assert!(!PREFERRED_LAYOUT.subnet.starts_with("10."));
        assert!(!PREFERRED_LAYOUT.subnet.starts_with("192.168."));
        assert_ne!(PREFERRED_LAYOUT.address, DNS_ADDRESS);
    }

    #[test]
    fn tun_layout_falls_back_when_the_preferred_subnet_is_routed() {
        let messages = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink: LogSink = {
            let messages = Arc::clone(&messages);
            Arc::new(move |level, message| {
                messages
                    .lock()
                    .expect("log sink lock")
                    .push((level, message));
            })
        };

        assert_eq!(select_layout_with(|_| Ok(false), &sink), PREFERRED_LAYOUT);
        assert_eq!(select_layout_with(|_| Ok(true), &sink), FALLBACK_LAYOUT);
        assert_eq!(
            select_layout_with(|_| Err(String::from("no route table")), &sink),
            PREFERRED_LAYOUT
        );

        let messages = messages.lock().expect("log sink lock");
        assert!(messages.iter().any(|(level, message)| {
            *level == LogLevel::Warn && message.contains("falling back")
        }));
        assert!(messages.iter().any(|(level, message)| {
            *level == LogLevel::Info && message.contains("using it anyway")
        }));
    }

    #[test]
    fn detects_routes_that_already_use_the_tun_device() {
        assert!(linux_route_uses_tun("0.0.0.0/1 dev tun0 scope link"));
        assert!(!linux_route_uses_tun("0.0.0.0/1 via 192.168.1.1 dev wlan0"));
        assert!(!linux_route_uses_tun(""));
    }

    #[test]
    fn split_routes_cover_ipv4_without_replacing_default() {
        assert_eq!(SPLIT_LOW, "0.0.0.0/1");
        assert_eq!(SPLIT_HIGH, "128.0.0.0/1");
        assert_eq!(TUN_NETMASK, Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(
            LAN_BYPASS,
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        );
        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                lan_destination_and_mask(LAN_BYPASS[0]),
                Ok(("10.0.0.0", "255.0.0.0"))
            );
            assert_eq!(
                lan_destination_and_mask(LAN_BYPASS[1]),
                Ok(("172.16.0.0", "255.240.0.0"))
            );
            assert_eq!(
                lan_destination_and_mask(LAN_BYPASS[2]),
                Ok(("192.168.0.0", "255.255.0.0"))
            );
        }
    }

    #[test]
    fn ipv6_plan_forwards_when_leak_block_is_disabled() {
        let plan = Ipv6Plan::for_leak_block(false);
        assert_eq!(plan.address, Some(TUN_IPV6_ADDRESS));
        assert!(plan.forwards);
        assert_eq!(plan.routes, [IPV6_SPLIT_LOW, IPV6_SPLIT_HIGH]);
        assert_eq!(IPV6_SPLIT_LOW, "::/1");
        assert_eq!(IPV6_SPLIT_HIGH, "8000::/1");
        assert_eq!(TUN_IPV6_PREFIX_LEN, 64);
        assert_eq!(
            TUN_IPV6_ADDRESS.segments()[0] & 0xfe00,
            0xfc00,
            "the interface address must be unique-local, never a public or link-local address"
        );
    }

    #[test]
    fn ipv6_plan_blackholes_when_leak_block_is_enabled() {
        let plan = Ipv6Plan::for_leak_block(true);
        assert_eq!(plan.address, None, "no usable IPv6 source may be installed");
        assert!(!plan.forwards);
        assert_eq!(
            plan.routes,
            [IPV6_SPLIT_LOW, IPV6_SPLIT_HIGH],
            "the split routes still attract IPv6 into the TUN so nothing leaks"
        );
    }

    #[test]
    fn mss_clamp_accounts_for_the_largest_inner_header() {
        assert_eq!(tcp_mss_for(1380, true), 1340);
        assert_eq!(tcp_mss_for(1380, false), 1320);
        assert_eq!(tcp_mss_for(1280, false), 1220);
    }

    #[test]
    fn teardown_without_owned_ipv6_state_touches_nothing() {
        let logs: LogSink = Arc::new(|_, _| {});
        let mut guard = RouteGuard {
            bypass_ips: vec![Ipv4Addr::new(203, 0, 113, 7)],
            bypass_owned: vec![false],
            layout: PREFERRED_LAYOUT,
            options: TunOptions::default(),
            physical: PhysicalRoute {
                gateway: Ipv4Addr::new(192, 168, 1, 1),
                interface: String::from("test0"),
                interface_index: None,
                local_ip: Ipv4Addr::UNSPECIFIED,
            },
            lan_owned: [false; LAN_BYPASS.len()],
            subnet_owned: false,
            multicast_owned: false,
            low_owned: false,
            high_owned: false,
            ipv6_low_owned: false,
            ipv6_high_owned: false,
            ipv6_address_owned: false,
            tun_if_index: None,
            dns_override: false,
            logs,
        };
        guard.teardown();
        assert!(!guard.ipv6_address_owned);
        assert!(!guard.ipv6_low_owned && !guard.ipv6_high_owned);
        assert!(!guard.low_owned && !guard.high_owned);
    }

    /// End-to-end DNS interception: a UDP query sent to the virtual address
    /// must enter the TUN, be relayed as DNS-over-TCP to the local listener, and
    /// come back with whatever that interceptor answers.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN and an IPv4 default route"]
    async fn dns_queries_are_relayed_to_the_local_listener_over_tcp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("interceptor bind");
        let listener_port = listener.local_addr().expect("interceptor addr").port();
        let interceptor = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("interceptor accept");
            let mut greeting = [0u8; 2];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut greeting)
                .await
                .expect("socks greeting");
            let mut methods = vec![0u8; greeting[1] as usize];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut methods)
                .await
                .expect("socks methods");
            tokio::io::AsyncWriteExt::write_all(&mut stream, &[0x05, 0x00])
                .await
                .expect("socks method reply");
            let mut request = [0u8; 10];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .expect("socks request");
            tokio::io::AsyncWriteExt::write_all(
                &mut stream,
                &[0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            )
            .await
            .expect("socks success");
            let mut header = [0u8; 2];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut header)
                .await
                .expect("dns frame length");
            let mut query = vec![0u8; u16::from_be_bytes(header) as usize];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut query)
                .await
                .expect("dns query");
            // An empty NOERROR answer, which is what a ProxyIpv4Only rule
            // returns for an AAAA query.
            let mut response = vec![query[0], query[1], 0x81, 0x80, 0x00, 0x01];
            response.extend_from_slice(&[0u8; 6]);
            response.extend_from_slice(&query[12..]);
            let mut framed = (response.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&response);
            tokio::io::AsyncWriteExt::write_all(&mut stream, &framed)
                .await
                .expect("dns reply");
        });

        let logs: LogSink = Arc::new(|_, message| eprintln!("{message}"));
        let runtime = start(
            Ipv4Addr::new(203, 0, 113, 7),
            &[],
            TunOptions {
                socks_port: listener_port,
                ..TunOptions::default()
            },
            logs,
        )
        .await
        .expect("TUN start should succeed with CAP_NET_ADMIN");

        let mut query = vec![
            0x4e, 0x52, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "example.com".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0x00, 0x00, 0x1c, 0x00, 0x01]);

        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .expect("DNS test socket should bind");
        socket
            .send_to(&query, (DNS_ADDRESS, DNS_PORT))
            .await
            .expect("DNS query should be sent into the TUN");

        let mut response = [0u8; 512];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut response))
                .await
                .expect("the interceptor should answer through the TUN")
                .expect("DNS response should be readable");
        assert!(length >= 12, "DNS response was truncated");
        assert_eq!(&response[..2], &query[..2], "DNS transaction ID changed");
        assert_eq!(
            response[3] & 0x0f,
            0,
            "the interceptor returned an error code"
        );
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "the empty NOERROR answer must have no records"
        );

        runtime.stop().await;
        let _ = tokio::time::timeout(Duration::from_secs(5), interceptor).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN and an IPv4 default route"]
    async fn start_and_stop_restore_the_split_routes() {
        let logs: LogSink = Arc::new(|_, message| eprintln!("{message}"));
        let server = Ipv4Addr::new(203, 0, 113, 7);
        let runtime = start(
            server,
            &[],
            TunOptions {
                socks_port: 9,
                ..TunOptions::default()
            },
            logs,
        )
        .await
        .expect("TUN start should succeed with CAP_NET_ADMIN");

        let routes = run_linux_command(&["route", "show"]).expect("route table should be readable");
        assert!(routes.contains("203.0.113.7"));
        assert!(routes.contains("0.0.0.0/1"));
        assert!(routes.contains("128.0.0.0/1"));

        runtime.stop().await;

        let routes = run_linux_command(&["route", "show"]).expect("route table should be readable");
        assert!(!routes.contains("203.0.113.7"));
        assert!(!routes.contains("0.0.0.0/1"));
        assert!(!routes.contains("128.0.0.0/1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_releases_the_tun_descriptor_within_the_android_bound() {
        use std::io::Read as _;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        // The bridge task owns the `AsyncDevice` exactly like Direct L3 bridge does:
        // dropping the future closes the descriptor. The socket pair stands in
        // for the VpnService descriptor so the test can observe the close
        // without CAP_NET_ADMIN.
        let (descriptor, mut peer) = UnixStream::pair().expect("a socket pair should be available");
        let descriptor = OwnedFd::from(descriptor);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            let _device = descriptor;
            task_cancel.cancelled().await;
            Ok(())
        });
        let (failure_tx, failure) = tokio::sync::watch::channel(None);
        let logs: LogSink = Arc::new(|_, _| {});
        let runtime = TunRuntime {
            cancel,
            task: Some(task),
            routes: None,
            epoch: begin_session(),
            device_fd: None,
            failure,
            _failure_tx: failure_tx,
            logs,
        };

        let started = std::time::Instant::now();
        runtime.stop().await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the TUN descriptor must be released well under Android's stop bound"
        );

        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("the read timeout should be accepted");
        let mut buffer = [0u8; 1];
        match peer.read(&mut buffer) {
            Ok(0) => {}
            Ok(read) => panic!("the closed TUN descriptor still yielded {read} bytes"),
            Err(error) => panic!("the TUN descriptor was still open after stop: {error}"),
        }
    }

    #[test]
    fn ready_device_counts_tun_write_failures() {
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        struct FailingWriter;

        impl tokio::io::AsyncWrite for FailingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                )))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (ready_tx, _ready_rx) = oneshot::channel();
        let mut device = ReadyDevice::new(FailingWriter, ready_tx);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let before = tun_write_error_count();
        assert!(matches!(
            Pin::new(&mut device).poll_write(&mut cx, b"packet"),
            Poll::Ready(Err(_))
        ));
        assert!(tun_write_error_count() > before);
    }

    #[test]
    fn worker_bridge_config_round_trips_configured_mtu_and_mss() {
        for configured in [1280_u16, 1420] {
            let mut config = sample_bridge_config();
            config.mtu = configured;
            let line = encode_worker_bridge_config(&config).expect("encode config");
            let decoded = decode_worker_bridge_config_line(line.trim_end())
                .expect("decode config")
                .expect("marked config");
            assert_eq!(decoded.mtu, configured);
            assert_eq!(tcp_mss_for(configured, true), configured - 40);
            assert_eq!(tcp_mss_for(configured, false), configured - 60);
        }
    }

    #[cfg(target_os = "linux")]
    mod appimage_tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        struct TestDir(PathBuf);

        impl TestDir {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "netrust-tun-test-{}-{:016x}",
                    std::process::id(),
                    rand::random::<u64>()
                ));
                std::fs::create_dir_all(&path).expect("create test directory");
                Self(path)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for TestDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn detects_appimage_launch_paths() {
            assert!(is_appimage_fuse_path(Path::new(
                "/tmp/.mount_abc123/usr/bin/netrust"
            )));
            assert!(!is_appimage_fuse_path(Path::new("/usr/bin/netrust")));
            assert!(is_appimage_launch(
                Path::new("/tmp/.mount_abc123/usr/bin/netrust"),
                None,
                None
            ));
            assert!(is_appimage_launch(
                Path::new("/opt/app/usr/bin/netrust"),
                Some(Path::new("/opt/app")),
                None
            ));
            assert!(is_appimage_launch(
                Path::new("/home/user/netrust"),
                None,
                Some(Path::new("/home/user/NetRust.AppImage"))
            ));
            assert!(!is_appimage_launch(
                Path::new("/usr/bin/netrust"),
                None,
                None
            ));
            assert!(!is_appimage_launch(
                Path::new("/home/user/squashfs-root/usr/bin/netrust"),
                None,
                None
            ));
        }

        #[test]
        fn passes_non_appimage_executable_unchanged() {
            let dir = TestDir::new();
            let executable = dir.path().join("netrust");
            std::fs::write(&executable, b"binary").expect("write fake executable");
            let staging = dir.path().join("staging");
            let launch = resolve_privileged_launch_with(
                &executable,
                &executable,
                None,
                None,
                std::slice::from_ref(&staging),
                |_| false,
            )
            .expect("non-AppImage launch");
            assert_eq!(
                launch.prefix_args,
                vec![executable.clone().into_os_string()]
            );
            assert!(launch.staged.is_none());
            assert!(!staging.exists());
        }

        #[test]
        fn stages_appimage_executable_privately_and_cleans_up() {
            let dir = TestDir::new();
            let source = dir.path().join("source-netrust");
            let payload = vec![0x5a; 8192];
            std::fs::write(&source, &payload).expect("write source binary");
            let staging_base = dir.path().join("staging");
            let launch = resolve_privileged_launch_with(
                Path::new("/tmp/.mount_abc/usr/bin/netrust"),
                &source,
                None,
                None,
                std::slice::from_ref(&staging_base),
                |_| false,
            )
            .expect("staged launch");
            let staged_path = PathBuf::from(launch.prefix_args[0].as_os_str());
            assert!(staged_path.starts_with(&staging_base));
            assert_eq!(std::fs::read(&staged_path).expect("read staged"), payload);
            let staged_dir = staged_path.parent().expect("staged parent").to_path_buf();
            let dir_metadata =
                std::fs::symlink_metadata(&staged_dir).expect("inspect staging directory");
            assert!(dir_metadata.is_dir());
            assert_eq!(dir_metadata.permissions().mode() & 0o777, 0o700);
            let file_metadata =
                std::fs::symlink_metadata(&staged_path).expect("inspect staged binary");
            assert!(file_metadata.is_file());
            assert_eq!(file_metadata.permissions().mode() & 0o777, 0o700);
            assert!(launch.staged.is_some());
            drop(launch);
            assert!(!staged_dir.exists());
        }

        #[test]
        fn rejects_symlink_or_existing_staging_target() {
            let dir = TestDir::new();
            let source = dir.path().join("source");
            std::fs::write(&source, b"payload").expect("write source");
            let victim = dir.path().join("victim");
            std::fs::write(&victim, b"untouched").expect("write victim");
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&victim, &link).expect("create symlink");
            assert!(copy_executable_exclusive(&source, &link).is_err());
            assert_eq!(std::fs::read(&victim).expect("read victim"), b"untouched");
            let existing = dir.path().join("existing");
            std::fs::write(&existing, b"existing").expect("write existing");
            assert!(copy_executable_exclusive(&source, &existing).is_err());
            assert_eq!(
                std::fs::read(&existing).expect("read existing"),
                b"existing"
            );
        }

        #[test]
        fn skips_noexec_staging_candidates() {
            let dir = TestDir::new();
            let source = dir.path().join("source");
            std::fs::write(&source, b"payload").expect("write source");
            let noexec_base = dir.path().join("noexec");
            let exec_base = dir.path().join("exec");
            let launch = resolve_privileged_launch_with(
                Path::new("/tmp/.mount_abc/usr/bin/netrust"),
                &source,
                None,
                None,
                &[noexec_base.clone(), exec_base.clone()],
                |path| path == noexec_base.as_path(),
            )
            .expect("second candidate should be used");
            let staged_path = PathBuf::from(launch.prefix_args[0].as_os_str());
            assert!(staged_path.starts_with(&exec_base));
            assert!(!noexec_base.exists());
        }

        #[test]
        fn falls_back_to_on_disk_appimage_when_staging_fails() {
            let dir = TestDir::new();
            let source = dir.path().join("source");
            std::fs::write(&source, b"payload").expect("write source");
            let appimage = dir.path().join("NetRust.AppImage");
            std::fs::write(&appimage, b"appimage").expect("write AppImage");
            let blocker = dir.path().join("blocker");
            std::fs::write(&blocker, b"not a directory").expect("write blocker");
            let launch = resolve_privileged_launch_with(
                Path::new("/tmp/.mount_abc/usr/bin/netrust"),
                &source,
                None,
                Some(appimage.as_path()),
                &[blocker.join("staging")],
                |_| false,
            )
            .expect("fallback launch");
            assert_eq!(
                launch.prefix_args,
                vec![
                    OsString::from("env"),
                    OsString::from("APPIMAGE_EXTRACT_AND_RUN=1"),
                    appimage.clone().into_os_string(),
                ]
            );
            assert!(launch.staged.is_none());
        }

        #[test]
        fn rejects_fuse_or_missing_appimage_fallback() {
            let dir = TestDir::new();
            let source = dir.path().join("source");
            std::fs::write(&source, b"payload").expect("write source");
            let blocker = dir.path().join("blocker");
            std::fs::write(&blocker, b"not a directory").expect("write blocker");
            let candidates = [blocker.join("staging")];
            let error = resolve_privileged_launch_with(
                Path::new("/tmp/.mount_abc/usr/bin/netrust"),
                &source,
                None,
                Some(Path::new("/tmp/.mount_abc/NetRust.AppImage")),
                &candidates,
                |_| false,
            )
            .expect_err("FUSE APPIMAGE must not be used as fallback");
            assert!(error.contains("portable Linux .zip"));
            assert!(error.contains("--appimage-extract"));
            let missing = dir.path().join("missing.AppImage");
            let error = resolve_privileged_launch_with(
                Path::new("/tmp/.mount_abc/usr/bin/netrust"),
                &source,
                None,
                Some(missing.as_path()),
                &candidates,
                |_| false,
            )
            .expect_err("missing APPIMAGE must not be used as fallback");
            assert!(error.contains("portable Linux .zip"));
        }

        #[test]
        fn creates_unique_private_staging_directories() {
            let dir = TestDir::new();
            let first = create_private_staging_dir(dir.path()).expect("first staging dir");
            let second = create_private_staging_dir(dir.path()).expect("second staging dir");
            assert_ne!(first, second);
            for path in [&first, &second] {
                let metadata = std::fs::symlink_metadata(path).expect("inspect staging dir");
                assert!(metadata.is_dir());
                assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
            }
        }

        #[test]
        fn prunes_only_stale_owned_staging_directories() {
            let dir = TestDir::new();
            let stale = dir.path().join(format!("{STAGING_DIR_PREFIX}stale"));
            std::fs::create_dir(&stale).expect("create stale dir");
            let stale_file = std::fs::File::open(&stale).expect("open stale dir");
            let old = std::time::SystemTime::now() - STAGING_STALE_AGE - Duration::from_secs(60);
            stale_file
                .set_times(std::fs::FileTimes::new().set_modified(old))
                .expect("age stale dir");
            let fresh = dir.path().join(format!("{STAGING_DIR_PREFIX}fresh"));
            std::fs::create_dir(&fresh).expect("create fresh dir");
            let target = dir.path().join("target");
            std::fs::create_dir(&target).expect("create symlink target");
            let link = dir.path().join(format!("{STAGING_DIR_PREFIX}link"));
            std::os::unix::fs::symlink(&target, &link).expect("create symlink");
            prune_stale_staging_dirs(dir.path());
            assert!(!stale.exists());
            assert!(fresh.exists());
            assert!(target.exists());
            assert!(link.symlink_metadata().is_ok());
        }

        #[test]
        fn parses_mountinfo_noexec_flags() {
            let mountinfo = "\
36 35 98:0 / / rw,noatime - ext4 /dev/root rw,errors=remount-ro
37 36 0:31 / /tmp rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
38 36 0:32 / /home rw,relatime - ext4 /dev/sda2 rw
";
            assert_eq!(
                mountinfo_marks_noexec(mountinfo, Path::new("/tmp/netrust-tun-abc")),
                Some(true)
            );
            assert_eq!(
                mountinfo_marks_noexec(mountinfo, Path::new("/home/user/.cache/netrust")),
                Some(false)
            );
            assert_eq!(
                mountinfo_marks_noexec(mountinfo, Path::new("/usr/bin/netrust")),
                Some(false)
            );
            let escaped = "40 36 0:40 / /run/user/1000/my\\040dir rw,noexec - tmpfs tmpfs rw\n";
            assert_eq!(
                mountinfo_marks_noexec(escaped, Path::new("/run/user/1000/my dir/netrust-tun-x")),
                Some(true)
            );
        }

        #[test]
        fn prunes_stale_dirs_across_all_candidate_bases() {
            let dir = TestDir::new();
            let base_one = dir.path().join("base1");
            let base_two = dir.path().join("base2");
            std::fs::create_dir_all(&base_one).expect("create base1");
            std::fs::create_dir_all(&base_two).expect("create base2");

            let old = std::time::SystemTime::now() - STAGING_STALE_AGE - Duration::from_secs(60);
            let mut stale_dirs = Vec::new();
            for (base, label) in [(&base_one, "stale1"), (&base_two, "stale2")] {
                let stale = base.join(format!("{STAGING_DIR_PREFIX}{label}"));
                std::fs::create_dir(&stale).expect("create stale dir");
                std::fs::File::open(&stale)
                    .expect("open stale dir")
                    .set_times(std::fs::FileTimes::new().set_modified(old))
                    .expect("age stale dir");
                stale_dirs.push(stale);
            }

            // A symlink to an aged target directory must never be followed or
            // deleted during pruning.
            let victim = dir.path().join("victim");
            std::fs::create_dir(&victim).expect("create victim");
            std::fs::write(victim.join("marker.txt"), b"keep").expect("write marker");
            std::fs::File::open(&victim)
                .expect("open victim")
                .set_times(std::fs::FileTimes::new().set_modified(old))
                .expect("age victim");
            let link = base_two.join(format!("{STAGING_DIR_PREFIX}0123456789abcdef"));
            std::os::unix::fs::symlink(&victim, &link).expect("create symlink");

            let source = dir.path().join("source");
            std::fs::write(&source, b"payload").expect("write source");
            let candidates = [base_one.clone(), base_two.clone()];
            let staged = stage_executable_with(&source, &candidates, |_| false)
                .expect("stage into first base");

            assert!(staged.dir.starts_with(&base_one));
            assert!(!stale_dirs[0].exists());
            assert!(
                !stale_dirs[1].exists(),
                "second candidate base stale dirs must also be pruned"
            );
            assert!(link.symlink_metadata().is_ok());
            assert_eq!(
                std::fs::read(victim.join("marker.txt")).expect("read marker"),
                b"keep"
            );

            let staged_dir = staged.dir.clone();
            drop(staged);
            assert!(!staged_dir.exists());
        }

        #[test]
        fn staged_cleanup_dir_matches_only_exact_staging_paths() {
            assert_eq!(
                staged_cleanup_dir_for_exe(Path::new(
                    "/run/user/1000/netrust-tun-0123456789abcdef/netrust"
                )),
                Some(PathBuf::from("/run/user/1000/netrust-tun-0123456789abcdef"))
            );
            assert_eq!(
                staged_cleanup_dir_for_exe(Path::new("/tmp/.mount_ab12/usr/bin/netrust")),
                None
            );
            assert_eq!(
                staged_cleanup_dir_for_exe(Path::new("/tmp/netrust-tun-short/netrust")),
                None
            );
            assert_eq!(
                staged_cleanup_dir_for_exe(Path::new("/tmp/netrust-tun-0123456789abcg/netrust")),
                None
            );
            assert_eq!(
                staged_cleanup_dir_for_exe(Path::new("/tmp/netrust-tun-0123456789abcdef/other")),
                None
            );
        }

        #[test]
        fn appimage_fallback_argv_keeps_special_characters_discrete() {
            let dir = TestDir::new();
            let folder = dir.path().join("Apps $with; spaces 'quotes'");
            std::fs::create_dir_all(&folder).expect("create special folder");
            let appimage = folder.join("NetRust (v2).AppImage");
            std::fs::write(&appimage, b"appimage").expect("write appimage file");
            let blocker = dir.path().join("blocker");
            std::fs::write(&blocker, b"not a directory").expect("write blocker");

            let launch = resolve_privileged_launch_with(
                Path::new("/tmp/.mount_abc/usr/bin/netrust"),
                Path::new("/nonexistent-source"),
                None,
                Some(appimage.as_path()),
                &[blocker.join("staging")],
                |_| false,
            )
            .expect("fallback launch");
            assert!(launch.staged.is_none());
            assert_eq!(
                launch.prefix_args,
                vec![
                    OsString::from("env"),
                    OsString::from("APPIMAGE_EXTRACT_AND_RUN=1"),
                    appimage.clone().into_os_string(),
                ]
            );

            let mut worker_argv: Vec<String> = launch
                .prefix_args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            for arg in [
                "--tun-worker",
                "--socks-port",
                "18080",
                "--server-host",
                "203.0.113.5",
                "--dns-server",
                "1.1.1.1",
                "--bypass-lan",
                "true",
                "--block-ipv6",
                "true",
                "--block-quic",
                "false",
            ] {
                worker_argv.push(arg.to_owned());
            }
            let options = parse_worker_args(&worker_argv[3..])
                .expect("parse worker tail")
                .expect("worker mode");
            assert_eq!(options.socks_port, 18080);
        }

        #[test]
        fn worker_signal_pipe_wakes_without_terminating_process() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test runtime");
            runtime.block_on(async {
                let pipe = WorkerSignalPipe::install().expect("install signal pipe");
                let reader = pipe.reader.as_ref().expect("signal reader");
                let mut wait = Box::pin(wait_worker_signal_pipe(reader));
                tokio::select! {
                    _ = &mut wait => panic!("signal pipe fired before any signal was sent"),
                    _ = tokio::time::sleep(Duration::from_millis(30)) => {}
                }
                // SAFETY: kill(2) on getpid() with our handler installed sends
                // SIGTERM to this process without invoking the default exit.
                unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
                tokio::time::timeout(Duration::from_secs(2), &mut wait)
                    .await
                    .expect("signal pipe delivered SIGTERM notification");
                drop(wait);
                drop(pipe);
            });
        }

        #[test]
        fn worker_args_parse_and_clamp_mtu() {
            let base = [
                "--tun-worker",
                "--socks-port",
                "18080",
                "--server-host",
                "203.0.113.5",
            ];
            let options = parse_worker_args(base)
                .expect("parse default worker args")
                .expect("worker mode");
            assert_eq!(options.mtu, TUN_MTU);

            let mut high: Vec<String> = base.iter().map(|arg| (*arg).to_owned()).collect();
            high.extend([String::from("--mtu"), String::from("9999")]);
            let options = parse_worker_args(high)
                .expect("parse high mtu")
                .expect("worker mode");
            assert_eq!(options.mtu, crate::models::MAX_TUN_MTU);

            let mut low: Vec<String> = base.iter().map(|arg| (*arg).to_owned()).collect();
            low.extend([String::from("--mtu"), String::from("100")]);
            let options = parse_worker_args(low)
                .expect("parse low mtu")
                .expect("worker mode");
            assert_eq!(options.mtu, crate::models::MIN_TUN_MTU);

            for configured in [1280_u16, 1420] {
                let mut args: Vec<String> =
                    base.iter().map(|arg| (*arg).to_owned()).collect();
                args.extend([String::from("--mtu"), configured.to_string()]);
                let options = parse_worker_args(args)
                    .expect("parse configured mtu")
                    .expect("worker mode");
                assert_eq!(options.mtu, configured);
            }
        }

    }
}
