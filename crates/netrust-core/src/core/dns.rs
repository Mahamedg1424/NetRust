//! Outbound name resolution that works while a mobile VPN owns the default route.
//!
//! Android has no `/etc/resolv.conf`, and `getaddrinfo` inside an app whose
//! traffic is captured by `VpnService` can block or disappear into the TUN.
//! Server hostnames therefore fall back to a small DNS client that talks
//! directly to public resolvers over a protected UDP socket; `VpnService.protect`
//! keeps those datagrams on the physical network.
//!
//! The client intentionally supports only the records a dial needs (A/AAAA)
//! and no recursive CNAME following: resolvers return the address records in
//! the same response, and a name with no address record is not dialable.
//! Successful host lookups are cached for one route in a bounded, short-lived
//! cache so repeated endpoint dials avoid another resolver round trip.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::core::socket_protect;

const DNS_PORT: u16 = 53;
const DNS_TIMEOUT: Duration = Duration::from_millis(1_200);
#[cfg(not(target_os = "android"))]
const SYSTEM_TIMEOUT: Duration = Duration::from_millis(400);
const DNS_SERVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
/// Hard deadline around the parallel explicit-resolver race.
const DNS_TOTAL_TIMEOUT: Duration = Duration::from_millis(2_500);
const DNS_LOOKUP_CACHE_CAPACITY: usize = 1024;
const DNS_LOOKUP_CACHE_TTL: Duration = Duration::from_secs(60);
/// Brief negative cache so a burst of flows shares one failed lookup instead
/// of every queued singleflight waiter retrying a full resolver race.
const DNS_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(3);
const DNS_NEGATIVE_CACHE_CAPACITY: usize = 256;
const MAX_RESOLVED_ADDRESSES: usize = 16;
/// How long an address family that returned ENETUNREACH is demoted behind
/// working families. Short enough to recover after a handoff, long enough to
/// stop hammering an unreachable family for minutes.
const FAMILY_DEMOTION_TTL: Duration = Duration::from_secs(30);
const MAX_IN_FLIGHT_LOOKUPS: usize = 256;

static NEXT_ID: AtomicU16 = AtomicU16::new(1);
static DNS_ERRORS: AtomicU64 = AtomicU64::new(0);
static DNS_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Failed endpoint lookups in this process (diagnostics only; never cached).
pub fn resolution_error_count() -> u64 {
    DNS_ERRORS.load(Ordering::Relaxed)
}

/// Timed-out DNS exchanges in this process (diagnostics only).
pub(crate) fn timeout_count() -> u64 {
    DNS_TIMEOUTS.load(Ordering::Relaxed)
}

/// Reset per-session DNS diagnostics when a new route/session starts.
pub(crate) fn reset_session_counters() {
    DNS_ERRORS.store(0, Ordering::Relaxed);
    DNS_TIMEOUTS.store(0, Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn seed_session_counters_for_test() {
    DNS_ERRORS.fetch_add(1, Ordering::Relaxed);
    DNS_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
}

/// Record a resolver timeout without retaining hostnames or addresses.
pub(crate) fn note_timeout() {
    DNS_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    crate::core::xray_engine::note_global_error_class(crate::core::xray_engine::ERR_DNS_TIMEOUT);
}
static LOOKUP_CACHE: OnceLock<Mutex<AddressCache>> = OnceLock::new();
static IN_FLIGHT: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();

struct CachedAddresses {
    addresses: Vec<IpAddr>,
    expires_at: tokio::time::Instant,
    last_used: u64,
    demoted_until: HashMap<IpAddr, tokio::time::Instant>,
}

struct NegativeEntry {
    expires_at: tokio::time::Instant,
    message: String,
}

struct AddressCache {
    entries: HashMap<String, CachedAddresses>,
    negative: HashMap<String, NegativeEntry>,
    tick: u64,
}

impl AddressCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            negative: HashMap::new(),
            tick: 0,
        }
    }

    fn get(&mut self, host: &str, now: tokio::time::Instant) -> Option<Vec<IpAddr>> {
        let key = normalize_host(host);
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            self.entries.remove(&key);
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        let entry = self.entries.get_mut(&key)?;
        entry.demoted_until.retain(|_, until| *until > now);
        entry.last_used = self.tick;
        Some(entry.addresses.clone())
    }

    fn demoted(&mut self, host: &str, now: tokio::time::Instant) -> Vec<IpAddr> {
        let key = normalize_host(host);
        let Some(entry) = self.entries.get_mut(&key) else {
            return Vec::new();
        };
        entry.demoted_until.retain(|_, until| *until > now);
        entry.demoted_until.keys().copied().collect()
    }

    fn demote(&mut self, host: &str, address: IpAddr, now: tokio::time::Instant) {
        let key = normalize_host(host);
        let Some(entry) = self.entries.get_mut(&key) else {
            return;
        };
        let until = now
            .checked_add(FAMILY_DEMOTION_TTL)
            .unwrap_or_else(|| now + FAMILY_DEMOTION_TTL);
        entry.demoted_until.insert(address, until);
        if entry.demoted_until.len() > MAX_RESOLVED_ADDRESSES {
            entry.demoted_until.retain(|_, until| *until > now);
            while entry.demoted_until.len() > MAX_RESOLVED_ADDRESSES {
                let Some(key) = entry.demoted_until.keys().next().copied() else {
                    break;
                };
                entry.demoted_until.remove(&key);
            }
        }
    }

    fn invalidate(&mut self, host: &str) {
        let key = normalize_host(host);
        self.entries.remove(&key);
        self.negative.remove(&key);
    }

    fn insert(&mut self, host: &str, addresses: Vec<IpAddr>, now: tokio::time::Instant) {
        if addresses.is_empty() {
            return;
        }
        let key = normalize_host(host);
        self.negative.remove(&key);
        if !self.entries.contains_key(&key) && self.entries.len() >= DNS_LOOKUP_CACHE_CAPACITY {
            self.entries.retain(|_, entry| entry.expires_at > now);
            if self.entries.len() >= DNS_LOOKUP_CACHE_CAPACITY
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(host, _)| host.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        let expires_at = now
            .checked_add(DNS_LOOKUP_CACHE_TTL)
            .unwrap_or_else(|| now + DNS_LOOKUP_CACHE_TTL);
        self.entries.insert(
            key,
            CachedAddresses {
                addresses,
                expires_at,
                last_used: self.tick,
                demoted_until: HashMap::new(),
            },
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.negative.clear();
        self.negative.shrink_to_fit();
    }

    fn negative_message(&mut self, host: &str, now: tokio::time::Instant) -> Option<String> {
        let key = normalize_host(host);
        if self
            .negative
            .get(&key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            self.negative.remove(&key);
            return None;
        }
        self.negative.get(&key).map(|entry| entry.message.clone())
    }

    fn note_negative(&mut self, host: &str, message: String, now: tokio::time::Instant) {
        let key = normalize_host(host);
        if !self.negative.contains_key(&key) && self.negative.len() >= DNS_NEGATIVE_CACHE_CAPACITY {
            self.negative.retain(|_, entry| entry.expires_at > now);
            if self.negative.len() >= DNS_NEGATIVE_CACHE_CAPACITY
                && let Some(oldest) = self.negative.keys().next().cloned()
            {
                self.negative.remove(&oldest);
            }
        }
        let expires_at = now
            .checked_add(DNS_NEGATIVE_CACHE_TTL)
            .unwrap_or_else(|| now + DNS_NEGATIVE_CACHE_TTL);
        self.negative.insert(
            key,
            NegativeEntry {
                expires_at,
                message,
            },
        );
    }

    fn maintenance(&mut self, now: tokio::time::Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.expires_at > now);
        self.negative.retain(|_, entry| entry.expires_at > now);
        if self.entries.capacity() > self.entries.len().saturating_mul(4).saturating_add(64) {
            self.entries.shrink_to_fit();
        }
        before.saturating_sub(self.entries.len())
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn bound_addresses(mut addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = std::collections::HashSet::new();
    addresses.retain(|address| seen.insert(address.ip()));
    addresses.truncate(MAX_RESOLVED_ADDRESSES);
    addresses
}

fn address_cache() -> &'static Mutex<AddressCache> {
    LOOKUP_CACHE.get_or_init(|| Mutex::new(AddressCache::new()))
}

/// Clear cached endpoint addresses at a route boundary.
pub(crate) fn clear_resolution_cache() {
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

/// Purge expired endpoint addresses and release oversized map capacity.
pub(crate) fn maintain_resolution_cache() {
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .maintenance(tokio::time::Instant::now());
}

/// Temporarily demote one resolved address after an ENETUNREACH-class error
/// so the next dial tries the other family first.
pub(crate) fn demote_address(host: &str, address: IpAddr) {
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .demote(host, address, tokio::time::Instant::now());
}

/// Addresses currently demoted for `host` (expired entries are ignored).
pub(crate) fn demoted_addresses(host: &str) -> Vec<IpAddr> {
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .demoted(host, tokio::time::Instant::now())
}

/// Drop one host's cached addresses so the next dial performs a fresh lookup.
pub(crate) fn invalidate_host(host: &str) {
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .invalidate(host);
}

struct LookupGate {
    key: String,
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl LookupGate {
    async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate.lock().await
    }
}

impl Drop for LookupGate {
    fn drop(&mut self) {
        let Some(map) = IN_FLIGHT.get() else {
            return;
        };
        let mut map = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let is_current = map
            .get(&self.key)
            .is_some_and(|existing| Arc::ptr_eq(existing, &self.gate));
        if is_current && Arc::strong_count(&self.gate) == 2 {
            map.remove(&self.key);
        }
    }
}

fn lookup_gate(host: &str) -> LookupGate {
    let key = normalize_host(host);
    let mut map = IN_FLIGHT
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if map.len() >= MAX_IN_FLIGHT_LOOKUPS && !map.contains_key(&key) {
        map.clear();
    }
    let gate = Arc::clone(
        map.entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    );
    LookupGate { key, gate }
}

/// Resolve a dial target to one or more socket addresses.
///
/// Literal addresses are returned without touching the network. On Android the
/// explicit resolvers are tried first because the platform resolver has no
/// usable configuration inside a VPN app; elsewhere the system resolver is
/// preferred and the explicit client is only a fallback.
pub(crate) async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }

    let cached = |host: &str| {
        address_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(host, tokio::time::Instant::now())
    };
    if let Some(addresses) = cached(host) {
        return Ok(addresses
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect());
    }
    if let Some(message) = negative_cached(host) {
        return Err(io::Error::new(io::ErrorKind::NotFound, message));
    }

    // Singleflight per hostname: concurrent identical lookups wait here and
    // then observe the first lookup's cache entry instead of opening their own
    // DNS (and later TLS/WS) handshakes.
    let gate = lookup_gate(host);
    let _guard = gate.lock().await;
    if let Some(addresses) = cached(host) {
        return Ok(addresses
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect());
    }
    if let Some(message) = negative_cached(host) {
        return Err(io::Error::new(io::ErrorKind::NotFound, message));
    }

    let addresses = match lookup_addresses(host, port).await {
        Ok(addresses) => addresses,
        Err(message) => {
            let now = tokio::time::Instant::now();
            address_cache()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .note_negative(host, message.clone(), now);
            DNS_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(io::ErrorKind::NotFound, message));
        }
    };
    if addresses.is_empty() {
        let message = format!("{host} resolved to no addresses");
        let now = tokio::time::Instant::now();
        address_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .note_negative(host, message.clone(), now);
        DNS_ERRORS.fetch_add(1, Ordering::Relaxed);
        return Err(io::Error::new(io::ErrorKind::NotFound, message));
    }
    let addresses = bound_addresses(addresses);
    let cached = addresses.iter().map(SocketAddr::ip).collect();
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(host, cached, tokio::time::Instant::now());
    Ok(addresses)
}

/// Bounded per-resolver budget for configured direct/local DNS lookups.
pub(crate) const CONFIGURED_DNS_TIMEOUT: Duration = Duration::from_millis(900);
/// Bounded cap on one configured DNS lookup across both resolvers and both
/// address families.
pub(crate) const CONFIGURED_DNS_TOTAL_TIMEOUT: Duration = Duration::from_millis(1_800);
const CONFIGURED_CACHE_CAPACITY: usize = 256;
const CONFIGURED_CACHE_TTL: Duration = Duration::from_secs(60);

struct ConfiguredCacheEntry {
    addresses: Vec<IpAddr>,
    expires_at: tokio::time::Instant,
    last_used: u64,
}

struct ConfiguredCache {
    entries: HashMap<(String, IpAddr), ConfiguredCacheEntry>,
    tick: u64,
}

impl ConfiguredCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            tick: 0,
        }
    }

    fn get(
        &mut self,
        host: &str,
        server: IpAddr,
        now: tokio::time::Instant,
    ) -> Option<Vec<IpAddr>> {
        let key = (normalize_host(host), server);
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            self.entries.remove(&key);
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        let entry = self.entries.get_mut(&key)?;
        entry.last_used = self.tick;
        Some(entry.addresses.clone())
    }

    fn insert(
        &mut self,
        host: &str,
        server: IpAddr,
        addresses: Vec<IpAddr>,
        now: tokio::time::Instant,
    ) {
        if addresses.is_empty() {
            return;
        }
        let key = (normalize_host(host), server);
        if !self.entries.contains_key(&key) && self.entries.len() >= CONFIGURED_CACHE_CAPACITY {
            self.entries.retain(|_, entry| entry.expires_at > now);
            if self.entries.len() >= CONFIGURED_CACHE_CAPACITY
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        let expires_at = now + CONFIGURED_CACHE_TTL;
        self.entries.insert(
            key,
            ConfiguredCacheEntry {
                addresses,
                expires_at,
                last_used: self.tick,
            },
        );
    }

    fn invalidate_host(&mut self, host: &str) {
        let host = normalize_host(host);
        self.entries.retain(|(key_host, _), _| key_host != &host);
    }
}

/// Resolver configuration used by Proxy-mode routing decisions. Direct rules
/// resolve through the configured direct/local DNS servers (honoring Split
/// DNS); Proxy rules keep remote resolution through the tunnel or configured
/// remote DNS. The OS resolver is deliberately never consulted here.
#[derive(Clone)]
pub(crate) struct ConfiguredResolver {
    primary: IpAddr,
    secondary: IpAddr,
    split_dns: Vec<crate::models::SplitDnsRule>,
    resolver_port: u16,
    cache: Arc<Mutex<ConfiguredCache>>,
}

impl ConfiguredResolver {
    pub(crate) fn new(
        primary: IpAddr,
        secondary: IpAddr,
        split_dns: Vec<crate::models::SplitDnsRule>,
    ) -> Self {
        Self {
            primary,
            secondary,
            split_dns,
            resolver_port: DNS_PORT,
            cache: Arc::new(Mutex::new(ConfiguredCache::new())),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_resolver_port(mut self, port: u16) -> Self {
        self.resolver_port = port;
        self
    }

    /// Primary and fallback resolvers for `host`, honoring the first matching
    /// enabled Split DNS rule. A split resolver is authoritative, so both
    /// entries are that server.
    pub(crate) fn servers_for(&self, host: &str) -> (IpAddr, IpAddr) {
        if let Some(server) = self
            .split_dns
            .iter()
            .find(|rule| rule.matches(host))
            .and_then(crate::models::SplitDnsRule::resolver)
        {
            (server, server)
        } else {
            (self.primary, self.secondary)
        }
    }

    /// Resolve a Direct-matched destination through configured local/direct
    /// DNS. Primary is tried first with a short bounded budget, then the
    /// fallback resolver; the OS/ISP resolver is never called.
    pub(crate) async fn resolve_direct(
        &self,
        host: &str,
        port: u16,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        let (primary, secondary) = self.servers_for(host);
        let mut servers = vec![primary];
        if secondary != primary {
            servers.push(secondary);
        }
        let deadline = tokio::time::Instant::now() + CONFIGURED_DNS_TOTAL_TIMEOUT;
        let mut last_error = None;
        for server in servers {
            let now = tokio::time::Instant::now();
            if let Some(addresses) = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(host, server, now)
            {
                return Ok(addresses
                    .into_iter()
                    .map(|address| SocketAddr::new(address, port))
                    .collect());
            }
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                last_error = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "configured DNS lookup budget exhausted",
                ));
                break;
            }
            let budget = remaining.min(CONFIGURED_DNS_TIMEOUT);
            match query_configured(server, self.resolver_port, host, budget).await {
                Ok(addresses) if !addresses.is_empty() => {
                    let addresses = bound_addresses(
                        addresses
                            .into_iter()
                            .map(|address| SocketAddr::new(address, port))
                            .collect(),
                    );
                    let ips = addresses.iter().map(SocketAddr::ip).collect();
                    self.cache
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .insert(host, server, ips, tokio::time::Instant::now());
                    return Ok(addresses);
                }
                Ok(_) => {
                    last_error = Some(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("configured DNS resolver {server} returned no addresses"),
                    ));
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "configured DNS lookup timed out")
        }))
    }

    /// Drop one hostname from the configured resolver cache.
    pub(crate) fn invalidate(&self, host: &str) {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .invalidate_host(host);
    }
}

async fn query_configured(
    server: IpAddr,
    resolver_port: u16,
    host: &str,
    budget: Duration,
) -> io::Result<Vec<IpAddr>> {
    let name = host.trim_end_matches('.');
    let mut requests = FuturesUnordered::new();
    for qtype in [1, 28] {
        requests.push(query_ip_with_timeout(
            server,
            resolver_port,
            name,
            qtype,
            budget,
        ));
    }
    let mut addresses = Vec::new();
    let mut last_error = None;
    while let Some(result) = requests.next().await {
        match result {
            Ok(found) => addresses.extend(found),
            Err(error) => last_error = Some(error),
        }
    }
    if addresses.is_empty() {
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "DNS resolver returned no addresses",
            )
        }))
    } else {
        Ok(addresses)
    }
}

async fn query_ip_with_timeout(
    server: IpAddr,
    resolver_port: u16,
    name: &str,
    qtype: u16,
    budget: Duration,
) -> io::Result<Vec<IpAddr>> {
    let id = next_id();
    let request = build_query(id, name, qtype)?;
    let bind = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind).await?;
    socket_protect::guard_socket(&socket)?;
    let exchange = async {
        socket.send_to(&request, (server, resolver_port)).await?;
        let mut response = [0u8; 4096];
        loop {
            let (length, source) = socket.recv_from(&mut response).await?;
            if source.ip() != server || source.port() != resolver_port {
                continue;
            }
            return parse_response(&response[..length], id, qtype);
        }
    };
    match timeout(budget, exchange).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS query timed out",
        )),
    }
}

fn negative_cached(host: &str) -> Option<String> {
    address_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .negative_message(host, tokio::time::Instant::now())
}

#[cfg(test)]
pub(crate) type TestLookup = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

#[cfg(test)]
static TEST_LOOKUP: Mutex<Option<TestLookup>> = Mutex::new(None);

#[cfg(test)]
fn test_lookup(host: &str, port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
    let lookup = TEST_LOOKUP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    lookup.map(|lookup| lookup(host, port))
}

#[cfg(test)]
pub(crate) fn set_test_lookup(lookup: Option<TestLookup>) {
    *TEST_LOOKUP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = lookup;
}

async fn lookup_addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    #[cfg(test)]
    if let Some(result) = test_lookup(host, port) {
        return result.map_err(|error| error.to_string());
    }

    let mut addresses = Vec::new();
    // Android's active physical Network knows the DNS servers the platform
    // actually configured (Wi-Fi, cellular, VPN-exempt). Prefer it over the
    // public-resolver UDP fallback, which carriers or boot-time state can
    // block even though the socket is protected.
    let platform = crate::core::host_resolver::resolve_ipv4(host);
    if cfg!(target_os = "android") && !platform.is_empty() {
        addresses.extend(
            platform
                .iter()
                .copied()
                .map(|address| SocketAddr::new(IpAddr::V4(address), port)),
        );
    }
    #[cfg(not(target_os = "android"))]
    if addresses.is_empty()
        && let Ok(Ok(found)) = timeout(SYSTEM_TIMEOUT, tokio::net::lookup_host((host, port))).await
    {
        addresses.extend(found);
    }
    if addresses.is_empty() && !platform.is_empty() {
        addresses.extend(
            platform
                .into_iter()
                .map(|address| SocketAddr::new(IpAddr::V4(address), port)),
        );
    }

    if addresses.is_empty() {
        match explicit_lookup(host, port).await {
            Ok(found) if !found.is_empty() => addresses = found,
            Ok(_) => {}
            Err(error) => {
                return Err(format!(
                    "cannot resolve {host} through the fallback DNS resolvers: {error}"
                ));
            }
        }
    }
    if addresses.is_empty() {
        return Err(format!("{host} resolved to no addresses"));
    }
    Ok(addresses)
}

/// Query the explicit public resolvers over protected UDP sockets.
async fn explicit_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    explicit_lookup_with(host, port, DNS_SERVERS, DNS_PORT).await
}

/// Query one resolver set. The four A/AAAA probes run in parallel, but a
/// failed lookup counts at most one timeout: the diagnostic ratio must not
/// multiply by the number of probes in the race.
async fn explicit_lookup_with(
    host: &str,
    port: u16,
    servers: [Ipv4Addr; 2],
    resolver_port: u16,
) -> io::Result<Vec<SocketAddr>> {
    let name = host.trim_end_matches('.');
    let mut saw_timeout = false;
    let lookup = async {
        let mut requests = FuturesUnordered::new();
        for server in servers {
            for qtype in [1, 28] {
                requests.push(query_with_port(server, resolver_port, name, qtype));
            }
        }

        let mut last_error = None;
        while let Some(result) = requests.next().await {
            match result {
                Ok(found) if !found.is_empty() => {
                    let mut addresses: Vec<_> = found
                        .into_iter()
                        .map(|address| SocketAddr::new(address, port))
                        .collect();
                    addresses.sort_unstable();
                    addresses.dedup();
                    return Ok(addresses);
                }
                Ok(_) => {}
                Err(error) => {
                    if error.kind() == io::ErrorKind::TimedOut {
                        saw_timeout = true;
                    }
                    last_error = Some(error);
                }
            }
        }
        match last_error {
            Some(error) => Err(error),
            None => Ok(Vec::new()),
        }
    };
    let result = match timeout(DNS_TOTAL_TIMEOUT, lookup).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS resolver race timed out",
        )),
    };
    if result
        .as_ref()
        .is_err_and(|error| error.kind() == io::ErrorKind::TimedOut)
        || saw_timeout
    {
        note_timeout();
    }
    result
}

/// Send one DNS question and decode the address records in the response.
async fn query_with_port(
    server: Ipv4Addr,
    resolver_port: u16,
    name: &str,
    qtype: u16,
) -> io::Result<Vec<IpAddr>> {
    let id = next_id();
    let request = build_query(id, name, qtype)?;

    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    // Resolve before the socket can inherit the VPN route. Protection must
    // happen before the first datagram leaves the descriptor.
    socket_protect::guard_socket(&socket)?;

    let exchange = async {
        socket.send_to(&request, (server, resolver_port)).await?;
        let mut response = [0u8; 2048];
        loop {
            let (length, source) = socket.recv_from(&mut response).await?;
            // Resolver source validation complements the randomized
            // transaction ID: ignore datagrams from any other endpoint.
            if !is_expected_source_port(server, resolver_port, source) {
                continue;
            }
            return parse_response(&response[..length], id, qtype);
        }
    };
    match timeout(DNS_TIMEOUT, exchange).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS query timed out",
        )),
    }
}

/// Whether a datagram came back from the resolver the question was sent to.
///
/// The transaction ID is randomized, and the peer address is checked as an
/// additional trust anchor for this unauthenticated UDP exchange. The socket
/// is bound to IPv4, so an IPv6 source can only come from the TUN or a hostile
/// local host.
fn is_expected_source_port(expected: Ipv4Addr, expected_port: u16, source: SocketAddr) -> bool {
    match source.ip() {
        IpAddr::V4(address) => address == expected && source.port() == expected_port,
        IpAddr::V6(_) => false,
    }
}

/// Produce an unpredictable transaction ID for the next query.
///
/// A sequential counter lets an off-path attacker guess the ID and race a
/// forged answer in; the resolver-address check is the primary defense, and
/// this removes the guessable half. `RandomState` is seeded from the OS, which
/// avoids adding an RNG dependency for one 16-bit value per DNS query.
pub(crate) fn next_id() -> u16 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::OnceLock;

    static SEED: OnceLock<RandomState> = OnceLock::new();
    let state = SEED.get_or_init(RandomState::new);
    let mut hasher = state.build_hasher();
    hasher.write_u16(NEXT_ID.fetch_add(1, Ordering::Relaxed));
    hasher.finish() as u16
}

pub(crate) fn build_query(id: u16, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    // Standard query, recursion desired.
    packet.extend_from_slice(&[0x01, 0x00]);
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS name is empty or too long",
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS name contains an empty label",
            ));
        }
        // A label carries at most 63 bytes: the two high bits of the length
        // octet are label-type flags, so a longer label would be encoded as a
        // malformed (pointer/unsupported) name on the wire.
        if label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS label is longer than 63 bytes",
            ));
        }
        let length = u8::try_from(label.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS label cannot be represented on the wire",
            )
        })?;
        packet.push(length);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(packet)
}

pub(crate) fn parse_response(packet: &[u8], id: u16, qtype: u16) -> io::Result<Vec<IpAddr>> {
    if packet.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response is truncated",
        ));
    }
    let received_id = u16::from_be_bytes([packet[0], packet[1]]);
    if received_id != id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response transaction ID does not match the query",
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS packet is not a response",
        ));
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DNS resolver returned response code {rcode}"),
        ));
    }

    let questions = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let answers = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let mut offset = 12;
    for _ in 0..questions {
        skip_name(packet, &mut offset)?;
        offset = offset
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "DNS question is truncated")
            })?;
    }

    let mut addresses = Vec::new();
    for _ in 0..answers {
        skip_name(packet, &mut offset)?;
        if offset + 10 > packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS answer is truncated",
            ));
        }
        let record_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let data_len = usize::from(u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]));
        offset += 10;
        let end = offset
            .checked_add(data_len)
            .filter(|end| *end <= packet.len());
        let Some(end) = end else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS record data is truncated",
            ));
        };
        if record_type == qtype {
            match (qtype, data_len) {
                (1, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(
                    packet[offset],
                    packet[offset + 1],
                    packet[offset + 2],
                    packet[offset + 3],
                ))),
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&packet[offset..end]);
                    addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        offset = end;
    }
    Ok(addresses)
}

fn skip_name(packet: &[u8], offset: &mut usize) -> io::Result<()> {
    loop {
        let length = *packet
            .get(*offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS name is truncated"))?
            as usize;
        if length == 0 {
            *offset += 1;
            return Ok(());
        }
        if length & 0xc0 == 0xc0 {
            *offset = offset
                .checked_add(2)
                .filter(|end| *end <= packet.len())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DNS compression pointer is truncated",
                    )
                })?;
            return Ok(());
        }
        if length & 0xc0 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS name uses an unsupported label type",
            ));
        }
        *offset = offset
            .checked_add(1 + length)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS label is truncated"))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TIMEOUT_COUNTER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static LOOKUP_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn address_cache_is_case_insensitive_and_expires_entries() {
        let mut cache = AddressCache::new();
        let now = tokio::time::Instant::now();
        let expected = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        cache.insert("Example.COM.", vec![expected], now);

        assert_eq!(cache.get("example.com", now), Some(vec![expected]));
        assert_eq!(cache.get("EXAMPLE.com", now + DNS_LOOKUP_CACHE_TTL), None);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn address_cache_does_not_store_empty_answers_and_stays_bounded() {
        let mut cache = AddressCache::new();
        let now = tokio::time::Instant::now();
        cache.insert("empty.example", Vec::new(), now);
        assert!(cache.entries.is_empty());

        let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for index in 0..=DNS_LOOKUP_CACHE_CAPACITY {
            cache.insert(&format!("{index}.example"), vec![address], now);
        }
        assert_eq!(cache.entries.len(), DNS_LOOKUP_CACHE_CAPACITY);
    }

    #[test]
    fn negative_cache_expires_and_is_cleared_by_success_or_invalidate() {
        let mut cache = AddressCache::new();
        let now = tokio::time::Instant::now();
        cache.note_negative("negative.example", String::from("failed"), now);
        assert_eq!(
            cache.negative_message("negative.example", now + Duration::from_millis(1)),
            Some(String::from("failed"))
        );
        assert!(
            cache
                .negative_message("negative.example", now + DNS_NEGATIVE_CACHE_TTL)
                .is_none(),
            "negative entry must expire after the backoff window"
        );
        cache.note_negative("negative.example", String::from("failed"), now);
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        cache.insert("negative.example", vec![address], now);
        assert!(
            cache
                .negative_message("negative.example", now + Duration::from_millis(1))
                .is_none(),
            "a successful lookup clears the negative entry"
        );
        cache.note_negative("negative.example", String::from("failed"), now);
        cache.invalidate("negative.example");
        assert!(
            cache
                .negative_message("negative.example", now + Duration::from_millis(1))
                .is_none()
        );
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_lookups_and_caches_the_result() {
        let _guard = LOOKUP_TEST_LOCK.lock().await;
        let calls = Arc::new(AtomicU64::new(0));
        let lookup_calls = Arc::clone(&calls);
        set_test_lookup(Some(Arc::new(move |_host, port| {
            lookup_calls.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(60));
            Ok(vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                port,
            )])
        })));
        let host = "singleflight.example";
        invalidate_host(host);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            tasks.push(tokio::spawn(async move { resolve(host, 443).await }));
        }
        for task in tasks {
            let addresses = task.await.expect("task").expect("resolved");
            assert_eq!(addresses.len(), 1);
            assert_eq!(addresses[0].port(), 443);
        }
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "concurrent lookups for one host must share a single resolver call"
        );
        // A positive TTL cache hit avoids another lookup.
        assert!(resolve(host, 443).await.is_ok());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        invalidate_host(host);
        set_test_lookup(None);
    }

    #[tokio::test]
    async fn negative_backoff_fails_fast_until_the_window_expires() {
        let _guard = LOOKUP_TEST_LOCK.lock().await;
        let calls = Arc::new(AtomicU64::new(0));
        let lookup_calls = Arc::clone(&calls);
        set_test_lookup(Some(Arc::new(move |host, _port| {
            lookup_calls.fetch_add(1, Ordering::Relaxed);
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "cannot resolve {host} through the fallback DNS resolvers: DNS query timed out"
                ),
            ))
        })));
        let host = "negative-backoff.example";
        invalidate_host(host);
        let first = resolve(host, 443).await.expect_err("first lookup fails");
        assert!(first.to_string().contains("cannot resolve"));
        let started = tokio::time::Instant::now();
        for _ in 0..16 {
            let error = resolve(host, 443).await.expect_err("negative cache hit");
            assert!(error.to_string().contains("cannot resolve"));
        }
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "queued flows must fail fast during the negative backoff window"
        );
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "one failed lookup must cover the whole negative backoff window"
        );
        invalidate_host(host);
        assert!(resolve(host, 443).await.is_err());
        assert_eq!(
            calls.load(Ordering::Relaxed),
            2,
            "invalidating the host allows a fresh lookup"
        );
        invalidate_host(host);
        set_test_lookup(None);
    }

    #[test]
    fn demoted_family_is_skipped_and_expires_without_losing_cache_entry() {
        let mut cache = AddressCache::new();
        let now = tokio::time::Instant::now();
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));
        cache.insert("example.test", vec![v6, v4], now);
        cache.demote("example.test", v6, now);
        assert_eq!(cache.demoted("example.test", now), vec![v6]);
        assert_eq!(cache.get("example.test", now), Some(vec![v6, v4]));
        assert!(
            cache
                .demoted("example.test", now + FAMILY_DEMOTION_TTL)
                .is_empty()
        );
        cache.invalidate("example.test");
        assert!(cache.get("example.test", now).is_none());
    }

    #[cfg(test)]
    fn in_flight_gate_present(host: &str) -> bool {
        IN_FLIGHT.get().is_some_and(|map| {
            map.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&normalize_host(host))
        })
    }

    #[tokio::test]
    async fn in_flight_lookup_gate_is_shared_and_cleaned_up() {
        let first = lookup_gate("Gate.Example.");
        let second = lookup_gate("gate.example");
        assert!(Arc::ptr_eq(&first.gate, &second.gate));
        drop(first);
        assert!(in_flight_gate_present("gate.example"));
        drop(second);
        assert!(!in_flight_gate_present("gate.example"));
    }

    #[tokio::test]
    async fn cancelled_lookup_releases_singleflight_gate() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let gate = lookup_gate("cancel.example");
            let _guard = gate.lock().await;
            let _ = started_tx.send(());
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        started_rx.await.expect("task acquired gate");
        assert!(in_flight_gate_present("cancel.example"));
        task.abort();
        let _ = task.await;
        assert!(!in_flight_gate_present("cancel.example"));
        let next = lookup_gate("cancel.example");
        let _guard = tokio::time::timeout(Duration::from_millis(100), next.lock())
            .await
            .expect("gate released after cancellation");
    }

    #[test]
    fn resolver_answer_limit_bounds_happy_eyeballs_fanout() {
        let addresses: Vec<_> = (0..MAX_RESOLVED_ADDRESSES + 10)
            .map(|last| {
                SocketAddr::from((
                    Ipv4Addr::new(
                        192,
                        0,
                        2,
                        u8::try_from(last + 1).expect("test address octet"),
                    ),
                    443,
                ))
            })
            .collect();
        assert_eq!(bound_addresses(addresses).len(), MAX_RESOLVED_ADDRESSES);
    }

    #[test]
    fn query_encodes_the_dns_header_and_question() {
        let packet = build_query(0x1234, "example.com", 1).expect("query");
        assert_eq!(&packet[..2], &[0x12, 0x34]);
        assert_eq!(&packet[4..6], &[0, 1]);
        assert_eq!(&packet[12..25], b"\x07example\x03com\x00");
        assert_eq!(&packet[25..27], &[0, 1]);
    }

    #[test]
    fn response_parser_reads_ipv4_answers() {
        let mut packet = vec![
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        // Answer name pointer to offset 12, type A, class IN, TTL 60, 4 bytes.
        packet.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let addresses = parse_response(&packet, 0x1234, 1).expect("response");
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[test]
    fn response_parser_reads_ipv6_answers() {
        let mut packet = vec![
            0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 6, b'g', b'o', b'o', b'g', b'l', b'e',
            3, b'c', b'o', b'm', 0, 0, 28, 0, 1,
        ];
        packet.extend_from_slice(&[
            0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0x68,
        ]);
        let addresses = parse_response(&packet, 0xabcd, 28).expect("response");
        assert_eq!(
            addresses,
            vec![IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x4700, 0, 0, 0, 0, 0, 0x68
            ))]
        );
    }

    #[test]
    fn response_parser_rejects_mismatched_ids_and_errors() {
        let packet = [
            0x00, 0x01, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
        ];
        assert!(parse_response(&packet, 0x0002, 1).is_err());
        let mut failed = packet;
        failed[3] = 3;
        assert!(parse_response(&failed, 0x0001, 1).is_err());
    }

    #[test]
    fn query_rejects_labels_longer_than_63_bytes() {
        let accepted = format!("{}.example.com", "a".repeat(63));
        let packet = build_query(1, &accepted, 1).expect("a 63-byte label is legal");
        assert_eq!(packet[12], 63);

        let rejected = format!("{}.example.com", "a".repeat(64));
        assert!(build_query(1, &rejected, 1).is_err());
        assert!(build_query(1, "exa..mple.com", 1).is_err());
    }

    #[test]
    fn transaction_ids_are_not_sequential() {
        let ids: Vec<u16> = (0..8).map(|_| next_id()).collect();
        let all_adjacent = ids
            .windows(2)
            .all(|pair| pair[1] == pair[0].wrapping_add(1));
        assert!(
            !all_adjacent,
            "transaction IDs must not be a guessable counter: {ids:?}"
        );
    }

    #[test]
    fn only_the_queried_resolver_is_trusted() {
        let server = Ipv4Addr::new(1, 1, 1, 1);
        assert!(is_expected_source_port(
            server,
            DNS_PORT,
            SocketAddr::from((server, 53))
        ));
        assert!(!is_expected_source_port(
            server,
            DNS_PORT,
            SocketAddr::from((server, 5353))
        ));
        assert!(!is_expected_source_port(
            server,
            DNS_PORT,
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 2), 53))
        ));
        assert!(!is_expected_source_port(
            server,
            DNS_PORT,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)
        ));
    }

    #[test]
    fn timeout_counter_feeds_stability_snapshot() {
        let _guard = TIMEOUT_COUNTER_LOCK.blocking_lock();
        let before = timeout_count();
        note_timeout();
        assert_eq!(timeout_count(), before + 1);
        let snapshot = crate::core::xray_engine::TrafficCounters::default().stability_snapshot();
        assert_eq!(snapshot.dns_timeout, timeout_count());
        assert!(
            snapshot
                .last_err_class
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_')
        );
    }

    #[tokio::test]
    async fn failed_lookup_counts_one_timeout_for_four_probes() {
        let _guard = TIMEOUT_COUNTER_LOCK.lock().await;
        let resolver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind silent resolver");
        let resolver_port = resolver.local_addr().expect("resolver addr").port();
        let received = Arc::new(AtomicU64::new(0));
        let receiver = {
            let received = Arc::clone(&received);
            tokio::spawn(async move {
                let mut buffer = [0u8; 512];
                for _ in 0..4 {
                    if resolver.recv_from(&mut buffer).await.is_ok() {
                        received.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        };
        let before = timeout_count();
        let error = explicit_lookup_with(
            "example.test",
            443,
            [Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST],
            resolver_port,
        )
        .await
        .expect_err("silent resolver must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            received.load(Ordering::Relaxed),
            4,
            "the race still probes both resolvers and both record types"
        );
        assert_eq!(
            timeout_count(),
            before + 1,
            "four parallel probe timeouts must count as one lookup timeout"
        );
        receiver.abort();
    }

    #[tokio::test]
    async fn configured_resolver_uses_configured_local_dns_without_os_resolver() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind canned configured DNS");
        let port = socket.local_addr().expect("resolver addr").port();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for _ in 0..2 {
                let (length, source) = socket
                    .recv_from(&mut buffer)
                    .await
                    .expect("configured DNS query");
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
                socket
                    .send_to(&answer, source)
                    .await
                    .expect("configured DNS answer");
            }
        });
        let resolver = ConfiguredResolver::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
            Vec::new(),
        )
        .with_resolver_port(port);
        let addresses = resolver
            .resolve_direct("direct.example", 443)
            .await
            .expect("configured direct DNS answer");
        assert_eq!(
            addresses,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443)]
        );
        server.await.expect("canned DNS task");
    }

    #[test]
    fn configured_resolver_honors_split_dns_and_bounds_its_cache() {
        let split = ConfiguredResolver::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 54)),
            vec![crate::models::SplitDnsRule {
                enabled: true,
                pattern: String::from("corp.example.com"),
                server: String::from("203.0.113.53"),
            }],
        );
        assert_eq!(
            split.servers_for("api.corp.example.com"),
            (
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53))
            )
        );
        assert_eq!(
            split.servers_for("www.example.com"),
            (
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 54))
            )
        );

        let mut cache = ConfiguredCache::new();
        let now = tokio::time::Instant::now();
        let server = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53));
        let address = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))];
        for index in 0..=CONFIGURED_CACHE_CAPACITY {
            cache.insert(&format!("{index}.example"), server, address.clone(), now);
        }
        assert_eq!(cache.entries.len(), CONFIGURED_CACHE_CAPACITY);
        assert!(
            cache
                .get("0.example", server, now + CONFIGURED_CACHE_TTL)
                .is_none(),
            "expired configured DNS entries must be dropped"
        );
    }
}
