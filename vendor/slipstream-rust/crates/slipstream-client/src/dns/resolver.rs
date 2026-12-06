use crate::error::ClientError;
use crate::pacing::{DnsAimdWindow, PacingBudgetSnapshot, PacingPollBudget};
use slipstream_core::{normalize_dual_stack_addr, resolve_host_port};
use slipstream_ffi::picoquic::picoquic_current_time;
use slipstream_ffi::{socket_addr_to_storage, ResolverMode, ResolverSpec};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use tracing::warn;

/// The address family the client's UDP socket is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketFamily {
    /// The default `[::]:0` socket with `IPV6_V6ONLY=0`, where IPv4 peers are
    /// addressed as `::ffff:a.b.c.d`.
    DualStack,
    /// An `AF_INET` socket pinned to the TUN physical address.
    Ipv4,
}

impl SocketFamily {
    pub(crate) fn for_bind_address(physical_bind_ipv4: Option<Ipv4Addr>) -> Self {
        if physical_bind_ipv4.is_some() {
            Self::Ipv4
        } else {
            Self::DualStack
        }
    }

    /// Express `addr` the way this socket expects it in `sendto`.
    ///
    /// A `sockaddr_in6` handed to an `AF_INET` socket fails immediately with
    /// `EAFNOSUPPORT` (os error 97), which is what a resolver stored as
    /// `[::ffff:8.8.8.8]:53` would do once `physical_bind_ipv4` pins the socket.
    pub(crate) fn sender_address(self, addr: SocketAddr) -> SocketAddr {
        match self {
            Self::DualStack => normalize_dual_stack_addr(addr),
            Self::Ipv4 => unmapped(addr),
        }
    }
}

/// Strip an IPv4-mapped IPv6 wrapper, leaving real IPv6 addresses untouched.
pub(crate) fn unmapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Compare endpoints regardless of the mapped/unmapped representation.
pub(crate) fn same_endpoint(left: SocketAddr, right: SocketAddr) -> bool {
    unmapped(left) == unmapped(right)
}

use super::debug::DebugMetrics;

pub(crate) struct ResolverState {
    pub(crate) addr: SocketAddr,
    pub(crate) storage: slipstream_ffi::sockaddr_storage,
    pub(crate) local_addr_storage: Option<slipstream_ffi::sockaddr_storage>,
    pub(crate) mode: ResolverMode,
    pub(crate) added: bool,
    pub(crate) path_id: libc::c_int,
    pub(crate) unique_path_id: Option<u64>,
    pub(crate) probe_attempts: u32,
    pub(crate) next_probe_at: u64,
    pub(crate) pending_polls: usize,
    pub(crate) inflight_poll_ids: HashMap<u16, u64>,
    /// AIMD ceiling for DNS queries in flight on this resolver path.
    pub(crate) dns_window: DnsAimdWindow,
    /// Consecutive refreshes that could not find the picoquic path. A few
    /// misses are allowed so path promotion/reordering does not look like a
    /// dead resolver.
    pub(crate) path_failures: u32,
    pub(crate) pacing_budget: Option<PacingPollBudget>,
    pub(crate) last_pacing_snapshot: Option<PacingBudgetSnapshot>,
    pub(crate) debug: DebugMetrics,
}

impl ResolverState {
    pub(crate) fn label(&self) -> String {
        format!(
            "path_id={} unique_id={:?} resolver={} mode={:?}",
            self.path_id, self.unique_path_id, self.addr, self.mode
        )
    }
}

pub(crate) fn resolve_resolvers(
    resolvers: &[ResolverSpec],
    mtu: u32,
    debug_poll: bool,
    primary_index: usize,
    physical_bind_ipv4: Option<Ipv4Addr>,
) -> Result<Vec<ResolverState>, ClientError> {
    let family = SocketFamily::for_bind_address(physical_bind_ipv4);
    let mut resolved = Vec::with_capacity(resolvers.len());
    let mut seen = HashMap::new();
    for (idx, resolver) in resolvers.iter().enumerate() {
        let resolved_addr = resolve_host_port(&resolver.resolver)
            .map_err(|err| ClientError::new(err.to_string()))?;
        let canonical = unmapped(resolved_addr);
        if let (SocketFamily::Ipv4, SocketAddr::V6(_)) = (family, canonical) {
            return Err(ClientError::new(format!(
                "resolver {canonical} is IPv6, but TUN mode pins the tunnel socket to {}",
                physical_bind_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED)
            )));
        }
        if let Some(existing_mode) = seen.get(&canonical) {
            return Err(ClientError::new(format!(
                "Duplicate resolver address {} (modes: {:?} and {:?})",
                canonical, existing_mode, resolver.mode
            )));
        }
        seen.insert(canonical, resolver.mode);
        let addr = family.sender_address(canonical);
        let is_primary = idx == primary_index;
        resolved.push(ResolverState {
            addr,
            storage: socket_addr_to_storage(addr),
            local_addr_storage: None,
            mode: resolver.mode,
            added: is_primary,
            path_id: if is_primary { 0 } else { -1 },
            unique_path_id: if is_primary { Some(0) } else { None },
            probe_attempts: 0,
            next_probe_at: 0,
            pending_polls: 0,
            inflight_poll_ids: HashMap::new(),
            dns_window: DnsAimdWindow::new(),
            path_failures: 0,
            pacing_budget: match resolver.mode {
                ResolverMode::Authoritative => Some(PacingPollBudget::new(mtu)),
                ResolverMode::Recursive => None,
            },
            last_pacing_snapshot: None,
            debug: DebugMetrics::new(debug_poll),
        });
    }
    Ok(resolved)
}

/// Consecutive path-refresh misses tolerated before a resolver path is
/// declared unavailable and re-probed from scratch.
pub(crate) const PATH_RECOVERY_MISSES: u32 = 4;
const PATH_RECOVERY_INITIAL_BACKOFF_US: u64 = 250_000;
const PATH_RECOVERY_MAX_BACKOFF_US: u64 = 4_000_000;

pub(crate) fn reset_resolver_path(resolver: &mut ResolverState) {
    let attempts = resolver.probe_attempts.max(1);
    let shift = attempts.saturating_sub(1).min(4);
    let backoff = PATH_RECOVERY_INITIAL_BACKOFF_US
        .saturating_mul(1u64 << shift)
        .min(PATH_RECOVERY_MAX_BACKOFF_US);
    let now = unsafe { picoquic_current_time() };
    warn!(
        "Path for resolver {} became unavailable; backing off {}ms before re-probing",
        resolver.addr,
        backoff / 1000
    );
    resolver.added = false;
    resolver.path_id = -1;
    resolver.unique_path_id = None;
    resolver.local_addr_storage = None;
    resolver.pending_polls = 0;
    resolver.inflight_poll_ids.clear();
    // The path loss is congestion evidence: halve the DNS window instead of
    // re-flooding the resolver with the initial burst on the next probe.
    resolver.dns_window.on_loss();
    resolver.last_pacing_snapshot = None;
    resolver.path_failures = 0;
    resolver.next_probe_at = now.saturating_add(backoff);
}

pub(crate) fn sockaddr_storage_to_socket_addr(
    storage: &slipstream_ffi::sockaddr_storage,
) -> Result<SocketAddr, ClientError> {
    slipstream_ffi::sockaddr_storage_to_socket_addr(storage).map_err(ClientError::new)
}

#[cfg(test)]
mod tests {
    use super::{resolve_resolvers, same_endpoint, SocketFamily};
    use slipstream_core::{AddressFamily, HostPort};
    use slipstream_ffi::{ResolverMode, ResolverSpec};

    #[test]
    fn rejects_duplicate_resolver_addr() {
        let resolvers = vec![
            ResolverSpec {
                resolver: HostPort {
                    host: "127.0.0.1".to_string(),
                    port: 8853,
                    family: AddressFamily::V4,
                },
                mode: ResolverMode::Recursive,
            },
            ResolverSpec {
                resolver: HostPort {
                    host: "127.0.0.1".to_string(),
                    port: 8853,
                    family: AddressFamily::V4,
                },
                mode: ResolverMode::Authoritative,
            },
        ];

        match resolve_resolvers(&resolvers, 900, false, 0, None) {
            Ok(_) => panic!("expected duplicate resolver error"),
            Err(err) => assert!(err.to_string().contains("Duplicate resolver address")),
        }
    }

    #[test]
    fn sender_address_matches_the_bound_socket_family() {
        let v4: std::net::SocketAddr = "8.8.8.8:53".parse().expect("v4");
        let mapped: std::net::SocketAddr = "[::ffff:8.8.8.8]:53".parse().expect("mapped");
        let v6: std::net::SocketAddr = "[2001:4860:4860::8888]:53".parse().expect("v6");

        // The default dual-stack socket addresses IPv4 peers as IPv4-mapped.
        assert_eq!(SocketFamily::DualStack.sender_address(v4), mapped);
        // A socket pinned to the TUN physical address is AF_INET: a mapped
        // sockaddr_in6 would fail with EAFNOSUPPORT (os error 97).
        assert_eq!(SocketFamily::Ipv4.sender_address(mapped), v4);
        assert!(SocketFamily::Ipv4.sender_address(v4).is_ipv4());
        // Real IPv6 addresses are left untouched for the dual-stack socket.
        assert_eq!(SocketFamily::DualStack.sender_address(v6), v6);
        assert!(same_endpoint(v4, mapped));
        assert!(!same_endpoint(v4, v6));
    }

    #[test]
    fn rejects_ipv6_resolvers_when_the_socket_is_pinned_to_ipv4() {
        let resolvers = vec![ResolverSpec {
            resolver: HostPort {
                host: "2001:4860:4860::8888".to_string(),
                port: 53,
                family: AddressFamily::V6,
            },
            mode: ResolverMode::Recursive,
        }];
        let pinned = std::net::Ipv4Addr::new(192, 0, 2, 10);
        match resolve_resolvers(&resolvers, 900, false, 0, Some(pinned)) {
            Ok(_) => panic!("expected an address family error"),
            Err(err) => assert!(err.to_string().contains("IPv6"), "{err}"),
        }
    }

    #[test]
    fn pinned_socket_stores_unmapped_ipv4_resolvers() {
        let resolvers = vec![ResolverSpec {
            resolver: HostPort {
                host: "8.8.8.8".to_string(),
                port: 53,
                family: AddressFamily::V4,
            },
            mode: ResolverMode::Recursive,
        }];
        let pinned = std::net::Ipv4Addr::new(192, 0, 2, 10);
        let resolved = resolve_resolvers(&resolvers, 900, false, 0, Some(pinned))
            .expect("resolver must resolve");
        assert!(resolved[0].addr.is_ipv4(), "{}", resolved[0].addr);
        let dual = resolve_resolvers(&resolvers, 900, false, 0, None).expect("dual stack");
        assert!(dual[0].addr.is_ipv6(), "{}", dual[0].addr);
    }
}
