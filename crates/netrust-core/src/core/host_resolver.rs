//! Optional platform host-resolver hook for mobile VPN hosts.
//!
//! Android has no usable `/etc/resolv.conf` inside an app whose traffic is
//! captured by `VpnService`, and public-resolver UDP sockets can be blocked by
//! the carrier or the boot-time network state. The host can install a
//! resolver here that asks the active physical `android.net.Network` for the
//! server address before the engine falls back to its explicit DNS client.
//!
//! This keeps the core free of JNI and platform types: an embedder installs
//! one implementation at startup, exactly like [`crate::core::socket_protect`].

use std::net::Ipv4Addr;
use std::sync::{Arc, OnceLock};

/// Resolves hostnames through the platform's active physical network.
pub trait HostResolver: Send + Sync {
    /// Return IPv4 addresses for `host`, or an empty list when the platform
    /// resolver is unavailable or the lookup failed. Never blocks the caller
    /// longer than the platform's own DNS timeout.
    fn resolve_ipv4(&self, host: &str) -> Vec<Ipv4Addr>;
}

static RESOLVER: OnceLock<Arc<dyn HostResolver>> = OnceLock::new();

/// Install the process-wide platform resolver. The first implementation wins,
/// matching [`crate::core::socket_protect::install_socket_protector`].
pub fn install_host_resolver(resolver: Arc<dyn HostResolver>) -> bool {
    RESOLVER.set(resolver).is_ok()
}

/// Whether an embedder installed a platform resolver.
pub fn installed() -> bool {
    RESOLVER.get().is_some()
}

/// Ask the installed platform resolver for `host`. Returns an empty list when
/// no resolver is installed or the platform lookup failed.
pub fn resolve_ipv4(host: &str) -> Vec<Ipv4Addr> {
    RESOLVER
        .get()
        .map(|resolver| resolver.resolve_ipv4(host))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_lookup_without_install_is_empty() {
        // The unit-test binary never installs a platform resolver.
        assert!(resolve_ipv4("example.test").is_empty());
    }
}
