//! Physical-interface pinning for outbound tunnel sockets on Windows.
//!
//! TUN mode installs a `/32` bypass route for the tunnel server so the route
//! table points tunnel traffic at the physical gateway. A source-address bind
//! alone is not always enough on Windows: when the Wintun adapter has a
//! matching route, the OS can still select it for a socket. `IP_UNICAST_IF`
//! and `IPV6_UNICAST_IF` pin each upstream socket to the physical interface,
//! so the adapter can never capture the tunnel's own transport.
//!
//! The engine records the interface index and local IPv4 address for the
//! active TUN session. Outside TUN mode both values are unset and every helper
//! is a no-op, which also keeps non-Windows builds free of platform code.

use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};

/// Interface index of the active TUN session's physical NIC, or zero.
static INTERFACE_INDEX: AtomicU32 = AtomicU32::new(0);
/// Local IPv4 address of the same physical NIC, or zero when unset.
///
/// `IP_UNICAST_IF` alone only chooses an outgoing interface. Windows still
/// selects the source address, and Wintun's lower interface metric can make it
/// stamp `198.19.255.1` on packets that leave the physical NIC. Every outbound
/// socket must therefore bind this address before the interface option is set.
static LOCAL_IPV4: AtomicU32 = AtomicU32::new(0);

/// Clear the active physical-interface pin and its source address.
pub(crate) fn clear_pin() {
    INTERFACE_INDEX.store(0, Ordering::Relaxed);
    LOCAL_IPV4.store(0, Ordering::Relaxed);
}

/// Record the physical interface index and local IPv4 for the active session.
#[cfg(windows)]
fn set_pin(index: u32, local_ipv4: Ipv4Addr) {
    LOCAL_IPV4.store(u32::from(local_ipv4), Ordering::Relaxed);
    INTERFACE_INDEX.store(index, Ordering::Relaxed);
}

/// The physical NIC's local IPv4 address, if a TUN session pinned one.
///
/// Non-Windows builds never set a pin, so this always returns `None` there.
pub(crate) fn local_ipv4() -> Option<Ipv4Addr> {
    match LOCAL_IPV4.load(Ordering::Relaxed) {
        0 => None,
        address => Some(Ipv4Addr::from(address)),
    }
}

/// Interface index the next outbound socket must use, if TUN mode pinned one.
#[cfg(windows)]
pub(crate) fn interface_index() -> Option<u32> {
    match INTERFACE_INDEX.load(Ordering::Relaxed) {
        0 => None,
        index => Some(index),
    }
}

/// Clears the active pin unless the route that set it started successfully.
#[cfg(windows)]
pub(crate) struct PinGuard {
    committed: bool,
}

#[cfg(windows)]
impl PinGuard {
    pub(crate) fn new(index: u32, local_ipv4: Ipv4Addr) -> Self {
        set_pin(index, local_ipv4);
        Self { committed: false }
    }

    pub(crate) fn commit(&mut self) {
        self.committed = true;
    }
}

#[cfg(windows)]
impl Drop for PinGuard {
    fn drop(&mut self) {
        if !self.committed {
            clear_pin();
        }
    }
}

#[cfg(windows)]
fn pin<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    level: i32,
    option: i32,
    value: u32,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::setsockopt;

    let bytes = value.to_ne_bytes();
    // SAFETY: the descriptor belongs to `socket`, and `bytes` is a live
    // 4-byte value whose length is passed to the kernel.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            bytes.as_ptr(),
            bytes.len() as i32,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Pin an IPv4 TCP or UDP socket to the active physical interface.
#[cfg(windows)]
pub(crate) fn pin_ipv4<S: std::os::windows::io::AsRawSocket>(socket: &S) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP};

    match interface_index() {
        // IP_UNICAST_IF takes the interface index in network byte order.
        Some(index) => pin(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
        None => Ok(()),
    }
}

/// Pin an IPv6 TCP or UDP socket to the active physical interface.
#[cfg(windows)]
pub(crate) fn pin_ipv6<S: std::os::windows::io::AsRawSocket>(socket: &S) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_IPV6, IPV6_UNICAST_IF};

    match interface_index() {
        // IPV6_UNICAST_IF takes the interface index in host byte order.
        Some(index) => pin(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index),
        None => Ok(()),
    }
}

/// Pin an IPv4 socket on non-Windows builds: nothing to do.
#[cfg(not(windows))]
pub(crate) fn pin_ipv4<S>(_socket: &S) -> io::Result<()> {
    Ok(())
}

/// Pin an IPv6 socket on non-Windows builds: nothing to do.
#[cfg(not(windows))]
pub(crate) fn pin_ipv6<S>(_socket: &S) -> io::Result<()> {
    Ok(())
}
