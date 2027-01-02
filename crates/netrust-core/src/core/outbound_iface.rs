//! Physical-interface pinning for outbound tunnel sockets on Windows and Linux.
//!
//! TUN mode installs a `/32` bypass route for the tunnel server so the route
//! table points tunnel traffic at the physical gateway. A source-address bind
//! alone is not always enough on Windows: when the Wintun adapter has a
//! matching route, the OS can still select it for a socket. `IP_UNICAST_IF`
//! and `IPV6_UNICAST_IF` pin each upstream socket to the physical interface,
//! so the adapter can never capture the tunnel's own transport.
//!
//! On Linux the same helpers pin sockets with `SO_BINDTODEVICE`, so a
//! split-default TUN route cannot capture Direct traffic or the proxy
//! transport. The engine records the physical interface name and local IPv4
//! for the active TUN session. Outside TUN mode both values are unset and
//! every helper is a no-op.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;

/// Interface index of the active TUN session's physical NIC, or zero.
static INTERFACE_INDEX: AtomicU32 = AtomicU32::new(0);
/// Local IPv4 address of the same physical NIC, or zero when unset.
///
/// `IP_UNICAST_IF` alone only chooses an outgoing interface. Windows still
/// selects the source address, and Wintun's lower interface metric can make it
/// stamp `198.19.255.1` on packets that leave the physical NIC. Every outbound
/// socket must therefore bind this address before the interface option is set.
static LOCAL_IPV4: AtomicU32 = AtomicU32::new(0);
/// Physical interface name used for Linux `SO_BINDTODEVICE` pinning.
#[cfg(target_os = "linux")]
static INTERFACE_NAME: Mutex<Option<CString>> = Mutex::new(None);
/// Set after the first per-socket `SO_BINDTODEVICE` fallback warning.
#[cfg(target_os = "linux")]
static DEVICE_PIN_WARNED: AtomicBool = AtomicBool::new(false);

/// Clear the active physical-interface pin and its source address.
pub(crate) fn clear_pin() {
    INTERFACE_INDEX.store(0, Ordering::Relaxed);
    LOCAL_IPV4.store(0, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    {
        *INTERFACE_NAME
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
        DEVICE_PIN_WARNED.store(false, Ordering::Relaxed);
    }
}

/// Snapshot of the active physical-interface pin, used to roll back a failed
/// hot-switch preflight without disturbing the live route.
#[derive(Clone)]
pub(crate) struct PinSnapshot {
    local_ipv4: u32,
    #[cfg(windows)]
    interface_index: u32,
    #[cfg(target_os = "linux")]
    interface_name: Option<String>,
}

pub(crate) fn snapshot_pin() -> PinSnapshot {
    PinSnapshot {
        local_ipv4: LOCAL_IPV4.load(Ordering::Relaxed),
        #[cfg(windows)]
        interface_index: INTERFACE_INDEX.load(Ordering::Relaxed),
        #[cfg(target_os = "linux")]
        interface_name: INTERFACE_NAME
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(|name| name.to_str().ok())
            .map(str::to_owned),
    }
}

pub(crate) fn restore_pin(snapshot: PinSnapshot) {
    LOCAL_IPV4.store(snapshot.local_ipv4, Ordering::Relaxed);
    #[cfg(windows)]
    INTERFACE_INDEX.store(snapshot.interface_index, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    {
        *INTERFACE_NAME
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = snapshot
            .interface_name
            .and_then(|name| CString::new(name).ok());
    }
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
#[cfg(any(windows, target_os = "linux"))]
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

#[cfg(target_os = "linux")]
impl PinGuard {
    /// Record the physical source address and roll back both the source pin
    /// and interface name if TUN setup fails before commit.
    pub(crate) fn new_linux(local_ipv4: Ipv4Addr) -> Self {
        LOCAL_IPV4.store(u32::from(local_ipv4), Ordering::Relaxed);
        Self { committed: false }
    }

    pub(crate) fn commit(&mut self) {
        self.committed = true;
    }
}

#[cfg(any(windows, target_os = "linux"))]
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

/// Whether a destination needs the active physical-interface pin.
///
/// Loopback destinations keep the default local-stack binding so loopback DNS
/// resolvers and upstream proxies are never forced onto the physical NIC.
pub(crate) fn should_pin_destination(destination: IpAddr) -> bool {
    !destination.to_canonical().is_loopback()
}

/// Pin an IPv4 TCP or UDP socket to the active physical interface.
#[cfg(windows)]
pub(crate) fn pin_ipv4<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    destination: IpAddr,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP};

    if !should_pin_destination(destination) {
        return Ok(());
    }
    match interface_index() {
        // IP_UNICAST_IF takes the interface index in network byte order.
        Some(index) => pin(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
        None => Ok(()),
    }
}

/// Pin an IPv6 TCP or UDP socket to the active physical interface.
#[cfg(windows)]
pub(crate) fn pin_ipv6<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    destination: IpAddr,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_IPV6, IPV6_UNICAST_IF};

    if !should_pin_destination(destination) {
        return Ok(());
    }
    match interface_index() {
        // IPV6_UNICAST_IF takes the interface index in host byte order.
        Some(index) => pin(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index),
        None => Ok(()),
    }
}

/// Record the physical interface for Linux outbound socket pinning.
///
/// The TUN worker owns route installation, but the engine's own connector runs
/// in the GUI process. Binding the transport socket to the physical device
/// keeps the secondary/primary upstream out of `netrust0` even when a `/32`
/// bypass needs elevated privileges the GUI does not have.
#[cfg(target_os = "linux")]
pub(crate) fn set_interface_name(name: &str) -> io::Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name is empty",
        ));
    }
    let name = CString::new(trimmed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    let previous = {
        let mut guard = INTERFACE_NAME
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        guard.replace(name)
    };
    // Probe the option once on a throwaway UDP socket. If the kernel denies
    // SO_BINDTODEVICE, restore the previous name so callers fall back to
    // source binding.
    let probe = match std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        Ok(probe) => probe,
        Err(error) => {
            *INTERFACE_NAME
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = previous;
            return Err(error);
        }
    };
    if let Err(error) = bind_device(probe.as_raw_fd()) {
        *INTERFACE_NAME
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = previous;
        return Err(error);
    }
    DEVICE_PIN_WARNED.store(false, Ordering::Relaxed);
    Ok(())
}

/// Pin an IPv4 socket on Linux with `SO_BINDTODEVICE`; no-op on other targets.
#[cfg(target_os = "linux")]
pub(crate) fn pin_ipv4<S: std::os::fd::AsRawFd>(socket: &S, destination: IpAddr) -> io::Result<()> {
    if !should_pin_destination(destination) {
        return Ok(());
    }
    pin_best_effort(socket.as_raw_fd())
}

/// Pin an IPv6 socket on Linux with `SO_BINDTODEVICE`; no-op on other targets.
#[cfg(target_os = "linux")]
pub(crate) fn pin_ipv6<S: std::os::fd::AsRawFd>(socket: &S, destination: IpAddr) -> io::Result<()> {
    if !should_pin_destination(destination) {
        return Ok(());
    }
    pin_best_effort(socket.as_raw_fd())
}

#[cfg(target_os = "linux")]
fn pin_best_effort(fd: std::os::fd::RawFd) -> io::Result<()> {
    match bind_device(fd) {
        Ok(()) => Ok(()),
        Err(error) => {
            if !DEVICE_PIN_WARNED.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "[TUN] SO_BINDTODEVICE failed: {error}; falling back to source-address binding"
                );
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn bind_device(fd: std::os::fd::RawFd) -> io::Result<()> {
    let (name, length) = {
        let guard = INTERFACE_NAME
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(name) = guard.as_ref() else {
            return Ok(());
        };
        (name.clone(), name.as_bytes_with_nul().len())
    };
    // SAFETY: `fd` is owned by the caller's live socket, `name` is a live
    // NUL-terminated CString, and the length includes that terminator.
    let status = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            length as libc::socklen_t,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Pin an IPv4 socket on non-Linux, non-Windows builds: nothing to do.
#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) fn pin_ipv4<S>(_socket: &S, _destination: IpAddr) -> io::Result<()> {
    Ok(())
}

/// Pin an IPv6 socket on non-Linux, non-Windows builds: nothing to do.
#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) fn pin_ipv6<S>(_socket: &S, _destination: IpAddr) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn interface_name_validation_and_missing_probe_fall_back_cleanly() {
        clear_pin();
        assert!(set_interface_name("").is_err());
        assert!(set_interface_name("   ").is_err());
        assert!(set_interface_name("eth0\0evil").is_err());
        assert!(local_ipv4().is_none());
        assert!(set_interface_name("netrust-missing0").is_err());
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("udp socket");
        assert!(
            pin_ipv4(&socket, IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok(),
            "without a stored interface the pin is a no-op"
        );
    }

    #[test]
    fn loopback_destinations_skip_physical_pinning() {
        let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let loopback_v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let mapped_loopback = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(!should_pin_destination(loopback_v4));
        assert!(!should_pin_destination(loopback_v6));
        assert!(!should_pin_destination(mapped_loopback));
        assert!(should_pin_destination(IpAddr::V4(Ipv4Addr::new(
            192, 0, 2, 10
        ))));
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("udp socket");
        assert!(pin_ipv4(&socket, loopback_v4).is_ok());
        assert!(pin_ipv6(&socket, loopback_v6).is_ok());
    }
}
