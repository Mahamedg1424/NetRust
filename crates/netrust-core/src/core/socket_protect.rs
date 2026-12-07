//! Outbound socket protection hook for mobile VPN hosts.
//!
//! A desktop tunnel reaches the physical network directly, so every socket the
//! engine opens is already outside the TUN. Android is different: once
//! `VpnService` installs the VPN, an unguarded engine socket can be routed back
//! into the VPN and loop through the tunnel that owns it. The host must call
//! `VpnService.protect(fd)` on each outbound descriptor before `connect`.
//!
//! This module keeps that platform call injectable without a JNI dependency in
//! the engine: an embedder installs one [`SocketProtector`] at startup and the
//! engine consults it around every socket it creates itself (direct dials,
//! proxy-control connections, host checks, and the QUIC/DNS socket). Protocol
//! transports that own their sockets internally stay outside this hook and are
//! documented at their call sites.

use std::sync::{Arc, OnceLock};

/// Protects an outbound socket from the VPN routing table.
///
/// The implementation is expected to forward to `VpnService.protect(fd)` and
/// report whether the platform accepted the descriptor.
pub trait SocketProtector: Send + Sync {
    /// Protect `fd`; `false` means the platform refused it.
    fn protect_fd(&self, fd: i32) -> bool;
}

/// Desktop default: sockets are already outside any tunnel.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSocketProtector;

impl SocketProtector for NoopSocketProtector {
    fn protect_fd(&self, _fd: i32) -> bool {
        true
    }
}

static PROTECTOR: OnceLock<Arc<dyn SocketProtector>> = OnceLock::new();

/// Install the process-wide protector.
///
/// Returns `false` when a protector is already installed; the first one wins so
/// an embedder cannot swap the hook while connections are in flight.
pub fn install_socket_protector(protector: Arc<dyn SocketProtector>) -> bool {
    PROTECTOR.set(protector).is_ok()
}

/// The installed protector, if the host installed one.
pub fn socket_protector() -> Option<&'static Arc<dyn SocketProtector>> {
    PROTECTOR.get()
}

/// Whether an injected protector is active.
pub fn protection_enabled() -> bool {
    PROTECTOR.get().is_some()
}

/// Protect one raw descriptor before it starts routing traffic.
///
/// Without an installed protector this is a no-op success; the no-op
/// [`NoopSocketProtector`] is equivalent to leaving the socket alone.
pub fn protect_fd(fd: i32) -> std::io::Result<()> {
    protect_with(PROTECTOR.get().map(|protector| protector.as_ref()), fd)
}

/// Apply one protector decision. Keeping this pure lets the fail-closed
/// contract be tested without installing a process-wide hook.
fn protect_with(protector: Option<&dyn SocketProtector>, fd: i32) -> std::io::Result<()> {
    match protector {
        Some(protector) if !protector.protect_fd(fd) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("the socket protector rejected file descriptor {fd}"),
        )),
        _ => Ok(()),
    }
}

/// Protect a socket that has not started connecting yet.
///
/// Fails closed: on Android an unprotected socket would loop back into the
/// TUN, so a rejected descriptor is an error rather than a silent bypass.
#[cfg(unix)]
pub(crate) fn guard_socket<S: std::os::fd::AsRawFd + ?Sized>(socket: &S) -> std::io::Result<()> {
    protect_fd(socket.as_raw_fd())
}

/// Protect one socket and return the host's raw boolean decision.
///
/// Unlike guard_socket, this reports the protector's own true/false result so
/// callers can log that a descriptor was actually accepted before the first
/// packet is sent.
#[cfg(unix)]
pub(crate) fn protect_socket<S: std::os::fd::AsRawFd + ?Sized>(socket: &S) -> bool {
    match PROTECTOR.get() {
        Some(protector) => protector.protect_fd(socket.as_raw_fd()),
        None => true,
    }
}

/// Non-Unix platforms have no file descriptors to protect.
#[cfg(not(unix))]
pub(crate) fn guard_socket<S: ?Sized>(_socket: &S) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_protector_accepts_every_descriptor() {
        let protector = NoopSocketProtector;
        assert!(protector.protect_fd(-1));
        assert!(protector.protect_fd(0));
        assert!(protector.protect_fd(i32::MAX));
    }

    #[test]
    fn unprotected_fd_is_accepted() {
        // No host installed a protector in this test binary.
        assert!(protect_fd(7).is_ok());
        assert!(protect_with(None, 7).is_ok());
    }

    /// Rejects one descriptor, accepting everything else.
    struct Rejecting(i32);

    impl SocketProtector for Rejecting {
        fn protect_fd(&self, fd: i32) -> bool {
            fd != self.0
        }
    }

    #[test]
    fn a_rejected_descriptor_fails_closed() {
        let protector = Rejecting(9);
        assert!(super::protect_with(Some(&protector), 8).is_ok());
        let error = super::protect_with(Some(&protector), 9).expect_err("rejected fd");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains('9'));
    }

    #[test]
    fn an_accepting_protector_leaves_the_socket_alone() {
        assert!(super::protect_with(Some(&NoopSocketProtector), 5).is_ok());
    }
}
