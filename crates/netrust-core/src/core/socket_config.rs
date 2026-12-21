//! TCP socket options shared by listeners and outbound dials.
//!
//! Nagle's algorithm and half-open peer detection are both visible in a
//! multi-hop proxy: small protocol frames must not wait for an ACK, and a
//! dead Wi-Fi/mobile link should be noticed by the kernel instead of holding
//! a relay slot until an application timeout. Keep the policy in one place so
//! accepted listener sockets and outbound proxy sockets do not drift.

use std::io;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

/// Idle time before the kernel starts probing a silent TCP peer during an
/// active tunnel. Thirty seconds catches a dead mobile NAT before the browser's
/// own multi-minute request timeout.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
/// Interval between keepalive probes once probing starts.
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Consecutive missed probes that declare the peer unreachable (~70 s total).
#[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
const TCP_KEEPALIVE_RETRIES: u32 = 4;
/// Linux/Android abort unacknowledged data after this bound even while
/// keepalive is pending. Best-effort because desktop kernels differ.
#[cfg(any(target_os = "android", target_os = "linux"))]
const TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);

/// Apply low-latency and liveness options to one connected TCP stream.
///
/// `TCP_NODELAY` is required for the protocol handshake and the relay. The
/// keepalive settings are best-effort by design: a platform that does not
/// support one of them should not turn a working tunnel into a connection
/// failure.
pub(crate) fn configure_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let socket = SockRef::from(stream);
    #[allow(unused_mut)]
    let mut keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    #[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
    {
        keepalive = keepalive.with_retries(TCP_KEEPALIVE_RETRIES);
    }
    if let Err(error) = socket.set_tcp_keepalive(&keepalive) {
        return Err(error);
    }
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        // Optional on older Android kernels. A refused socket option keeps the
        // already-configured keepalive/nodelay path usable.
        let _ = socket.set_tcp_user_timeout(Some(TCP_USER_TIMEOUT));
    }
    Ok(())
}

/// Apply [`configure_tcp`] without surfacing an unsupported keepalive option.
///
/// `TCP_NODELAY` is still attempted first. Callers on the accept path must not
/// drop a client because the host kernel cannot configure a keepalive timer.
pub(crate) fn configure_tcp_best_effort(stream: &TcpStream) {
    let _ = configure_tcp(stream);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_policy_matches_the_long_session_contract() {
        assert_eq!(TCP_KEEPALIVE_INTERVAL, Duration::from_secs(10));
        assert_eq!(TCP_KEEPALIVE_IDLE, Duration::from_secs(30));
        #[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
        assert_eq!(TCP_KEEPALIVE_RETRIES, 4);
        #[cfg(any(target_os = "android", target_os = "linux"))]
        assert_eq!(TCP_USER_TIMEOUT, Duration::from_secs(30));
    }
}
