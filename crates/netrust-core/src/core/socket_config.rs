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

/// Idle time before the kernel starts probing a silent TCP peer.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(45);
/// Interval between keepalive probes once probing starts.
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Apply low-latency and liveness options to one connected TCP stream.
///
/// `TCP_NODELAY` is required for the protocol handshake and the relay. The
/// keepalive settings are best-effort by design: a platform that does not
/// support one of them should not turn a working tunnel into a connection
/// failure.
pub(crate) fn configure_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let socket = SockRef::from(stream);
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(TCP_KEEPALIVE_IDLE)
            .with_interval(TCP_KEEPALIVE_INTERVAL),
    )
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
        assert_eq!(TCP_KEEPALIVE_INTERVAL, Duration::from_secs(30));
        assert_eq!(TCP_KEEPALIVE_IDLE, Duration::from_secs(45));
    }
}
