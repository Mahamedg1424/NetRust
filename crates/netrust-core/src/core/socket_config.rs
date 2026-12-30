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
use tokio::net::{TcpStream, UdpSocket};

/// Idle time before the kernel starts probing a silent TCP peer during an
/// active tunnel. Thirty seconds catches a dead mobile NAT before the browser's
/// own multi-minute request timeout.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
/// Interval between keepalive probes once probing starts.
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Consecutive missed probes that declare the peer unreachable (~70 s total).
/// Windows 10 1709+ accepts `TCP_KEEPCNT`; older kernels keep their default
/// retry count (the fallback below still replaces the two-hour idle default).
#[cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    windows
))]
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
    #[cfg(windows)]
    {
        // socket2 programs Windows keepalive with SIO_KEEPALIVE_VALS (idle +
        // interval). Retry count is a separate TCP_KEEPCNT option that older
        // Windows builds reject; do not let that turn every dial into an
        // error. Fall back to the idle/interval pair so the 2-hour default
        // never survives into a long-lived tunnel.
        let with_retries = keepalive.clone().with_retries(TCP_KEEPALIVE_RETRIES);
        if socket.set_tcp_keepalive(&with_retries).is_err() {
            socket.set_tcp_keepalive(&keepalive)?;
        }
    }
    #[cfg(not(windows))]
    {
        socket.set_tcp_keepalive(&keepalive)?;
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

/// Best-effort UDP socket tuning: larger kernel buffers and low-delay TOS on
/// IPv4. Every option is optional and errors are ignored so a constrained
/// Android or Windows kernel never turns a bind into a failure.
pub(crate) const UDP_SOCKET_BUFFER_BYTES: usize = 512 * 1024;
#[cfg(unix)]
pub(crate) const UDP_LOW_DELAY_TOS: i32 = 0x10;

pub(crate) fn configure_udp_best_effort(socket: &UdpSocket) {
    let sock = SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUFFER_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUFFER_BYTES);
    #[cfg(unix)]
    {
        if socket.local_addr().is_ok_and(|address| address.is_ipv4()) {
            use std::os::fd::AsRawFd;
            let tos = UDP_LOW_DELAY_TOS;
            // SAFETY: `socket` owns a live descriptor for this call and
            // `setsockopt` copies one `c_int` from `&tos`.
            unsafe {
                let _ = libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    &tos as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_policy_matches_the_long_session_contract() {
        assert_eq!(TCP_KEEPALIVE_INTERVAL, Duration::from_secs(10));
        assert_eq!(TCP_KEEPALIVE_IDLE, Duration::from_secs(30));
        #[cfg(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            windows
        ))]
        assert_eq!(TCP_KEEPALIVE_RETRIES, 4);
        #[cfg(any(target_os = "android", target_os = "linux"))]
        assert_eq!(TCP_USER_TIMEOUT, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn configure_tcp_enables_nodelay_and_bounded_keepalive_on_real_socket() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("local address");
        let (client, accepted) = tokio::join!(TcpStream::connect(address), async {
            listener.accept().await.expect("accept").0
        });
        let client = client.expect("connect loopback");
        configure_tcp(&accepted).expect("configure accepted socket");
        configure_tcp(&client).expect("configure client socket");
        for stream in [&accepted, &client] {
            let socket = SockRef::from(stream);
            assert!(socket.tcp_nodelay().expect("read nodelay"));
            assert!(socket.keepalive().expect("read keepalive"));
            #[cfg(any(target_os = "android", target_os = "linux", target_os = "macos"))]
            {
                assert_eq!(
                    socket.tcp_keepalive_time().expect("read keepalive idle"),
                    TCP_KEEPALIVE_IDLE
                );
                assert_eq!(
                    socket
                        .tcp_keepalive_interval()
                        .expect("read keepalive interval"),
                    TCP_KEEPALIVE_INTERVAL
                );
                assert_eq!(
                    socket
                        .tcp_keepalive_retries()
                        .expect("read keepalive retries"),
                    TCP_KEEPALIVE_RETRIES
                );
            }
        }
    }

    #[tokio::test]
    async fn configure_udp_best_effort_succeeds_on_loopback() {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback udp");
        configure_udp_best_effort(&socket);
        assert!(socket.local_addr().is_ok());
    }
}
