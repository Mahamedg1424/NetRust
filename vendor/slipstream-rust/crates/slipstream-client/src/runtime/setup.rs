use crate::error::ClientError;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
#[cfg(target_os = "android")]
use std::os::unix::io::AsRawFd;
use tokio::net::{lookup_host, TcpListener as TokioTcpListener, UdpSocket as TokioUdpSocket};
use tracing::warn;

/// QUIC MTU used when the embedding application does not request one.
pub(crate) const DEFAULT_MTU: u16 = 1200;
/// Smallest QUIC datagram picoquic can put on the wire (its enforced floor).
pub(crate) const MIN_DNS_MTU: u32 = 129;

pub(crate) fn compute_mtu(domain_len: usize) -> Result<u32, ClientError> {
    if domain_len >= 240 {
        return Err(ClientError::new(
            "Domain name is too long for DNS transport",
        ));
    }
    let mtu = ((240.0 - domain_len as f64) / 1.6) as u32;
    if mtu < MIN_DNS_MTU {
        return Err(ClientError::new(format!(
            "Domain name leaves only {mtu} bytes per DNS query; at least {MIN_DNS_MTU} are required"
        )));
    }
    Ok(mtu)
}

/// Requested/default MTU capped by the domain's DNS QNAME budget.
pub(crate) fn effective_mtu(requested: Option<u16>, domain_len: usize) -> Result<u32, ClientError> {
    let framing_mtu = compute_mtu(domain_len)?;
    let requested = u32::from(requested.unwrap_or(DEFAULT_MTU)).max(MIN_DNS_MTU);
    Ok(requested.min(framing_mtu))
}

pub(crate) async fn bind_udp_socket(
    physical_bind_ipv4: Option<Ipv4Addr>,
) -> Result<TokioUdpSocket, ClientError> {
    let bind_addr = match physical_bind_ipv4 {
        // TUN mode: pin DNS/QUIC packets to the physical NIC address.
        Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, 0)),
        None => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    };
    bind_udp_socket_addr(bind_addr)
}

pub(crate) async fn bind_tcp_listener(
    host: &str,
    port: u16,
) -> Result<TokioTcpListener, ClientError> {
    let addrs: Vec<SocketAddr> = lookup_host((host, port)).await.map_err(map_io)?.collect();
    if addrs.is_empty() {
        return Err(ClientError::new(format!(
            "No addresses resolved for {}:{}",
            host, port
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        match bind_tcp_listener_addr(addr) {
            Ok(listener) => return Ok(listener),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ClientError::new(format!("Failed to bind TCP listener on {}:{}", host, port))
    }))
}

fn bind_tcp_listener_addr(addr: SocketAddr) -> Result<TokioTcpListener, ClientError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(map_io)?;
    #[cfg(not(windows))]
    if let Err(err) = socket.set_reuse_address(true) {
        warn!("Failed to enable SO_REUSEADDR on {}: {}", addr, err);
    }
    if let SocketAddr::V6(_) = addr {
        if let Err(err) = socket.set_only_v6(false) {
            warn!(
                "Failed to enable dual-stack TCP listener on {}: {}",
                addr, err
            );
        }
    }
    let sock_addr = SockAddr::from(addr);
    socket.bind(&sock_addr).map_err(map_io)?;
    socket.listen(1024).map_err(map_io)?;
    socket.set_nonblocking(true).map_err(map_io)?;
    let std_listener: std::net::TcpListener = socket.into();
    TokioTcpListener::from_std(std_listener).map_err(map_io)
}

fn bind_udp_socket_addr(addr: SocketAddr) -> Result<TokioUdpSocket, ClientError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(map_io)?;
    if let SocketAddr::V6(_) = addr {
        if let Err(err) = socket.set_only_v6(false) {
            warn!(
                "Failed to enable dual-stack UDP socket on {}: {}",
                addr, err
            );
        }
    }
    let sock_addr = SockAddr::from(addr);
    socket.bind(&sock_addr).map_err(map_io)?;

    // DNS-tunnel bursts arrive in large, bursty groups. The OS defaults are
    // often 212 KiB; raise both directions so 190 ms+ paths do not drop polls.
    const UDP_BUFFER_BYTES: usize = 2 * 1024 * 1024;
    if let Err(err) = socket.set_recv_buffer_size(UDP_BUFFER_BYTES) {
        warn!("Failed to raise UDP receive buffer: {}", err);
    }
    if let Err(err) = socket.set_send_buffer_size(UDP_BUFFER_BYTES) {
        warn!("Failed to raise UDP send buffer: {}", err);
    }

    // CRITICAL: On Android, protect the UDP socket BEFORE setting non-blocking
    // and converting to tokio. This prevents the VPN from capturing DNS queries
    // to the resolver, which would create a routing loop.
    #[cfg(target_os = "android")]
    {
        let fd = socket.as_raw_fd();
        info!("Protecting UDP socket fd={} for DNS queries", fd);
        if !crate::android::protect_socket(fd) {
            return Err(ClientError::new(
                "Failed to protect UDP socket - DNS queries will fail due to routing loop",
            ));
        }
        info!("UDP socket fd={} protected successfully", fd);
    }

    socket.set_nonblocking(true).map_err(map_io)?;
    let std_socket: std::net::UdpSocket = socket.into();
    TokioUdpSocket::from_std(std_socket).map_err(map_io)
}

pub(crate) fn map_io(err: std::io::Error) -> ClientError {
    ClientError::new(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_mtu_never_exceeds_the_dns_qname_budget() {
        // `ms.khartoshtop.qzz.io` is 21 characters: (240 - 21) / 1.6 = 136.
        assert_eq!(effective_mtu(None, 21).expect("default"), 136);
        assert_eq!(effective_mtu(Some(1400), 21).expect("requested"), 136);
        assert_eq!(effective_mtu(Some(256), 21).expect("lower"), 136);
        assert_eq!(
            effective_mtu(Some(120), 21).expect("floor"),
            MIN_DNS_MTU,
            "requests below picoquic's floor are raised, never sent as-is"
        );

        // The domain must leave enough room for picoquic's minimum datagram.
        assert!(effective_mtu(None, 60).is_err());
    }
}
