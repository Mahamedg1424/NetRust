#[cfg(feature = "openssl-vendored")]
#[allow(unused_imports)]
use openssl_sys as _;
use slipstream_core::HostPort;

pub mod picoquic;
pub mod runtime;

mod net;
pub use net::{sockaddr, sockaddr_storage};

pub use picoquic::get_pacing_rate;
pub use picoquic::get_rtt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ResolverMode {
    Recursive = 1,
    Authoritative = 2,
}

#[derive(Debug, Clone)]
pub struct ResolverSpec {
    pub resolver: HostPort,
    pub mode: ResolverMode,
}

#[derive(Debug)]
pub struct ClientConfig<'a> {
    pub tcp_listen_host: &'a str,
    pub tcp_listen_port: u16,
    pub resolvers: &'a [ResolverSpec],
    pub domain: &'a str,
    pub cert: Option<&'a str>,
    pub congestion_control: Option<&'a str>,
    /// Optional QUIC MTU for the tunnel. `None` uses the client default; the
    /// effective value is capped by what one DNS QNAME can carry for `domain`,
    /// because every QUIC datagram must fit a single query.
    pub mtu: Option<u16>,
    pub gso: bool,
    pub keep_alive_interval: usize,
    pub debug_poll: bool,
    pub debug_streams: bool,
    pub idle_poll_interval_ms: u64,
    pub idle_timeout_ms: u64,
    /// Bind the tunnel's UDP socket to this IPv4 address (TUN mode physical
    /// interface) instead of the wildcard address, so DNS-framed QUIC packets
    /// never loop back into the virtual interface.
    pub physical_bind_ipv4: Option<std::net::Ipv4Addr>,
    /// Cooperative shutdown flag polled by the client loop (None disables it).
    pub shutdown: Option<&'a std::sync::atomic::AtomicBool>,
}

pub use runtime::{
    abort_stream_bidi, configure_quic, configure_quic_with_custom, sockaddr_storage_to_socket_addr,
    socket_addr_to_storage, take_crypto_errors, take_stateless_packet_for_cid,
    write_stream_or_reset, QuicGuard, SLIPSTREAM_FILE_CANCEL_ERROR, SLIPSTREAM_INTERNAL_ERROR,
};
