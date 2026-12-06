mod debug;
mod path;
mod poll;
mod probe;
mod resolver;
mod response;

// The client loop is latency-bound by the DNS round trip. Keep the demand
// window large enough to avoid starving high-RTT paths, but paced: 64/128
// packet bursts caused loss on 190 ms+ links. The server keeps its own
// smaller constants.
pub(crate) const CLIENT_PACKET_LOOP_SEND_MAX: usize = 16;
pub(crate) const CLIENT_PACKET_LOOP_RECV_MAX: usize = 24;
pub(crate) const CLIENT_MAX_POLL_BURST: usize = 32;

pub(crate) use debug::maybe_report_debug;
pub(crate) use path::{add_paths, refresh_resolver_path, resolver_mode_to_c};
pub(crate) use poll::{expire_inflight_polls, send_poll_queries};
pub(crate) use probe::{probe_resolvers, PROBE_TIMEOUT_MS};
pub(crate) use resolver::{
    reset_resolver_path, resolve_resolvers, same_endpoint, sockaddr_storage_to_socket_addr,
    ResolverState, SocketFamily,
};
pub(crate) use response::{handle_dns_response, DnsResponseContext};
