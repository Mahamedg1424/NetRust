mod debug;
mod path;
mod poll;
mod probe;
mod resolver;
mod response;

// The client loop is latency-bound by the DNS round trip. A burst of 10
// packets keeps only ~12 KiB in flight per resolver (about 2 Mbps at a 50 ms
// RTT), so allow a much larger demand window. The server keeps its own
// smaller constants.
pub(crate) const CLIENT_PACKET_LOOP_SEND_MAX: usize = 64;
pub(crate) const CLIENT_PACKET_LOOP_RECV_MAX: usize = 64;
pub(crate) const CLIENT_MAX_POLL_BURST: usize = 128;

pub(crate) use debug::maybe_report_debug;
pub(crate) use path::{add_paths, refresh_resolver_path, resolver_mode_to_c};
pub(crate) use poll::{expire_inflight_polls, send_poll_queries};
pub(crate) use probe::{probe_resolvers, PROBE_TIMEOUT_MS};
pub(crate) use resolver::{
    reset_resolver_path, resolve_resolvers, same_endpoint, sockaddr_storage_to_socket_addr,
    ResolverState, SocketFamily,
};
pub(crate) use response::{handle_dns_response, DnsResponseContext};
