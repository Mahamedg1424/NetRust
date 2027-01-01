//! DNS interception and answer filtering for TUN mode.
//!
//! Direct L3 bridge converts every UDP port-53 packet that reaches the TUN into one
//! DNS-over-TCP stream to [`crate::core::tun_mode::DNS_ADDRESS`], which is the
//! local mixed SOCKS5 listener. The listener recognises that destination and
//! hands the connection here instead of opening a tunnel.
//!
//! Two things happen in one place:
//!
//! 1. `ProxyIpv4Only` rules answer `AAAA` with an empty `NOERROR` and
//!    `ProxyIpv6Only` rules answer `A` the same way, so the browser strictly
//!    uses the address family the rule allows instead of retrying the other
//!    one and closing the socket.
//! 2. Everything else is forwarded upstream over DNS-over-TCP **through the
//!    tunnel**, so answers are real records. The previous fake-IP resolver
//!    mapped every name to `198.18.0.0/15`; a rule that re-resolved its target
//!    locally then dialed a fake address, which the upstream could not reach
//!    and the browser reported as `ERR_CONNECTION_CLOSED`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;

use crate::core::dns_cache::{CacheRefresh, DnsCache};
use crate::core::socket_config;
use crate::core::xray_engine::{BoxedStream, EventSender, OutboundConnector, Target};
use crate::models::{LogLevel, RouteAction, RoutingPolicyHandle};

/// UDP/TCP port every forwarded DNS message uses.
pub const DNS_PORT: u16 = 53;
/// DNS record type `A`.
pub const TYPE_A: u16 = 1;
/// DNS record type `AAAA`.
pub const TYPE_AAAA: u16 = 28;
/// Largest DNS message the interceptor accepts or relays (RFC 1035 limit).
const MAX_MESSAGE: usize = 65_535;
/// Bound on one upstream exchange so a blackholed resolver never wedges a
/// browser's lookup for the engine's whole lifetime.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// A pooled DNS-over-TCP stream is reused only if it answers promptly. A
/// half-open idle stream fails this short budget, is discarded, and the query
/// retries once on a fresh connection instead of stalling the browser for the
/// full upstream timeout and returning a cascading SERVFAIL.
const DNS_POOL_REUSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Idle bound on an intercepted DNS-over-TCP client stream so a dead TUN flow
/// releases its listener slot instead of holding it for the whole session.
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Start the secondary resolver only after the primary has had this long to
/// answer. Healthy primary resolvers almost always win before this fires.
const DNS_RACE_STAGGER: Duration = Duration::from_millis(25);
/// Bound on concurrent background stale refreshes across all sessions.
const DNS_REFRESH_CONCURRENCY: usize = 8;
/// Bound on concurrent resolver races across all intercepted connections.
///
/// A browser opening many tabs can start dozens of lookups at once; queueing
/// them here prevents an unbounded fan-out of upstream DNS-over-TCP dials and
/// cascading SERVFAIL responses.
const DNS_RACE_CONCURRENCY: usize = 32;
/// Maximum time one lookup waits for a resolver-race permit.
const DNS_RACE_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum spacing between duplicate short-circuit warning log lines.
const UPSTREAM_FAILURE_WARNING_INTERVAL: Duration = Duration::from_secs(30);
/// Reads sound one framed message per syscall in the common case.
const READ_CHUNK: usize = 4 * 1024;

static DNS_REFRESH_LIMITER: OnceLock<Arc<Semaphore>> = OnceLock::new();
static DNS_RACE_LIMITER: OnceLock<Arc<Semaphore>> = OnceLock::new();
static UPSTREAM_FAILURE_WARNING: OnceLock<std::sync::Mutex<WarningLimiter>> = OnceLock::new();

#[derive(Default)]
struct WarningLimiter {
    last: Option<Instant>,
}

impl WarningLimiter {
    fn allow(&mut self, now: Instant, interval: Duration) -> bool {
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < interval)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}

fn allow_upstream_failure_warning(now: Instant) -> bool {
    UPSTREAM_FAILURE_WARNING
        .get_or_init(|| std::sync::Mutex::new(WarningLimiter::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .allow(now, UPSTREAM_FAILURE_WARNING_INTERVAL)
}

fn refresh_limiter() -> Arc<Semaphore> {
    Arc::clone(
        DNS_REFRESH_LIMITER.get_or_init(|| Arc::new(Semaphore::new(DNS_REFRESH_CONCURRENCY))),
    )
}

fn race_limiter() -> Arc<Semaphore> {
    Arc::clone(DNS_RACE_LIMITER.get_or_init(|| Arc::new(Semaphore::new(DNS_RACE_CONCURRENCY))))
}

/// The routing decisions the interceptor applies to DNS answers.
#[derive(Clone, Debug)]
pub struct DnsIntercept {
    /// Interception endpoint reachable inside the TUN (`198.18.0.1:53`).
    pub address: Ipv4Addr,
    /// Primary resolver the forwarded queries go to, reached over TCP through
    /// the tunnel so the lookup never leaks to the physical network.
    pub upstream: IpAddr,
    /// Fallback resolver tried when the primary connection or exchange fails.
    pub upstream_secondary: IpAddr,
    /// Live pre-parsed rules that decide routing and suppressed records.
    pub policy: RoutingPolicyHandle,
    /// Bounded TTL cache shared by every DNS connection of this session.
    pub cache: Arc<DnsCache>,
    /// One idle upstream DNS-over-TCP stream per resolver, shared across
    /// short-lived Direct L3 bridge client connections so sequential queries reuse
    /// the existing tunnel handshake instead of opening a fresh VLESS/WS/TLS
    /// connection for every lookup.
    pub upstream_pool: Arc<DnsUpstreamPool>,
    /// Optional per-domain resolver overrides (Split DNS).
    pub split_dns: Vec<crate::models::SplitDnsRule>,
}

/// Bounded idle pool for upstream DNS-over-TCP streams.
pub struct DnsUpstreamPool {
    primary: Mutex<Option<BoxedStream>>,
    secondary: Mutex<Option<BoxedStream>>,
}

impl DnsUpstreamPool {
    pub fn new() -> Self {
        Self {
            primary: Mutex::new(None),
            secondary: Mutex::new(None),
        }
    }

    async fn take_primary(&self) -> Option<BoxedStream> {
        self.primary.lock().await.take()
    }

    async fn put_primary(&self, stream: BoxedStream) {
        let mut slot = self.primary.lock().await;
        if slot.is_none() {
            *slot = Some(stream);
        }
    }

    async fn take_secondary(&self) -> Option<BoxedStream> {
        self.secondary.lock().await.take()
    }

    async fn put_secondary(&self, stream: BoxedStream) {
        let mut slot = self.secondary.lock().await;
        if slot.is_none() {
            *slot = Some(stream);
        }
    }
}

impl Default for DnsUpstreamPool {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for DnsUpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsUpstreamPool").finish_non_exhaustive()
    }
}

impl DnsIntercept {
    /// Whether this connection is the intercepted DNS endpoint.
    pub fn owns(&self, host: &str, port: u16) -> bool {
        port == DNS_PORT && host.parse::<Ipv4Addr>().is_ok_and(|ip| ip == self.address)
    }

    /// Resolver override selected by the first matching enabled Split DNS
    /// rule, if any.
    pub fn split_server_for(&self, host: &str) -> Option<IpAddr> {
        self.split_dns
            .iter()
            .find(|rule| rule.matches(host))
            .and_then(crate::models::SplitDnsRule::resolver)
    }
}

/// Resolve one name through the configured remote resolver by dialing it
/// through the tunnel with [`OutboundConnector::connect_service`]. This never
/// touches the local OS resolver, and every dial/exchange is bounded by
/// `budget` so a blackholed resolver cannot stall a connection.
pub(crate) async fn resolve_via_connector(
    connector: &Arc<dyn OutboundConnector>,
    host: &str,
    resolver: IpAddr,
    qtype: u16,
    budget: Duration,
) -> Result<Vec<IpAddr>, String> {
    let id = crate::core::dns::next_id();
    let query = crate::core::dns::build_query(id, host, qtype)
        .map_err(|error| format!("invalid remote DNS query: {error}"))?;
    let target = Target::new(resolver.to_string(), DNS_PORT).map_err(|error| error.message)?;
    let framed = frame(&query)?;
    let exchange = async {
        let mut stream = connector
            .connect_service(&target)
            .await
            .map_err(|error| format!("remote DNS connect failed: {}", error.message))?;
        stream
            .write_all(&framed)
            .await
            .map_err(|error| format!("remote DNS write failed: {error}"))?;
        stream
            .flush()
            .await
            .map_err(|error| format!("remote DNS flush failed: {error}"))?;
        let mut pending = Vec::new();
        let mut chunk = [0u8; READ_CHUNK];
        let response = read_frame(&mut stream, &mut pending, &mut chunk)
            .await
            .map_err(|error| format!("remote DNS read failed: {error}"))?
            .ok_or_else(|| String::from("remote DNS resolver closed the connection"))?;
        crate::core::dns::parse_response(&response, id, qtype)
            .map_err(|error| format!("remote DNS response was invalid: {error}"))
    };
    match timeout(budget, exchange).await {
        Ok(result) => result,
        Err(_) => Err(String::from("remote DNS lookup timed out")),
    }
}

/// One parsed question section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// Lowercase name without the trailing root dot.
    pub name: String,
    pub query_type: u16,
    pub query_class: u16,
    /// Byte offset just past the question (QNAME + QTYPE + QCLASS).
    pub end: usize,
}

/// Parse the first question of a DNS message.
///
/// Only the leading question is inspected: a query carries exactly one in
/// practice, and compression pointers inside a question are refused rather than
/// followed, so a hostile packet cannot make this loop.
pub fn parse_question(message: &[u8]) -> Option<Question> {
    if message.len() < 12 {
        return None;
    }
    let question_count = u16::from_be_bytes([message[4], message[5]]);
    if question_count == 0 {
        return None;
    }
    let mut offset = 12;
    let mut name = String::new();
    loop {
        let length = *message.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length & 0xC0 != 0 || length > 63 {
            // Compression pointers and reserved label kinds are not valid in a
            // question; refusing keeps the parser bounded and total.
            return None;
        }
        let label = message.get(offset..offset + length)?;
        offset += length;
        let label = std::str::from_utf8(label).ok()?;
        if label.is_empty() || !label.is_ascii() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&label.to_ascii_lowercase());
        if name.len() > 253 {
            return None;
        }
    }
    if name.is_empty() {
        return None;
    }
    let query_type = u16::from_be_bytes([*message.get(offset)?, *message.get(offset + 1)?]);
    let query_class = u16::from_be_bytes([*message.get(offset + 2)?, *message.get(offset + 3)?]);
    offset += 4; // QTYPE + QCLASS
    Some(Question {
        name,
        query_type,
        query_class,
        end: offset,
    })
}

/// Whether `query_type` must be answered empty for the rule's action.
pub fn suppresses(query_type: u16, action: RouteAction) -> bool {
    match action {
        RouteAction::ProxyIpv4Only | RouteAction::Direct => query_type == TYPE_AAAA,
        RouteAction::ProxyIpv6Only => query_type == TYPE_A,
        _ => false,
    }
}

/// Empty `NOERROR` answer that echoes the question section.
///
/// Browsers treat a successful, zero-answer response as "this name has no
/// record of that type" and use the other family immediately, instead of
/// waiting for the rejected family to time out.
pub fn empty_answer(message: &[u8]) -> Option<Vec<u8>> {
    let question = parse_question(message)?;
    let mut response = Vec::with_capacity(question.end);
    let flags = message_flags(message, 0);
    response.extend_from_slice(&message[..2]);
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0; 6]);
    response.extend_from_slice(&message[12..question.end]);
    Some(response)
}

/// `SERVFAIL` answer so the caller retries elsewhere instead of caching a
/// bogus empty answer.
pub fn servfail(message: &[u8]) -> Option<Vec<u8>> {
    let question = parse_question(message)?;
    let mut response = Vec::with_capacity(question.end);
    let flags = message_flags(message, 2);
    response.extend_from_slice(&message[..2]);
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0; 6]);
    response.extend_from_slice(&message[12..question.end]);
    Some(response)
}

/// Response flags: `QR` set, the query's `RD` copied, `RA` set and `rcode`.
fn message_flags(message: &[u8], rcode: u16) -> u16 {
    let request = u16::from_be_bytes([message[2], message[3]]);
    0x8000 | (request & 0x0100) | 0x0080 | (rcode & 0x000F)
}

/// Answer one intercepted DNS-over-TCP session until the client closes it.
///
/// Frames are the RFC 1035 2-byte length prefix followed by the message, which
/// is what Direct L3 bridge writes for `ArgDns::OverTcp`.
pub(crate) async fn serve_stream(
    stream: &mut TcpStream,
    intercept: &DnsIntercept,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
) -> Result<(), String> {
    socket_config::configure_tcp_best_effort(stream);
    serve_stream_io(stream, intercept, connector, events).await
}

/// Serve DNS-over-TCP on any async stream (the Direct L3 Bridge feeds an
/// `IpStackTcpStream` here instead of a loopback socket).
pub(crate) async fn serve_stream_io<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    intercept: &DnsIntercept,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
) -> Result<(), String> {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];

    loop {
        let frame = timeout(
            CLIENT_IDLE_TIMEOUT,
            read_frame(stream, &mut pending, &mut chunk),
        )
        .await
        .map_err(|_| String::from("DNS client idle timeout"))?
        .map_err(|error| format!("DNS read failed: {error}"))?;
        let Some(message) = frame else {
            return Ok(());
        };
        let Some(response) = answer_message(&message, intercept, connector, events).await else {
            return Err(String::from("DNS query was too short to answer"));
        };
        write_frame(stream, &response).await?;
    }
}

/// Resolve one raw DNS message (UDP datagram or DNS-over-TCP payload) through
/// the policy filter, cache, Split DNS override, and upstream resolver race.
pub(crate) async fn resolve_message(
    message: &[u8],
    intercept: &DnsIntercept,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
) -> Option<Vec<u8>> {
    answer_message(message, intercept, connector, events).await
}

async fn answer_message(
    message: &[u8],
    intercept: &DnsIntercept,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
) -> Option<Vec<u8>> {
    let Some(question) = parse_question(message) else {
        return servfail(message);
    };
    let policy = intercept.policy.current();
    let (action, index) = policy.action_for(&question.name);
    if suppresses(question.query_type, action) {
        let response = empty_answer(message)?;
        note(
            events,
            LogLevel::Debug,
            format!(
                "Answered {} {} with an empty NOERROR ({}).",
                question.name,
                record_label(question.query_type),
                policy.rule_label(index)
            ),
        );
        return Some(response);
    }
    if let Some(hit) = intercept.cache.lookup_for_query(message, Instant::now()) {
        if let Some(refresh) = hit.refresh {
            spawn_cache_refresh(
                intercept.clone(),
                Arc::clone(connector),
                message.to_vec(),
                refresh,
            );
        }
        note(
            events,
            LogLevel::Debug,
            if hit.stale {
                format!(
                    "Answered {} {} from the stale DNS cache while refreshing.",
                    question.name,
                    record_label(question.query_type)
                )
            } else {
                format!(
                    "Answered {} {} from the DNS cache.",
                    question.name,
                    record_label(question.query_type)
                )
            },
        );
        return Some(hit.response);
    }

    let direct = action == RouteAction::Direct;
    let scoped = intercept.split_server_for(&question.name).map(|server| {
        let mut scoped = intercept.clone();
        scoped.upstream = server;
        scoped.upstream_secondary = server;
        // A split resolver must never reuse a pooled stream connected to the
        // default upstream.
        scoped.upstream_pool = Arc::new(DnsUpstreamPool::new());
        scoped
    });
    let effective = scoped.as_ref().unwrap_or(intercept);
    let race = race_resolvers(connector, effective, message, direct).await;
    let short_circuited = race.short_circuited;
    if !direct {
        if let Some(stream) = race.primary {
            effective.upstream_pool.put_primary(stream).await;
        }
        if let Some(stream) = race.secondary {
            effective.upstream_pool.put_secondary(stream).await;
        }
    }
    match race.result {
        Ok(response) => {
            let _ = intercept
                .cache
                .cache_response(message, &response, Instant::now());
            Some(response)
        }
        Err(error) => {
            if !short_circuited || allow_upstream_failure_warning(Instant::now()) {
                note(
                    events,
                    LogLevel::Warn,
                    format!(
                        "DNS lookup for {} failed ({}); answering SERVFAIL.",
                        question.name, error
                    ),
                );
            }
            servfail(message)
        }
    }
}

type ForwardOutcome = (Option<BoxedStream>, Result<Vec<u8>, String>);

struct RaceResult {
    primary: Option<BoxedStream>,
    secondary: Option<BoxedStream>,
    result: Result<Vec<u8>, String>,
    short_circuited: bool,
}

/// Race the primary and secondary resolvers. The primary starts immediately;
/// the secondary starts after [`DNS_RACE_STAGGER`]. The first usable response
/// wins and the losing stream is dropped, because a cancelled DNS-over-TCP
/// exchange leaves that stream mid-message and it cannot be reused safely.
async fn race_resolvers(
    connector: &Arc<dyn OutboundConnector>,
    intercept: &DnsIntercept,
    message: &[u8],
    direct: bool,
) -> RaceResult {
    race_resolvers_limited(connector, intercept, message, direct, &race_limiter()).await
}

async fn race_resolvers_limited(
    connector: &Arc<dyn OutboundConnector>,
    intercept: &DnsIntercept,
    message: &[u8],
    direct: bool,
    limiter: &Arc<Semaphore>,
) -> RaceResult {
    let _permit = match timeout(DNS_RACE_QUEUE_TIMEOUT, Arc::clone(limiter).acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return RaceResult {
                primary: None,
                secondary: None,
                result: Err(String::from("DNS resolver concurrency limiter closed")),
                short_circuited: false,
            };
        }
        Err(_) => {
            return RaceResult {
                primary: None,
                secondary: None,
                result: Err(String::from("DNS resolver concurrency queue timed out")),
                short_circuited: false,
            };
        }
    };
    let primary = if direct {
        None
    } else {
        intercept.upstream_pool.take_primary().await
    };
    if intercept.upstream == intercept.upstream_secondary {
        let (stream, result) =
            forward(primary, connector, intercept.upstream, message, direct).await;
        return RaceResult {
            primary: stream,
            secondary: None,
            result,
            short_circuited: false,
        };
    }

    let mut primary_future = Box::pin(forward(
        primary,
        connector,
        intercept.upstream,
        message,
        direct,
    ));
    let mut primary_done: Option<ForwardOutcome> = None;
    tokio::select! {
        outcome = &mut primary_future => {
            let (stream, result) = outcome;
            if let Ok(response) = &result
                && valid_response(message, response)
            {
                return RaceResult {
                    primary: stream,
                    secondary: None,
                    result: Ok(response.clone()),
                    short_circuited: false,
                };
            }
            if result
                .as_ref()
                .is_err_and(|error| {
                    crate::core::xray_engine::error_text_is_upstream_transport_failure(error)
                })
            {
                let error = result.err().unwrap_or_default();
                return RaceResult {
                    primary: None,
                    secondary: None,
                    result: Err(format!(
                        "primary upstream transport failure; skipped secondary resolver: {error}"
                    )),
                    short_circuited: true,
                };
            }
            primary_done = Some((stream, result));
        }
        _ = tokio::time::sleep(DNS_RACE_STAGGER) => {}
    }

    let secondary = if direct {
        None
    } else {
        intercept.upstream_pool.take_secondary().await
    };
    let mut secondary_future = Box::pin(forward(
        secondary,
        connector,
        intercept.upstream_secondary,
        message,
        direct,
    ));
    let mut secondary_done: Option<ForwardOutcome> = None;
    loop {
        tokio::select! {
            outcome = &mut primary_future, if primary_done.is_none() => {
                let (stream, result) = outcome;
                if let Ok(response) = &result
                    && valid_response(message, response)
                {
                    return RaceResult {
                        primary: stream,
                        secondary: None,
                        result: Ok(response.clone()),
                        short_circuited: false,
                    };
                }
                if result
                    .as_ref()
                    .is_err_and(|error| {
                        crate::core::xray_engine::error_text_is_upstream_transport_failure(error)
                    })
                {
                    if let Some((secondary_stream, Ok(response))) = secondary_done.take()
                        && valid_response(message, &response)
                    {
                        return RaceResult {
                            primary: None,
                            secondary: secondary_stream,
                            result: Ok(response),
                            short_circuited: false,
                        };
                    }
                    let error = result.err().unwrap_or_default();
                    return RaceResult {
                        primary: None,
                        secondary: None,
                        result: Err(format!(
                            "primary upstream transport failure; skipped secondary resolver: {error}"
                        )),
                        short_circuited: true,
                    };
                }
                primary_done = Some((stream, result));
            }
            outcome = &mut secondary_future, if secondary_done.is_none() => {
                let (stream, result) = outcome;
                if let Ok(response) = &result
                    && valid_response(message, response)
                {
                    return RaceResult {
                        primary: None,
                        secondary: stream,
                        result: Ok(response.clone()),
                        short_circuited: false,
                    };
                }
                secondary_done = Some((stream, result));
            }
        }
        if primary_done.is_some() && secondary_done.is_some() {
            break;
        }
    }

    let (primary_stream, primary_result) = primary_done
        .take()
        .unwrap_or_else(|| (None, Err(String::from("primary resolver did not answer"))));
    let (secondary_stream, secondary_result) = secondary_done
        .take()
        .unwrap_or_else(|| (None, Err(String::from("secondary resolver did not answer"))));
    // A completed exchange is only usable when it answers this exact query
    // with a cacheable response. An invalid primary answer must never hide a
    // valid secondary one, and neither may be replayed to the client.
    let primary_result = primary_result.and_then(|response| {
        if valid_response(message, &response) {
            Ok(response)
        } else {
            Err(String::from(
                "primary resolver returned an unusable response",
            ))
        }
    });
    let secondary_result = secondary_result.and_then(|response| {
        if valid_response(message, &response) {
            Ok(response)
        } else {
            Err(String::from(
                "secondary resolver returned an unusable response",
            ))
        }
    });
    let short_circuited = primary_result.as_ref().is_err_and(|error| {
        crate::core::xray_engine::error_text_is_upstream_transport_failure(error)
    });
    let result = match (primary_result, secondary_result) {
        (Ok(response), _) => Ok(response),
        (Err(_primary_error), Ok(response)) => Ok(response),
        (Err(primary_error), Err(secondary_error)) => Err(format!(
            "primary: {primary_error}; secondary: {secondary_error}"
        )),
    };
    let short_circuited = short_circuited && result.is_err();
    // Both sides were polled to completion; keep neither partial stream unless
    // it produced the response above. A retry reconnects cleanly.
    let _ = (primary_stream, secondary_stream);
    RaceResult {
        primary: None,
        secondary: None,
        result,
        short_circuited,
    }
}

/// Forward one message to a resolver over a tunnel-owned DNS-over-TCP stream.
///
/// The stream is returned on a clean response so the next query can reuse it;
/// any I/O failure drops it and the next query reconnects. A cancelled race
/// also drops its stream, which is why the caller must not reuse a losing side.
async fn forward(
    upstream: Option<BoxedStream>,
    connector: &Arc<dyn OutboundConnector>,
    resolver: IpAddr,
    message: &[u8],
    direct: bool,
) -> (Option<BoxedStream>, Result<Vec<u8>, String>) {
    let framed = match frame(message) {
        Ok(framed) => framed,
        Err(error) => return (None, Err(error)),
    };
    let mut pooled = upstream;
    loop {
        let reused = pooled.is_some();
        let mut stream = match pooled.take() {
            Some(stream) => stream,
            None => {
                let target = match Target::new(resolver.to_string(), DNS_PORT) {
                    Ok(target) => target,
                    Err(error) => {
                        return (None, Err(format!("invalid upstream resolver: {error}")));
                    }
                };
                let connect = async {
                    if direct {
                        connector.connect_direct_service(&target).await
                    } else {
                        connector.connect_service(&target).await
                    }
                };
                match timeout(UPSTREAM_TIMEOUT, connect).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => return (None, Err(error.message)),
                    Err(_) => {
                        crate::core::dns::note_timeout();
                        return (
                            None,
                            Err(String::from("upstream resolver connect timed out")),
                        );
                    }
                }
            }
        };
        let exchange_timeout = if reused {
            DNS_POOL_REUSE_TIMEOUT
        } else {
            UPSTREAM_TIMEOUT
        };
        let outcome = {
            let exchange = async {
                stream.write_all(&framed).await?;
                stream.flush().await?;
                let mut pending = Vec::new();
                let mut chunk = [0u8; READ_CHUNK];
                read_frame(&mut stream, &mut pending, &mut chunk)
                    .await
                    .map_err(std::io::Error::other)
            };
            timeout(exchange_timeout, exchange).await
        };
        match outcome {
            Ok(Ok(Some(response))) => return (Some(stream), Ok(response)),
            Ok(Ok(None)) => {
                if reused {
                    continue;
                }
                return (
                    None,
                    Err(String::from("upstream resolver closed the connection")),
                );
            }
            Ok(Err(error)) => {
                if reused {
                    continue;
                }
                return (
                    None,
                    Err(format!("upstream resolver exchange failed: {error}")),
                );
            }
            Err(_) => {
                if reused {
                    continue;
                }
                crate::core::dns::note_timeout();
                return (None, Err(String::from("upstream resolver timed out")));
            }
        }
    }
}

/// Start one bounded background revalidation. The cache token makes this
/// single-flight and generation-safe; a stopped session rejects the result.
fn spawn_cache_refresh(
    intercept: DnsIntercept,
    connector: Arc<dyn OutboundConnector>,
    query: Vec<u8>,
    refresh: CacheRefresh,
) {
    let Ok(permit) = refresh_limiter().try_acquire_owned() else {
        intercept.cache.refresh_failed(refresh, Instant::now());
        return;
    };
    tokio::spawn(async move {
        let policy = intercept.policy.current();
        let direct = parse_question(&query)
            .map(|question| policy.action_for(&question.name).0)
            .is_some_and(|action| action == RouteAction::Direct);
        let race = race_resolvers(&connector, &intercept, &query, direct).await;
        if !direct {
            if let Some(stream) = race.primary {
                intercept.upstream_pool.put_primary(stream).await;
            }
            if let Some(stream) = race.secondary {
                intercept.upstream_pool.put_secondary(stream).await;
            }
        }
        let now = Instant::now();
        match race.result {
            Ok(response) if valid_response(&query, &response) => {
                // A valid NODATA answer is not cacheable but still proves the
                // resolver path works; release the single-flight slot so the
                // next stale hit can retry instead of staying marked in flight.
                if !intercept
                    .cache
                    .store_refreshed(refresh.clone(), &query, &response, now)
                {
                    intercept.cache.refresh_failed(refresh, now);
                }
            }
            Ok(_) => intercept.cache.refresh_failed(refresh, now),
            Err(_) => intercept.cache.refresh_failed(refresh, now),
        }
        drop(permit);
    });
}

/// Whether a response answers the query and is safe to cache/return.
fn valid_response(query: &[u8], response: &[u8]) -> bool {
    let (Some(query_question), Some(response_question)) =
        (parse_question(query), parse_question(response))
    else {
        return false;
    };
    if query_question.name != response_question.name
        || query_question.query_type != response_question.query_type
        || query_question.query_class != response_question.query_class
    {
        return false;
    }
    if response.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    let is_response = flags & 0x8000 != 0;
    let is_truncated = flags & 0x0200 != 0;
    let rcode = flags & 0x000F;
    let question_count = u16::from_be_bytes([response[4], response[5]]);
    // NODATA (`NOERROR` with zero answers) is a valid DNS answer even though
    // it has no TTL to cache. Accept it for the client; cache_response decides
    // separately whether the packet is eligible for storage.
    is_response && !is_truncated && question_count == 1 && matches!(rcode, 0 | 3)
}

fn frame(message: &[u8]) -> Result<Vec<u8>, String> {
    if message.len() > MAX_MESSAGE {
        return Err(String::from("DNS message exceeds 65535 bytes"));
    }
    let mut framed = Vec::with_capacity(2 + message.len());
    framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
    framed.extend_from_slice(message);
    Ok(framed)
}

async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    message: &[u8],
) -> Result<(), String> {
    let framed = frame(message)?;
    stream
        .write_all(&framed)
        .await
        .map_err(|error| format!("DNS write failed: {error}"))?;
    Ok(())
}

/// Read one length-prefixed message, buffering whatever one `read` returned so
/// a coalesced frame pair is not lost.
async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    chunk: &mut [u8],
) -> std::io::Result<Option<Vec<u8>>> {
    loop {
        if pending.len() >= 2 {
            let length = u16::from_be_bytes([pending[0], pending[1]]) as usize;
            if length > MAX_MESSAGE {
                return Err(std::io::Error::other("DNS frame is longer than 64 KiB"));
            }
            if pending.len() >= 2 + length {
                let message = pending[2..2 + length].to_vec();
                pending.drain(..2 + length);
                return Ok(Some(message));
            }
        }
        let read = reader.read(chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        pending.extend_from_slice(&chunk[..read]);
        if pending.len() > 2 * MAX_MESSAGE {
            return Err(std::io::Error::other("DNS buffer overflow"));
        }
    }
}

fn record_label(query_type: u16) -> &'static str {
    match query_type {
        TYPE_A => "A",
        TYPE_AAAA => "AAAA",
        _ => "record",
    }
}

fn note(events: &EventSender, level: LogLevel, message: String) {
    let _ = events.send(crate::core::xray_engine::EngineEvent::Log {
        level,
        target: "DNS",
        message,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::xray_engine::ConnectError;
    use crate::models::{RoutingPolicy, RoutingRule, RuleMatchType};
    use async_trait::async_trait;

    /// Build a query with one question, optionally with another record type.
    fn query(name: &str, query_type: u16) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&query_type.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    fn policy(action: RouteAction) -> RoutingPolicy {
        RoutingPolicy {
            default_action: RouteAction::ProxyAuto,
            rules: vec![RoutingRule {
                id: 7,
                enabled: true,
                name: String::from("Google AI"),
                match_type: RuleMatchType::DomainSuffix,
                pattern: String::from("google.com"),
                action,
            }],
        }
    }

    #[test]
    fn parses_the_question_name_and_type() {
        let parsed = parse_question(&query("Gemini.Google.com", TYPE_AAAA)).expect("question");
        assert_eq!(parsed.name, "gemini.google.com");
        assert_eq!(parsed.query_type, TYPE_AAAA);
        assert_eq!(parsed.end, 12 + 18 + 1 + 4);
    }

    #[test]
    fn rejects_truncated_and_compressed_questions() {
        assert!(parse_question(&[]).is_none());
        assert!(parse_question(&query("example.com", TYPE_A)[..15]).is_none());
        let mut compressed = query("example.com", TYPE_A);
        compressed[12] = 0xC0;
        assert!(parse_question(&compressed).is_none());
    }

    #[test]
    fn suppresses_aaaa_only_for_ipv4_only_rules() {
        let ipv4_only = policy(RouteAction::ProxyIpv4Only);
        let action = ipv4_only.action_for("gemini.google.com").0;
        assert_eq!(action, RouteAction::ProxyIpv4Only);
        assert!(suppresses(TYPE_AAAA, action));
        assert!(!suppresses(TYPE_A, action));

        let ipv6_only = policy(RouteAction::ProxyIpv6Only);
        let action = ipv6_only.action_for("gemini.google.com").0;
        assert!(suppresses(TYPE_A, action));
        assert!(!suppresses(TYPE_AAAA, action));

        let direct = RoutingPolicy {
            default_action: RouteAction::Direct,
            rules: Vec::new(),
        };
        let action = direct.action_for("app.example.com").0;
        assert_eq!(action, RouteAction::Direct);
        assert!(suppresses(TYPE_AAAA, action));
        assert!(!suppresses(TYPE_A, action));

        // An unmatched name keeps the default action and is never filtered.
        let action = ipv4_only.action_for("example.org").0;
        assert!(!suppresses(TYPE_AAAA, action));
        assert!(!suppresses(TYPE_A, action));
    }

    /// A canned upstream connector: records the resolver it was asked to dial
    /// and hands back one pre-filled duplex stream.
    struct CannedUpstream {
        dialed: std::sync::Mutex<Vec<Target>>,
        stream: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
    }

    #[async_trait]
    impl OutboundConnector for CannedUpstream {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dialed.lock().expect("dial lock").push(target.clone());
            let stream = self
                .stream
                .lock()
                .expect("stream lock")
                .take()
                .ok_or_else(|| ConnectError::new("test", "the upstream was dialed twice"))?;
            Ok(Box::new(stream))
        }

        fn describe(&self) -> String {
            String::from("canned upstream")
        }
    }

    #[test]
    fn proxy_auto_keeps_both_address_families() {
        let auto = policy(RouteAction::ProxyAuto);
        let action = auto.action_for("gemini.google.com").0;
        assert_eq!(action, RouteAction::ProxyAuto);
        assert!(!suppresses(TYPE_A, action));
        assert!(!suppresses(TYPE_AAAA, action));
    }

    #[tokio::test]
    async fn forwards_aaaa_answers_unchanged_under_proxy_auto() {
        let request = query("ipv6.example", TYPE_AAAA);
        let mut answer = query("ipv6.example", TYPE_AAAA);
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[6..8].copy_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&[0xC0, 0x0C]);
        answer.extend_from_slice(&TYPE_AAAA.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&60u32.to_be_bytes());
        answer.extend_from_slice(&16u16.to_be_bytes());
        answer.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );

        let (mut peer, upstream) = tokio::io::duplex(4096);
        peer.write_all(&frame(&answer).expect("frame"))
            .await
            .expect("preload answer");
        let connector = std::sync::Arc::new(CannedUpstream {
            dialed: std::sync::Mutex::new(Vec::new()),
            stream: std::sync::Mutex::new(Some(upstream)),
        });
        let upstream_connector: std::sync::Arc<dyn OutboundConnector> = connector.clone();

        let (upstream_stream, response) = forward(
            None,
            &upstream_connector,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            &request,
            false,
        )
        .await;
        let response = response.expect("forwarded response");
        assert_eq!(
            response, answer,
            "the AAAA record must reach the client untouched"
        );
        assert_eq!(
            connector.dialed.lock().expect("dial lock").as_slice(),
            &[Target::new("1.1.1.1", DNS_PORT).expect("target")]
        );
        assert!(upstream_stream.is_some(), "the upstream is kept for reuse");
    }

    struct PooledThenFreshUpstream {
        dialed: std::sync::Mutex<Vec<Target>>,
        fresh: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
    }

    #[async_trait]
    impl OutboundConnector for PooledThenFreshUpstream {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dialed.lock().expect("dial lock").push(target.clone());
            let stream = self
                .fresh
                .lock()
                .expect("fresh lock")
                .take()
                .ok_or_else(|| ConnectError::new("test", "fresh upstream dialed twice"))?;
            Ok(Box::new(stream))
        }

        fn describe(&self) -> String {
            String::from("pooled then fresh upstream")
        }
    }

    #[tokio::test]
    async fn stale_pooled_dns_stream_is_discarded_and_retried_fresh() {
        let request = query("example.com", TYPE_A);
        let answer = response_with_rcode(&request, 0);
        let (stale_peer, stale_stream) = tokio::io::duplex(1024);
        drop(stale_peer);
        let (mut fresh_peer, fresh_stream) = tokio::io::duplex(4096);
        fresh_peer
            .write_all(&frame(&answer).expect("frame"))
            .await
            .expect("preload fresh answer");
        let connector = std::sync::Arc::new(PooledThenFreshUpstream {
            dialed: std::sync::Mutex::new(Vec::new()),
            fresh: std::sync::Mutex::new(Some(fresh_stream)),
        });
        let upstream_connector: std::sync::Arc<dyn OutboundConnector> = connector.clone();

        let (returned, result) = forward(
            Some(Box::new(stale_stream)),
            &upstream_connector,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
            &request,
            false,
        )
        .await;
        assert_eq!(
            result.expect("fresh retry must answer the query"),
            answer,
            "the retry response must be returned to the client"
        );
        assert_eq!(
            connector.dialed.lock().expect("dial lock").as_slice(),
            &[Target::new("203.0.113.53", DNS_PORT).expect("target")],
            "a stale pooled stream must be replaced by exactly one fresh dial"
        );
        assert!(
            returned.is_some(),
            "the fresh upstream stream is returned for reuse"
        );
        drop(fresh_peer);
    }

    #[test]
    fn empty_answer_echoes_the_question_and_clears_the_answers() {
        let message = query("gemini.google.com", TYPE_AAAA);
        let response = empty_answer(&message).expect("answer");
        assert_eq!(&response[..2], &message[..2], "transaction id is copied");
        assert_eq!(response[2] & 0x80, 0x80, "QR is set");
        assert_eq!(&response[2..4], &[0x81, 0x80], "RD copied, RA set, NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "no answers"
        );
        assert_eq!(&response[12..], &message[12..], "question section echoed");
    }

    #[test]
    fn servfail_sets_the_error_rcode() {
        let response = servfail(&query("example.com", TYPE_A)).expect("answer");
        assert_eq!(response[3] & 0x0F, 2);
        assert_eq!(response[6], 0);
    }

    #[tokio::test]
    async fn read_frame_handles_a_coalesced_pair() {
        let first = query("a.example", TYPE_A);
        let second = query("b.example", TYPE_AAAA);
        let mut wire = frame(&first).expect("frame");
        wire.extend_from_slice(&frame(&second).expect("frame"));
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(&wire).await.expect("write");
        drop(client);
        let mut pending = Vec::new();
        let mut chunk = [0u8; READ_CHUNK];
        assert_eq!(
            read_frame(&mut server, &mut pending, &mut chunk)
                .await
                .expect("first"),
            Some(first)
        );
        assert_eq!(
            read_frame(&mut server, &mut pending, &mut chunk)
                .await
                .expect("second"),
            Some(second)
        );
        assert_eq!(
            read_frame(&mut server, &mut pending, &mut chunk)
                .await
                .expect("end"),
            None
        );
    }

    fn test_intercept() -> DnsIntercept {
        DnsIntercept {
            address: Ipv4Addr::new(198, 18, 0, 1),
            upstream: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            upstream_secondary: IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            policy: RoutingPolicyHandle::new(Arc::new(
                crate::models::CompiledRoutingPolicy::compile(&policy(RouteAction::ProxyAuto)),
            )),
            cache: Arc::new(DnsCache::new(8)),
            upstream_pool: Arc::new(DnsUpstreamPool::new()),
            split_dns: Vec::new(),
        }
    }

    #[test]
    fn split_dns_selects_only_matching_domains() {
        let mut intercept = test_intercept();
        intercept.split_dns = vec![crate::models::SplitDnsRule {
            enabled: true,
            pattern: String::from("corp.example.com"),
            server: String::from("203.0.113.53"),
        }];
        assert_eq!(
            intercept.split_server_for("api.corp.example.com"),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)))
        );
        assert_eq!(
            intercept.split_server_for("corp.example.com.evil.example.com"),
            None
        );
        assert_eq!(intercept.split_server_for("example.com"), None);
    }

    fn response_with_rcode(request: &[u8], rcode: u8) -> Vec<u8> {
        let mut response = request.to_vec();
        response[2] = 0x81;
        response[3] = 0x80 | (rcode & 0x0F);
        response[6..12].fill(0);
        response
    }

    struct FailingTransport {
        dialed: std::sync::Mutex<Vec<Target>>,
        error: String,
    }

    #[async_trait]
    impl OutboundConnector for FailingTransport {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dialed.lock().expect("dial lock").push(target.clone());
            Err(ConnectError::new("protocol handshake", self.error.clone()))
        }

        fn describe(&self) -> String {
            String::from("failing transport")
        }
    }

    struct DirectServiceConnector {
        tunnel: std::sync::Mutex<Vec<Target>>,
        direct: std::sync::Mutex<Vec<Target>>,
    }

    #[async_trait]
    impl OutboundConnector for DirectServiceConnector {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.tunnel
                .lock()
                .expect("tunnel lock")
                .push(target.clone());
            Err(ConnectError::new("test", "h2 send stream closed"))
        }

        async fn connect_service(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.tunnel
                .lock()
                .expect("tunnel lock")
                .push(target.clone());
            Err(ConnectError::new("test", "h2 send stream closed"))
        }

        async fn connect_direct_service(
            &self,
            target: &Target,
        ) -> Result<BoxedStream, ConnectError> {
            self.direct
                .lock()
                .expect("direct lock")
                .push(target.clone());
            Err(ConnectError::new("test", "h2 send stream closed"))
        }

        fn describe(&self) -> String {
            String::from("direct service recorder")
        }
    }

    struct ServfailThenAnswer {
        dialed: std::sync::Mutex<Vec<Target>>,
        primary: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
        secondary: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
    }

    struct SlowFailingTransport {
        active: std::sync::atomic::AtomicUsize,
        max_active: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl OutboundConnector for SlowFailingTransport {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            use std::sync::atomic::Ordering;
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Err(ConnectError::new("test", "resolver unavailable"))
        }

        fn describe(&self) -> String {
            String::from("slow failing resolver")
        }
    }

    #[async_trait]
    impl OutboundConnector for ServfailThenAnswer {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dialed.lock().expect("dial lock").push(target.clone());
            let stream = if target.host == "1.1.1.1" {
                self.primary.lock().expect("primary lock").take()
            } else if target.host == "1.0.0.1" {
                self.secondary.lock().expect("secondary lock").take()
            } else {
                None
            };
            match stream {
                Some(stream) => Ok(Box::new(stream) as BoxedStream),
                None => Err(ConnectError::new("test", "no scripted stream")),
            }
        }

        fn describe(&self) -> String {
            String::from("scripted resolver")
        }
    }

    #[test]
    fn upstream_transport_failure_classification_ignores_resolver_errors() {
        assert!(
            crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "upstream resolver exchange failed: h2: unexpected response status 521 <unknown status code>"
            )
        );
        assert!(
            crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "upstream resolver exchange failed: grpc: h2 send stream closed"
            )
        );
        assert!(
            crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "protocol handshake: TLS handshake failed"
            )
        );
        assert!(
            crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "upstream resolver exchange failed: connection reset by peer"
            )
        );
        assert!(
            crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "HTTP/1.1 404 Not Found"
            )
        );
        assert!(
            !crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "upstream resolver returned an unusable response"
            )
        );
        assert!(
            !crate::core::xray_engine::error_text_is_upstream_transport_failure(
                "upstream resolver timed out"
            )
        );
    }

    #[tokio::test]
    async fn primary_transport_failure_short_circuits_secondary_resolver() {
        let connector = Arc::new(FailingTransport {
            dialed: std::sync::Mutex::new(Vec::new()),
            error: String::from("h2: unexpected response status 521 <unknown status code>"),
        });
        let upstream: Arc<dyn OutboundConnector> = connector.clone();
        let intercept = test_intercept();
        let race =
            race_resolvers(&upstream, &intercept, &query("example.com", TYPE_A), false).await;
        assert!(race.short_circuited);
        assert!(
            race.result
                .expect_err("transport failure must produce SERVFAIL")
                .contains("skipped secondary resolver")
        );
        let dialed = connector.dialed.lock().expect("dial lock");
        assert_eq!(dialed.len(), 1, "secondary must not be queried");
        assert_eq!(dialed[0].host, "1.1.1.1");
    }

    #[tokio::test]
    async fn direct_dns_uses_physical_service_and_not_tunnel_pool() {
        let connector = Arc::new(DirectServiceConnector {
            tunnel: std::sync::Mutex::new(Vec::new()),
            direct: std::sync::Mutex::new(Vec::new()),
        });
        let upstream: Arc<dyn OutboundConnector> = connector.clone();
        let intercept = test_intercept();
        let request = query("example.com", TYPE_A);
        let _ = race_resolvers(&upstream, &intercept, &request, true).await;
        assert!(
            connector.tunnel.lock().expect("tunnel lock").is_empty(),
            "Direct DNS must not use the tunnel service"
        );
        let direct = connector.direct.lock().expect("direct lock");
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].host, "1.1.1.1");
        assert_eq!(direct[0].port, DNS_PORT);
        drop(direct);

        let _ = race_resolvers(&upstream, &intercept, &request, false).await;
        assert_eq!(
            connector.tunnel.lock().expect("tunnel lock").len(),
            1,
            "proxy DNS keeps using the tunnel service"
        );
        assert_eq!(
            connector.direct.lock().expect("direct lock").len(),
            1,
            "proxy DNS must not use the physical service"
        );
    }

    #[tokio::test]
    async fn resolver_level_servfail_still_falls_back_to_secondary() {
        let request = query("example.com", TYPE_A);
        let (mut primary_peer, primary_stream) = tokio::io::duplex(4096);
        let (mut secondary_peer, secondary_stream) = tokio::io::duplex(4096);
        primary_peer
            .write_all(&frame(&response_with_rcode(&request, 2)).expect("primary frame"))
            .await
            .expect("preload primary");
        secondary_peer
            .write_all(&frame(&response_with_rcode(&request, 3)).expect("secondary frame"))
            .await
            .expect("preload secondary");
        let connector = Arc::new(ServfailThenAnswer {
            dialed: std::sync::Mutex::new(Vec::new()),
            primary: std::sync::Mutex::new(Some(primary_stream)),
            secondary: std::sync::Mutex::new(Some(secondary_stream)),
        });
        let upstream: Arc<dyn OutboundConnector> = connector.clone();
        let intercept = test_intercept();
        let race = race_resolvers(&upstream, &intercept, &request, false).await;
        assert!(!race.short_circuited);
        let response = race.result.expect("secondary NXDOMAIN response");
        assert_eq!(response[3] & 0x0F, 3);
        let dialed = connector.dialed.lock().expect("dial lock");
        assert_eq!(dialed.len(), 2, "resolver-level SERVFAIL must fall back");
        assert_eq!(dialed[0].host, "1.1.1.1");
        assert_eq!(dialed[1].host, "1.0.0.1");
        drop((primary_peer, secondary_peer));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn resolver_races_are_bounded_by_the_global_semaphore() {
        let connector = Arc::new(SlowFailingTransport {
            active: std::sync::atomic::AtomicUsize::new(0),
            max_active: std::sync::atomic::AtomicUsize::new(0),
        });
        let upstream: Arc<dyn OutboundConnector> = connector.clone();
        let mut intercept = test_intercept();
        intercept.upstream_secondary = intercept.upstream;
        let limiter = Arc::new(Semaphore::new(2));
        let request = Arc::new(query("example.com", TYPE_A));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let upstream = Arc::clone(&upstream);
            let intercept = intercept.clone();
            let request = Arc::clone(&request);
            let limiter = Arc::clone(&limiter);
            tasks.push(tokio::spawn(async move {
                race_resolvers_limited(&upstream, &intercept, &request, false, &limiter)
                    .await
                    .result
                    .is_err()
            }));
        }
        for task in tasks {
            assert!(task.await.expect("race task"));
        }
        let max = connector
            .max_active
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            max <= 2,
            "at most two resolver races may run at once, saw {max}"
        );
        assert_eq!(max, 2, "the limiter should keep both permits busy");
        assert_eq!(limiter.available_permits(), 2, "all permits returned");
    }

    #[test]
    fn short_circuit_warning_limiter_deduplicates_within_interval() {
        let mut limiter = WarningLimiter::default();
        let now = Instant::now();
        assert!(limiter.allow(now, UPSTREAM_FAILURE_WARNING_INTERVAL));
        assert!(!limiter.allow(
            now + Duration::from_secs(1),
            UPSTREAM_FAILURE_WARNING_INTERVAL
        ));
        assert!(limiter.allow(
            now + UPSTREAM_FAILURE_WARNING_INTERVAL + Duration::from_millis(1),
            UPSTREAM_FAILURE_WARNING_INTERVAL
        ));
    }
}
