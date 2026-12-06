//! DNS interception and answer filtering for TUN mode.
//!
//! tun2proxy converts every UDP port-53 packet that reaches the TUN into one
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
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::core::dns_cache::DnsCache;
use crate::core::xray_engine::{BoxedStream, ConnectError, EventSender, OutboundConnector, Target};
use crate::models::{LogLevel, RouteAction, RoutingPolicy};

/// UDP/TCP port every forwarded DNS message uses.
pub const DNS_PORT: u16 = 53;
/// DNS record type `A`.
pub const TYPE_A: u16 = 1;
/// DNS record type `AAAA`.
pub const TYPE_AAAA: u16 = 28;
/// Largest DNS message the interceptor accepts or relays (RFC 1035 limit).
const MAX_MESSAGE: usize = 65_535;
/// Bound on one upstream exchange so a blackholed resolver never wedges a
/// browser's lookup for the engine's whole lifetime. Slipstream adds the
/// resolver RTT and a TLS-over-DNS handshake on top, so allow 10s.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Reads sound one framed message per syscall in the common case.
const READ_CHUNK: usize = 4 * 1024;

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
    /// Snapshot of the rules that decide which records are suppressed.
    pub policy: RoutingPolicy,
    /// Bounded TTL cache shared by every DNS connection of this session.
    pub cache: Arc<DnsCache>,
}

impl DnsIntercept {
    /// Whether this connection is the intercepted DNS endpoint.
    pub fn owns(&self, host: &str, port: u16) -> bool {
        port == DNS_PORT && host.parse::<Ipv4Addr>().is_ok_and(|ip| ip == self.address)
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
        RouteAction::ProxyIpv4Only => query_type == TYPE_AAAA,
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
/// is what tun2proxy writes for `ArgDns::OverTcp`.
pub(crate) async fn serve_stream(
    stream: &mut TcpStream,
    intercept: &DnsIntercept,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    let mut upstream: Option<BoxedStream> = None;
    let mut upstream_fallback: Option<BoxedStream> = None;

    loop {
        let Some(message) = read_frame(stream, &mut pending, &mut chunk)
            .await
            .map_err(|error| format!("DNS read failed: {error}"))?
        else {
            return Ok(());
        };
        let Some(question) = parse_question(&message) else {
            let response = servfail(&message)
                .ok_or_else(|| String::from("DNS query was too short to answer"))?;
            write_frame(stream, &response).await?;
            continue;
        };
        let (action, index) = intercept.policy.action_for(&question.name);
        if suppresses(question.query_type, action) {
            let response = empty_answer(&message)
                .ok_or_else(|| String::from("DNS query was too short to answer"))?;
            note(
                events,
                LogLevel::Debug,
                format!(
                    "Answered {} {} with an empty NOERROR ({}).",
                    question.name,
                    record_label(question.query_type),
                    rule_label(&intercept.policy, index)
                ),
            );
            write_frame(stream, &response).await?;
            continue;
        }
        // A cache hit replays the raw upstream packet with this query's
        // transaction ID written over the stored one.
        if let Some(response) = intercept.cache.lookup_for_query(&message, Instant::now()) {
            note(
                events,
                LogLevel::Debug,
                format!(
                    "Answered {} {} from the DNS cache.",
                    question.name,
                    record_label(question.query_type)
                ),
            );
            write_frame(stream, &response).await?;
            continue;
        }
        let mut forwarded = forward(&mut upstream, connector, intercept.upstream, &message).await;
        if forwarded.is_err() && intercept.upstream_secondary != intercept.upstream {
            note(
                events,
                LogLevel::Debug,
                format!(
                    "Primary DNS resolver {} failed; retrying with {}.",
                    intercept.upstream, intercept.upstream_secondary
                ),
            );
            forwarded = forward(
                &mut upstream_fallback,
                connector,
                intercept.upstream_secondary,
                &message,
            )
            .await;
        }
        match forwarded {
            Ok(response) => {
                // Cache only well-formed answers that match the question and
                // carry a usable rcode/TTL; the first client gets the packet
                // untouched, later clients get the ID-rewritten copy.
                let _ = intercept
                    .cache
                    .cache_response(&message, &response, Instant::now());
                write_frame(stream, &response).await?
            }
            Err(error) => {
                note(
                    events,
                    LogLevel::Warn,
                    format!(
                        "DNS lookup for {} failed ({}); answering SERVFAIL.",
                        question.name, error
                    ),
                );
                let response = servfail(&message)
                    .ok_or_else(|| String::from("DNS query was too short to answer"))?;
                write_frame(stream, &response).await?;
            }
        }
    }
}

/// Forward one message to the upstream resolver over TCP through the tunnel.
///
/// The connection is kept across lookups: a page load issues a burst of
/// queries and every new dial would pay a full protocol handshake. Any I/O
/// failure drops it so the next query reconnects.
async fn forward(
    upstream: &mut Option<BoxedStream>,
    connector: &Arc<dyn OutboundConnector>,
    resolver: IpAddr,
    message: &[u8],
) -> Result<Vec<u8>, String> {
    if upstream.is_none() {
        let target = Target::new(resolver.to_string(), DNS_PORT)
            .map_err(|error| format!("invalid upstream resolver: {error}"))?;
        let stream = timeout(UPSTREAM_TIMEOUT, connector.connect_service(&target))
            .await
            .map_err(|_| String::from("upstream resolver connect timed out"))?
            .map_err(|error: ConnectError| error.message)?;
        *upstream = Some(stream);
    }
    let stream = upstream
        .as_mut()
        .ok_or_else(|| String::from("upstream resolver connect was lost"))?;

    let framed = frame(message)?;
    let exchange = async {
        stream.write_all(&framed).await?;
        stream.flush().await?;
        let mut pending = Vec::new();
        let mut chunk = [0u8; READ_CHUNK];
        read_frame(stream, &mut pending, &mut chunk)
            .await
            .map_err(std::io::Error::other)
    };
    match timeout(UPSTREAM_TIMEOUT, exchange).await {
        Ok(Ok(Some(response))) => Ok(response),
        Ok(Ok(None)) => {
            *upstream = None;
            Err(String::from("upstream resolver closed the connection"))
        }
        Ok(Err(error)) => {
            *upstream = None;
            Err(format!("upstream resolver exchange failed: {error}"))
        }
        Err(_) => {
            *upstream = None;
            Err(String::from("upstream resolver timed out"))
        }
    }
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

async fn write_frame(stream: &mut TcpStream, message: &[u8]) -> Result<(), String> {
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

fn rule_label(policy: &RoutingPolicy, index: Option<usize>) -> String {
    match index.and_then(|index| policy.rules.get(index)) {
        Some(rule) => format!("rule \"{}\"", rule.name),
        None => format!("the default {} policy", policy.default_action.label()),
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
    use crate::models::{RoutingRule, RuleMatchType};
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

        let mut upstream_stream = None;
        let response = forward(
            &mut upstream_stream,
            &upstream_connector,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            &request,
        )
        .await
        .expect("forwarded response");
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
}
