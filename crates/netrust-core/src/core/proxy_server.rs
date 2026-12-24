//! Local mixed SOCKS5/HTTP CONNECT inbound proxy.
//!
//! The listener binds loopback by default and `0.0.0.0` when LAN/hotspot
//! sharing is enabled. Every accepted connection is handed to the active
//! outbound connector and bridged with byte counters that stream to the
//! Logs/dashboard views. TCP uses SOCKS5 CONNECT, HTTP CONNECT, or
//! absolute-form plain-HTTP forwarding; SOCKS5 UDP ASSOCIATE is relayed
//! through the active upstream when it can carry datagrams, with a clear
//! rejection otherwise. Non-loopback clients can be challenged with SOCKS5
//! RFC 1929 or HTTP Basic credentials.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};

use crate::core::socket_config;
use crate::core::tun_dns::{self, DnsIntercept};
use crate::core::tun_sniff;
use crate::core::xray_engine::{
    BoxedStream, ConnectError, EngineEvent, EventSender, OutboundConnector, OutboundUdp, Target,
    TrafficCounters,
};
use crate::models::LogLevel;

const MAX_CONNECTIONS: usize = 256;
/// Per-direction copy buffer. 64 KiB matches a full TCP window on high-BDP
/// broadband, so a multi-hundred-Mbit relay is not split into 16 KiB
/// userspace round trips. The 256-connection cap bounds the worst-case
/// buffering at 32 MiB (two buffers per relay).
const RELAY_BUFFER: usize = 64 * 1024;
const CONNECT_WAIT: Duration = Duration::from_secs(25);
const CLIENT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEAD: usize = 16 * 1024;
/// Buffered head reader capacity. A head is normally a few hundred bytes, so
/// one read fills it while the per-connection buffer stays small.
const HEAD_BUFFER: usize = 4 * 1024;
/// Whole-exchange bound for one forwarded plain-HTTP request. The request is
/// sent with `Connection: close`, so a compliant origin closes after the body
/// and this only trips on a stuck peer.
const HTTP_FORWARD_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UDP_TARGETS: usize = 64;
/// Bounded per-target queue. Every queued datagram is a `Vec<u8>` of up to
/// [`UDP_MAX_DATAGRAM`] bytes, so the queue depth directly multiplies the
/// per-association memory ceiling.
const UDP_QUEUE_CAPACITY: usize = 8;
/// Oversized datagrams are dropped instead of being copied into the queue.
/// 16 KiB covers DNS, QUIC and WebRTC payloads while keeping the worst case
/// per association (64 targets x 8 queued datagrams) at 8 MiB.
const UDP_MAX_DATAGRAM: usize = 16 * 1024;
/// Idle lifetime of one UDP association. Matches a 45-60 s NAT mapping so an
/// abandoned QUIC/WebRTC flow releases its upstream socket instead of keeping
/// a relay task and file descriptor for the whole multi-hour session.
const UDP_SESSION_IDLE: Duration = Duration::from_secs(45);
const UDP_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
const UDP_CONNECT_WAIT: Duration = Duration::from_secs(10);
/// QUIC/HTTP3 runs over UDP port 443.
const QUIC_PORT: u16 = 443;
const UDP_BUFFER_SIZE: usize = 65_535;
const TRAFFIC_SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
const TRAFFIC_WINDOW_BUCKETS: usize = 4;
const TRAFFIC_EMA_NEW_WEIGHT: f64 = 0.4;
const TRAFFIC_IDLE_RESET: Duration = Duration::from_secs(1);

/// TUN-mode behaviour layered over the mixed loopback listener.
///
/// Proxy mode passes [`RelayPolicy::default`]: no DNS interception, no sniffing
/// and no QUIC filtering, so the listener behaves exactly as before.
#[derive(Clone, Debug, Default)]
pub struct RelayPolicy {
    /// Intercepted DNS endpoint (`DNS_ADDRESS:53`) handled in-process.
    pub dns: Option<DnsIntercept>,
    /// Peek the first client bytes for a TLS SNI / HTTP `Host` so domain rules
    /// match a raw TUN destination.
    pub sniff_domains: bool,
    /// Drop UDP port 443 (QUIC/HTTP3) while the outbound is TCP-based.
    pub block_quic: bool,
    /// Optional credentials enforced for non-loopback clients. Loopback
    /// clients (browsers on this host, tun2proxy) stay unauthenticated.
    pub auth: Option<ProxyAuth>,
}

/// Username/password required from LAN clients when LAN sharing is enabled.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl ProxyAuth {
    /// Authentication is active only when both fields are non-empty.
    pub fn is_enabled(&self) -> bool {
        !self.username.is_empty() && !self.password.is_empty()
    }

    fn matches(&self, username: &[u8], password: &[u8]) -> bool {
        masked_eq(self.username.as_bytes(), username)
            && masked_eq(self.password.as_bytes(), password)
    }
}

impl std::fmt::Debug for ProxyAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Compare two byte strings without an early exit on the first mismatch.
fn masked_eq(expected: &[u8], supplied: &[u8]) -> bool {
    let mut difference = expected.len() ^ supplied.len();
    let longest = expected.len().max(supplied.len());
    for index in 0..longest {
        let left = expected.get(index).copied().unwrap_or(0);
        let right = supplied.get(index).copied().unwrap_or(0);
        difference |= usize::from(left ^ right);
    }
    difference == 0
}

/// Transient listener read errors that must not tear down the mixed proxy.
fn is_recoverable_accept_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::TimedOut
    )
}

/// Errors that mean the outbound transport to the proxy server failed, not
/// merely that the requested destination is unavailable or blocked.
fn is_upstream_transport_error(error: &ConnectError) -> bool {
    matches!(
        error.stage,
        "protocol handshake"
            | "udp handshake"
            | "udp send"
            | "udp receive"
            | "ssh handshake"
            | "ssh channel"
            | "socks5 connect"
            | "socks5 greeting"
            | "socks5 auth"
            | "socks5 request"
            | "socks5 handshake"
            | "socks5 udp request"
            | "socks5 udp socket"
            | "socks5 udp protect"
            | "socks5 udp interface"
            | "socks5 udp send"
            | "socks5 udp receive"
            | "http connect"
    )
}

fn note_connect_failure(traffic: &TrafficCounters, error: &ConnectError) {
    if is_upstream_transport_error(error) {
        traffic.note_upstream_failure();
    }
}

fn connect_error_log_level(error: &ConnectError) -> LogLevel {
    if error.expected {
        LogLevel::Debug
    } else {
        LogLevel::Error
    }
}

/// Run the mixed listener until the engine stops it.
pub(crate) async fn serve(
    listener: TcpListener,
    connector: Arc<dyn OutboundConnector>,
    events: EventSender,
    mut shutdown: watch::Receiver<bool>,
    traffic: Arc<TrafficCounters>,
    relay: RelayPolicy,
) {
    let relay = Arc::new(relay);
    let mut monitor = TrafficMonitor::new(Arc::clone(&traffic));
    let mut ticker = interval(TRAFFIC_SAMPLE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    let mut tasks = JoinSet::new();
    let mut limit_logged = false;
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let (uploaded, downloaded, upload_kbps, download_kbps) =
                    monitor.sample(Instant::now());
                if events.send(EngineEvent::Traffic {
                    uploaded,
                    downloaded,
                    upload_kbps,
                    download_kbps,
                }).is_ok() {
                    // Advance the baseline only when the delta reached the UI;
                    // a rejected sample is reported with the next one.
                    monitor.commit();
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        if tasks.len() >= MAX_CONNECTIONS {
                            // One warning per saturation episode: a held-open
                            // browser would otherwise flood the 1,000-entry ring.
                            if !limit_logged {
                                limit_logged = true;
                                log(
                                    &events,
                                    LogLevel::Warn,
                                    "PROXY",
                                    format!(
                                        "Connection limit ({MAX_CONNECTIONS}) reached; new clients are dropped until a slot frees."
                                    ),
                                );
                            }
                            drop(stream);
                            continue;
                        }
                        if limit_logged && tasks.len() + 1 < MAX_CONNECTIONS {
                            limit_logged = false;
                        }
                        let connector = Arc::clone(&connector);
                        let events = events.clone();
                        let traffic = Arc::clone(&traffic);
                        let relay = Arc::clone(&relay);
                        tasks.spawn(async move {
                            handle_client(stream, peer, connector, events, traffic, relay).await;
                        });
                    }
                    Err(error) => {
                        if is_recoverable_accept_error(&error) {
                            // A transient listener read error (a signal, a
                            // reset during accept, or a non-blocking race) must
                            // never stop the mixed listener: log and continue
                            // accepting until shutdown.
                            log(
                                &events,
                                LogLevel::Debug,
                                "PROXY",
                                format!("Recoverable accept error: {error}"),
                            );
                        } else {
                            log(
                                &events,
                                LogLevel::Error,
                                "PROXY",
                                format!("Accept failed: {error}"),
                            );
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    connector.shutdown().await;
}

async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    connector: Arc<dyn OutboundConnector>,
    events: EventSender,
    traffic: Arc<TrafficCounters>,
    relay: Arc<RelayPolicy>,
) {
    let _connection = traffic.connection_guard();
    socket_config::configure_tcp_best_effort(&stream);
    let mut first = [0u8; 1];
    let peeked = timeout(CLIENT_HEAD_TIMEOUT, stream.peek(&mut first)).await;
    match peeked {
        Ok(Ok(1)) => {}
        Ok(Ok(_)) => return,
        Ok(Err(error)) => {
            log(
                &events,
                LogLevel::Debug,
                "PROXY",
                format!("Client {peer} disconnected before its request: {error}"),
            );
            return;
        }
        Err(_) => {
            log(
                &events,
                LogLevel::Warn,
                "PROXY",
                format!("Client {peer} sent no request within 10s."),
            );
            return;
        }
    }

    let result = if first[0] == 0x05 {
        handle_socks5(&mut stream, peer, &connector, &events, &traffic, &relay).await
    } else if first[0].is_ascii_uppercase() {
        handle_http(
            &mut stream,
            peer,
            connector.as_ref(),
            &events,
            &traffic,
            &relay,
        )
        .await
    } else {
        log(
            &events,
            LogLevel::Warn,
            "PROXY",
            format!("Client {peer} used an unknown proxy protocol."),
        );
        Ok(())
    };

    if let Err(error) = result {
        log(
            &events,
            LogLevel::Warn,
            "PROXY",
            format!("Client {peer}: {error}"),
        );
    }
}

async fn handle_socks5(
    stream: &mut TcpStream,
    peer: SocketAddr,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
    traffic: &Arc<TrafficCounters>,
    relay: &Arc<RelayPolicy>,
) -> Result<(), String> {
    let deadline = Instant::now() + CLIENT_HEAD_TIMEOUT;
    let mut greeting = [0u8; 2];
    read_exact(stream, &mut greeting, "SOCKS5 greeting", deadline).await?;
    if greeting[0] != 0x05 {
        return Err(String::from("invalid SOCKS5 version"));
    }
    let method_count = greeting[1] as usize;
    if method_count == 0 {
        socks_reply(stream, 0xFF).await;
        return Err(String::from(
            "SOCKS5 client offered no authentication method",
        ));
    }
    let mut methods = vec![0u8; method_count];
    read_exact(stream, &mut methods, "SOCKS5 methods", deadline).await?;
    let required_auth = relay
        .auth
        .as_ref()
        .filter(|auth| auth.is_enabled() && !peer.ip().is_loopback());
    if let Some(auth) = required_auth {
        if !methods.contains(&0x02) {
            socks_reply(stream, 0xFF).await;
            return Err(String::from(
                "SOCKS5 LAN client did not offer username/password authentication",
            ));
        }
        stream
            .write_all(&[0x05, 0x02])
            .await
            .map_err(|error| format!("SOCKS5 method reply failed: {error}"))?;
        let mut version = [0u8; 1];
        read_exact(stream, &mut version, "SOCKS5 auth version", deadline).await?;
        if version[0] != 0x01 {
            socks_auth_reply(stream, false).await;
            return Err(String::from("unsupported SOCKS5 authentication version"));
        }
        let mut length = [0u8; 1];
        read_exact(stream, &mut length, "SOCKS5 auth username length", deadline).await?;
        let mut username = vec![0u8; length[0] as usize];
        read_exact(stream, &mut username, "SOCKS5 auth username", deadline).await?;
        read_exact(stream, &mut length, "SOCKS5 auth password length", deadline).await?;
        let mut password = vec![0u8; length[0] as usize];
        read_exact(stream, &mut password, "SOCKS5 auth password", deadline).await?;
        if !auth.matches(&username, &password) {
            socks_auth_reply(stream, false).await;
            log(
                events,
                LogLevel::Warn,
                "PROXY",
                format!("LAN client {peer} failed SOCKS5 proxy authentication."),
            );
            return Ok(());
        }
        socks_auth_reply(stream, true).await;
    } else {
        if !methods.contains(&0x00) {
            socks_reply(stream, 0xFF).await;
            return Err(String::from("SOCKS5 client did not offer no-auth"));
        }
        stream
            .write_all(&[0x05, 0x00])
            .await
            .map_err(|error| format!("SOCKS5 method reply failed: {error}"))?;
    }

    let mut request = [0u8; 4];
    read_exact(stream, &mut request, "SOCKS5 request", deadline).await?;
    if request[0] != 0x05 {
        socks_reply(stream, 0x01).await;
        return Err(String::from("invalid SOCKS5 request version"));
    }
    let (address, port) = match read_socks_address(stream, request[3], deadline).await {
        Ok(address) => address,
        Err(error) => {
            socks_reply(stream, 0x01).await;
            return Err(error);
        }
    };

    match request[1] {
        0x01 => {}
        0x03 => {
            return handle_socks5_udp_associate(
                stream,
                peer,
                connector,
                events,
                traffic,
                relay,
                (address, port),
            )
            .await;
        }
        _ => {
            socks_reply(stream, 0x07).await;
            return Err(String::from("unsupported SOCKS5 command"));
        }
    }

    let target = match Target::new(address, port) {
        Ok(target) => target,
        Err(error) => {
            socks_reply(stream, 0x01).await;
            return Err(error.to_string());
        }
    };
    if reject_local_target(&target, events, peer) {
        socks_reply(stream, 0x02).await;
        return Ok(());
    }
    // Per-connection detail is debug-only; the Logs page keeps room for
    // route lifecycle, rejections, and failures (SPEC.md section 9).
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "SOCKS5 CONNECT {} from {peer} via {}.",
            target.authority(),
            connector.describe()
        ),
    );

    // TUN mode routes every port-53 UDP flow back here as DNS-over-TCP.
    if let Some(dns) = relay.dns.as_ref()
        && dns.owns(&target.host, target.port)
    {
        socks_success(stream).await?;
        log(
            events,
            LogLevel::Debug,
            "DNS",
            format!("Intercepted a DNS-over-TCP session from {peer}."),
        );
        return tun_dns::serve_stream(stream, dns, connector, events).await;
    }

    // A TUN forwards raw IP packets, so a domain rule can only match after a
    // peek at the first client bytes. The peek needs the SOCKS5 success reply
    // first: tun2proxy forwards the ClientHello only once it has the reply.
    let mut target = target;
    let mut replied = false;
    if relay.sniff_domains && tun_sniff::is_literal(&target.host) {
        socks_success(stream).await?;
        replied = true;
        if let Some(domain) = tun_sniff::peek_domain(stream).await
            && let Ok(retargeted) = Target::new(domain.clone(), target.port)
            && !domain.eq_ignore_ascii_case(&target.host)
        {
            log(
                events,
                LogLevel::Debug,
                "ROUTING",
                format!(
                    "{}:{} carried the destination name {domain}; routing by name.",
                    target.host, target.port
                ),
            );
            target = retargeted;
        }
    }

    let remote = match timeout(CONNECT_WAIT, connector.connect(&target)).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            note_connect_failure(traffic, &error);
            if !replied {
                socks_reply(stream, socks_status(&error)).await;
            }
            log_connect_failure(events, connector.as_ref(), &target, &error);
            return Ok(());
        }
        Err(_) => {
            traffic.note_upstream_failure();
            if !replied {
                socks_reply(stream, 0x04).await;
            }
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {} timed out after {}s.",
                    connector.describe(),
                    target.authority(),
                    CONNECT_WAIT.as_secs()
                ),
            );
            return Ok(());
        }
    };
    if !replied {
        socks_success(stream).await?;
    }

    log(
        events,
        LogLevel::Debug,
        "CORE",
        format!("SOCKS5 tunnel established to {}.", target.authority()),
    );
    let (uploaded, downloaded) = bridge(
        stream,
        remote,
        (0, 0),
        BridgeContext {
            events,
            peer,
            target: &target,
            traffic,
            count_shared: !connector.counts_traffic(),
        },
    )
    .await?;
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "SOCKS5 tunnel closed for {} (up {}, down {}).",
            target.authority(),
            format_bytes(uploaded),
            format_bytes(downloaded)
        ),
    );
    Ok(())
}

async fn handle_socks5_udp_associate(
    stream: &mut TcpStream,
    peer: SocketAddr,
    connector: &Arc<dyn OutboundConnector>,
    events: &EventSender,
    traffic: &Arc<TrafficCounters>,
    relay: &Arc<RelayPolicy>,
    client_hint: (String, u16),
) -> Result<(), String> {
    let (client_host, client_port) = client_hint;
    if !connector.supports_udp() {
        socks_reply(stream, 0x07).await;
        if relay.block_quic {
            log(
                events,
                LogLevel::Debug,
                "PROXY",
                format!(
                    "SOCKS5 UDP ASSOCIATE refused: \"{}\" is a TCP tunnel, and QUIC/HTTP3 (UDP 443) is blocked so the browser falls back to TLS/TCP.",
                    connector.describe()
                ),
            );
        } else {
            log(
                events,
                LogLevel::Debug,
                "PROXY",
                format!(
                    "SOCKS5 UDP ASSOCIATE rejected: {} has no UDP transport; TCP forwarding is unaffected.",
                    connector.describe()
                ),
            );
        }
        return Ok(());
    }

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| {
            crate::core::xray_engine::note_bind_failure();
            format!("cannot bind the local SOCKS5 UDP relay: {error}")
        })?;
    let bound = socket
        .local_addr()
        .map_err(|error| format!("cannot read the local SOCKS5 UDP relay address: {error}"))?;
    let port = bound.port();
    let mut reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
    reply[8..10].copy_from_slice(&port.to_be_bytes());
    stream
        .write_all(&reply)
        .await
        .map_err(|error| format!("SOCKS5 UDP associate reply failed: {error}"))?;

    let requested_client = udp_client_hint(&client_host, client_port);
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "SOCKS5 UDP ASSOCIATE from {peer} on 127.0.0.1:{port} via {}.",
            connector.describe()
        ),
    );

    let socket = Arc::new(socket);
    let mut sessions: HashMap<Target, UdpSessionEntry> = HashMap::new();
    let mut next_session_id = 0u64;
    let mut failures: HashMap<Target, Instant> = HashMap::new();
    let mut tasks: JoinSet<UdpSessionEnd> = JoinSet::new();
    let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
    let mut control = [0u8; 1];
    let mut client = requested_client;
    let mut limit_logged = false;
    let mut local_only_logged = false;
    let mut quic_logged = false;

    loop {
        tokio::select! {
            biased;
            read = stream.read(&mut control) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(end) = joined {
                    if sessions
                        .get(&end.target)
                        .is_some_and(|entry| entry.id == end.id)
                    {
                        sessions.remove(&end.target);
                    }
                    if end.failed {
                        failures.insert(end.target, Instant::now());
                    }
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (length, source) = received
                    .map_err(|error| format!("SOCKS5 UDP relay receive failed: {error}"))?;
                if !source.ip().is_loopback() {
                    continue;
                }
                match client {
                    Some(expected) if expected != source => continue,
                    Some(_) => {}
                    None => client = Some(source),
                }

                let (target, payload_offset) = match parse_udp_packet(&buffer[..length]) {
                    Ok(datagram) => (datagram.0, length - datagram.1.len()),
                    Err(error) => {
                        log(
                            events,
                            LogLevel::Debug,
                            "PROXY",
                            format!("Dropped malformed SOCKS5 UDP datagram from {source}: {error}"),
                        );
                        continue;
                    }
                };
                if relay.block_quic && target.port == QUIC_PORT {
                    traffic.note_quic_drop();
                    if !quic_logged {
                        quic_logged = true;
                        log(
                            events,
                            LogLevel::Debug,
                            "PROXY",
                            format!(
                                "Dropping QUIC/HTTP3 datagrams to {} so the browser falls back to TLS/TCP.",
                                target.authority()
                            ),
                        );
                    }
                    continue;
                }
                if failures
                    .get(&target)
                    .is_some_and(|failed_at| failed_at.elapsed() < UDP_FAILURE_COOLDOWN)
                {
                    continue;
                }
                failures.remove(&target);
                let payload = &buffer[payload_offset..length];
                if payload.len() > UDP_MAX_DATAGRAM {
                    // Keep the per-association memory ceiling bounded; the
                    // oversized datagram is not copied into a queue.
                    continue;
                }
                let existing = sessions.get_mut(&target).map(|entry| {
                    entry
                        .last_active
                        .store(udp_activity_now(), Ordering::Relaxed);
                    entry.sender.try_send(payload.to_vec())
                });
                if let Some(send_result) = existing {
                    match send_result {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            log(
                                events,
                                LogLevel::Debug,
                                "PROXY",
                                format!("UDP queue full for {}; dropped one datagram.", target.authority()),
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            sessions.remove(&target);
                        }
                    }
                    continue;
                }

                if target.is_local_only() {
                    // mDNS/SSDP/LLMNR and neighbor discovery are link-local:
                    // never open an upstream association for them.
                    if !local_only_logged {
                        local_only_logged = true;
                        log(
                            events,
                            LogLevel::Debug,
                            "PROXY",
                            format!(
                                "Dropping local-only UDP traffic (for example {}).",
                                target.authority()
                            ),
                        );
                    }
                    continue;
                }
                if sessions.len() >= MAX_UDP_TARGETS {
                    let oldest = oldest_udp_target(&sessions);
                    if let Some(oldest) = oldest {
                        sessions.remove(&oldest);
                        traffic.note_dropped_flow_full();
                        if !limit_logged {
                            limit_logged = true;
                            log(
                                events,
                                LogLevel::Debug,
                                "PROXY",
                                format!(
                                    "UDP target limit ({MAX_UDP_TARGETS}) reached; evicting the oldest-idle flow."
                                ),
                            );
                        }
                    }
                }
                if failures.len() >= MAX_UDP_TARGETS * 2 {
                    failures.retain(|_, failed_at| {
                        failed_at.elapsed() < UDP_FAILURE_COOLDOWN
                    });
                    while failures.len() >= MAX_UDP_TARGETS * 2 {
                        let Some(oldest) = failures
                            .iter()
                            .min_by_key(|(_, failed_at)| **failed_at)
                            .map(|(target, _)| target.clone())
                        else {
                            break;
                        };
                        failures.remove(&oldest);
                    }
                }

                let (sender, receiver) = mpsc::channel(UDP_QUEUE_CAPACITY);
                next_session_id = next_session_id.wrapping_add(1);
                let session_id = next_session_id;
                let activity = Arc::new(AtomicU64::new(udp_activity_now()));
                tasks.spawn(run_udp_session(
                    session_id,
                    target.clone(),
                    receiver,
                    Arc::clone(&socket),
                    source,
                    Arc::clone(connector),
                    events.clone(),
                    Arc::clone(traffic),
                    Arc::clone(&activity),
                ));
                if sender.try_send(payload.to_vec()).is_ok() {
                    sessions.insert(
                        target,
                        UdpSessionEntry {
                            id: session_id,
                            sender,
                            last_active: activity,
                        },
                    );
                }
            }
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!("SOCKS5 UDP ASSOCIATE from {peer} closed."),
    );
    Ok(())
}

struct UdpSessionEnd {
    id: u64,
    target: Target,
    failed: bool,
}

struct UdpSessionEntry {
    id: u64,
    sender: mpsc::Sender<Vec<u8>>,
    /// Monotonic activity stamp updated for both directions (client sends and
    /// upstream receives), so a busy download-only flow is never evicted as
    /// "oldest idle".
    last_active: Arc<AtomicU64>,
}

fn udp_activity_now() -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let elapsed = ORIGIN.get_or_init(Instant::now).elapsed();
    u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

/// Pick the least-recently-active association. Activity is refreshed by
/// client sends and upstream receives alike.
fn oldest_udp_target(sessions: &HashMap<Target, UdpSessionEntry>) -> Option<Target> {
    sessions
        .iter()
        .min_by_key(|(_, entry)| entry.last_active.load(Ordering::Relaxed))
        .map(|(oldest, _)| oldest.clone())
}

/// Cancels a detached worker even if the owning session future is dropped
/// before reaching its explicit teardown path.
struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn run_udp_session(
    id: u64,
    target: Target,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    connector: Arc<dyn OutboundConnector>,
    events: EventSender,
    traffic: Arc<TrafficCounters>,
    activity: Arc<AtomicU64>,
) -> UdpSessionEnd {
    let _udp_flow = traffic.udp_flow_guard();
    let outcome: Result<(), String> = async {
        let upstream: Arc<dyn OutboundUdp> =
            match timeout(UDP_CONNECT_WAIT, connector.connect_udp(&target)).await {
                Ok(Ok(upstream)) => Arc::from(upstream),
                Ok(Err(error)) => {
                    if is_upstream_transport_error(&error) {
                        traffic.note_upstream_failure();
                    }
                    return Err(error.to_string());
                }
                Err(_) => {
                    traffic.note_upstream_failure();
                    return Err(format!(
                        "UDP handshake timed out after {}s",
                        UDP_CONNECT_WAIT.as_secs()
                    ));
                }
            };
        log(
            &events,
            LogLevel::Debug,
            "PROXY",
            format!(
                "UDP session opened for {} via {}.",
                target.authority(),
                connector.describe()
            ),
        );

        // Send and receive run as independent futures. Cancelling a
        // `read_packet` half way through a stream-framed datagram would lose
        // framing bytes, so a client send must never pre-empt the read. When
        // either direction ends, the whole association is torn down.
        let send_loop = async {
            loop {
                let Some(payload) = receiver.recv().await else {
                    break;
                };
                upstream
                    .send(&payload)
                    .await
                    .map_err(|error| error.to_string())?;
                traffic.note_tx(payload.len() as u64);
                activity.store(udp_activity_now(), Ordering::Relaxed);
            }
            Ok::<(), String>(())
        };

        // Keep `upstream.recv` in a worker that is never raced against the
        // idle timer or client sends. A timeout around `recv` itself would
        // cancel it mid-frame on stream-framed UDP transports (VLESS/VMess/
        // Trojan/SOCKS5 framing), corrupting every subsequent datagram.
        let (datagram_tx, mut datagram_rx) = mpsc::channel::<Result<(Vec<u8>, Target), String>>(16);
        let recv_upstream = Arc::clone(&upstream);
        let recv_worker = tokio::spawn(async move {
            let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
            loop {
                match recv_upstream.recv(&mut buffer).await {
                    Ok((length, source)) => {
                        let datagram = buffer[..length].to_vec();
                        if datagram_tx.send(Ok((datagram, source))).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = datagram_tx.send(Err(error.to_string())).await;
                        break;
                    }
                }
            }
        });
        let _recv_worker_guard = AbortTaskOnDrop(recv_worker.abort_handle());

        let receive_loop = async {
            let mut packet = Vec::with_capacity(UDP_MAX_DATAGRAM + 24);
            loop {
                // The receive wait elapsed, but the association is only idle
                // if neither direction moved during the window.
                let idle_ms = u64::try_from(UDP_SESSION_IDLE.as_millis()).unwrap_or(u64::MAX);
                let elapsed = udp_activity_now().saturating_sub(activity.load(Ordering::Relaxed));
                let remaining = Duration::from_millis(idle_ms.saturating_sub(elapsed))
                    .max(Duration::from_millis(1));
                match timeout(remaining, datagram_rx.recv()).await {
                    Ok(Some(Ok((datagram, source)))) => {
                        activity.store(udp_activity_now(), Ordering::Relaxed);
                        encode_udp_packet_into(&mut packet, &source, &datagram);
                        let sent = socket
                            .send_to(&packet, client)
                            .await
                            .map_err(|error| error.to_string())?;
                        if sent != packet.len() {
                            return Err(String::from(
                                "local UDP relay accepted only part of the datagram",
                            ));
                        }
                        traffic.note_rx(datagram.len() as u64);
                    }
                    Ok(Some(Err(error))) => return Err(error),
                    Ok(None) => return Ok(()),
                    Err(_) => {
                        if udp_activity_now().saturating_sub(activity.load(Ordering::Relaxed))
                            >= idle_ms
                        {
                            break;
                        }
                    }
                }
            }
            Ok::<(), String>(())
        };

        let outcome = tokio::select! {
            result = send_loop => result,
            result = receive_loop => result,
        };
        recv_worker.abort();
        let _ = recv_worker.await;
        outcome
    }
    .await;

    let failed = outcome.is_err();
    if let Err(error) = outcome {
        traffic.note_udp_error();
        log(
            &events,
            LogLevel::Debug,
            "PROXY",
            format!(
                "UDP session for {} via {} stopped: {error}",
                target.authority(),
                connector.describe()
            ),
        );
    }
    UdpSessionEnd { id, target, failed }
}

fn udp_client_hint(host: &str, port: u16) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }
    let address = host.parse::<IpAddr>().ok()?;
    if address.is_unspecified() || !address.is_loopback() {
        return None;
    }
    Some(SocketAddr::new(address, port))
}

pub(crate) fn parse_udp_packet(packet: &[u8]) -> Result<(Target, &[u8]), String> {
    if packet.len() < 4 {
        return Err(String::from("UDP datagram is shorter than its header"));
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(String::from("UDP reserved bytes are not zero"));
    }
    if packet[2] != 0 {
        return Err(String::from("fragmented UDP datagrams are not supported"));
    }
    let (host, offset) = decode_udp_address(packet, 3)?;
    if packet.len() < offset + 2 {
        return Err(String::from("UDP datagram has no destination port"));
    }
    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let target = Target::new(host, port).map_err(|error| error.to_string())?;
    Ok((target, &packet[offset + 2..]))
}

fn decode_udp_address(packet: &[u8], offset: usize) -> Result<(String, usize), String> {
    let atyp = *packet
        .get(offset)
        .ok_or_else(|| String::from("UDP datagram has no address type"))?;
    match atyp {
        0x01 => {
            let end = offset + 5;
            let address = packet
                .get(offset + 1..end)
                .ok_or_else(|| String::from("truncated UDP IPv4 address"))?;
            let mut octets = [0u8; 4];
            octets.copy_from_slice(address);
            Ok((Ipv4Addr::from(octets).to_string(), end))
        }
        0x04 => {
            let end = offset + 17;
            let address = packet
                .get(offset + 1..end)
                .ok_or_else(|| String::from("truncated UDP IPv6 address"))?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(address);
            Ok((Ipv6Addr::from(octets).to_string(), end))
        }
        0x03 => {
            let length = usize::from(
                *packet
                    .get(offset + 1)
                    .ok_or_else(|| String::from("truncated UDP domain length"))?,
            );
            if length == 0 {
                return Err(String::from("UDP domain is empty"));
            }
            let end = offset + 2 + length;
            let name = packet
                .get(offset + 2..end)
                .ok_or_else(|| String::from("truncated UDP domain name"))?;
            let host = String::from_utf8(name.to_vec())
                .map_err(|_| String::from("UDP domain is not valid UTF-8"))?;
            Ok((host, end))
        }
        _ => Err(String::from("unsupported UDP address type")),
    }
}

#[cfg(test)]
pub(crate) fn encode_udp_packet(target: &Target, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(3 + 1 + target.host.len() + 2 + payload.len());
    encode_udp_packet_into(&mut packet, target, payload);
    packet
}

/// Encode into a caller-owned buffer so the UDP receive loop can reuse its
/// allocation instead of building a fresh `Vec` for every datagram.
fn encode_udp_packet_into(packet: &mut Vec<u8>, target: &Target, payload: &[u8]) {
    packet.clear();
    packet.reserve(3 + 1 + target.host.len() + 2 + payload.len());
    packet.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_udp_address(packet, target);
    packet.extend_from_slice(payload);
}

fn encode_udp_address(packet: &mut Vec<u8>, target: &Target) {
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            packet.push(0x01);
            packet.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            packet.push(0x04);
            packet.extend_from_slice(&address.octets());
        }
        Err(_) => {
            packet.push(0x03);
            // `Target` rejects names longer than 255 bytes.
            packet.push(target.host.len() as u8);
            packet.extend_from_slice(target.host.as_bytes());
        }
    }
    packet.extend_from_slice(&target.port.to_be_bytes());
}

async fn handle_http(
    stream: &mut TcpStream,
    peer: SocketAddr,
    connector: &dyn OutboundConnector,
    events: &EventSender,
    traffic: &Arc<TrafficCounters>,
    relay: &RelayPolicy,
) -> Result<(), String> {
    let (head, extra) = timeout(CLIENT_HEAD_TIMEOUT, read_http_head(stream))
        .await
        .map_err(|_| String::from("HTTP request headers timed out"))??;

    if let Some(auth) = relay
        .auth
        .as_ref()
        .filter(|auth| auth.is_enabled() && !peer.ip().is_loopback())
        && !http_basic_authorized(&head, auth)
    {
        write_http_auth_required(stream).await?;
        log(
            events,
            LogLevel::Warn,
            "PROXY",
            format!("LAN client {peer} failed HTTP proxy authentication."),
        );
        return Ok(());
    }

    let (method, authority, version) = parse_request_line(&head)?;

    if !version.starts_with("HTTP/1.") {
        write_http_status(stream, 400, "Bad Request", false).await?;
        return Err(String::from("malformed HTTP request line"));
    }
    if method != "CONNECT" {
        // A browser configured with this listener as its HTTP proxy sends
        // absolute-form request targets. Forward them instead of answering
        // 405 so plain HTTP does not need a CONNECT tunnel.
        let forward = match parse_absolute_http_uri(authority) {
            Ok(forward) => forward,
            Err(error) => {
                write_http_status(stream, 405, "Method Not Allowed", true).await?;
                // The request target can carry credentials in its user-info,
                // so only the method is echoed here.
                return Err(format!("HTTP {method} is not supported: {error}"));
            }
        };
        return handle_http_forward(
            stream, peer, connector, events, traffic, method, version, &head, extra, forward,
        )
        .await;
    }
    if authority.is_empty() {
        write_http_status(stream, 400, "Bad Request", false).await?;
        return Err(String::from("malformed HTTP CONNECT request line"));
    }
    let target = match parse_authority(authority) {
        Ok(target) => target,
        Err(error) => {
            write_http_status(stream, 400, "Bad Request", false).await?;
            return Err(error);
        }
    };
    if reject_local_target(&target, events, peer) {
        write_http_status(stream, 403, "Forbidden", false).await?;
        return Ok(());
    }

    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "HTTP CONNECT {} from {peer} via {}.",
            target.authority(),
            connector.describe()
        ),
    );

    let remote = match timeout(CONNECT_WAIT, connector.connect(&target)).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            note_connect_failure(traffic, &error);
            write_http_status(stream, 502, "Bad Gateway", false).await?;
            log_connect_failure(events, connector, &target, &error);
            return Ok(());
        }
        Err(_) => {
            traffic.note_upstream_failure();
            write_http_status(stream, 504, "Gateway Timeout", false).await?;
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {} timed out after {}s.",
                    connector.describe(),
                    target.authority(),
                    CONNECT_WAIT.as_secs()
                ),
            );
            return Ok(());
        }
    };

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: netrust\r\n\r\n")
        .await
        .map_err(|error| format!("HTTP CONNECT reply failed: {error}"))?;
    log(
        events,
        LogLevel::Debug,
        "CORE",
        format!("HTTP tunnel established to {}.", target.authority()),
    );

    let mut remote = remote;
    let initial_up = extra.len() as u64;
    if !extra.is_empty() {
        remote
            .write_all(&extra)
            .await
            .map_err(|error| format!("HTTP early upload failed: {error}"))?;
    }

    let (uploaded, downloaded) = bridge(
        stream,
        remote,
        (initial_up, 0),
        BridgeContext {
            events,
            peer,
            target: &target,
            traffic,
            count_shared: !connector.counts_traffic(),
        },
    )
    .await?;
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "HTTP tunnel closed for {} (up {}, down {}).",
            target.authority(),
            format_bytes(uploaded),
            format_bytes(downloaded)
        ),
    );
    Ok(())
}

/// Parse the request line of an HTTP request head.
///
/// Only the request line is decoded as text: header values are opaque octets
/// (RFC 9110 permits obs-text), so requiring the whole head to be UTF-8 would
/// reject valid requests whose headers carry Latin-1 bytes.
fn parse_request_line(head: &[u8]) -> Result<(&str, &str, &str), String> {
    let line = head.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = std::str::from_utf8(line)
        .map_err(|_| String::from("HTTP request line is not valid UTF-8"))?;
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    Ok((method, authority, version))
}

async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| format!("HTTP request read failed: {error}"))?;
        if read == 0 {
            return Err(String::from("HTTP client closed before request headers"));
        }
        head.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_header_end(&head) {
            if position + 4 > MAX_HTTP_HEAD {
                return Err(String::from("HTTP request headers exceed 16 KiB"));
            }
            let mut extra = head.split_off(position + 4);
            if extra.len() > MAX_HTTP_HEAD {
                return Err(String::from("HTTP early data is too large"));
            }
            extra.shrink_to_fit();
            return Ok((head, extra));
        }
        if head.len() > MAX_HTTP_HEAD {
            return Err(String::from("HTTP request headers exceed 16 KiB"));
        }
    }
}

/// Local-only destinations (multicast, broadcast, link-local, loopback) are
/// refused before any outbound socket is opened, so mDNS/SSDP/LLMNR noise is
/// never relayed to a remote proxy. The rejection is debug-level: a chatty
/// LAN can emit these constantly.
fn reject_local_target(target: &Target, events: &EventSender, peer: SocketAddr) -> bool {
    if !target.is_local_only() {
        return false;
    }
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "Blocked local-only destination {} from {peer}; it is not routed to the upstream proxy.",
            target.authority()
        ),
    );
    true
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// One forwarded plain-HTTP request: the outbound destination plus the
/// origin-form request target that replaces the absolute URI.
struct ForwardRequest {
    target: Target,
    origin_form: String,
    host_header: String,
}

/// Parse an absolute-form request target such as `http://host:port/path?q=1`.
///
/// Only `http` is accepted here; `https` and any other scheme must arrive as a
/// CONNECT tunnel, where the client keeps control of TLS.
fn parse_absolute_http_uri(raw: &str) -> Result<ForwardRequest, String> {
    let url = url::Url::parse(raw)
        .map_err(|error| format!("malformed absolute request target: {error}"))?;
    if url.scheme() != "http" {
        return Err(format!("scheme {} needs a CONNECT tunnel", url.scheme()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(String::from(
            "credentials in the request target are not supported",
        ));
    }
    let raw_host = url
        .host_str()
        .ok_or_else(|| String::from("absolute request target has no host"))?;
    // `Url::host_str` keeps the brackets around an IPv6 literal.
    let host = raw_host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(raw_host);
    let port = url.port_or_known_default().unwrap_or(80);
    let target = Target::new(host, port).map_err(|error| error.to_string())?;
    let mut origin_form = url.path().to_owned();
    if origin_form.is_empty() {
        origin_form.push('/');
    }
    if let Some(query) = url.query() {
        origin_form.push('?');
        origin_form.push_str(query);
    }
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let host_header = match url.port() {
        Some(port) => format!("{authority}:{port}"),
        None => authority,
    };
    Ok(ForwardRequest {
        target,
        origin_form,
        host_header,
    })
}

/// Case-insensitive comparison of one header line's field name.
///
/// Header names are ASCII tokens, so comparing bytes avoids allocating a
/// lowercase `String` for every line of every forwarded request.
fn header_name_is(line: &[u8], name: &[u8]) -> bool {
    line.split(|byte| *byte == b':')
        .next()
        .is_some_and(|field| field.eq_ignore_ascii_case(name))
}

/// Validate an HTTP `Proxy-Authorization: Basic ...` header.
fn http_basic_authorized(head: &[u8], auth: &ProxyAuth) -> bool {
    for line in header_lines(head) {
        if !header_name_is(line, b"proxy-authorization") {
            continue;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let value = line[colon + 1..].trim_ascii();
        let Some(separator) = value
            .iter()
            .position(|byte| *byte == b' ' || *byte == b'\t')
        else {
            continue;
        };
        let scheme = &value[..separator];
        let encoded = value[separator + 1..].trim_ascii();
        if !scheme.eq_ignore_ascii_case(b"basic") {
            continue;
        }
        let Ok(decoded) = STANDARD.decode(encoded) else {
            continue;
        };
        let Some(colon) = decoded.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if auth.matches(&decoded[..colon], &decoded[colon + 1..]) {
            return true;
        }
    }
    false
}

/// Rebuild the client request for the origin: origin-form request line,
/// hop-by-hop proxy headers removed, and `Connection: close` so the origin
/// tells us where the response ends.
fn rewrite_forward_request_head(
    head: &[u8],
    method: &str,
    version: &str,
    request: &ForwardRequest,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 48);
    out.extend_from_slice(format!("{method} {} {version}\r\n", request.origin_form).as_bytes());
    let mut has_host = false;
    for line in header_lines(head) {
        if header_name_is(line, b"proxy-connection")
            || header_name_is(line, b"proxy-authorization")
            || header_name_is(line, b"connection")
        {
            continue;
        }
        if header_name_is(line, b"host") {
            has_host = true;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    if !has_host {
        out.extend_from_slice(format!("Host: {}\r\n", request.host_header).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

/// Rebuild the origin response head for the client and mark the connection as
/// closing, because this listener relays exactly one request per connection.
fn rewrite_response_head(head: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 24);
    let mut lines = head.split(|byte| *byte == b'\n');
    if let Some(status) = lines.next() {
        out.extend_from_slice(status.strip_suffix(b"\r").unwrap_or(status));
        out.extend_from_slice(b"\r\n");
    }
    for line in lines
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
    {
        if header_name_is(line, b"connection")
            || header_name_is(line, b"proxy-connection")
            || header_name_is(line, b"keep-alive")
        {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

/// Header lines of a head block, excluding the request/status line, the
/// terminating empty line, and the trailing CR of each line.
fn header_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|byte| *byte == b'\n')
        .skip(1)
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
}

/// Read an origin response head line by line through a buffered reader, which
/// keeps early body bytes buffered instead of dropping them.
async fn read_reply_head<R>(reader: &mut R) -> Result<Vec<u8>, String>
where
    R: AsyncBufRead + Unpin,
{
    let mut head = Vec::with_capacity(512);
    let mut line = Vec::with_capacity(128);
    loop {
        let remaining = MAX_HTTP_HEAD.saturating_sub(head.len());
        if remaining == 0 {
            return Err(String::from("HTTP response headers exceed 16 KiB"));
        }
        line.clear();
        let read = (&mut *reader)
            .take(remaining as u64)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|error| format!("HTTP response read failed: {error}"))?;
        if read == 0 {
            return Err(String::from(
                "HTTP origin closed before sending response headers",
            ));
        }
        head.extend_from_slice(&line);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

/// Forward one absolute-form plain-HTTP request through the active outbound.
#[expect(
    clippy::too_many_arguments,
    reason = "the forwarder needs the parsed request head plus the shared listener context"
)]
async fn handle_http_forward(
    stream: &mut TcpStream,
    peer: SocketAddr,
    connector: &dyn OutboundConnector,
    events: &EventSender,
    traffic: &Arc<TrafficCounters>,
    method: &str,
    version: &str,
    head: &[u8],
    early: Vec<u8>,
    request: ForwardRequest,
) -> Result<(), String> {
    if reject_local_target(&request.target, events, peer) {
        write_http_status(stream, 403, "Forbidden", false).await?;
        return Ok(());
    }
    log(
        events,
        LogLevel::Debug,
        "PROXY",
        format!(
            "HTTP {method} {} from {peer} via {}.",
            request.target.authority(),
            connector.describe()
        ),
    );

    let remote = match timeout(CONNECT_WAIT, connector.connect(&request.target)).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            note_connect_failure(traffic, &error);
            write_http_status(stream, 502, "Bad Gateway", false).await?;
            log_connect_failure(events, connector, &request.target, &error);
            return Ok(());
        }
        Err(_) => {
            traffic.note_upstream_failure();
            write_http_status(stream, 504, "Gateway Timeout", false).await?;
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {} timed out after {}s.",
                    connector.describe(),
                    request.target.authority(),
                    CONNECT_WAIT.as_secs()
                ),
            );
            return Ok(());
        }
    };

    let request_bytes = rewrite_forward_request_head(head, method, version, &request);
    let mut remote = BufReader::with_capacity(HEAD_BUFFER, remote);
    let write_result = timeout(CONNECT_WAIT, async {
        remote.write_all(&request_bytes).await?;
        remote.write_all(&early).await?;
        remote.flush().await
    })
    .await;
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            write_http_status(stream, 502, "Bad Gateway", false).await?;
            return Err(format!(
                "HTTP forward to {} failed: {error}",
                request.target.authority()
            ));
        }
        Err(_) => {
            write_http_status(stream, 504, "Gateway Timeout", false).await?;
            return Err(format!(
                "HTTP forward to {} timed out after {}s",
                request.target.authority(),
                CONNECT_WAIT.as_secs()
            ));
        }
    }

    let reply_head = match timeout(CLIENT_HEAD_TIMEOUT, read_reply_head(&mut remote)).await {
        Ok(Ok(head)) => head,
        Ok(Err(error)) => {
            write_http_status(stream, 502, "Bad Gateway", false).await?;
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {}: {error}",
                    connector.describe(),
                    request.target.authority()
                ),
            );
            return Ok(());
        }
        Err(_) => {
            write_http_status(stream, 504, "Gateway Timeout", false).await?;
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {} sent no response headers within {}s.",
                    connector.describe(),
                    request.target.authority(),
                    CLIENT_HEAD_TIMEOUT.as_secs()
                ),
            );
            return Ok(());
        }
    };
    let client_head = rewrite_response_head(&reply_head);
    stream
        .write_all(&client_head)
        .await
        .map_err(|error| format!("HTTP forward reply failed: {error}"))?;

    let initial_up = (request_bytes.len() + early.len()) as u64;
    let initial_down = reply_head.len() as u64;
    let relay = bridge(
        stream,
        Box::new(remote),
        (initial_up, initial_down),
        BridgeContext {
            events,
            peer,
            target: &request.target,
            traffic,
            count_shared: !connector.counts_traffic(),
        },
    );
    match timeout(HTTP_FORWARD_TIMEOUT, relay).await {
        Ok(Ok((uploaded, downloaded))) => log(
            events,
            LogLevel::Debug,
            "PROXY",
            format!(
                "HTTP forward closed for {} (up {}, down {}).",
                request.target.authority(),
                format_bytes(uploaded),
                format_bytes(downloaded)
            ),
        ),
        Ok(Err(error)) => return Err(error),
        Err(_) => log(
            events,
            LogLevel::Warn,
            "PROXY",
            format!(
                "HTTP forward for {} exceeded {}s; closing the connection.",
                request.target.authority(),
                HTTP_FORWARD_TIMEOUT.as_secs()
            ),
        ),
    }
    Ok(())
}

fn parse_authority(authority: &str) -> Result<Target, String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| String::from("malformed bracketed CONNECT authority"))?;
        let host = &rest[..end];
        let suffix = &rest[end + 1..];
        let port = if suffix.is_empty() {
            443
        } else {
            suffix
                .strip_prefix(':')
                .ok_or_else(|| String::from("malformed bracketed CONNECT authority"))?
                .parse::<u16>()
                .map_err(|_| String::from("invalid CONNECT port"))?
        };
        return Target::new(host, port).map_err(|error| error.to_string());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() => (
            host,
            port.parse::<u16>()
                .map_err(|_| String::from("invalid CONNECT port"))?,
        ),
        _ => (authority, 443),
    };
    Target::new(host, port).map_err(|error| error.to_string())
}

async fn read_socks_address(
    stream: &mut TcpStream,
    atyp: u8,
    deadline: Instant,
) -> Result<(String, u16), String> {
    let host = match atyp {
        0x01 => {
            let mut address = [0u8; 4];
            read_exact(stream, &mut address, "SOCKS5 IPv4 address", deadline).await?;
            Ipv4Addr::from(address).to_string()
        }
        0x04 => {
            let mut address = [0u8; 16];
            read_exact(stream, &mut address, "SOCKS5 IPv6 address", deadline).await?;
            Ipv6Addr::from(address).to_string()
        }
        0x03 => {
            let mut length = [0u8; 1];
            read_exact(stream, &mut length, "SOCKS5 domain length", deadline).await?;
            if length[0] == 0 {
                return Err(String::from("SOCKS5 domain is empty"));
            }
            let mut name = vec![0u8; length[0] as usize];
            read_exact(stream, &mut name, "SOCKS5 domain", deadline).await?;
            String::from_utf8(name).map_err(|_| String::from("SOCKS5 domain is not valid UTF-8"))?
        }
        _ => return Err(String::from("unsupported SOCKS5 address type")),
    };
    let mut port = [0u8; 2];
    read_exact(stream, &mut port, "SOCKS5 port", deadline).await?;
    Ok((host, u16::from_be_bytes(port)))
}

async fn read_exact(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    stage: &str,
    deadline: Instant,
) -> Result<(), String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    timeout(remaining, stream.read_exact(buffer))
        .await
        .map_err(|_| format!("{stage} timed out"))?
        .map(|_| ())
        .map_err(|error| format!("{stage} failed: {error}"))
}

async fn socks_reply(stream: &mut TcpStream, status: u8) {
    let _ = stream
        .write_all(&[0x05, status, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        .await;
}

/// RFC 1929 authentication result: version 1, status 0 (success) or 1.
async fn socks_auth_reply(stream: &mut TcpStream, success: bool) {
    let _ = stream.write_all(&[0x01, u8::from(!success)]).await;
}

fn socks_status(error: &ConnectError) -> u8 {
    match error.stage {
        "request" => 0x01,
        "socks5 connect" | "protocol handshake" => 0x05,
        _ => 0x01,
    }
}

/// SOCKS5 success reply with the all-zero IPv4 bind address.
async fn socks_success(stream: &mut TcpStream) -> Result<(), String> {
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        .await
        .map_err(|error| format!("SOCKS5 success reply failed: {error}"))
}

async fn write_http_auth_required(stream: &mut TcpStream) -> Result<(), String> {
    stream
        .write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"NetRust LAN\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|error| format!("HTTP authentication reply failed: {error}"))
}

async fn write_http_status(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    allow_connect: bool,
) -> Result<(), String> {
    let allow = if allow_connect {
        "Allow: CONNECT\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\n{allow}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|error| format!("HTTP error reply failed: {error}"))
}

struct BridgeContext<'a> {
    events: &'a EventSender,
    peer: SocketAddr,
    target: &'a Target,
    traffic: &'a Arc<TrafficCounters>,
    count_shared: bool,
}

async fn bridge(
    local: &mut TcpStream,
    remote: BoxedStream,
    initial: (u64, u64),
    context: BridgeContext<'_>,
) -> Result<(u64, u64), String> {
    let BridgeContext {
        events,
        peer,
        target,
        traffic,
        count_shared,
    } = context;
    let (initial_up, initial_down) = initial;
    let _tcp_flow = traffic.tcp_flow_guard();
    let counters = Arc::new(TrafficCounters {
        up: AtomicU64::new(initial_up),
        down: AtomicU64::new(initial_down),
        ..TrafficCounters::default()
    });
    if count_shared {
        if initial_up > 0 {
            traffic.note_tx(initial_up);
        }
        if initial_down > 0 {
            traffic.note_rx(initial_down);
        }
    }
    let mut counted = CountingIo {
        inner: remote,
        counters: Arc::clone(&counters),
        traffic: Arc::clone(traffic),
        count_shared,
    };

    let copy_result =
        tokio::io::copy_bidirectional_with_sizes(local, &mut counted, RELAY_BUFFER, RELAY_BUFFER)
            .await;
    // copy_bidirectional half-closes each side as the peer reaches EOF. If the
    // tunnel errored mid-transfer, still close the local write side gracefully
    // instead of leaving a reset to be inferred by the browser/OS.
    if let Some(error) = copy_result.as_ref().err() {
        match error.kind() {
            std::io::ErrorKind::TimedOut => traffic.note_stream_timeout(),
            std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotConnected => traffic.note_half_open_reset(),
            _ => {}
        }
    }
    if copy_result.is_err() {
        let _ = local.shutdown().await;
    }
    let up = counters.up.load(Ordering::Relaxed);
    let down = counters.down.load(Ordering::Relaxed);

    if let Err(error) = copy_result {
        log(
            events,
            LogLevel::Debug,
            "PROXY",
            format!(
                "Tunnel {peer} -> {} ended with: {error}",
                target.authority()
            ),
        );
    }
    Ok((up, down))
}

/// A fixed-window sampler for one direction of tunnel traffic.
///
/// Every bucket records the bytes observed since the previous sample and the
/// exact `Instant` that interval started. The rate therefore uses measured
/// wall-clock time instead of assuming that the scheduler delivered every tick
/// on time.
struct RateWindow {
    buckets: [RateBucket; TRAFFIC_WINDOW_BUCKETS],
    cursor: usize,
    len: usize,
    last_total: u64,
    last_sample: Instant,
    last_activity: Instant,
    smoothed_kib: f64,
}

#[derive(Clone, Copy)]
struct RateBucket {
    bytes: u64,
    started: Instant,
}

impl RateWindow {
    fn new(now: Instant) -> Self {
        let empty = RateBucket {
            bytes: 0,
            started: now,
        };
        Self {
            buckets: [empty; TRAFFIC_WINDOW_BUCKETS],
            cursor: 0,
            len: 0,
            last_total: 0,
            last_sample: now,
            last_activity: now,
            smoothed_kib: 0.0,
        }
    }

    fn record(&mut self, total: u64, now: Instant) -> f64 {
        let delta = total.saturating_sub(self.last_total);
        self.last_total = total;

        self.buckets[self.cursor] = RateBucket {
            bytes: delta,
            started: self.last_sample,
        };
        self.cursor = (self.cursor + 1) % TRAFFIC_WINDOW_BUCKETS;
        self.len = (self.len + 1).min(TRAFFIC_WINDOW_BUCKETS);
        self.last_sample = now;

        if delta > 0 {
            self.last_activity = now;
        }
        if now.saturating_duration_since(self.last_activity) >= TRAFFIC_IDLE_RESET {
            self.smoothed_kib = 0.0;
            self.len = 0;
            self.cursor = 0;
            return 0.0;
        }

        let oldest_index =
            (self.cursor + TRAFFIC_WINDOW_BUCKETS - self.len) % TRAFFIC_WINDOW_BUCKETS;
        let elapsed = now
            .saturating_duration_since(self.buckets[oldest_index].started)
            .as_secs_f64();
        let mut bytes = 0u64;
        for offset in 0..self.len {
            bytes = bytes.saturating_add(
                self.buckets[(oldest_index + offset) % TRAFFIC_WINDOW_BUCKETS].bytes,
            );
        }

        let window_kib = if elapsed > 0.0 {
            bytes as f64 / 1024.0 / elapsed
        } else {
            0.0
        };
        self.smoothed_kib = TRAFFIC_EMA_NEW_WEIGHT * window_kib
            + (1.0 - TRAFFIC_EMA_NEW_WEIGHT) * self.smoothed_kib;
        self.smoothed_kib
    }
}

/// Aggregates every active tunnel into one smooth dashboard rate.
struct TrafficMonitor {
    counters: Arc<TrafficCounters>,
    upload: RateWindow,
    download: RateWindow,
    reported_up: u64,
    reported_down: u64,
    sampled_up: u64,
    sampled_down: u64,
}

impl TrafficMonitor {
    fn new(counters: Arc<TrafficCounters>) -> Self {
        let now = Instant::now();
        Self {
            counters,
            upload: RateWindow::new(now),
            download: RateWindow::new(now),
            reported_up: 0,
            reported_down: 0,
            sampled_up: 0,
            sampled_down: 0,
        }
    }

    /// Read the counters without advancing the reported baseline. The caller
    /// calls [`Self::commit`] only when the event was actually queued, so a
    /// sample dropped by the bounded event channel is folded into the next
    /// successful sample instead of being lost from the session totals.
    fn sample(&mut self, now: Instant) -> (u64, u64, f32, f32) {
        let up = self.counters.up.load(Ordering::Relaxed);
        let down = self.counters.down.load(Ordering::Relaxed);
        self.sampled_up = up;
        self.sampled_down = down;

        let uploaded = up.saturating_sub(self.reported_up);
        let downloaded = down.saturating_sub(self.reported_down);
        let upload_kbps = self.upload.record(up, now) as f32;
        let download_kbps = self.download.record(down, now) as f32;
        (uploaded, downloaded, upload_kbps, download_kbps)
    }

    fn commit(&mut self) {
        self.reported_up = self.sampled_up;
        self.reported_down = self.sampled_down;
    }
}

struct CountingIo<S> {
    inner: S,
    counters: Arc<TrafficCounters>,
    traffic: Arc<TrafficCounters>,
    count_shared: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingIo<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before) as u64;
            self.counters.note_rx(read);
            if self.count_shared {
                self.traffic.note_rx(read);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingIo<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &result {
            let written = *written as u64;
            self.counters.note_tx(written);
            if self.count_shared {
                self.traffic.note_tx(written);
            }
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    if bytes >= GIB {
        format!("{:.2} GB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Identical error lines are collapsed for this window. A dead upstream used
/// to append one line per client connection, which flushed the 1,000-entry log
/// ring in seconds and hid the first, actionable failure.
const ERROR_LOG_WINDOW: Duration = Duration::from_secs(5);

struct ErrorLogLimiter {
    message: String,
    last: Option<Instant>,
    suppressed: u64,
}

impl ErrorLogLimiter {
    const fn new() -> Self {
        Self {
            message: String::new(),
            last: None,
            suppressed: 0,
        }
    }

    /// Return the lines to publish for one error. A repeat inside the window
    /// yields nothing; the next accepted line carries the suppressed count.
    fn observe(&mut self, message: String, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(last) = self.last {
            if self.message == message && now.duration_since(last) < ERROR_LOG_WINDOW {
                self.suppressed += 1;
                return lines;
            }
            if self.suppressed > 0 {
                if self.message == message {
                    // Fold the previous window's count into the next
                    // occurrence so an outage still costs one entry per 5 s.
                    let repeat = self.suppressed;
                    self.message = message.clone();
                    self.last = Some(now);
                    self.suppressed = 0;
                    lines.push(format!("{message} ({repeat} identical repeats suppressed)"));
                    return lines;
                }
                lines.push(format!(
                    "{} ({} identical repeats suppressed)",
                    self.message, self.suppressed
                ));
            }
        }
        self.message = message.clone();
        self.last = Some(now);
        self.suppressed = 0;
        lines.push(message);
        lines
    }
}

static ERROR_LOG_LIMITER: std::sync::Mutex<ErrorLogLimiter> =
    std::sync::Mutex::new(ErrorLogLimiter::new());
static EXPECTED_DIRECT_LOG_LIMITER: std::sync::Mutex<ErrorLogLimiter> =
    std::sync::Mutex::new(ErrorLogLimiter::new());

fn log(events: &EventSender, level: LogLevel, target: &'static str, message: String) {
    if level == LogLevel::Error {
        let now = Instant::now();
        let lines = match ERROR_LOG_LIMITER.lock() {
            Ok(mut limiter) => limiter.observe(message, now),
            Err(poisoned) => poisoned.into_inner().observe(message, now),
        };
        for message in lines {
            let _ = events.send(EngineEvent::Log {
                level,
                target,
                message,
            });
        }
        return;
    }
    let _ = events.send(EngineEvent::Log {
        level,
        target,
        message,
    });
}

fn log_expected_direct(events: &EventSender, target: &'static str, message: String) {
    let now = Instant::now();
    let lines = match EXPECTED_DIRECT_LOG_LIMITER.lock() {
        Ok(mut limiter) => limiter.observe(message, now),
        Err(poisoned) => poisoned.into_inner().observe(message, now),
    };
    for message in lines {
        let _ = events.send(EngineEvent::Log {
            level: LogLevel::Debug,
            target,
            message,
        });
    }
}

fn log_connect_failure(
    events: &EventSender,
    connector: &dyn OutboundConnector,
    target: &Target,
    error: &ConnectError,
) {
    let message = format!(
        "{} for {}: {error}",
        connector.describe(),
        target.authority()
    );
    if connect_error_log_level(error) == LogLevel::Debug {
        log_expected_direct(events, "CORE", message);
    } else {
        log(events, LogLevel::Error, "CORE", message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::xray_engine::{BoxedUdp, OutboundUdp};
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Mutex;

    #[test]
    fn repeated_outbound_errors_are_rate_limited() {
        let mut limiter = ErrorLogLimiter::new();
        let start = Instant::now();
        let message = String::from("VLESS WS NONE for example.com:443 timed out after 25s.");
        assert_eq!(limiter.observe(message.clone(), start).len(), 1);
        assert!(
            limiter
                .observe(message.clone(), start + Duration::from_secs(1))
                .is_empty()
        );
        assert!(
            limiter
                .observe(message.clone(), start + Duration::from_secs(2))
                .is_empty()
        );
        let lines = limiter.observe(message, start + Duration::from_secs(6));
        assert_eq!(lines.len(), 1, "one entry per window, with the count");
        assert!(lines[0].contains("2 identical repeats suppressed"));
        assert!(lines[0].contains("timed out after 25s"));
    }

    #[test]
    fn expected_direct_ipv6_failures_log_at_debug_while_proxy_and_ipv4_stay_error() {
        let expected = ConnectError::expected(
            "direct connect",
            "IPv6 is unavailable on the physical network (cached)",
        );
        assert_eq!(connect_error_log_level(&expected), LogLevel::Debug);

        let direct_ipv4 =
            ConnectError::new("direct connect", "Network is unreachable (os error 101)");
        assert_eq!(connect_error_log_level(&direct_ipv4), LogLevel::Error);

        let proxy_ipv6 = ConnectError::new(
            "protocol handshake",
            "Network is unreachable (os error 101) [stage=dial:connect family=v6 net_err=101]",
        );
        assert_eq!(connect_error_log_level(&proxy_ipv6), LogLevel::Error);
    }

    #[test]
    fn lan_http_basic_auth_accepts_only_the_configured_pair() {
        let auth = ProxyAuth {
            username: String::from("lan-user"),
            password: String::from("lan-secret"),
        };
        let encoded = STANDARD.encode("lan-user:lan-secret");
        let head = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {encoded}\r\n\r\n"
        );
        assert!(http_basic_authorized(head.as_bytes(), &auth));

        let missing = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!http_basic_authorized(missing, &auth));

        let wrong = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            STANDARD.encode("lan-user:wrong")
        );
        assert!(!http_basic_authorized(wrong.as_bytes(), &auth));
    }

    #[test]
    fn masked_comparison_does_not_exit_on_the_first_mismatch() {
        assert!(masked_eq(b"secret", b"secret"));
        assert!(!masked_eq(b"secret", b"secreT"));
        assert!(!masked_eq(b"secret", b"secret-longer"));
        assert!(!masked_eq(b"secret", b""));
    }

    #[test]
    fn dropped_traffic_samples_are_reported_with_the_next_sample() {
        let counters = Arc::new(TrafficCounters::default());
        let mut monitor = TrafficMonitor::new(Arc::clone(&counters));
        let now = Instant::now();

        counters.up.fetch_add(100, Ordering::Relaxed);
        counters.down.fetch_add(40, Ordering::Relaxed);
        let (uploaded, downloaded, _, _) = monitor.sample(now);
        assert_eq!((uploaded, downloaded), (100, 40));
        // The event was rejected by the bounded channel, so do not commit.
        counters.up.fetch_add(50, Ordering::Relaxed);
        counters.down.fetch_add(10, Ordering::Relaxed);
        let (uploaded, downloaded, _, _) = monitor.sample(now);
        assert_eq!((uploaded, downloaded), (150, 50));

        monitor.commit();
        let (uploaded, downloaded, _, _) = monitor.sample(now);
        assert_eq!((uploaded, downloaded), (0, 0));
        monitor.commit();
    }

    #[test]
    fn connect_authority_defaults_to_443() {
        let target = parse_authority("example.com").expect("default port");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
    }

    #[test]
    fn connect_authority_supports_bracketed_ipv6() {
        let target = parse_authority("[2001:db8::1]:8443").expect("ipv6");
        assert_eq!(target.host, "2001:db8::1");
        assert_eq!(target.port, 8443);
    }

    #[test]
    fn connect_authority_rejects_invalid_port() {
        assert!(parse_authority("example.com:notaport").is_err());
        assert!(parse_authority("example.com:0").is_err());
        assert!(parse_authority("[2001:db8::1]:notaport").is_err());
        assert!(parse_authority("[2001:db8::1]junk").is_err());
    }

    #[test]
    fn udp_packet_round_trips_ipv4() {
        let target = Target::new("192.0.2.1", 53).expect("ipv4 target");
        let packet = encode_udp_packet(&target, b"query");
        assert_eq!(&packet[..4], &[0, 0, 0, 1]);
        assert_eq!(&packet[4..8], &[192, 0, 2, 1]);
        assert_eq!(&packet[8..10], &53u16.to_be_bytes());
        let (decoded, payload) = parse_udp_packet(&packet).expect("ipv4 parse");
        assert_eq!(decoded, target);
        assert_eq!(payload, b"query");
    }

    #[test]
    fn udp_packet_round_trips_domain() {
        let target = Target::new("example.com", 443).expect("domain target");
        let packet = encode_udp_packet(&target, b"https");
        assert_eq!(packet[2], 0);
        assert_eq!(packet[3], 3);
        assert_eq!(packet[4], 11);
        assert_eq!(&packet[5..16], b"example.com");
        assert_eq!(&packet[16..18], &443u16.to_be_bytes());
        let (decoded, payload) = parse_udp_packet(&packet).expect("domain parse");
        assert_eq!(decoded, target);
        assert_eq!(payload, b"https");
    }

    #[test]
    fn udp_packet_round_trips_ipv6() {
        let target = Target::new("2001:db8::1", 53).expect("ipv6 target");
        let packet = encode_udp_packet(&target, b"v6");
        assert_eq!(&packet[..4], &[0, 0, 0, 4]);
        assert_eq!(packet.len(), 3 + 1 + 16 + 2 + 2);
        let (decoded, payload) = parse_udp_packet(&packet).expect("ipv6 parse");
        assert_eq!(decoded, target);
        assert_eq!(payload, b"v6");
    }

    #[test]
    fn udp_packet_rejects_bad_reserved_fragment_and_atyp() {
        let mut packet = encode_udp_packet(&Target::new("192.0.2.1", 53).expect("target"), b"x");
        packet[0] = 1;
        assert!(parse_udp_packet(&packet).is_err());
        packet[0] = 0;
        packet[2] = 1;
        assert!(parse_udp_packet(&packet).is_err());
        packet[2] = 0;
        packet[3] = 9;
        assert!(parse_udp_packet(&packet).is_err());
        assert!(parse_udp_packet(&[0, 0, 0]).is_err());
    }

    #[test]
    fn header_end_finds_only_complete_delimiter() {
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n\r\n"), Some(14));
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn byte_formatting_is_binary() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
    }

    #[test]
    fn rate_window_uses_exact_elapsed_time() {
        let start = Instant::now();
        let mut window = RateWindow::new(start);

        let rate = window.record(1024, start + Duration::from_millis(500));

        assert!((rate - 0.8).abs() < 1e-9, "rate was {rate}");
    }

    #[test]
    fn rate_window_applies_ema_to_the_one_second_window() {
        let start = Instant::now();
        let mut window = RateWindow::new(start);
        let expected = [1.6, 2.56, 3.136, 3.4816];

        for (index, expected) in expected.into_iter().enumerate() {
            let total = 1024 * (index as u64 + 1);
            let now = start + Duration::from_millis(250 * (index as u64 + 1));
            let rate = window.record(total, now);
            assert!((rate - expected).abs() < 1e-9, "rate was {rate}");
        }
    }

    #[test]
    fn rate_window_snaps_to_zero_after_one_idle_second() {
        let start = Instant::now();
        let mut window = RateWindow::new(start);
        window.record(1024, start + Duration::from_millis(250));
        assert!(window.record(1024, start + Duration::from_millis(500)) > 0.0);

        assert_eq!(
            window.record(1024, start + Duration::from_millis(1250)),
            0.0
        );

        let resumed = window.record(2048, start + Duration::from_millis(1500));
        assert!((resumed - 1.6).abs() < 1e-9, "rate was {resumed}");
    }

    #[test]
    fn absolute_http_targets_are_rewritten_to_origin_form() {
        let request =
            parse_absolute_http_uri("http://example.com:8080/path?q=1").expect("absolute uri");
        assert_eq!(request.target.authority(), "example.com:8080");
        assert_eq!(request.origin_form, "/path?q=1");

        let head = b"GET http://example.com:8080/path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nX-Test: 1\r\n\r\n";
        let rewritten = String::from_utf8(rewrite_forward_request_head(
            head, "GET", "HTTP/1.1", &request,
        ))
        .expect("rewritten request is UTF-8");
        assert!(rewritten.starts_with("GET /path?q=1 HTTP/1.1\r\n"));
        assert!(rewritten.contains("X-Test: 1\r\n"));
        assert!(rewritten.contains("Connection: close\r\n"));
        assert!(!rewritten.to_ascii_lowercase().contains("proxy-connection"));

        let bare = parse_absolute_http_uri("http://example.com").expect("bare absolute uri");
        assert_eq!(bare.target.port, 80);
        assert_eq!(bare.origin_form, "/");
        assert_eq!(bare.host_header, "example.com");

        let ipv6 = parse_absolute_http_uri("http://[::1]:8080/x").expect("ipv6 absolute uri");
        assert_eq!(ipv6.target.host, "::1");
        assert_eq!(ipv6.host_header, "[::1]:8080");

        assert!(parse_absolute_http_uri("https://example.com/").is_err());
        assert!(parse_absolute_http_uri("/relative").is_err());
        assert!(parse_absolute_http_uri("http://user:secret@example.com/").is_err());
    }

    #[test]
    fn response_heads_keep_the_status_line_and_force_close() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n";
        let rewritten = String::from_utf8(rewrite_response_head(head)).expect("UTF-8 head");
        assert!(rewritten.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(rewritten.contains("Content-Length: 5\r\n"));
        assert!(rewritten.ends_with("Connection: close\r\n\r\n"));
        assert!(!rewritten.to_ascii_lowercase().contains("keep-alive"));
    }

    /// Origin server that records the request head it receives and answers
    /// with a fixed response.
    async fn http_origin_server(
        response: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let addr = listener.local_addr().expect("origin addr");
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("origin accept");
            let mut head = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let read = socket.read(&mut chunk).await.expect("origin read");
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..read]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            socket.write_all(response).await.expect("origin write");
            let _ = socket.shutdown().await;
            head
        });
        (addr, task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwards_absolute_form_http_requests() {
        let (origin_addr, origin_task) =
            http_origin_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(16);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = Arc::new(TrafficCounters::default());
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(EchoConnector(origin_addr)),
            events,
            shutdown_rx,
            Arc::clone(&traffic),
            RelayPolicy::default(),
        ));

        let mut client = TcpStream::connect(proxy_addr)
            .await
            .expect("client connect");
        client
            .write_all(
                b"GET http://example.com/x?q=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .expect("client request");

        let head = timeout(Duration::from_secs(2), read_http_reply(&mut client))
            .await
            .expect("reply timeout");
        let head = String::from_utf8_lossy(&head);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "head was {head}");
        assert!(
            head.to_ascii_lowercase().contains("connection: close"),
            "head was {head}"
        );

        let mut body = [0u8; 5];
        timeout(Duration::from_secs(2), client.read_exact(&mut body))
            .await
            .expect("body timeout")
            .expect("body read");
        assert_eq!(&body, b"hello");

        let received = timeout(Duration::from_secs(2), origin_task)
            .await
            .expect("origin timeout")
            .expect("origin task");
        let received = String::from_utf8_lossy(&received);
        assert!(
            received.starts_with("GET /x?q=1 HTTP/1.1\r\n"),
            "origin saw {received}"
        );
        assert!(received.contains("Host: example.com"));
        assert!(!received.to_ascii_lowercase().contains("proxy-connection"));

        drop(client);
        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
        assert!(traffic.up.load(Ordering::Relaxed) > 0);
        assert!(traffic.down.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn request_line_parsing_tolerates_non_utf8_header_bytes() {
        let mut head =
            b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nX-Note: caf\xe9\r\n\r\n"
                .to_vec();
        let (method, authority, version) =
            parse_request_line(&head).expect("header bytes are opaque");
        assert_eq!(
            (method, authority, version),
            ("GET", "http://example.com/x", "HTTP/1.1")
        );

        // The request line itself must still be text.
        head[0] = 0xff;
        assert!(parse_request_line(&head).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwards_requests_with_non_utf8_header_bytes() {
        let (origin_addr, origin_task) =
            http_origin_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(16);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = Arc::new(TrafficCounters::default());
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(EchoConnector(origin_addr)),
            events,
            shutdown_rx,
            traffic,
            RelayPolicy::default(),
        ));

        let mut client = TcpStream::connect(proxy_addr)
            .await
            .expect("client connect");
        // RFC 9110 permits obs-text in a field value; requiring the whole head
        // to be UTF-8 used to answer 400 to a valid request.
        client
            .write_all(
                b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nX-Note: caf\xe9\r\n\r\n",
            )
            .await
            .expect("client request");

        let head = timeout(Duration::from_secs(2), read_http_reply(&mut client))
            .await
            .expect("reply timeout");
        let head = String::from_utf8_lossy(&head);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "head was {head}");
        let mut body = [0u8; 2];
        timeout(Duration::from_secs(2), client.read_exact(&mut body))
            .await
            .expect("body timeout")
            .expect("body read");
        assert_eq!(&body, b"ok");

        let received = timeout(Duration::from_secs(2), origin_task)
            .await
            .expect("origin timeout")
            .expect("origin task");
        assert!(
            received.starts_with(b"GET /x HTTP/1.1\r\n"),
            "origin saw {:?}",
            String::from_utf8_lossy(&received)
        );
        assert!(
            received.windows(4).any(|window| window == b"caf\xe9"),
            "the Latin-1 header byte must be forwarded unchanged: {:?}",
            String::from_utf8_lossy(&received)
        );

        drop(client);
        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejects_relative_http_requests_with_405() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(16);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = Arc::new(TrafficCounters::default());
        let unused: SocketAddr = "127.0.0.1:9".parse().expect("loopback discard address");
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(EchoConnector(unused)),
            events,
            shutdown_rx,
            traffic,
            RelayPolicy::default(),
        ));

        let mut client = TcpStream::connect(proxy_addr)
            .await
            .expect("client connect");
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("client request");
        let head = timeout(Duration::from_secs(2), read_http_reply(&mut client))
            .await
            .expect("reply timeout");
        let head = String::from_utf8_lossy(&head);
        assert!(head.starts_with("HTTP/1.1 405"), "head was {head}");
        assert!(head.contains("Allow: CONNECT"), "head was {head}");

        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
    }

    /// Counts dial attempts so a refused local destination can be proven to
    /// never reach the upstream connector.
    struct RecordingConnector(Arc<AtomicU64>);

    #[async_trait::async_trait]
    impl OutboundConnector for RecordingConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(ConnectError::new("recording", "no upstream in this test"))
        }

        fn describe(&self) -> String {
            String::from("recording")
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_mdns_and_multicast_before_dialing_the_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(16);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = Arc::new(TrafficCounters::default());
        let dials = Arc::new(AtomicU64::new(0));
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(RecordingConnector(Arc::clone(&dials))),
            events,
            shutdown_rx,
            traffic,
            RelayPolicy::default(),
        ));

        // SOCKS5 CONNECT to the mDNS group must be answered 0x02 without a dial.
        let mut socks = TcpStream::connect(proxy_addr).await.expect("socks connect");
        socks.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.expect("socks method");
        assert_eq!(method, [5, 0]);

        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&[224, 0, 0, 251]);
        request.extend_from_slice(&5353u16.to_be_bytes());
        socks.write_all(&request).await.expect("socks request");
        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(2), socks.read_exact(&mut reply))
            .await
            .expect("socks reply timeout")
            .expect("socks reply");
        assert_eq!(reply[1], 0x02, "mDNS must be refused by ruleset");

        // HTTP CONNECT to an IPv6 multicast group must be answered 403.
        let mut http = TcpStream::connect(proxy_addr).await.expect("http connect");
        http.write_all(b"CONNECT [ff02::fb]:5353 HTTP/1.1\r\nHost: [ff02::fb]\r\n\r\n")
            .await
            .expect("http request");
        let head = timeout(Duration::from_secs(2), read_http_reply(&mut http))
            .await
            .expect("http reply timeout");
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 403"),
            "head was {}",
            String::from_utf8_lossy(&head)
        );

        // Plain forwarding to a loopback origin is refused before the dial.
        let mut forward = TcpStream::connect(proxy_addr)
            .await
            .expect("forward connect");
        forward
            .write_all(b"GET http://127.0.0.1:8080/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("forward request");
        let head = timeout(Duration::from_secs(2), read_http_reply(&mut forward))
            .await
            .expect("forward reply timeout");
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 403"));

        assert_eq!(
            dials.load(Ordering::Relaxed),
            0,
            "no upstream dial may happen for local-only destinations"
        );

        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
    }

    struct EchoConnector(SocketAddr);

    #[async_trait::async_trait]
    impl OutboundConnector for EchoConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            let stream = TcpStream::connect(self.0)
                .await
                .map_err(|error| ConnectError::new("echo connect", error.to_string()))?;
            Ok(Box::new(stream))
        }

        fn describe(&self) -> String {
            String::from("test echo")
        }
    }

    async fn echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let addr = listener.local_addr().expect("echo addr");
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.expect("echo accept");
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        (addr, task)
    }

    async fn read_http_reply(client: &mut TcpStream) -> Vec<u8> {
        let mut head = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            client.read_exact(&mut byte).await.expect("http reply");
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return head;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relays_socks5_and_http_connect_to_the_connector() {
        let (echo_addr, echo_task) = echo_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(16);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = Arc::new(TrafficCounters::default());
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(EchoConnector(echo_addr)),
            events,
            shutdown_rx,
            Arc::clone(&traffic),
            RelayPolicy::default(),
        ));

        let mut socks = TcpStream::connect(proxy_addr).await.expect("socks connect");
        socks.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.expect("socks method");
        assert_eq!(method, [5, 0]);

        let host = b"example.com";
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend_from_slice(host);
        request.extend_from_slice(&80u16.to_be_bytes());
        socks.write_all(&request).await.expect("socks request");
        let mut reply = [0u8; 10];
        socks.read_exact(&mut reply).await.expect("socks reply");
        assert_eq!(reply[0], 5);
        assert_eq!(reply[1], 0);

        socks.write_all(b"ping").await.expect("socks write");
        let mut echoed = [0u8; 4];
        timeout(Duration::from_secs(2), socks.read_exact(&mut echoed))
            .await
            .expect("socks echo timeout")
            .expect("socks echo");
        assert_eq!(&echoed, b"ping");

        let mut http = TcpStream::connect(proxy_addr).await.expect("http connect");
        http.write_all(b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("http request");
        let head = timeout(Duration::from_secs(2), read_http_reply(&mut http))
            .await
            .expect("http timeout");
        assert!(head.starts_with(b"HTTP/1.1 200"));

        http.write_all(b"pong").await.expect("http write");
        let mut echoed = [0u8; 4];
        timeout(Duration::from_secs(2), http.read_exact(&mut echoed))
            .await
            .expect("http echo timeout")
            .expect("http echo");
        assert_eq!(&echoed, b"pong");

        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
        assert!(traffic.up.load(Ordering::Relaxed) >= 8);
        assert!(traffic.down.load(Ordering::Relaxed) >= 8);
        echo_task.abort();
    }

    struct FlakyConnector {
        echo: SocketAddr,
        attempts: AtomicU64,
    }

    #[async_trait::async_trait]
    impl OutboundConnector for FlakyConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            // The very first flow dies with a transport error; later flows
            // must still be served by the same listener.
            if self.attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(ConnectError::new(
                    "protocol handshake",
                    "simulated upstream reset",
                ));
            }
            let stream = TcpStream::connect(self.echo)
                .await
                .map_err(|error| ConnectError::new("echo connect", error.to_string()))?;
            Ok(Box::new(stream))
        }

        fn describe(&self) -> String {
            String::from("flaky test connector")
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proxy_keeps_forwarding_after_an_upstream_flow_reset() {
        let (echo_addr, echo_task) = echo_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(16);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let traffic = Arc::new(TrafficCounters::default());
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(FlakyConnector {
                echo: echo_addr,
                attempts: AtomicU64::new(0),
            }),
            events,
            shutdown_rx,
            Arc::clone(&traffic),
            RelayPolicy::default(),
        ));

        let mut first = TcpStream::connect(proxy_addr).await.expect("first connect");
        first.write_all(&[5, 1, 0]).await.expect("first greeting");
        let mut method = [0u8; 2];
        first.read_exact(&mut method).await.expect("first method");
        // Use a non-loopback destination: local-only targets are rejected
        // before reaching the connector, which would not exercise a reset.
        let mut request = vec![5, 1, 0, 1, 93, 184, 216, 34];
        request.extend_from_slice(&80u16.to_be_bytes());
        first.write_all(&request).await.expect("first request");
        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(2), first.read_exact(&mut reply))
            .await
            .expect("first reply timeout")
            .expect("first reply");
        assert_ne!(reply[1], 0, "the simulated reset must fail the first flow");

        // The server loop must still accept and relay the next flow.
        let mut second = TcpStream::connect(proxy_addr)
            .await
            .expect("second connect");
        second.write_all(&[5, 1, 0]).await.expect("second greeting");
        second.read_exact(&mut method).await.expect("second method");
        second.write_all(&request).await.expect("second request");
        timeout(Duration::from_secs(2), second.read_exact(&mut reply))
            .await
            .expect("second reply timeout")
            .expect("second reply");
        assert_eq!(reply[1], 0, "the second flow must connect");
        second
            .write_all(b"still-alive")
            .await
            .expect("second write");
        let mut echoed = [0u8; 11];
        timeout(Duration::from_secs(2), second.read_exact(&mut echoed))
            .await
            .expect("echo timeout")
            .expect("echo");
        assert_eq!(&echoed, b"still-alive");

        assert!(
            traffic.upstream_failure_count() > 0,
            "the transport reset must notify the liveness watchdog"
        );

        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
        echo_task.abort();
    }

    #[test]
    fn accept_errors_are_classified_as_recoverable_or_fatal() {
        for kind in [
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::TimedOut,
        ] {
            assert!(is_recoverable_accept_error(&std::io::Error::new(
                kind,
                "transient"
            )));
        }
        assert!(!is_recoverable_accept_error(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "fatal"
        )));
    }

    struct EchoUdpConnector;

    struct EchoUdp {
        sender: mpsc::Sender<Vec<u8>>,
        receiver: Mutex<mpsc::Receiver<Vec<u8>>>,
        target: Target,
    }

    #[async_trait::async_trait]
    impl OutboundUdp for EchoUdp {
        async fn send(&self, payload: &[u8]) -> Result<(), ConnectError> {
            self.sender
                .send(payload.to_vec())
                .await
                .map_err(|error| ConnectError::new("echo udp send", error.to_string()))
        }

        async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError> {
            let payload = {
                let mut receiver = self.receiver.lock().await;
                receiver
                    .recv()
                    .await
                    .ok_or_else(|| ConnectError::new("echo udp receive", "echo closed"))?
            };
            if payload.len() > buffer.len() {
                return Err(ConnectError::new(
                    "echo udp receive",
                    "echo datagram too large",
                ));
            }
            buffer[..payload.len()].copy_from_slice(&payload);
            Ok((payload.len(), self.target.clone()))
        }
    }

    #[async_trait::async_trait]
    impl OutboundConnector for EchoUdpConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            Err(ConnectError::new("echo tcp", "not used"))
        }

        fn supports_udp(&self) -> bool {
            true
        }

        async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
            let (sender, receiver) = mpsc::channel(16);
            Ok(Box::new(EchoUdp {
                sender,
                receiver: Mutex::new(receiver),
                target: target.clone(),
            }))
        }

        fn describe(&self) -> String {
            String::from("test echo udp")
        }
    }

    struct CancelFlag {
        flag: Arc<AtomicBool>,
        armed: bool,
    }

    impl Drop for CancelFlag {
        fn drop(&mut self) {
            if self.armed {
                self.flag.store(true, Ordering::SeqCst);
            }
        }
    }

    struct DelayedFrameUdp {
        cancelled: Arc<AtomicBool>,
        target: Target,
    }

    #[async_trait::async_trait]
    impl OutboundUdp for DelayedFrameUdp {
        async fn send(&self, _payload: &[u8]) -> Result<(), ConnectError> {
            Ok(())
        }

        async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError> {
            let mut guard = CancelFlag {
                flag: Arc::clone(&self.cancelled),
                armed: true,
            };
            // Simulates a stream-framed transport between its 2-byte length
            // prefix and the payload arriving.
            tokio::time::sleep(Duration::from_secs(50)).await;
            guard.armed = false;
            buffer[..4].copy_from_slice(b"ping");
            Ok((4, self.target.clone()))
        }
    }

    struct DelayedFrameConnector {
        cancelled: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl OutboundConnector for DelayedFrameConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            Err(ConnectError::new("delayed udp", "not used"))
        }

        fn supports_udp(&self) -> bool {
            true
        }

        async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
            Ok(Box::new(DelayedFrameUdp {
                cancelled: Arc::clone(&self.cancelled),
                target: target.clone(),
            }))
        }

        fn describe(&self) -> String {
            String::from("test delayed udp")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn udp_idle_timeout_does_not_cancel_stream_framed_recv_mid_frame() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let (_tx, rx) = mpsc::channel::<Vec<u8>>(4);
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("server udp"));
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
        let client_addr = client.local_addr().expect("client addr");
        let (events_tx, _events_rx) = tokio::sync::mpsc::channel(16);
        let target = Target::new("203.0.113.9", 53).expect("synthetic target");
        let activity = Arc::new(AtomicU64::new(udp_activity_now().saturating_add(120_000)));
        let session = tokio::spawn(run_udp_session(
            7,
            target,
            rx,
            Arc::clone(&server),
            client_addr,
            Arc::new(DelayedFrameConnector {
                cancelled: Arc::clone(&cancelled),
            }),
            EventSender::new(events_tx),
            Arc::new(TrafficCounters::default()),
            activity,
        ));
        tokio::task::yield_now().await;
        // Past UDP_SESSION_IDLE (45 s): the idle timer may elapse, but it must
        // never cancel the in-flight framed recv.
        tokio::time::advance(Duration::from_secs(46)).await;
        tokio::task::yield_now().await;
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "idle timer cancelled a stream-framed recv mid-frame"
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut buffer = [0u8; 128];
        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("datagram delivered after delayed frame")
            .expect("client recv");
        assert!(length > 4);
        assert_eq!(&buffer[length - 4..length], b"ping");
        assert!(!cancelled.load(Ordering::SeqCst));
        session.abort();
        let _ = session.await;
        tokio::task::yield_now().await;
        assert!(
            cancelled.load(Ordering::SeqCst),
            "dropping the session future must abort the detached UDP receive worker"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relays_socks5_udp_associate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, _events_rx) = tokio::sync::mpsc::channel(64);
        let events = EventSender::new(events);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let proxy = tokio::spawn(serve(
            listener,
            Arc::new(EchoUdpConnector),
            events,
            shutdown_rx,
            Arc::new(TrafficCounters::default()),
            RelayPolicy::default(),
        ));

        let mut socks = TcpStream::connect(proxy_addr).await.expect("socks connect");
        socks.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.expect("socks method");
        assert_eq!(method, [5, 0]);
        socks
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("udp associate");
        let mut reply = [0u8; 10];
        socks.read_exact(&mut reply).await.expect("udp reply");
        assert_eq!(reply[0], 5);
        assert_eq!(reply[1], 0);
        assert_eq!(reply[3], 1);
        assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
        let relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            u16::from_be_bytes([reply[8], reply[9]]),
        );

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("udp client bind");
        let target = Target::new("example.com", 5353).expect("udp target");
        let packet = encode_udp_packet(&target, b"datagram");
        client
            .send_to(&packet, relay)
            .await
            .expect("udp send to relay");
        let mut response = [0u8; 2048];
        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut response))
            .await
            .expect("udp reply timeout")
            .expect("udp reply");
        let (source, payload) = parse_udp_packet(&response[..length]).expect("udp reply parse");
        assert_eq!(source, target);
        assert_eq!(payload, b"datagram");

        drop(socks);
        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
    }

    /// Connector that "tunnels" by dialing one fixed loopback server, so the
    /// listener, the relay and its half-close handling all run for real
    /// without a network peer.
    struct LoopbackTunnel {
        port: u16,
        dials: Arc<AtomicU64>,
    }

    #[async_trait::async_trait]
    impl OutboundConnector for LoopbackTunnel {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
                .await
                .map_err(|error| ConnectError::new("test dial", error.to_string()))?;
            Ok(Box::new(stream))
        }

        fn describe(&self) -> String {
            String::from("loopback test tunnel")
        }
    }

    async fn start_loopback_proxy(
        connector: Arc<dyn OutboundConnector>,
        relay: RelayPolicy,
    ) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let (events, events_rx) = tokio::sync::mpsc::channel(256);
        // Keep the receiver alive: a closed queue would drop every log event,
        // and the relay drops log events instead of failing when it is full.
        std::mem::forget(events_rx);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let proxy = tokio::spawn(serve(
            listener,
            connector,
            EventSender::new(events),
            shutdown_rx,
            Arc::new(TrafficCounters::default()),
            relay,
        ));
        (proxy_addr, shutdown_tx, proxy)
    }

    async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> TcpStream {
        let mut client = TcpStream::connect(proxy).await.expect("socks connect");
        client.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("socks method");
        assert_eq!(method, [5, 0]);
        let Ok(address) = host.parse::<Ipv4Addr>() else {
            panic!("these tests use IPv4 literals, got {host}");
        };
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&address.octets());
        request.extend_from_slice(&port.to_be_bytes());
        client.write_all(&request).await.expect("socks request");
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.expect("socks reply");
        assert_eq!(reply[0], 5);
        client
    }

    /// A large response must arrive in full before EOF: this is the
    /// `ERR_CONNECTION_CLOSED` case for a big HTTP/2 page over TUN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn large_payload_crosses_the_relay_before_eof() {
        const PAYLOAD: usize = 8 * 1024 * 1024;
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_port = origin.local_addr().expect("origin addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.expect("origin accept");
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                let read = stream.read(&mut buffer).await.expect("origin read");
                if read == 0 {
                    break;
                }
                stream
                    .write_all(&buffer[..read])
                    .await
                    .expect("origin write");
            }
            // The client half-closed; the origin now closes its own direction
            // after everything was echoed back.
            stream.shutdown().await.expect("origin shutdown");
        });

        let dials = Arc::new(AtomicU64::new(0));
        let (proxy, shutdown_tx, task) = start_loopback_proxy(
            Arc::new(LoopbackTunnel {
                port: origin_port,
                dials: Arc::clone(&dials),
            }),
            RelayPolicy::default(),
        )
        .await;
        let mut client = socks5_connect(proxy, "203.0.113.9", 443).await;

        let chunk = vec![0xAB_u8; 16 * 1024];
        let mut sent = 0;
        while sent < PAYLOAD {
            let write = chunk.len().min(PAYLOAD - sent);
            client.write_all(&chunk[..write]).await.expect("upload");
            sent += write;
        }
        client.shutdown().await.expect("client half-close");

        let mut received = 0usize;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = timeout(Duration::from_secs(20), client.read(&mut buffer))
                .await
                .expect("relay stalled")
                .expect("relay read");
            if read == 0 {
                break;
            }
            assert!(buffer[..read].iter().all(|byte| *byte == 0xAB));
            received += read;
        }
        assert_eq!(received, PAYLOAD, "the relay truncated the response");
        assert_eq!(dials.load(Ordering::Relaxed), 1, "one tunnel dial");

        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
        timeout(Duration::from_secs(5), server)
            .await
            .expect("origin stop timeout")
            .expect("origin task");
    }

    /// Policy-based DNS filtering through the real listener: an `AAAA` query
    /// for an IPv4-only destination is answered locally and never reaches the
    /// upstream resolver, while an `A` query is forwarded and relayed back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_interception_suppresses_aaaa_without_dialing_upstream() {
        let upstream = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream bind");
        let upstream_port = upstream.local_addr().expect("upstream addr").port();
        let answered = Arc::new(AtomicU64::new(0));
        let upstream_task = {
            let answered = Arc::clone(&answered);
            tokio::spawn(async move {
                let (mut stream, _) = upstream.accept().await.expect("upstream accept");
                loop {
                    let mut header = [0u8; 2];
                    if stream.read_exact(&mut header).await.is_err() {
                        break;
                    }
                    let length = u16::from_be_bytes(header) as usize;
                    let mut message = vec![0u8; length];
                    stream
                        .read_exact(&mut message)
                        .await
                        .expect("upstream query");
                    answered.fetch_add(1, Ordering::Relaxed);
                    // Answer with a minimal A record so the relay has bytes to
                    // return: the question, then one 4-byte address.
                    message[2] = 0x81;
                    message[3] = 0x80;
                    message[6] = 0x00;
                    message[7] = 0x01;
                    let mut response = (message.len() as u16 + 16).to_be_bytes().to_vec();
                    response.extend_from_slice(&message);
                    response.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
                    response.extend_from_slice(&[0x00, 0x3C, 0x00, 0x04, 203, 0, 113, 5]);
                    stream.write_all(&response).await.expect("upstream reply");
                }
            })
        };

        let policy = crate::models::RoutingPolicy {
            default_action: crate::models::RouteAction::ProxyAuto,
            rules: vec![crate::models::RoutingRule {
                id: 1,
                enabled: true,
                name: String::from("Google AI"),
                match_type: crate::models::RuleMatchType::DomainSuffix,
                pattern: String::from("google.com"),
                action: crate::models::RouteAction::ProxyIpv4Only,
            }],
        };
        let relay = RelayPolicy {
            dns: Some(DnsIntercept {
                address: Ipv4Addr::new(198, 18, 0, 1),
                upstream: IpAddr::V4(Ipv4Addr::LOCALHOST),
                upstream_secondary: IpAddr::V4(Ipv4Addr::LOCALHOST),
                policy: Arc::new(crate::models::CompiledRoutingPolicy::compile(&policy)),
                cache: Arc::new(crate::core::dns_cache::DnsCache::new(8)),
                upstream_pool: Arc::new(tun_dns::DnsUpstreamPool::new()),
            }),
            sniff_domains: false,
            block_quic: true,
            auth: None,
        };
        let dials = Arc::new(AtomicU64::new(0));
        let (proxy, shutdown_tx, task) = start_loopback_proxy(
            Arc::new(LoopbackTunnel {
                port: upstream_port,
                dials: Arc::clone(&dials),
            }),
            relay,
        )
        .await;
        let mut client = socks5_connect(proxy, "198.18.0.1", tun_dns::DNS_PORT).await;

        let query = |name: &str, query_type: u16| {
            let mut message = vec![0x4e, 0x52, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                message.push(label.len() as u8);
                message.extend_from_slice(label.as_bytes());
            }
            message.push(0);
            message.extend_from_slice(&query_type.to_be_bytes());
            message.extend_from_slice(&1u16.to_be_bytes());
            message
        };
        let read_frame = |buffer: &mut Vec<u8>| {
            let length = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
            let message = buffer[2..2 + length].to_vec();
            buffer.drain(..2 + length);
            message
        };

        let aaaa = query("gemini.google.com", tun_dns::TYPE_AAAA);
        let mut wire = (aaaa.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&aaaa);
        client.write_all(&wire).await.expect("aaaa query");
        let mut pending = Vec::new();
        let mut chunk = [0u8; 4096];
        let read = timeout(Duration::from_secs(5), client.read(&mut chunk))
            .await
            .expect("aaaa reply timeout")
            .expect("aaaa reply");
        pending.extend_from_slice(&chunk[..read]);
        let response = read_frame(&mut pending);
        assert_eq!(&response[..2], &[0x4e, 0x52], "transaction id is echoed");
        assert_eq!(response[2] & 0x80, 0x80, "QR is set");
        assert_eq!(response[3] & 0x0F, 0, "NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "no answers"
        );
        assert_eq!(
            answered.load(Ordering::Relaxed),
            0,
            "the suppressed AAAA must not reach the upstream resolver"
        );

        let a = query("gemini.google.com", tun_dns::TYPE_A);
        let mut wire = (a.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&a);
        client.write_all(&wire).await.expect("a query");
        let read = timeout(Duration::from_secs(5), client.read(&mut chunk))
            .await
            .expect("a reply timeout")
            .expect("a reply");
        pending.extend_from_slice(&chunk[..read]);
        let response = read_frame(&mut pending);
        assert_eq!(response[3] & 0x0F, 0, "NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            1,
            "the forwarded A answer is relayed back"
        );
        assert_eq!(
            answered.load(Ordering::Relaxed),
            1,
            "the A query reached the upstream resolver"
        );

        drop(client);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut client = socks5_connect(proxy, "198.18.0.1", tun_dns::DNS_PORT).await;
        let second = query("example.com", tun_dns::TYPE_A);
        let mut wire = (second.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&second);
        client.write_all(&wire).await.expect("second client query");
        let read = timeout(Duration::from_secs(5), client.read(&mut chunk))
            .await
            .expect("second client reply timeout")
            .expect("second client reply");
        pending.extend_from_slice(&chunk[..read]);
        let response = read_frame(&mut pending);
        assert_eq!(response[3] & 0x0F, 0, "second query NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            1,
            "the second client's answer is relayed back"
        );
        assert_eq!(
            answered.load(Ordering::Relaxed),
            2,
            "the second query reached the upstream resolver"
        );
        assert_eq!(
            dials.load(Ordering::Relaxed),
            1,
            "a new DNS client must reuse the pooled upstream stream"
        );

        drop(client);
        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
        let _ = timeout(Duration::from_secs(5), upstream_task).await;
    }

    /// The QUIC toggle drops UDP 443 datagrams while the same association keeps
    /// relaying other ports.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_quic_drops_only_udp_443_datagrams() {
        let (proxy, shutdown_tx, task) = start_loopback_proxy(
            Arc::new(EchoUdpConnector),
            RelayPolicy {
                dns: None,
                sniff_domains: false,
                block_quic: true,
                auth: None,
            },
        )
        .await;

        let mut socks = TcpStream::connect(proxy).await.expect("socks connect");
        socks.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.expect("socks method");
        socks
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("udp associate");
        let mut reply = [0u8; 10];
        socks.read_exact(&mut reply).await.expect("udp reply");
        assert_eq!(reply[1], 0);
        let relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            u16::from_be_bytes([reply[8], reply[9]]),
        );

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("udp client bind");
        let quic = Target::new("142.250.185.78", 443).expect("quic target");
        client
            .send_to(&encode_udp_packet(&quic, b"initial"), relay)
            .await
            .expect("quic send");
        let mut buffer = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(300), client.recv_from(&mut buffer))
                .await
                .is_err(),
            "QUIC datagrams must be dropped, not relayed"
        );

        let other = Target::new("142.250.185.78", 4433).expect("non-quic target");
        client
            .send_to(&encode_udp_packet(&other, b"payload"), relay)
            .await
            .expect("udp send");
        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("udp reply timeout")
            .expect("udp reply");
        let (source, payload) = parse_udp_packet(&buffer[..length]).expect("udp reply parse");
        assert_eq!(source, other);
        assert_eq!(payload, b"payload");

        drop(socks);
        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
    }

    /// Records the destination the routing layer was asked to dial, so a
    /// sniffed TLS name can be proven to replace the raw TUN address.
    struct TargetRecordingTunnel {
        seen: Arc<tokio::sync::Mutex<Vec<Target>>>,
    }

    #[async_trait::async_trait]
    impl OutboundConnector for TargetRecordingTunnel {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.seen.lock().await.push(target.clone());
            Err(ConnectError::new("recording", "no upstream in this test"))
        }

        fn describe(&self) -> String {
            String::from("recording tunnel")
        }
    }

    /// A raw TUN connection arrives as `IP:443`; the ClientHello SNI must turn
    /// it into a domain destination before the tunnel is dialed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sni_sniffing_retargets_a_literal_tun_connection() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let (proxy, shutdown_tx, task) = start_loopback_proxy(
            Arc::new(TargetRecordingTunnel {
                seen: Arc::clone(&seen),
            }),
            RelayPolicy {
                dns: None,
                sniff_domains: true,
                block_quic: true,
                auth: None,
            },
        )
        .await;

        let mut client = socks5_connect(proxy, "142.250.185.78", 443).await;
        // The listener replied success before the peek, so the ClientHello can
        // follow immediately, exactly like tun2proxy after its SOCKS5 reply.
        client
            .write_all(&hello_with_sni("gemini.google.com"))
            .await
            .expect("write client hello");
        for _ in 0..100 {
            if !seen.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let seen = seen.lock().await.clone();
        assert_eq!(seen.len(), 1, "the tunnel was dialed once");
        assert_eq!(seen[0].host, "gemini.google.com");
        assert_eq!(seen[0].port, 443);

        drop(client);
        let _ = shutdown_tx.send(true);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("proxy stop timeout")
            .expect("proxy task");
    }

    /// Minimal TLS ClientHello carrying one server name.
    fn hello_with_sni(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut extension_data = Vec::new();
        extension_data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        extension_data.push(0);
        extension_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        extension_data.extend_from_slice(name);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(&(extension_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&extension_data);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn udp_eviction_uses_shared_receive_activity() {
        let mut sessions: HashMap<Target, UdpSessionEntry> = HashMap::new();
        let a_activity = Arc::new(AtomicU64::new(10));
        for (id, activity) in [
            (1u64, Arc::clone(&a_activity)),
            (2, Arc::new(AtomicU64::new(20))),
            (3, Arc::new(AtomicU64::new(30))),
        ] {
            let target = Target::new("127.0.0.1", 9000 + id as u16).expect("target");
            let (sender, _receiver) = mpsc::channel(1);
            sessions.insert(
                target,
                UdpSessionEntry {
                    id,
                    sender,
                    last_active: activity,
                },
            );
        }
        let first = Target::new("127.0.0.1", 9001).expect("target");
        assert_eq!(oldest_udp_target(&sessions), Some(first.clone()));
        // An upstream receive refreshes the same shared stamp the eviction
        // scan reads; the download-only flow must no longer be oldest.
        a_activity.store(40, Ordering::Relaxed);
        assert_eq!(
            oldest_udp_target(&sessions),
            Some(Target::new("127.0.0.1", 9002).expect("target"))
        );
    }
}
