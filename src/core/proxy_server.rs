//! Local mixed SOCKS5/HTTP CONNECT inbound proxy.
//!
//! The listener is bound only to loopback. Every accepted connection is
//! handed to the active outbound connector and bridged with byte counters
//! that stream to the Logs/dashboard views. TCP uses SOCKS5 CONNECT, HTTP
//! CONNECT, or absolute-form plain-HTTP forwarding; SOCKS5 UDP ASSOCIATE is
//! relayed through the active upstream when it can carry datagrams, with a
//! clear rejection otherwise.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};

use crate::core::xray_engine::{
    BoxedStream, ConnectError, EngineEvent, EventSender, OutboundConnector, OutboundUdp, Target,
    TrafficCounters,
};
use crate::models::LogLevel;

const MAX_CONNECTIONS: usize = 256;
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
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);
const UDP_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
const UDP_BUFFER_SIZE: usize = 65_535;
const TRAFFIC_SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
const TRAFFIC_WINDOW_BUCKETS: usize = 4;
const TRAFFIC_EMA_NEW_WEIGHT: f64 = 0.4;
const TRAFFIC_IDLE_RESET: Duration = Duration::from_secs(1);

/// Run the loopback listener until the engine stops it.
pub async fn serve(
    listener: TcpListener,
    connector: Arc<dyn OutboundConnector>,
    events: EventSender,
    mut shutdown: watch::Receiver<bool>,
    traffic: Arc<TrafficCounters>,
) {
    let mut monitor = TrafficMonitor::new(Arc::clone(&traffic));
    let mut ticker = interval(TRAFFIC_SAMPLE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    let mut tasks = JoinSet::new();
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
                            log(
                                &events,
                                LogLevel::Warn,
                                "PROXY",
                                format!("Connection limit reached; dropped {peer}."),
                            );
                            drop(stream);
                            continue;
                        }
                        let connector = Arc::clone(&connector);
                        let events = events.clone();
                        let traffic = Arc::clone(&traffic);
                        tasks.spawn(async move {
                            handle_client(stream, peer, connector, events, traffic).await;
                        });
                    }
                    Err(error) => {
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
) {
    let _ = stream.set_nodelay(true);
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
        handle_socks5(&mut stream, peer, &connector, &events, &traffic).await
    } else if first[0].is_ascii_uppercase() {
        handle_http(&mut stream, peer, connector.as_ref(), &events, &traffic).await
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
    if !methods.contains(&0x00) {
        socks_reply(stream, 0xFF).await;
        return Err(String::from("SOCKS5 client did not offer no-auth"));
    }
    stream
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|error| format!("SOCKS5 method reply failed: {error}"))?;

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
                stream, peer, connector, events, traffic, address, port,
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
    log(
        events,
        LogLevel::Info,
        "PROXY",
        format!(
            "SOCKS5 CONNECT {} from {peer} via {}.",
            target.authority(),
            connector.describe()
        ),
    );

    let remote = match timeout(CONNECT_WAIT, connector.connect(&target)).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            socks_reply(stream, socks_status(&error)).await;
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {}: {error}",
                    connector.describe(),
                    target.authority()
                ),
            );
            return Ok(());
        }
        Err(_) => {
            socks_reply(stream, 0x04).await;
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
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        .await
        .map_err(|error| format!("SOCKS5 success reply failed: {error}"))?;

    log(
        events,
        LogLevel::Success,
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
        LogLevel::Info,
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
    client_host: String,
    client_port: u16,
) -> Result<(), String> {
    if !connector.supports_udp() {
        socks_reply(stream, 0x07).await;
        log(
            events,
            LogLevel::Debug,
            "PROXY",
            format!(
                "SOCKS5 UDP ASSOCIATE rejected: {} has no UDP transport; TCP forwarding is unaffected.",
                connector.describe()
            ),
        );
        return Ok(());
    }

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| format!("cannot bind the local SOCKS5 UDP relay: {error}"))?;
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
    let mut sessions: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut failures: HashMap<Target, Instant> = HashMap::new();
    let mut tasks: JoinSet<UdpSessionEnd> = JoinSet::new();
    let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
    let mut control = [0u8; 1];
    let mut client = requested_client;
    let mut limit_logged = false;
    let mut local_only_logged = false;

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
                    sessions.remove(&end.target);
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
                if let Some(sender) = sessions.get(&target) {
                    match sender.try_send(payload.to_vec()) {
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
                    if !limit_logged {
                        limit_logged = true;
                        log(
                            events,
                            LogLevel::Debug,
                            "PROXY",
                            format!("UDP target limit ({MAX_UDP_TARGETS}) reached; dropping new flows."),
                        );
                    }
                    continue;
                }
                if failures.len() >= MAX_UDP_TARGETS * 2 {
                    failures.retain(|_, failed_at| {
                        failed_at.elapsed() < UDP_FAILURE_COOLDOWN
                    });
                }

                let (sender, receiver) = mpsc::channel(UDP_QUEUE_CAPACITY);
                tasks.spawn(run_udp_session(
                    target.clone(),
                    receiver,
                    Arc::clone(&socket),
                    source,
                    Arc::clone(connector),
                    events.clone(),
                    Arc::clone(traffic),
                ));
                if sender.try_send(payload.to_vec()).is_ok() {
                    sessions.insert(target, sender);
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
    target: Target,
    failed: bool,
}

async fn run_udp_session(
    target: Target,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    connector: Arc<dyn OutboundConnector>,
    events: EventSender,
    traffic: Arc<TrafficCounters>,
) -> UdpSessionEnd {
    let outcome: Result<(), String> = async {
        let upstream: Arc<dyn OutboundUdp> = Arc::from(
            connector
                .connect_udp(&target)
                .await
                .map_err(|error| error.to_string())?,
        );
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
                traffic
                    .up
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            Ok::<(), String>(())
        };

        let receive_loop = async {
            let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
            loop {
                let (length, source) =
                    match timeout(UDP_SESSION_IDLE, upstream.recv(&mut buffer)).await {
                        Ok(Ok(datagram)) => datagram,
                        Ok(Err(error)) => return Err(error.to_string()),
                        Err(_) => break,
                    };
                let packet = encode_udp_packet(&source, &buffer[..length]);
                let sent = socket
                    .send_to(&packet, client)
                    .await
                    .map_err(|error| error.to_string())?;
                if sent != packet.len() {
                    return Err(String::from(
                        "local UDP relay accepted only part of the datagram",
                    ));
                }
                traffic.down.fetch_add(length as u64, Ordering::Relaxed);
            }
            Ok::<(), String>(())
        };

        tokio::select! {
            result = send_loop => result,
            result = receive_loop => result,
        }
    }
    .await;

    let failed = outcome.is_err();
    if let Err(error) = outcome {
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
    UdpSessionEnd { target, failed }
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

pub(crate) fn encode_udp_packet(target: &Target, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(3 + 1 + target.host.len() + 2 + payload.len());
    packet.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_udp_address(&mut packet, target);
    packet.extend_from_slice(payload);
    packet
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
) -> Result<(), String> {
    let (head, extra) = timeout(CLIENT_HEAD_TIMEOUT, read_http_head(stream))
        .await
        .map_err(|_| String::from("HTTP request headers timed out"))??;

    let text = std::str::from_utf8(&head)
        .map_err(|_| String::from("HTTP request headers are not UTF-8"))?;
    let first_line = text.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();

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
        LogLevel::Info,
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
            write_http_status(stream, 502, "Bad Gateway", false).await?;
            log(
                events,
                LogLevel::Error,
                "CORE",
                format!(
                    "{} for {}: {error}",
                    connector.describe(),
                    target.authority()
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
        LogLevel::Success,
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
        LogLevel::Info,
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
        let name = line
            .split(|byte| *byte == b':')
            .next()
            .map(|name| String::from_utf8_lossy(name).to_ascii_lowercase())
            .unwrap_or_default();
        match name.as_str() {
            "proxy-connection" | "proxy-authorization" | "connection" => continue,
            "host" => has_host = true,
            _ => {}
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
        let name = line
            .split(|byte| *byte == b':')
            .next()
            .map(|name| String::from_utf8_lossy(name).to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "keep-alive"
        ) {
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
        LogLevel::Info,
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
            LogLevel::Info,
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

fn socks_status(error: &ConnectError) -> u8 {
    match error.stage {
        "request" => 0x01,
        "socks5 connect" | "protocol handshake" => 0x05,
        _ => 0x01,
    }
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
    let counters = Arc::new(TrafficCounters {
        up: AtomicU64::new(initial_up),
        down: AtomicU64::new(initial_down),
    });
    if count_shared {
        if initial_up > 0 {
            traffic.up.fetch_add(initial_up, Ordering::Relaxed);
        }
        if initial_down > 0 {
            traffic.down.fetch_add(initial_down, Ordering::Relaxed);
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
            self.counters.down.fetch_add(read, Ordering::Relaxed);
            if self.count_shared {
                self.traffic.down.fetch_add(read, Ordering::Relaxed);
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
            self.counters.up.fetch_add(written, Ordering::Relaxed);
            if self.count_shared {
                self.traffic.up.fetch_add(written, Ordering::Relaxed);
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

fn log(events: &EventSender, level: LogLevel, target: &'static str, message: String) {
    let _ = events.send(EngineEvent::Log {
        level,
        target,
        message,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::xray_engine::{BoxedUdp, OutboundUdp};
    use tokio::sync::Mutex;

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
}
