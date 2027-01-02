//! Direct In-Core L3 Bridge: `TUN -> vendor/ipstack -> netrust-core`.
//!
//! Replaces the old loopback SOCKS5 hop for desktop
//! TUN, Android `VpnService`, and the Shizuku hotspot test TUN. Each accepted
//! `IpStackStream` is dispatched directly through the active routed
//! `OutboundConnector`, with policy-aware DNS interception for port 53 and
//! optional QUIC blocking for UDP:443.

use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use ipstack::{
    IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream, TcpConfig,
    TcpOptions,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::core::tun_dns::{self, DnsIntercept};
use crate::core::tun_mode::{LogSink, tcp_mss_for};
use crate::core::tun_sniff;
use crate::core::xray_engine::{EventSender, OutboundConnector, Target, TrafficCounters};
use crate::models::{LogLevel, Profile, RoutingPolicy, SplitDnsRule};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(150);
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const RELAY_BUFFER: usize = 16 * 1024;
pub(crate) const MAX_ACTIVE_UDP_FLOWS: usize = 1024;
pub(crate) const MAX_ACTIVE_TCP_FLOWS: usize = 2048;
const MAX_UDP_DATAGRAM: usize = 65_535;
pub(crate) const BRIDGE_UDP_TIMEOUT_SECS: u64 = 65;

/// Serializable handshake sent to the privileged Linux sudo worker over stdin
/// after the sudo password line. Never placed in argv.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct DirectBridgeConfig {
    pub profile: Profile,
    pub routing: RoutingPolicy,
    pub dns_server: IpAddr,
    pub dns_server_secondary: IpAddr,
    pub block_quic: bool,
    pub block_ipv6: bool,
    pub mtu: u16,
    pub outbound_bind: Option<std::net::Ipv4Addr>,
    pub interface_name: Option<String>,
    pub split_dns_rules: Vec<SplitDnsRule>,
    /// Pinned physical server address for TUN hot switches. Older worker
    /// handshakes omit it and keep the route guard unchanged.
    #[serde(default)]
    pub server_ip: Option<Ipv4Addr>,
}

/// Everything one Direct L3 Bridge needs to route intercepted flows.
pub(crate) struct DirectBridgeContext {
    pub(crate) id: u64,
    pub(crate) connector: Arc<dyn OutboundConnector>,
    pub(crate) dns: DnsIntercept,
    pub(crate) events: EventSender,
    pub(crate) traffic: Arc<TrafficCounters>,
    pub(crate) block_quic: bool,
    pub(crate) block_ipv6: bool,
}

impl DirectBridgeContext {
    pub(crate) fn new(
        connector: Arc<dyn OutboundConnector>,
        dns: DnsIntercept,
        events: EventSender,
        traffic: Arc<TrafficCounters>,
        block_quic: bool,
        block_ipv6: bool,
    ) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            connector,
            dns,
            events,
            traffic,
            block_quic,
            block_ipv6,
        }
    }

    /// Derive a secondary context (Shizuku hotspot) that shares the active
    /// connector but uses the hotspot's explicit resolver pair.
    #[cfg(unix)]
    pub(crate) fn with_dns(&self, primary: IpAddr, secondary: IpAddr) -> Self {
        let mut dns = self.dns.clone();
        dns.upstream = primary;
        dns.upstream_secondary = secondary;
        dns.upstream_pool = Arc::new(tun_dns::DnsUpstreamPool::new());
        Self::new(
            Arc::clone(&self.connector),
            dns,
            self.events.clone(),
            Arc::clone(&self.traffic),
            self.block_quic,
            true,
        )
    }
}

static ACTIVE_CONTEXT: OnceLock<Mutex<Option<Arc<DirectBridgeContext>>>> = OnceLock::new();
static FLOW_RESET: OnceLock<watch::Sender<u64>> = OnceLock::new();

fn active_slot() -> &'static Mutex<Option<Arc<DirectBridgeContext>>> {
    ACTIVE_CONTEXT.get_or_init(|| Mutex::new(None))
}

pub(crate) fn set_active_context(context: Arc<DirectBridgeContext>) {
    *active_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(context);
    notify_flow_reset();
}

/// Ask every active bridge and proxy listener to retire established flows.
/// Hot switches keep the TUN device, VpnService descriptor, and listeners
/// alive while forcing existing browser/application sockets to reconnect
/// through the replacement upstream immediately.
pub(crate) fn notify_flow_reset() {
    FLOW_RESET
        .get_or_init(|| watch::channel::<u64>(0).0)
        .send_modify(|generation| *generation = generation.wrapping_add(1));
}

pub(crate) fn subscribe_flow_reset() -> watch::Receiver<u64> {
    FLOW_RESET
        .get_or_init(|| watch::channel::<u64>(0).0)
        .subscribe()
}

pub(crate) fn active_context() -> Option<Arc<DirectBridgeContext>> {
    active_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

pub(crate) fn clear_active_context(context: &Arc<DirectBridgeContext>) {
    let mut slot = active_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot
        .as_ref()
        .is_some_and(|current| current.id == context.id)
    {
        *slot = None;
    }
}

fn log(events: &EventSender, level: LogLevel, message: impl Into<String>) {
    let _ = events.send(crate::core::xray_engine::EngineEvent::Log {
        level,
        target: "BRIDGE",
        message: message.into(),
    });
}

/// Run the userspace IP stack over `device` and dispatch every accepted flow.
pub(crate) async fn run<D>(
    device: D,
    mtu: u16,
    context: Arc<DirectBridgeContext>,
    _logs: LogSink,
    mut cancel: watch::Receiver<bool>,
) -> Result<(), String>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mtu = mtu.clamp(1280, 1500);
    let mut config = IpStackConfig::default();
    config.mtu = mtu;
    config.packet_information = false;
    config.udp_timeout = Duration::from_secs(BRIDGE_UDP_TIMEOUT_SECS);
    let mut tcp = TcpConfig::default();
    tcp.timeout = RELAY_IDLE_TIMEOUT;
    tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(tcp_mss_for(
        mtu,
        context.block_ipv6,
    ))]);
    config.tcp_config = Arc::new(tcp);

    let mut stack = IpStack::new(config, device);
    let udp_flow_limit = Arc::new(Semaphore::new(MAX_ACTIVE_UDP_FLOWS));
    let tcp_flow_limit = Arc::new(Semaphore::new(MAX_ACTIVE_TCP_FLOWS));
    let mut tasks = JoinSet::new();
    let follows_active_context = active_context().is_some_and(|active| active.id == context.id);
    log(
        &context.events,
        LogLevel::Info,
        format!("Direct L3 Bridge started (MTU {mtu}, no loopback SOCKS5 hop)."),
    );

    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = wait_cancel(&mut cancel) => break,
            accepted = stack.accept() => {
                match accepted {
                    Ok(IpStackStream::Tcp(stream)) => {
                        let Ok(permit) = Arc::clone(&tcp_flow_limit).try_acquire_owned() else {
                            context.traffic.note_dropped_flow_full();
                            continue;
                        };
                        let ctx = if follows_active_context {
                            active_context().unwrap_or_else(|| Arc::clone(&context))
                        } else {
                            Arc::clone(&context)
                        };
                        let task_reset = subscribe_flow_reset();
                        tasks.spawn(async move {
                            handle_tcp(stream, ctx, permit, task_reset).await
                        });
                    }
                    Ok(IpStackStream::Udp(stream)) => {
                        let Ok(permit) = Arc::clone(&udp_flow_limit).try_acquire_owned() else {
                            context.traffic.note_dropped_flow_full();
                            continue;
                        };
                        let ctx = if follows_active_context {
                            active_context().unwrap_or_else(|| Arc::clone(&context))
                        } else {
                            Arc::clone(&context)
                        };
                        let task_reset = subscribe_flow_reset();
                        tasks.spawn(async move {
                            handle_udp(stream, ctx, permit, task_reset).await
                        });
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
    let _ = stack.shutdown().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn wait_cancel(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    while cancel.changed().await.is_ok() {
        if *cancel.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

async fn wait_flow_reset(receiver: &mut watch::Receiver<u64>) {
    if receiver.has_changed().unwrap_or(true) {
        return;
    }
    let _ = receiver.changed().await;
}

async fn handle_tcp(
    mut stream: IpStackTcpStream,
    ctx: Arc<DirectBridgeContext>,
    permit: tokio::sync::OwnedSemaphorePermit,
    mut reset: watch::Receiver<u64>,
) {
    let mut reset_hit = false;
    tokio::select! {
        _ = wait_flow_reset(&mut reset) => {
            reset_hit = true;
        }
        _ = handle_tcp_inner(&mut stream, ctx, permit) => {}
    }
    if reset_hit {
        let _ = stream.reset();
    }
}

async fn handle_tcp_inner(
    stream: &mut IpStackTcpStream,
    ctx: Arc<DirectBridgeContext>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _flow = ctx.traffic.tcp_flow_guard();
    let peer = stream.peer_addr();
    let port = peer.port();
    let ip = peer.ip();
    if ctx.block_ipv6 && ip.is_ipv6() {
        let _ = stream.reset();
        return;
    }
    if port == tun_dns::DNS_PORT {
        let _ = tun_dns::serve_stream_io(stream, &ctx.dns, &ctx.connector, &ctx.events).await;
        return;
    }

    let mut target = match Target::new(ip.to_string(), port) {
        Ok(target) => target,
        Err(_) => return,
    };
    let mut prefix = Vec::new();
    if ctx.connector.needs_domain_sniff() {
        let mut buffer = vec![0u8; 2048];
        if let Ok(Ok(read)) = timeout(SNIFF_TIMEOUT, stream.read(&mut buffer)).await
            && read > 0
        {
            buffer.truncate(read);
            if let Some(domain) = tun_sniff::domain_from_initial_bytes(&buffer)
                && let Ok(sniffed) = Target::new(domain, port)
            {
                target = sniffed;
            }
            prefix = buffer;
        }
    }
    if target.is_local_only() {
        let _ = stream.reset();
        return;
    }
    // TUN mode resolves process rules inside the privileged worker: root can
    // inspect the socket table and other users' `/proc/<pid>/fd` entries.
    let process = if ctx.connector.needs_process_lookup() {
        crate::core::process_lookup::lookup_socket_process_async(peer).await
    } else {
        None
    };
    let remote = match timeout(
        CONNECT_TIMEOUT,
        ctx.connector
            .connect_with_process(&target, process.as_ref()),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            log(
                &ctx.events,
                LogLevel::Warn,
                format!(
                    "Direct bridge TCP {} failed: {}",
                    target.authority(),
                    error.message
                ),
            );
            let _ = stream.reset();
            return;
        }
        Err(_) => {
            log(
                &ctx.events,
                LogLevel::Warn,
                format!("Direct bridge TCP {} timed out.", target.authority()),
            );
            let _ = stream.reset();
            return;
        }
    };
    let mut local = PrefixedStream::new(prefix, stream);
    let remote = CountingStream {
        inner: remote,
        traffic: Arc::clone(&ctx.traffic),
        count_shared: !ctx.connector.counts_traffic(),
    };
    let _ = crate::core::proxy_server::copy_bidirectional_with_idle(
        &mut local,
        remote,
        RELAY_BUFFER,
        RELAY_IDLE_TIMEOUT,
    )
    .await;
}

async fn handle_udp(
    mut stream: IpStackUdpStream,
    ctx: Arc<DirectBridgeContext>,
    permit: tokio::sync::OwnedSemaphorePermit,
    mut reset: watch::Receiver<u64>,
) {
    tokio::select! {
        _ = wait_flow_reset(&mut reset) => {}
        _ = handle_udp_inner(&mut stream, ctx, permit) => {}
    }
}

async fn handle_udp_inner(
    stream: &mut IpStackUdpStream,
    ctx: Arc<DirectBridgeContext>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _flow = ctx.traffic.udp_flow_guard();
    let peer = stream.peer_addr();
    let port = peer.port();
    let ip = peer.ip();
    if ctx.block_ipv6 && ip.is_ipv6() {
        return;
    }
    if ctx.block_quic && port == 443 {
        ctx.traffic.note_quic_drop();
        return;
    }
    if port == tun_dns::DNS_PORT {
        let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if let Some(response) = tun_dns::resolve_message(
                        &buffer[..read],
                        &ctx.dns,
                        &ctx.connector,
                        &ctx.events,
                    )
                    .await
                    {
                        let _ = stream.write(&response).await;
                    }
                }
            }
        }
        return;
    }
    let target = match Target::new(ip.to_string(), port) {
        Ok(target) => target,
        Err(_) => return,
    };
    if target.is_local_only() {
        return;
    }
    if !ctx.connector.supports_udp() {
        return;
    }
    let process = if ctx.connector.needs_process_lookup() {
        crate::core::process_lookup::lookup_socket_process_async(peer).await
    } else {
        None
    };
    let udp = match timeout(
        CONNECT_TIMEOUT,
        ctx.connector
            .connect_udp_with_process(&target, process.as_ref()),
    )
    .await
    {
        Ok(Ok(udp)) => Arc::new(udp),
        Ok(Err(error)) => {
            ctx.traffic.note_udp_error();
            log(
                &ctx.events,
                LogLevel::Warn,
                format!(
                    "Direct bridge UDP {} failed: {}",
                    target.authority(),
                    error.message
                ),
            );
            return;
        }
        Err(_) => {
            ctx.traffic.note_udp_error();
            return;
        }
    };
    let (mut tun_read, mut tun_write) = tokio::io::split(stream);
    let mut send_buffer = vec![0u8; MAX_UDP_DATAGRAM];
    let mut recv_buffer = vec![0u8; MAX_UDP_DATAGRAM];
    // Keep the upstream receive future alive independently of TUN sends.
    // Cancelling a stream-framed UDP `recv` (VMess/VLESS/Trojan) mid-frame
    // corrupts its framing; only tearing down the whole flow may drop it.
    let send_loop = async {
        loop {
            match tun_read.read(&mut send_buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if !ctx.connector.counts_traffic() {
                        ctx.traffic.note_tx(read as u64);
                    }
                    if udp.send(&send_buffer[..read]).await.is_err() {
                        ctx.traffic.note_udp_error();
                        break;
                    }
                }
            }
        }
    };
    let recv_loop = async {
        loop {
            match udp.recv(&mut recv_buffer).await {
                Ok((read, _source)) => {
                    if !ctx.connector.counts_traffic() {
                        ctx.traffic.note_rx(read as u64);
                    }
                    if tun_write.write(&recv_buffer[..read]).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    ctx.traffic.note_udp_error();
                    break;
                }
            }
        }
    };
    tokio::pin!(send_loop);
    tokio::pin!(recv_loop);
    tokio::select! {
        _ = &mut send_loop => {}
        _ = &mut recv_loop => {}
    }
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = self.prefix.len() - self.offset;
            let take = buf.remaining().min(remaining);
            buf.put_slice(&self.prefix[self.offset..self.offset + take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct CountingStream<S> {
    inner: S,
    traffic: Arc<TrafficCounters>,
    count_shared: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result
            && self.count_shared
        {
            let read = buf.filled().len().saturating_sub(before) as u64;
            self.traffic.note_rx(read);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result
            && self.count_shared
        {
            self.traffic.note_tx(*written as u64);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering as AtomicOrdering;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::Notify;

    use crate::core::dns_cache::DnsCache;
    use crate::core::xray_engine::{
        BoxedStream, BoxedUdp, ConnectError, EventSender, LiveConnector, OutboundUdp,
    };
    use crate::models::{CompiledRoutingPolicy, RoutingPolicyHandle};

    #[tokio::test]
    async fn prefixed_stream_replays_sniffed_bytes_before_inner_stream() {
        let (client, mut server) = tokio::io::duplex(64);
        server.write_all(b"rest").await.expect("write inner bytes");
        drop(server);
        let mut stream = PrefixedStream::new(b"hello ".to_vec(), client);
        let mut output = Vec::new();
        stream
            .read_to_end(&mut output)
            .await
            .expect("read prefixed stream");
        assert_eq!(output, b"hello rest");
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += u32::from(word);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn transport_checksum(src: [u8; 4], dst: [u8; 4], protocol: u8, segment: &[u8]) -> u16 {
        let mut data = Vec::with_capacity(12 + segment.len());
        data.extend_from_slice(&src);
        data.extend_from_slice(&dst);
        data.push(0);
        data.push(protocol);
        data.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        data.extend_from_slice(segment);
        checksum(&data)
    }

    fn ipv4_packet(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut header = vec![0u8; 20];
        header[0] = 0x45;
        header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        header[4..6].copy_from_slice(&[0x12, 0x34]);
        header[6..8].copy_from_slice(&[0x40, 0x00]);
        header[8] = 64;
        header[9] = protocol;
        header[12..16].copy_from_slice(&src);
        header[16..20].copy_from_slice(&dst);
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header.extend_from_slice(payload);
        header
    }

    fn tcp_packet(
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut segment = vec![0u8; 20];
        segment[0..2].copy_from_slice(&src.1.to_be_bytes());
        segment[2..4].copy_from_slice(&dst.1.to_be_bytes());
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        segment[12] = 5 << 4;
        segment[13] = flags;
        segment[14..16].copy_from_slice(&4096u16.to_be_bytes());
        segment.extend_from_slice(payload);
        let sum = transport_checksum(src.0, dst.0, 6, &segment);
        segment[16..18].copy_from_slice(&sum.to_be_bytes());
        ipv4_packet(6, src.0, dst.0, &segment)
    }

    fn udp_packet(src: ([u8; 4], u16), dst: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
        let mut segment = vec![0u8; 8];
        segment[0..2].copy_from_slice(&src.1.to_be_bytes());
        segment[2..4].copy_from_slice(&dst.1.to_be_bytes());
        segment[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        segment.extend_from_slice(payload);
        let sum = transport_checksum(src.0, dst.0, 17, &segment);
        let sum = if sum == 0 { 0xffff } else { sum };
        segment[6..8].copy_from_slice(&sum.to_be_bytes());
        ipv4_packet(17, src.0, dst.0, &segment)
    }

    fn transport_payload(packet: &[u8]) -> Option<(u8, &[u8])> {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let protocol = packet[9];
        packet.get(ihl..total).map(|payload| (protocol, payload))
    }

    fn tcp_fields(segment: &[u8]) -> (u8, u32, u32, &[u8]) {
        let offset = usize::from(segment[12] >> 4) * 4;
        let flags = segment[13];
        let seq = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
        let ack = u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]);
        (flags, seq, ack, &segment[offset..])
    }

    struct TunClient {
        stream: DuplexStream,
        pending: Vec<u8>,
    }

    impl TunClient {
        fn new(stream: DuplexStream) -> Self {
            Self {
                stream,
                pending: Vec::new(),
            }
        }

        async fn send(&mut self, packet: &[u8]) {
            self.stream
                .write_all(packet)
                .await
                .expect("write TUN packet");
        }

        async fn next_ipv4(&mut self) -> Vec<u8> {
            loop {
                if self.pending.len() >= 20 {
                    let total = usize::from(u16::from_be_bytes([self.pending[2], self.pending[3]]));
                    if self.pending.len() >= total {
                        return self.pending.drain(..total).collect();
                    }
                }
                let mut buffer = [0u8; 4096];
                let read = timeout(Duration::from_secs(3), self.stream.read(&mut buffer))
                    .await
                    .expect("timed out waiting for TUN packet")
                    .expect("read TUN packet");
                assert!(read > 0, "TUN device closed unexpectedly");
                self.pending.extend_from_slice(&buffer[..read]);
            }
        }
    }

    struct MockConnector {
        targets: Arc<Mutex<Vec<String>>>,
        sniff: bool,
        udp_control: Option<Arc<UdpControl>>,
    }

    impl MockConnector {
        fn new(sniff: bool) -> Self {
            Self {
                targets: Arc::new(Mutex::new(Vec::new())),
                sniff,
                udp_control: None,
            }
        }

        fn with_udp(mut self, control: Arc<UdpControl>) -> Self {
            self.udp_control = Some(control);
            self
        }
    }

    #[async_trait]
    impl OutboundConnector for MockConnector {
        async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
            self.targets.lock().unwrap().push(target.host.clone());
            let (client, mut server) = tokio::io::duplex(32 * 1024);
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match server.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if server.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(Box::new(client) as BoxedStream)
        }

        fn supports_udp(&self) -> bool {
            self.udp_control.is_some()
        }

        async fn connect_udp(&self, target: &Target) -> Result<BoxedUdp, ConnectError> {
            self.targets.lock().unwrap().push(target.host.clone());
            let control = self
                .udp_control
                .clone()
                .ok_or_else(|| ConnectError::new("udp", "mock UDP is disabled"))?;
            Ok(Box::new(MockUdp {
                control,
                target: target.clone(),
            }) as BoxedUdp)
        }

        fn needs_domain_sniff(&self) -> bool {
            self.sniff
        }

        fn describe(&self) -> String {
            String::from("mock")
        }
    }

    #[derive(Default)]
    struct UdpControl {
        sent: Mutex<Vec<Vec<u8>>>,
        sent_notify: Notify,
        reply_notify: Notify,
        cancelled: Arc<AtomicUsize>,
        reply_payload: Mutex<Vec<u8>>,
    }

    struct CancelGuard(Arc<AtomicUsize>);

    impl Drop for CancelGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, AtomicOrdering::SeqCst);
        }
    }

    struct MockUdp {
        control: Arc<UdpControl>,
        target: Target,
    }

    #[async_trait]
    impl OutboundUdp for MockUdp {
        async fn send(&self, payload: &[u8]) -> Result<(), ConnectError> {
            self.control.sent.lock().unwrap().push(payload.to_vec());
            self.control.sent_notify.notify_one();
            Ok(())
        }

        async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Target), ConnectError> {
            if self.control.cancelled.load(AtomicOrdering::SeqCst) > 0 {
                return Err(ConnectError::new(
                    "udp receive",
                    "mock receive was cancelled mid-frame",
                ));
            }
            let guard = CancelGuard(Arc::clone(&self.control.cancelled));
            self.control.reply_notify.notified().await;
            std::mem::forget(guard);
            let payload = self.control.reply_payload.lock().unwrap().clone();
            let length = payload.len().min(buffer.len());
            buffer[..length].copy_from_slice(&payload[..length]);
            Ok((length, self.target.clone()))
        }
    }

    fn bridge_context(
        connector: Arc<dyn OutboundConnector>,
        block_quic: bool,
    ) -> Arc<DirectBridgeContext> {
        let (events_tx, _events_rx) = tokio::sync::mpsc::channel(128);
        let events = EventSender::new(events_tx);
        let policy = RoutingPolicyHandle::new(Arc::new(CompiledRoutingPolicy::default()));
        let dns = DnsIntercept {
            address: crate::core::tun_mode::DNS_ADDRESS,
            upstream: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53)),
            upstream_secondary: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 54)),
            policy,
            cache: Arc::new(DnsCache::new(64)),
            upstream_pool: Arc::new(tun_dns::DnsUpstreamPool::new()),
            split_dns: Vec::new(),
        };
        Arc::new(DirectBridgeContext::new(
            connector,
            dns,
            events,
            Arc::new(TrafficCounters::default()),
            block_quic,
            false,
        ))
    }

    struct FailingConnector;

    #[async_trait]
    impl OutboundConnector for FailingConnector {
        async fn connect(&self, _target: &Target) -> Result<BoxedStream, ConnectError> {
            Err(ConnectError::new("mock", "upstream refused"))
        }

        fn describe(&self) -> String {
            String::from("failing-mock")
        }
    }

    fn client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut data = Vec::new();
        data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        data.push(0x00);
        data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        data.extend_from_slice(name);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&data);
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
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

    async fn open_tcp_flow(client: &mut TunClient, payload: &[u8]) {
        client
            .send(&tcp_packet(
                ([10, 0, 0, 2], 40000),
                ([203, 0, 113, 10], 443),
                1000,
                0,
                0x02,
                &[],
            ))
            .await;
        let server_seq = loop {
            let packet = client.next_ipv4().await;
            let (protocol, segment) = transport_payload(&packet).expect("IPv4 transport");
            if protocol == 6 {
                let (flags, seq, _, _) = tcp_fields(segment);
                if flags & 0x12 == 0x12 {
                    break seq;
                }
            }
        };
        client
            .send(&tcp_packet(
                ([10, 0, 0, 2], 40000),
                ([203, 0, 113, 10], 443),
                1001,
                server_seq.wrapping_add(1),
                0x18,
                payload,
            ))
            .await;
    }

    async fn read_tcp_payload(client: &mut TunClient) -> Vec<u8> {
        loop {
            let packet = client.next_ipv4().await;
            let (protocol, segment) = transport_payload(&packet).expect("IPv4 transport");
            if protocol != 6 {
                continue;
            }
            let (_, _, _, payload) = tcp_fields(segment);
            if !payload.is_empty() {
                return payload.to_vec();
            }
        }
    }

    #[tokio::test]
    async fn direct_bridge_tcp_round_trip_and_sniff_gating() {
        // Default policy: no sniffing, so the raw IP target is dialed.
        let connector = Arc::new(MockConnector::new(false));
        let targets = Arc::clone(&connector.targets);
        let context = bridge_context(connector, false);
        let (device, harness) = tokio::io::duplex(256 * 1024);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let logs: LogSink = Arc::new(|_, _| {});
        let task = tokio::spawn(run(device, 1380, context, logs, cancel_rx));
        let mut client = TunClient::new(harness);
        let request = b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
        open_tcp_flow(&mut client, request).await;
        assert_eq!(read_tcp_payload(&mut client).await, request);
        assert_eq!(*targets.lock().unwrap(), vec!["203.0.113.10"]);
        cancel_tx.send(true).expect("cancel bridge");
        let _ = timeout(Duration::from_secs(3), task)
            .await
            .expect("bridge task stop")
            .expect("bridge task join");

        // Policy with domain rules: sniff the ClientHello SNI and dial the name.
        let connector = Arc::new(MockConnector::new(true));
        let targets = Arc::clone(&connector.targets);
        let context = bridge_context(connector, false);
        let (device, harness) = tokio::io::duplex(256 * 1024);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let logs: LogSink = Arc::new(|_, _| {});
        let task = tokio::spawn(run(device, 1380, context, logs, cancel_rx));
        let mut client = TunClient::new(harness);
        let hello = client_hello("example.com");
        open_tcp_flow(&mut client, &hello).await;
        assert_eq!(read_tcp_payload(&mut client).await, hello);
        assert_eq!(*targets.lock().unwrap(), vec!["example.com"]);
        cancel_tx.send(true).expect("cancel bridge");
        let _ = timeout(Duration::from_secs(3), task)
            .await
            .expect("bridge task stop")
            .expect("bridge task join");
    }

    #[tokio::test]
    async fn direct_bridge_udp_receive_is_not_cancelled_by_tun_sends() {
        let control = Arc::new(UdpControl::default());
        *control.reply_payload.lock().unwrap() = b"pong".to_vec();
        let connector = Arc::new(MockConnector::new(false).with_udp(Arc::clone(&control)));
        let targets = Arc::clone(&connector.targets);
        let context = bridge_context(connector, false);
        let (device, harness) = tokio::io::duplex(256 * 1024);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let logs: LogSink = Arc::new(|_, _| {});
        let task = tokio::spawn(run(device, 1380, context, logs, cancel_rx));
        let mut client = TunClient::new(harness);
        let src = ([10, 0, 0, 2], 40000);
        let dst = ([203, 0, 113, 10], 3478);
        client.send(&udp_packet(src, dst, b"ping")).await;
        timeout(Duration::from_secs(3), control.sent_notify.notified())
            .await
            .expect("first UDP datagram forwarded");
        client.send(&udp_packet(src, dst, b"second")).await;
        timeout(Duration::from_secs(3), control.sent_notify.notified())
            .await
            .expect("second UDP datagram forwarded");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            control.cancelled.load(AtomicOrdering::SeqCst),
            0,
            "upstream recv must stay alive while TUN sends continue"
        );
        control.reply_notify.notify_one();
        let reply = loop {
            let packet = client.next_ipv4().await;
            let (protocol, segment) = transport_payload(&packet).expect("IPv4 transport");
            if protocol == 17 {
                break segment[8..].to_vec();
            }
        };
        assert_eq!(reply, b"pong");
        assert_eq!(control.sent.lock().unwrap().len(), 2);
        assert_eq!(*targets.lock().unwrap(), vec!["203.0.113.10"]);
        cancel_tx.send(true).expect("cancel bridge");
        let _ = timeout(Duration::from_secs(3), task)
            .await
            .expect("bridge task stop")
            .expect("bridge task join");
    }

    #[tokio::test]
    async fn direct_bridge_block_quic_drops_udp_443_only() {
        let control = Arc::new(UdpControl::default());
        let connector = Arc::new(MockConnector::new(false).with_udp(control));
        let targets = Arc::clone(&connector.targets);
        let context = bridge_context(connector, true);
        let traffic = Arc::clone(&context.traffic);
        let (device, harness) = tokio::io::duplex(64 * 1024);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let logs: LogSink = Arc::new(|_, _| {});
        let task = tokio::spawn(run(device, 1380, context, logs, cancel_rx));
        let mut client = TunClient::new(harness);
        client
            .send(&udp_packet(
                ([10, 0, 0, 2], 40000),
                ([203, 0, 113, 10], 443),
                b"quic",
            ))
            .await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(targets.lock().unwrap().is_empty());
        assert_eq!(traffic.stability_snapshot().quic_drop, 1);
        cancel_tx.send(true).expect("cancel bridge");
        let _ = timeout(Duration::from_secs(3), task)
            .await
            .expect("bridge task stop")
            .expect("bridge task join");
    }

    #[tokio::test]
    async fn direct_bridge_resets_tcp_when_upstream_connect_fails() {
        let context = bridge_context(Arc::new(FailingConnector), false);
        let (device, harness) = tokio::io::duplex(64 * 1024);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let logs: LogSink = Arc::new(|_, _| {});
        let task = tokio::spawn(run(device, 1380, context, logs, cancel_rx));
        let mut client = TunClient::new(harness);
        client
            .send(&tcp_packet(
                ([10, 0, 0, 2], 40000),
                ([203, 0, 113, 10], 443),
                1000,
                0,
                0x02,
                &[],
            ))
            .await;
        let server_seq = loop {
            let packet = client.next_ipv4().await;
            let (protocol, segment) = transport_payload(&packet).expect("IPv4 transport");
            if protocol == 6 {
                let (flags, seq, _, _) = tcp_fields(segment);
                if flags & 0x12 == 0x12 {
                    break seq;
                }
            }
        };
        client
            .send(&tcp_packet(
                ([10, 0, 0, 2], 40000),
                ([203, 0, 113, 10], 443),
                1001,
                server_seq.wrapping_add(1),
                0x18,
                b"GET / HTTP/1.0\r\n\r\n",
            ))
            .await;
        loop {
            let packet = client.next_ipv4().await;
            let (protocol, segment) = transport_payload(&packet).expect("IPv4 transport");
            if protocol == 6 {
                let (flags, _, _, _) = tcp_fields(segment);
                if flags & 0x04 == 0x04 {
                    break;
                }
            }
        }
        cancel_tx.send(true).expect("cancel bridge");
        let _ = timeout(Duration::from_secs(3), task)
            .await
            .expect("bridge task stop")
            .expect("bridge task join");
    }

    #[test]
    fn tcp_packet_builder_has_valid_ipv4_checksum() {
        let packet = tcp_packet(
            ([10, 0, 0, 2], 40000),
            ([203, 0, 113, 10], 443),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(checksum(&packet[..20]), 0);
    }

    #[tokio::test]
    async fn live_connector_swaps_only_new_dials() {
        let first = Arc::new(MockConnector::new(false));
        let second = Arc::new(MockConnector::new(false));
        let live = LiveConnector::new(first.clone() as Arc<dyn OutboundConnector>);
        let target = Target::new("203.0.113.10", 443).expect("target");
        drop(live.connect(&target).await.expect("first dial"));
        let _ = live.replace(second.clone() as Arc<dyn OutboundConnector>);
        drop(live.connect(&target).await.expect("second dial"));
        assert_eq!(*first.targets.lock().unwrap(), vec!["203.0.113.10"]);
        assert_eq!(*second.targets.lock().unwrap(), vec!["203.0.113.10"]);
    }
}
