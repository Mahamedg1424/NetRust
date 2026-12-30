//! Direct In-Core L3 Bridge: `TUN -> vendor/ipstack -> netrust-core`.
//!
//! Replaces the old loopback SOCKS5 hop for desktop
//! TUN, Android `VpnService`, and the Shizuku hotspot test TUN. Each accepted
//! `IpStackStream` is dispatched directly through the active routed
//! `OutboundConnector`, with policy-aware DNS interception for port 53 and
//! optional QUIC blocking for UDP:443.

use std::net::IpAddr;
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

fn active_slot() -> &'static Mutex<Option<Arc<DirectBridgeContext>>> {
    ACTIVE_CONTEXT.get_or_init(|| Mutex::new(None))
}

pub(crate) fn set_active_context(context: Arc<DirectBridgeContext>) {
    *active_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(context);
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
    tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(tcp_mss_for(
        mtu,
        context.block_ipv6,
    ))]);
    config.tcp_config = Arc::new(tcp);

    let mut stack = IpStack::new(config, device);
    let udp_flow_limit = Arc::new(Semaphore::new(MAX_ACTIVE_UDP_FLOWS));
    let tcp_flow_limit = Arc::new(Semaphore::new(MAX_ACTIVE_TCP_FLOWS));
    let mut tasks = JoinSet::new();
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
                        let ctx = Arc::clone(&context);
                        tasks.spawn(async move { handle_tcp(stream, ctx, permit).await });
                    }
                    Ok(IpStackStream::Udp(stream)) => {
                        let Ok(permit) = Arc::clone(&udp_flow_limit).try_acquire_owned() else {
                            context.traffic.note_dropped_flow_full();
                            continue;
                        };
                        let ctx = Arc::clone(&context);
                        tasks.spawn(async move { handle_udp(stream, ctx, permit).await });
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

async fn handle_tcp(
    mut stream: IpStackTcpStream,
    ctx: Arc<DirectBridgeContext>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _flow = ctx.traffic.tcp_flow_guard();
    let peer = stream.peer_addr();
    let port = peer.port();
    let ip = peer.ip();
    if port == tun_dns::DNS_PORT && ip == IpAddr::V4(ctx.dns.address) {
        let _ = tun_dns::serve_stream_io(&mut stream, &ctx.dns, &ctx.connector, &ctx.events).await;
        return;
    }

    let mut target = match Target::new(ip.to_string(), port) {
        Ok(target) => target,
        Err(_) => return,
    };
    let mut prefix = Vec::new();
    if port != tun_dns::DNS_PORT {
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
        return;
    }
    let remote = match timeout(CONNECT_TIMEOUT, ctx.connector.connect(&target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            log(
                &ctx.events,
                LogLevel::Debug,
                format!(
                    "Direct bridge TCP {} failed: {}",
                    target.authority(),
                    error.message
                ),
            );
            return;
        }
        Err(_) => {
            log(
                &ctx.events,
                LogLevel::Debug,
                format!("Direct bridge TCP {} timed out.", target.authority()),
            );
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
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _flow = ctx.traffic.udp_flow_guard();
    let peer = stream.peer_addr();
    let port = peer.port();
    let ip = peer.ip();
    if ctx.block_quic && port == 443 {
        ctx.traffic.note_quic_drop();
        return;
    }
    if port == tun_dns::DNS_PORT && ip == IpAddr::V4(ctx.dns.address) {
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
    let udp = match timeout(CONNECT_TIMEOUT, ctx.connector.connect_udp(&target)).await {
        Ok(Ok(udp)) => Arc::new(udp),
        Ok(Err(error)) => {
            ctx.traffic.note_udp_error();
            log(
                &ctx.events,
                LogLevel::Debug,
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
    loop {
        tokio::select! {
            read = tun_read.read(&mut send_buffer) => {
                match read {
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
            received = udp.recv(&mut recv_buffer) => {
                match received {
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
        }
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
}
