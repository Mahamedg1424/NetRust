use crate::{
    IpStackError, PacketSender, TTL,
    packet::{IpHeader, NetworkPacket, TransportHeader},
};
use etherparse::{IpNumber, Ipv4Header, Ipv6FlowLabel, Ipv6Header, UdpHeader};
use std::{
    collections::VecDeque,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc::error::TryRecvError,
    time::Sleep,
};

/// Maximum datagrams buffered per UDP flow before the oldest datagram is
/// evicted (drop-oldest keeps real-time UDP/QUIC traffic fresh).
pub(crate) const UDP_QUEUE_CAPACITY: usize = 64;
/// Process-wide queued-datagram ceiling across every active UDP flow.
pub(crate) const MAX_GLOBAL_UDP_DATAGRAMS: usize = 4096;
/// Process-wide queued-byte ceiling across every active UDP flow.
pub(crate) const MAX_GLOBAL_UDP_BYTES: usize = 8 * 1024 * 1024;
/// Fixed per-packet bookkeeping overhead charged against the global byte cap.
const UDP_QUEUE_PACKET_OVERHEAD: usize = 64;

static GLOBAL_UDP_QUEUED_DATAGRAMS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_UDP_QUEUED_BYTES: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Default)]
pub(crate) struct UdpQueueMetrics {
    dropped: AtomicU64,
}

impl UdpQueueMetrics {
    fn note_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        crate::note_udp_datagram_dropped();
    }

    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
struct UdpQueueState {
    queue: Mutex<VecDeque<NetworkPacket>>,
    waker: Mutex<Option<Waker>>,
    closed: AtomicBool,
    metrics: UdpQueueMetrics,
}

impl UdpQueueState {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::with_capacity(UDP_QUEUE_CAPACITY)),
            waker: Mutex::new(None),
            closed: AtomicBool::new(false),
            metrics: UdpQueueMetrics::default(),
        }
    }

    fn packet_bytes(packet: &NetworkPacket) -> usize {
        packet
            .payload
            .as_ref()
            .map_or(0, Vec::len)
            .saturating_add(UDP_QUEUE_PACKET_OVERHEAD)
    }

    fn release_global(bytes: usize) {
        GLOBAL_UDP_QUEUED_DATAGRAMS.fetch_sub(1, Ordering::Relaxed);
        GLOBAL_UDP_QUEUED_BYTES.fetch_sub(bytes, Ordering::Relaxed);
    }

    fn push(&self, packet: NetworkPacket) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let bytes = Self::packet_bytes(&packet);
        while queue.len() >= UDP_QUEUE_CAPACITY {
            if let Some(old) = queue.pop_front() {
                Self::release_global(Self::packet_bytes(&old));
                self.metrics.note_drop();
            }
        }
        loop {
            let queued_bytes = GLOBAL_UDP_QUEUED_BYTES.load(Ordering::Acquire);
            let queued_count = GLOBAL_UDP_QUEUED_DATAGRAMS.load(Ordering::Acquire);
            if queued_count >= MAX_GLOBAL_UDP_DATAGRAMS || queued_bytes.saturating_add(bytes) > MAX_GLOBAL_UDP_BYTES {
                if let Some(old) = queue.pop_front() {
                    Self::release_global(Self::packet_bytes(&old));
                    self.metrics.note_drop();
                    continue;
                }
                self.metrics.note_drop();
                return;
            }
            if GLOBAL_UDP_QUEUED_BYTES
                .compare_exchange(queued_bytes, queued_bytes + bytes, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            GLOBAL_UDP_QUEUED_DATAGRAMS.fetch_add(1, Ordering::AcqRel);
            queue.push_back(packet);
            drop(queue);
            if let Some(waker) = self.waker.lock().unwrap_or_else(|e| e.into_inner()).take() {
                waker.wake();
            }
            return;
        }
    }

    fn pop(&self) -> Option<NetworkPacket> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let packet = queue.pop_front()?;
        Self::release_global(Self::packet_bytes(&packet));
        Some(packet)
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(packet) = queue.pop_front() {
            Self::release_global(Self::packet_bytes(&packet));
        }
        drop(queue);
        if let Some(waker) = self.waker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            waker.wake();
        }
    }
}

/// Create a bounded per-flow UDP queue for direct packet injection or tests.
///
/// The returned sender evicts the oldest datagram when all 64 slots are full
/// (or when the process-wide queue ceiling is reached) and increments both the
/// sender's and the process-wide drop counters.
pub fn bounded_udp_channel() -> (UdpPacketSender, UdpPacketReceiver) {
    let state = Arc::new(UdpQueueState::new());
    (
        UdpPacketSender {
            state: Arc::clone(&state),
        },
        UdpPacketReceiver { state },
    )
}

fn bounded_udp_channel_with_metrics() -> (UdpPacketSender, UdpPacketReceiver, Arc<UdpQueueState>) {
    let state = Arc::new(UdpQueueState::new());
    (
        UdpPacketSender {
            state: Arc::clone(&state),
        },
        UdpPacketReceiver {
            state: Arc::clone(&state),
        },
        state,
    )
}

/// Bounded sender for one UDP flow. `send` keeps packet processing
/// non-blocking; a full queue evicts the oldest datagram (or drops the newest
/// when the process-wide cap cannot be satisfied) and increments the flow and
/// process-wide drop counters.
#[derive(Clone, Debug)]
pub struct UdpPacketSender {
    state: Arc<UdpQueueState>,
}

impl UdpPacketSender {
    /// Enqueue one datagram, evicting the oldest on overflow without blocking.
    pub fn send(&self, packet: NetworkPacket) -> io::Result<()> {
        if self.state.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "UDP stream closed"));
        }
        self.state.push(packet);
        Ok(())
    }

    /// Whether the receiving stream has been dropped.
    pub fn is_closed(&self) -> bool {
        self.state.closed.load(Ordering::Acquire)
    }

    /// Number of datagrams dropped/evicted for this flow.
    pub fn dropped_datagrams(&self) -> u64 {
        self.state.metrics.dropped()
    }
}

/// Bounded per-flow UDP receiver paired with [`UdpPacketSender`].
#[derive(Debug)]
pub struct UdpPacketReceiver {
    state: Arc<UdpQueueState>,
}

impl UdpPacketReceiver {
    fn poll_recv(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Option<NetworkPacket>> {
        if let Some(packet) = self.state.pop() {
            return Poll::Ready(Some(packet));
        }
        if self.state.closed.load(Ordering::Acquire) {
            return Poll::Ready(None);
        }
        *self.state.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        if let Some(packet) = self.state.pop() {
            return Poll::Ready(Some(packet));
        }
        if self.state.closed.load(Ordering::Acquire) {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }

    /// Non-blocking receive used by tests and diagnostics.
    pub fn try_recv(&mut self) -> Result<NetworkPacket, TryRecvError> {
        if let Some(packet) = self.state.pop() {
            return Ok(packet);
        }
        if self.state.closed.load(Ordering::Acquire) {
            Err(TryRecvError::Disconnected)
        } else {
            Err(TryRecvError::Empty)
        }
    }
}

impl Drop for UdpPacketReceiver {
    fn drop(&mut self) {
        self.state.close();
    }
}

/// A UDP stream in the IP stack.
///
/// This type represents a UDP connection and implements `AsyncRead` and `AsyncWrite`
/// for bidirectional data transfer. UDP streams have a configurable timeout and
/// automatically handle packet fragmentation based on MTU.
///
/// # Examples
///
/// ```no_run
/// use ipstack::{IpStack, IpStackConfig, IpStackStream};
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
///
/// # async fn example(mut ip_stack: IpStack) -> Result<(), Box<dyn std::error::Error>> {
/// if let IpStackStream::Udp(mut udp_stream) = ip_stack.accept().await? {
///     println!("New UDP stream from {}", udp_stream.peer_addr());
///     
///     // Read data
///     let mut buffer = [0u8; 1024];
///     let n = udp_stream.read(&mut buffer).await?;
///     
///     // Write data
///     udp_stream.write_all(b"Response").await?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct IpStackUdpStream {
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    stream_sender: UdpPacketSender,
    stream_receiver: UdpPacketReceiver,
    queue_metrics: Arc<UdpQueueState>,
    up_pkt_sender: PacketSender,
    first_payload: Option<Vec<u8>>,
    timeout: Pin<Box<Sleep>>,
    timeout_interval: Duration,
    mtu: u16,
    destroy_messenger: Option<::tokio::sync::oneshot::Sender<()>>,
}

impl IpStackUdpStream {
    pub fn new(
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        payload: Vec<u8>,
        up_pkt_sender: PacketSender,
        mtu: u16,
        timeout_interval: Duration,
        destroy_messenger: Option<::tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        let (stream_sender, stream_receiver, queue_metrics) = bounded_udp_channel_with_metrics();
        let deadline = tokio::time::Instant::now() + timeout_interval;
        IpStackUdpStream {
            src_addr,
            dst_addr,
            stream_sender,
            stream_receiver,
            queue_metrics,
            up_pkt_sender,
            first_payload: Some(payload),
            timeout: Box::pin(tokio::time::sleep_until(deadline)),
            timeout_interval,
            mtu,
            destroy_messenger,
        }
    }

    pub(crate) fn stream_sender(&self) -> UdpPacketSender {
        self.stream_sender.clone()
    }

    /// Number of datagrams dropped for this flow because its bounded queue was
    /// full.
    pub fn dropped_datagrams(&self) -> u64 {
        self.queue_metrics.metrics.dropped()
    }

    fn create_rev_packet(&self, ttl: u8, mut payload: Vec<u8>) -> std::io::Result<NetworkPacket> {
        const UHS: usize = 8; // udp header size is 8
        match (self.dst_addr.ip(), self.src_addr.ip()) {
            (std::net::IpAddr::V4(dst), std::net::IpAddr::V4(src)) => {
                let mut ip_h = Ipv4Header::new(0, ttl, IpNumber::UDP, dst.octets(), src.octets()).map_err(IpStackError::from)?;
                let line_buffer = self.mtu.saturating_sub((ip_h.header_len() + UHS) as u16);
                payload.truncate(line_buffer as usize);
                ip_h.set_payload_len(payload.len() + UHS).map_err(IpStackError::from)?;
                let udp_header = UdpHeader::with_ipv4_checksum(self.dst_addr.port(), self.src_addr.port(), &ip_h, &payload)
                    .map_err(IpStackError::from)?;
                Ok(NetworkPacket {
                    ip: IpHeader::Ipv4(ip_h),
                    transport: TransportHeader::Udp(udp_header),
                    payload: Some(payload),
                })
            }
            (std::net::IpAddr::V6(dst), std::net::IpAddr::V6(src)) => {
                let mut ip_h = Ipv6Header {
                    traffic_class: 0,
                    flow_label: Ipv6FlowLabel::ZERO,
                    payload_length: 0,
                    next_header: IpNumber::UDP,
                    hop_limit: ttl,
                    source: dst.octets(),
                    destination: src.octets(),
                };
                let line_buffer = self.mtu.saturating_sub((ip_h.header_len() + UHS) as u16);

                payload.truncate(line_buffer as usize);

                ip_h.payload_length = (payload.len() + UHS) as u16;
                let udp_header = UdpHeader::with_ipv6_checksum(self.dst_addr.port(), self.src_addr.port(), &ip_h, &payload)
                    .map_err(IpStackError::from)?;
                Ok(NetworkPacket {
                    ip: IpHeader::Ipv6(ip_h),
                    transport: TransportHeader::Udp(udp_header),
                    payload: Some(payload),
                })
            }
            _ => unreachable!(),
        }
    }

    /// Returns the local socket address of the UDP stream.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ipstack::IpStackUdpStream;
    /// # fn example(udp_stream: &IpStackUdpStream) {
    /// let local_addr = udp_stream.local_addr();
    /// println!("Local address: {}", local_addr);
    /// # }
    /// ```
    pub fn local_addr(&self) -> SocketAddr {
        self.src_addr
    }

    /// Returns the remote socket address of the UDP stream.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ipstack::IpStackUdpStream;
    /// # fn example(udp_stream: &IpStackUdpStream) {
    /// let peer_addr = udp_stream.peer_addr();
    /// println!("Peer address: {}", peer_addr);
    /// # }
    /// ```
    pub fn peer_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    fn reset_timeout(&mut self) {
        let deadline = tokio::time::Instant::now() + self.timeout_interval;
        self.timeout.as_mut().reset(deadline);
    }
}

impl AsyncRead for IpStackUdpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(p) = self.first_payload.take() {
            // Clamp to `buf.remaining()`: an oversized datagram would otherwise
            // panic `put_slice` (hit under `copy_bidirectional` write
            // backpressure). Unlike the TCP path the remainder is DROPPED, not buffered matches `recvfrom` without MSG_WAITALL.
            let n = p.len().min(buf.remaining());
            buf.put_slice(&p[..n]);
            return std::task::Poll::Ready(Ok(()));
        }
        if matches!(self.timeout.as_mut().poll(cx), std::task::Poll::Ready(_)) {
            return std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::TimedOut)));
        }

        self.reset_timeout();

        match self.stream_receiver.poll_recv(cx) {
            std::task::Poll::Ready(Some(p)) => {
                if let Some(payload) = p.payload {
                    // Clamp like the first_payload branch above (drop the tail).
                    let n = payload.len().min(buf.remaining());
                    buf.put_slice(&payload[..n]);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for IpStackUdpStream {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        self.reset_timeout();
        let packet = self.create_rev_packet(TTL, buf.to_vec())?;
        let payload_len = packet.payload.as_ref().map(|p| p.len()).unwrap_or(0);
        self.up_pkt_sender.send(packet).or(Err(std::io::ErrorKind::UnexpectedEof))?;
        std::task::Poll::Ready(Ok(payload_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for IpStackUdpStream {
    fn drop(&mut self) {
        if let Some(messenger) = self.destroy_messenger.take() {
            let _ = messenger.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::sync::mpsc;

    fn stream(first_payload: Vec<u8>) -> IpStackUdpStream {
        let (up_tx, _up_rx) = mpsc::unbounded_channel();
        IpStackUdpStream::new(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
            first_payload,
            up_tx,
            1500,
            Duration::from_secs(30),
            None,
        )
    }

    // A datagram larger than the caller's buffer used to panic `put_slice`; it
    // must now truncate to the buffer instead. Covers both branches of poll_read.

    #[tokio::test]
    async fn poll_read_truncates_oversized_first_payload() {
        let mut s = stream(vec![7u8; 1250]);
        let mut small = [0u8; 502];
        assert_eq!(s.read(&mut small).await.unwrap(), 502);
        assert!(small.iter().all(|&b| b == 7));
    }

    #[tokio::test]
    async fn poll_read_truncates_oversized_relayed_datagram() {
        let mut s = stream(Vec::new());
        s.first_payload = None; // skip to the stream_receiver branch
        let pkt = s.create_rev_packet(64, vec![9u8; 1250]).unwrap();
        s.stream_sender().send(pkt).unwrap();
        let mut small = [0u8; 502];
        assert_eq!(s.read(&mut small).await.unwrap(), 502);
    }

    #[tokio::test]
    async fn bounded_udp_queue_evicts_oldest_and_counts_overflow() {
        let mut s = stream(Vec::new());
        s.first_payload = None;
        let sender = s.stream_sender();
        for index in 0..(UDP_QUEUE_CAPACITY + 5) {
            let packet = s.create_rev_packet(64, vec![index as u8]).unwrap();
            sender.send(packet).unwrap();
        }
        assert_eq!(s.dropped_datagrams(), 5);
        assert!(
            crate::udp_dropped_datagrams() >= 5,
            "process-wide drop metric must observe flow drops"
        );
        let mut buffer = [0u8; 8];
        for index in 5..(UDP_QUEUE_CAPACITY + 5) {
            let read = s.read(&mut buffer).await.unwrap();
            assert_eq!(read, 1);
            assert_eq!(buffer[0], index as u8, "newest queued datagrams are preserved");
        }
    }

    #[tokio::test]
    async fn bounded_udp_queue_reports_closed_receiver() {
        let mut s = stream(Vec::new());
        s.first_payload = None;
        let sender = s.stream_sender();
        let packet = s.create_rev_packet(64, vec![1]).unwrap();
        drop(s);
        let error = sender.send(packet).expect_err("closed queue must fail");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
