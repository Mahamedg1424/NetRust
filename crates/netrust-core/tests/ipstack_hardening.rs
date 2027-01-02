//! Direct L3 Bridge hardening tests: TCP half-close, abrupt FIN/RST teardown,
//! IPv6 reverse packet generation, and exposed bounded flow/buffer ceilings.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream};
use netrust_core::core::xray_engine::TrafficCounters;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

fn ipv4_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 20 + payload.len();
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&[0x12, 0x34]);
    packet[6..8].copy_from_slice(&[0x40, 0x00]);
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..22].copy_from_slice(&sport.to_be_bytes());
    packet[22..24].copy_from_slice(&dport.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[28..32].copy_from_slice(&ack.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&65_535u16.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn ipv6_tcp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let payload_len = 20 + payload.len();
    let mut packet = vec![0u8; 60];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    packet[6] = 6;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..42].copy_from_slice(&sport.to_be_bytes());
    packet[42..44].copy_from_slice(&dport.to_be_bytes());
    packet[44..48].copy_from_slice(&seq.to_be_bytes());
    packet[48..52].copy_from_slice(&ack.to_be_bytes());
    packet[52] = 0x50;
    packet[53] = flags;
    packet[54..56].copy_from_slice(&65_535u16.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut packet = vec![0u8; 48];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..42].copy_from_slice(&sport.to_be_bytes());
    packet[42..44].copy_from_slice(&dport.to_be_bytes());
    packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

async fn read_ip_packet(stream: &mut DuplexStream) -> Vec<u8> {
    let mut first = [0u8; 1];
    timeout(Duration::from_secs(2), stream.read_exact(&mut first))
        .await
        .expect("timed out reading packet version")
        .expect("read packet version");
    let version = first[0] >> 4;
    if version == 4 {
        let mut header = [0u8; 19];
        stream
            .read_exact(&mut header)
            .await
            .expect("read IPv4 header");
        let total = u16::from_be_bytes([header[1], header[2]]) as usize;
        let mut packet = Vec::with_capacity(total);
        packet.push(first[0]);
        packet.extend_from_slice(&header);
        let remaining = total.saturating_sub(20);
        if remaining > 0 {
            packet.resize(total, 0);
            stream
                .read_exact(&mut packet[20..])
                .await
                .expect("read IPv4 payload");
        }
        packet
    } else {
        assert_eq!(version, 6, "unexpected IP version");
        let mut header = [0u8; 39];
        stream
            .read_exact(&mut header)
            .await
            .expect("read IPv6 header");
        let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut packet = Vec::with_capacity(40 + payload_len);
        packet.push(first[0]);
        packet.extend_from_slice(&header);
        if payload_len > 0 {
            packet.resize(40 + payload_len, 0);
            stream
                .read_exact(&mut packet[40..])
                .await
                .expect("read IPv6 payload");
        }
        packet
    }
}

fn tcp_fields(packet: &[u8]) -> (u32, u32, u8) {
    let offset = if packet[0] >> 4 == 4 {
        usize::from(packet[0] & 0x0f) * 4
    } else {
        40
    };
    let tcp = &packet[offset..];
    let seq = u32::from_be_bytes(tcp[4..8].try_into().expect("seq bytes"));
    let ack = u32::from_be_bytes(tcp[8..12].try_into().expect("ack bytes"));
    (seq, ack, tcp[13])
}

async fn establish_ipv4_tcp() -> (IpStack, DuplexStream, IpStackTcpStream, u32) {
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let mut stack = IpStack::new(IpStackConfig::default(), server);
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let dst = Ipv4Addr::new(198, 51, 100, 2);
    client
        .write_all(&ipv4_tcp(src, dst, 40_000, 80, 1000, 0, SYN, &[]))
        .await
        .expect("write SYN");
    let stream = match timeout(Duration::from_secs(2), stack.accept())
        .await
        .expect("accept timed out")
        .expect("accept stream")
    {
        IpStackStream::Tcp(stream) => stream,
        _ => panic!("expected TCP stream"),
    };
    let syn_ack = read_ip_packet(&mut client).await;
    let (stack_seq, _, flags) = tcp_fields(&syn_ack);
    assert_eq!(flags & (SYN | ACK), SYN | ACK, "expected SYN|ACK");
    client
        .write_all(&ipv4_tcp(
            src,
            dst,
            40_000,
            80,
            1001,
            stack_seq + 1,
            ACK,
            &[],
        ))
        .await
        .expect("write handshake ACK");
    // Let the TCP task process the final ACK before the test drives the
    // Established-state paths (shutdown/RST/FIN).
    tokio::time::sleep(Duration::from_millis(50)).await;
    (stack, client, stream, stack_seq)
}

#[tokio::test]
async fn tcp_half_close_keeps_receiving_until_peer_fin() {
    let (stack, mut client, mut stream, _stack_seq) = establish_ipv4_tcp().await;
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let dst = Ipv4Addr::new(198, 51, 100, 2);

    timeout(Duration::from_secs(2), stream.shutdown())
        .await
        .expect("shutdown timed out")
        .expect("shutdown stream");
    let fin_packet = read_ip_packet(&mut client).await;
    let (fin_seq, _, flags) = tcp_fields(&fin_packet);
    assert_ne!(flags & FIN, 0, "local shutdown must emit FIN");
    let local_next_seq = fin_seq.wrapping_add(1);

    let payload = b"after-fin";
    client
        .write_all(&ipv4_tcp(
            src,
            dst,
            40_000,
            80,
            1001,
            local_next_seq,
            ACK | PSH,
            payload,
        ))
        .await
        .expect("write post-FIN payload");
    let mut buffer = [0u8; 64];
    let read = timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .expect("post-FIN read timed out")
        .expect("post-FIN read failed");
    assert_eq!(&buffer[..read], payload);

    let peer_next_seq = 1001 + payload.len() as u32;
    client
        .write_all(&ipv4_tcp(
            src,
            dst,
            40_000,
            80,
            peer_next_seq,
            local_next_seq,
            ACK | FIN,
            &[],
        ))
        .await
        .expect("write peer FIN");
    let eof = timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .expect("EOF read timed out")
        .expect("EOF read failed");
    assert_eq!(eof, 0, "peer FIN must end the read half");
    let error = stream
        .write_all(b"x")
        .await
        .expect_err("write half must remain closed");
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);

    drop(stream);
    timeout(Duration::from_secs(2), stack.shutdown())
        .await
        .expect("stack shutdown timed out")
        .expect("stack shutdown");
}

#[tokio::test]
async fn tcp_rst_and_fin_teardown_do_not_hang_or_leak() {
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let dst = Ipv4Addr::new(198, 51, 100, 2);

    // RST tears down both halves immediately.
    let (stack, mut client, mut stream, stack_seq) = establish_ipv4_tcp().await;
    client
        .write_all(&ipv4_tcp(
            src,
            dst,
            40_000,
            80,
            1001,
            stack_seq + 1,
            RST,
            &[],
        ))
        .await
        .expect("write RST");
    let mut buffer = [0u8; 16];
    let read = timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .expect("RST read timed out")
        .expect("RST read failed");
    assert_eq!(read, 0);
    assert_eq!(
        stream.write_all(b"x").await.expect_err("RST write").kind(),
        ErrorKind::BrokenPipe
    );
    drop(stream);
    timeout(Duration::from_secs(2), stack.shutdown())
        .await
        .expect("RST stack shutdown timed out")
        .expect("RST stack shutdown");

    // Peer FIN with a local drop must also release the session task promptly.
    let (stack, mut client, mut stream, stack_seq) = establish_ipv4_tcp().await;
    client
        .write_all(&ipv4_tcp(
            src,
            dst,
            40_000,
            80,
            1001,
            stack_seq + 1,
            ACK | FIN,
            &[],
        ))
        .await
        .expect("write FIN");
    let read = timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .expect("FIN read timed out")
        .expect("FIN read failed");
    assert_eq!(read, 0);
    drop(stream);
    timeout(Duration::from_secs(2), stack.shutdown())
        .await
        .expect("FIN stack shutdown timed out")
        .expect("FIN stack shutdown");
}

#[tokio::test]
async fn ipv6_udp_and_tcp_generate_reverse_packets() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

    // IPv6 UDP reverse packet.
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let mut stack = IpStack::new(IpStackConfig::default(), server);
    client
        .write_all(&ipv6_udp(src, dst, 5353, 443, b"ping"))
        .await
        .expect("write IPv6 UDP");
    let mut udp = match timeout(Duration::from_secs(2), stack.accept())
        .await
        .expect("UDP accept timed out")
        .expect("UDP accept")
    {
        IpStackStream::Udp(stream) => stream,
        _ => panic!("expected UDP stream"),
    };
    udp.write_all(b"pong").await.expect("write UDP response");
    let response = read_ip_packet(&mut client).await;
    assert_eq!(response[0] >> 4, 6);
    assert_eq!(response[6], 17, "IPv6 next header must be UDP");
    assert_eq!(&response[8..24], &dst.octets());
    assert_eq!(&response[24..40], &src.octets());
    assert_eq!(&response[48..], b"pong");
    assert_ne!(&response[46..48], &[0, 0], "IPv6 UDP checksum required");
    drop(udp);
    timeout(Duration::from_secs(2), stack.shutdown())
        .await
        .expect("UDP stack shutdown timed out")
        .expect("UDP stack shutdown");

    // IPv6 TCP reverse packet.
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let mut stack = IpStack::new(IpStackConfig::default(), server);
    client
        .write_all(&ipv6_tcp(src, dst, 40_000, 80, 1000, 0, SYN, &[]))
        .await
        .expect("write IPv6 SYN");
    let mut tcp = match timeout(Duration::from_secs(2), stack.accept())
        .await
        .expect("IPv6 TCP accept timed out")
        .expect("IPv6 TCP accept")
    {
        IpStackStream::Tcp(stream) => stream,
        _ => panic!("expected TCP stream"),
    };
    let syn_ack = read_ip_packet(&mut client).await;
    assert_eq!(syn_ack[0] >> 4, 6);
    assert_eq!(syn_ack[6], 6, "IPv6 next header must be TCP");
    assert_eq!(&syn_ack[8..24], &dst.octets());
    assert_eq!(&syn_ack[24..40], &src.octets());
    let (stack_seq, _, flags) = tcp_fields(&syn_ack);
    assert_eq!(flags & (SYN | ACK), SYN | ACK);
    client
        .write_all(&ipv6_tcp(
            src,
            dst,
            40_000,
            80,
            1001,
            stack_seq + 1,
            ACK,
            &[],
        ))
        .await
        .expect("write IPv6 ACK");
    tokio::time::sleep(Duration::from_millis(50)).await;
    tcp.write_all(b"hello")
        .await
        .expect("write IPv6 TCP payload");
    let data = read_ip_packet(&mut client).await;
    assert_eq!(data[0] >> 4, 6);
    assert_eq!(data[6], 6);
    assert_eq!(&data[8..24], &dst.octets());
    assert_eq!(&data[24..40], &src.octets());
    assert_eq!(&data[60..], b"hello");
    drop(tcp);
    timeout(Duration::from_secs(2), stack.shutdown())
        .await
        .expect("TCP stack shutdown timed out")
        .expect("TCP stack shutdown");
}

#[test]
fn telemetry_exposes_bounded_udp_and_tcp_caps() {
    let snapshot = TrafficCounters::default().stability_snapshot();
    assert_eq!(snapshot.max_active_udp_flows, 1024);
    assert_eq!(snapshot.max_active_tcp_flows, 2048);
    assert_eq!(snapshot.tcp_read_buffer_bytes, 16 * 1024);
    assert_eq!(snapshot.tcp_max_unacked_bytes, 16 * 1024);
    let (read_limit, unack_limit) = ipstack::tcp_buffer_limits();
    assert_eq!(read_limit as u64, snapshot.tcp_read_buffer_bytes);
    assert_eq!(u64::from(unack_limit), snapshot.tcp_max_unacked_bytes);
    assert!(snapshot.udp_queue_drops <= ipstack::udp_dropped_datagrams());
    assert!(snapshot.accept_overflow <= ipstack::accept_dropped_streams());
}
