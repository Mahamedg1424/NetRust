use std::io::ErrorKind;

use ipstack::{NetworkPacket, bounded_udp_channel, udp_dropped_datagrams};
use tokio::sync::mpsc::error::TryRecvError;

fn ipv4_udp_packet(payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&[0x12, 0x34]);
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
    packet.extend_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    packet
}

#[tokio::test]
async fn bounded_udp_queue_drops_newest_and_preserves_oldest() {
    let (sender, mut receiver) = bounded_udp_channel();
    let baseline = udp_dropped_datagrams();
    let mut expected = Vec::new();
    for index in 0u8..69 {
        let packet =
            NetworkPacket::parse(&ipv4_udp_packet(&[index])).expect("valid IPv4/UDP packet");
        expected.push(packet.to_bytes().expect("packet bytes"));
        sender.send(packet).expect("enqueue datagram");
    }
    assert_eq!(sender.dropped_datagrams(), 5);
    assert!(udp_dropped_datagrams() >= baseline + 5);
    for expected_packet in expected.iter().take(64) {
        let received = receiver.try_recv().expect("queued datagram");
        assert_eq!(
            received.to_bytes().expect("received bytes"),
            *expected_packet
        );
    }
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn bounded_udp_sender_reports_closed_receiver() {
    let (sender, receiver) = bounded_udp_channel();
    let packet = NetworkPacket::parse(&ipv4_udp_packet(b"x")).expect("valid IPv4/UDP packet");
    drop(receiver);
    let error = sender.send(packet).expect_err("closed queue must fail");
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
}
