use crate::dns::ResolverState;
use slipstream_core::net::is_transient_udp_error;
use slipstream_dns::{encode_query, QueryParams, CLASS_IN, RR_TXT};
use std::time::Duration;
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::time::sleep;
use tracing::{debug, warn};

/// Default probe timeout in milliseconds.
pub(crate) const PROBE_TIMEOUT_MS: u64 = 2000;

/// Send a lightweight DNS TXT query to every resolver in parallel and return
/// the index of the first one that responds.  If only one resolver is
/// configured the probe is skipped entirely.  Returns `None` when no resolver
/// answers within the timeout (caller should fall back to the current primary).
pub(crate) async fn probe_resolvers(
    udp: &TokioUdpSocket,
    resolvers: &[ResolverState],
    domain: &str,
    timeout_ms: u64,
) -> Option<usize> {
    if resolvers.len() <= 1 {
        return Some(0);
    }

    // Build a minimal DNS TXT query for the bare tunnel domain. Encoding an
    // empty payload through `build_qname` would emit a leading empty label
    // (".<domain>."), which the DNS encoder rejects with "empty label".
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        warn!("probe: the tunnel domain is empty; skipping the resolver probe");
        return None;
    }
    let qname = format!("{domain}.");

    // Use a high base ID to avoid collisions with the main loop's dns_id
    // which starts at 1 and counts up.  Each resolver gets base + index.
    let base_id: u16 = 0xF000;

    for (idx, resolver) in resolvers.iter().enumerate() {
        let probe_id = base_id.wrapping_add(idx as u16);
        let params = QueryParams {
            id: probe_id,
            qname: &qname,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        };
        let packet = match encode_query(&params) {
            Ok(p) => p,
            Err(err) => {
                warn!(
                    "probe: failed to encode query for resolver {}: {}",
                    idx, err
                );
                continue;
            }
        };
        if let Err(err) = udp.send_to(&packet, resolver.addr).await {
            if !is_transient_udp_error(&err) {
                warn!("probe: send_to {} failed: {}", resolver.addr, err);
            }
        }
    }

    debug!(
        "probe: sent queries to {} resolvers, waiting up to {}ms",
        resolvers.len(),
        timeout_ms
    );

    let mut recv_buf = [0u8; 512];
    let deadline = sleep(Duration::from_millis(timeout_ms));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            result = udp.recv_from(&mut recv_buf) => {
                match result {
                    Ok((size, _peer)) => {
                        // A valid DNS response is at least 12 bytes (header)
                        // and has the QR bit (0x80) set in the flags byte.
                        if size >= 12 && (recv_buf[2] & 0x80) != 0 {
                            let resp_id = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                            if resp_id >= base_id && resp_id < base_id.wrapping_add(resolvers.len() as u16) {
                                let idx = (resp_id - base_id) as usize;
                                debug!("probe: resolver {} ({}) responded first", idx, resolvers[idx].addr);
                                return Some(idx);
                            }
                            // Response ID doesn't match our probes — ignore
                            // (could be a stale response from a previous session).
                        }
                    }
                    Err(err) => {
                        if !is_transient_udp_error(&err) {
                            warn!("probe: recv_from error: {}", err);
                            return None;
                        }
                    }
                }
            }
            _ = &mut deadline => {
                debug!("probe: timeout after {}ms, no resolver responded", timeout_ms);
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::probe_resolvers;
    use crate::dns::resolver::resolve_resolvers;
    use slipstream_core::{AddressFamily, HostPort};
    use slipstream_ffi::{ResolverMode, ResolverSpec};
    use tokio::net::UdpSocket;

    fn spec(port: u16) -> ResolverSpec {
        ResolverSpec {
            resolver: HostPort {
                host: "127.0.0.1".to_string(),
                port,
                family: AddressFamily::V4,
            },
            mode: ResolverMode::Recursive,
        }
    }

    /// The probe must encode a well-formed question for the bare domain: an
    /// empty payload used to produce a leading empty label and the encoder
    /// rejected every query with "empty label".
    #[tokio::test]
    async fn probe_sends_a_valid_query_and_reports_the_responder() {
        let first = UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("mock resolver");
        let second = UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("mock resolver");
        let specs = vec![
            spec(first.local_addr().expect("addr").port()),
            spec(second.local_addr().expect("addr").port()),
        ];
        let resolvers = resolve_resolvers(&specs, 900, false, 0, None).expect("resolvers");

        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (size, peer) = first.recv_from(&mut buf).await.expect("probe query");
            let mut response = [0u8; 12];
            response[..2].copy_from_slice(&buf[..2]);
            response[2] = 0x80; // QR bit: this is a response
            first.send_to(&response, peer).await.expect("respond");
            buf[..size].to_vec()
        });

        // The client socket must be the default dual-stack one: resolver
        // addresses are IPv4-mapped in that mode.
        let client = UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))
            .await
            .expect("client socket");
        let index = probe_resolvers(&client, &resolvers, "t.example.com", 500).await;
        let query = responder.await.expect("responder task");
        assert_eq!(index, Some(0), "the answering resolver must be reported");

        let mut labels = Vec::new();
        let mut offset = 12;
        while offset < query.len() && query[offset] != 0 {
            let len = usize::from(query[offset]);
            assert!(len > 0, "the question must not contain an empty label");
            let label = &query[offset + 1..offset + 1 + len];
            labels.push(String::from_utf8_lossy(label).to_string());
            offset += 1 + len;
        }
        assert_eq!(labels, ["t", "example", "com"], "{}", labels.join("."));
    }
}
