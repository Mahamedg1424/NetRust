//! Slipstream DNS framing: QUIC datagrams carried inside DNS queries.
//!
//! Slipstream tunnels a QUIC connection through DNS. Each QUIC datagram is
//! base64url-encoded, split into DNS labels, and appended to the authoritative
//! tunnel domain; the resulting name is queried as `TXT` at one of the
//! configured resolvers (or sent directly to the server in authoritative
//! mode). A DNS response carries the reverse direction as `TXT`
//! character-strings that are concatenated and base64url-decoded.
//!
//! The wire format is one Base32 DNS query per raw QUIC datagram. The
//! `[chunk_id][seq][total]` chunk helpers remain for unit tests of the framing
//! layer but are not used by the transport. Linux and Windows drive the
//! vendored picoquic client; Android and other targets use the in-process
//! `quinn`/`rustls` endpoint over the custom `AsyncUdpSocket` bridge. Both
//! Slipstream protocols are wired into the connector builder (see SPEC.md 7.9).

#![allow(dead_code)] // see the module note above

use std::net::SocketAddr;

// Upstream Slipstream encodes QUIC datagrams with RFC 4648 Base32 (no padding)
// inside DNS labels; base64url from earlier builds is intentionally gone.
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 Base32 (no padding).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for byte in data {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize],
            ));
        }
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize],
        ));
    }
    out
}

/// RFC 4648 Base32 decode (no padding, case-insensitive).
pub fn base32_decode(text: &str) -> Result<Vec<u8>, SlipstreamError> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for ch in text.chars() {
        let ch = ch.to_ascii_uppercase();
        let Some(value) = BASE32_ALPHABET
            .iter()
            .position(|candidate| char::from(*candidate) == ch)
        else {
            return Err(SlipstreamError::Malformed(format!(
                "invalid base32 character {ch:?}"
            )));
        };
        buffer = (buffer << 5) | value as u16;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

/// Largest raw QUIC datagram that still fits one DNS QNAME for `domain`.
///
/// Base32 expands every 5 bytes to 8 characters, and the QNAME has at most 253
/// bytes: one root byte, one length byte per label, and the tunnel domain
/// labels. The result is clamped to a sane minimum.
pub fn max_datagram_for_domain(domain: &str) -> usize {
    let domain = domain.trim().trim_end_matches('.');
    // Upstream computes the MTU as `(240 - domain_len) / 1.6`; 1.6 is the
    // Base32 expansion (8 characters per 5 bytes). Match it exactly so the
    // packet sizing is identical on the wire.
    let mtu = ((240.0 - domain.len() as f64) / 1.6) as usize;
    mtu.max(16)
}

/// Whether `datagram` fits a single upstream-compatible DNS query.
pub fn fits_single_query(domain: &str, datagram: &[u8]) -> bool {
    datagram.len() <= max_datagram_for_domain(domain)
}

/// Maximum length of one DNS label.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum length of a fully qualified DNS name.
pub const MAX_NAME_LEN: usize = 253;
/// Smallest QUIC datagram the upstream picoquic stack can send.
pub const MIN_DNS_DATAGRAM_MTU: usize = 129;
/// Bytes of QUIC datagram carried by one DNS query. A 1200-1350 byte QUIC
/// packet therefore needs about ten chunks; the base64url label expansion plus
/// the tunnel domain stays under the 253-byte DNS name limit.
pub const MAX_CHUNK_DATA: usize = 128;
/// Bytes prefixed to every chunk: chunk id, sequence index, total count.
const CHUNK_HEADER_LEN: usize = 4;

/// DNS record type for `TXT`.
const TYPE_TXT: u16 = 16;
/// DNS record type for `NULL`, also accepted on decode for raw payloads.
const TYPE_NULL: u16 = 10;
/// EDNS0 OPT pseudo-record type.
const TYPE_OPT: u16 = 41;
/// Advertised EDNS0 UDP payload size (upstream uses the same value).
const EDNS_UDP_PAYLOAD: u16 = 1232;
/// Upstream `slipstream` splits Base32 payloads into 57-character labels.
const UPSTREAM_LABEL_LEN: usize = 57;
/// DNS class `IN`.
const CLASS_IN: u16 = 1;
/// Header flags: standard query with recursion desired.
const FLAGS_QUERY: u16 = 0x0100;
/// Header flags: standard response.
const FLAGS_RESPONSE: u16 = 0x8000;

/// A Slipstream framing or resolver error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlipstreamError {
    EmptyDomain,
    InvalidDomain(String),
    PayloadTooLarge,
    Malformed(String),
    EmptyAnswer,
}

impl std::fmt::Display for SlipstreamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyDomain => formatter.write_str("the tunnel domain is empty"),
            Self::InvalidDomain(domain) => {
                write!(formatter, "invalid tunnel domain {domain}")
            }
            Self::PayloadTooLarge => {
                formatter.write_str("the QUIC datagram is too large for one DNS name")
            }
            Self::Malformed(reason) => write!(formatter, "malformed DNS packet: {reason}"),
            Self::EmptyAnswer => formatter.write_str("the DNS response carried no TXT payload"),
        }
    }
}

impl std::error::Error for SlipstreamError {}

/// Parse a resolver endpoint such as `8.8.8.8:53` or `1.1.1.1`.
pub fn parse_resolver(value: &str) -> Result<SocketAddr, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(String::from("empty DNS resolver"));
    }
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    if let Ok(address) = value.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(address, 53));
    }
    Err(format!("invalid DNS resolver {value}; expected ip:port"))
}

/// Validate the authoritative tunnel domain.
pub fn validate_domain(domain: &str) -> Result<(), SlipstreamError> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() {
        return Err(SlipstreamError::EmptyDomain);
    }
    if domain.len() > MAX_NAME_LEN || !domain.is_ascii() {
        return Err(SlipstreamError::InvalidDomain(domain.to_owned()));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(SlipstreamError::InvalidDomain(domain.to_owned()));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(SlipstreamError::InvalidDomain(domain.to_owned()));
        }
    }
    Ok(())
}

/// Split a QUIC datagram into Base32 DNS labels (`63` characters each).
pub fn payload_labels(payload: &[u8]) -> Result<Vec<String>, SlipstreamError> {
    let encoded = base32_encode(payload);
    Ok(encoded
        .as_bytes()
        .chunks(UPSTREAM_LABEL_LEN)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect())
}

fn encode_name(labels: &[&str]) -> Result<Vec<u8>, SlipstreamError> {
    let mut name = Vec::with_capacity(labels.iter().map(|label| label.len() + 1).sum());
    for label in labels {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(SlipstreamError::InvalidDomain(label.to_string()));
        }
        name.push(label.len() as u8);
        name.extend_from_slice(label.as_bytes());
    }
    name.push(0);
    if name.len() > MAX_NAME_LEN {
        return Err(SlipstreamError::PayloadTooLarge);
    }
    Ok(name)
}

/// Encode a QUIC datagram as a DNS `TXT` query for `domain`.
pub fn encode_query(id: u16, domain: &str, payload: &[u8]) -> Result<Vec<u8>, SlipstreamError> {
    validate_domain(domain)?;
    let domain = domain.trim().trim_end_matches('.');
    let payload = payload_labels(payload)?;
    let mut labels: Vec<&str> = payload.iter().map(String::as_str).collect();
    labels.extend(domain.split('.'));
    let name = encode_name(&labels)?;
    if name.len() > MAX_NAME_LEN {
        return Err(SlipstreamError::PayloadTooLarge);
    }

    let mut packet = Vec::with_capacity(12 + name.len() + 4);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&FLAGS_QUERY.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT: one OPT record
    packet.extend_from_slice(&name);
    packet.extend_from_slice(&TYPE_TXT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    // EDNS0 OPT: root name, type 41, advertised UDP payload 1232, TTL 0, no data.
    // Upstream Slipstream always sends it; recursive resolvers such as 8.8.8.8
    // answer TXT tunnels through DNS-over-UDP only when EDNS0 is advertised.
    packet.push(0);
    packet.extend_from_slice(&TYPE_OPT.to_be_bytes());
    packet.extend_from_slice(&EDNS_UDP_PAYLOAD.to_be_bytes());
    packet.extend_from_slice(&0u32.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    Ok(packet)
}

/// Encode a DNS response that carries `payload` in one `TXT` answer.
///
/// Used by the loopback tests and by a future in-process test server; the
/// authoritative server itself is out of scope for the client.
pub fn encode_response(id: u16, payload: &[u8]) -> Vec<u8> {
    let encoded = base32_encode(payload);
    let mut rdata = Vec::with_capacity(encoded.len() + 1 + (encoded.len() / 255));
    for chunk in encoded.as_bytes().chunks(255) {
        rdata.push(chunk.len() as u8);
        rdata.extend_from_slice(chunk);
    }

    let mut packet = Vec::with_capacity(12 + 2 + 12 + rdata.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&(FLAGS_RESPONSE | 0x0100).to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT (question omitted)
    packet.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&[0xC0, 0x0C]); // name: pointer to offset 12
    packet.extend_from_slice(&TYPE_TXT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    packet.extend_from_slice(&60u32.to_be_bytes()); // TTL
    packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    packet.extend_from_slice(&rdata);
    packet
}

fn read_name(packet: &[u8], offset: usize) -> Result<usize, SlipstreamError> {
    let mut cursor = offset;
    loop {
        let Some(&length) = packet.get(cursor) else {
            return Err(SlipstreamError::Malformed(String::from("truncated name")));
        };
        cursor += 1;
        if length == 0 {
            return Ok(cursor);
        }
        if length & 0xC0 == 0xC0 {
            // Compression pointer: two bytes, points inside the packet.
            packet
                .get(cursor)
                .ok_or_else(|| SlipstreamError::Malformed(String::from("truncated pointer")))?;
            return Ok(cursor + 1);
        }
        cursor = cursor
            .checked_add(usize::from(length))
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| SlipstreamError::Malformed(String::from("truncated label")))?;
    }
}

/// Describe a DNS response header for the one-shot first-reply diagnostic.
///
/// Returns the basic header RCODE name and the answer count (ANCOUNT). A short
/// packet cannot be a DNS response, so it reports UNKNOWN and zero.
fn describe_dns_reply(packet: &[u8]) -> (String, u16) {
    if packet.len() < 12 {
        return (String::from("UNKNOWN"), 0);
    }
    let rcode = packet[3] & 0x0f;
    let name = match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        23 => "BADCOOKIE",
        _ => return (format!("RCODE{rcode}"), 0),
    };
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    (String::from(name), answers)
}

/// Decode the QUIC datagram carried by a DNS response.
///
/// Iterates the answer section, concatenates every `TXT` character-string (and
/// raw `NULL` payloads), then base64url-decodes the result. Compression
/// pointers in owner names are accepted; anything malformed is rejected.
pub fn decode_response(packet: &[u8]) -> Result<Vec<u8>, SlipstreamError> {
    if packet.len() < 12 {
        return Err(SlipstreamError::Malformed(String::from("short header")));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & FLAGS_RESPONSE == 0 {
        return Err(SlipstreamError::Malformed(String::from(
            "not a response packet",
        )));
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    if answer_count == 0 {
        return Err(SlipstreamError::EmptyAnswer);
    }

    let mut cursor = 12usize;
    for _ in 0..question_count {
        cursor = read_name(packet, cursor)?;
        cursor = cursor
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| SlipstreamError::Malformed(String::from("truncated question")))?;
    }

    let mut encoded = Vec::new();
    for _ in 0..answer_count {
        cursor = read_name(packet, cursor)?;
        let header = packet
            .get(cursor..cursor + 10)
            .ok_or_else(|| SlipstreamError::Malformed(String::from("truncated answer")))?;
        let record_type = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[8], header[9]]));
        cursor += 10;
        let rdata = packet
            .get(cursor..cursor + length)
            .ok_or_else(|| SlipstreamError::Malformed(String::from("truncated rdata")))?;
        cursor += length;
        match record_type {
            TYPE_TXT => {
                let mut offset = 0usize;
                while offset < rdata.len() {
                    let chunk_len = usize::from(rdata[offset]);
                    offset += 1;
                    let chunk = rdata.get(offset..offset + chunk_len).ok_or_else(|| {
                        SlipstreamError::Malformed(String::from("truncated TXT string"))
                    })?;
                    encoded.extend_from_slice(chunk);
                    offset += chunk_len;
                }
            }
            TYPE_NULL => encoded.extend_from_slice(rdata),
            _ => {}
        }
    }

    if encoded.is_empty() {
        return Err(SlipstreamError::EmptyAnswer);
    }
    base32_decode(
        std::str::from_utf8(&encoded)
            .map_err(|_| SlipstreamError::Malformed(String::from("non-UTF-8 TXT payload")))?,
    )
}

/// Decode the payload carried by a Slipstream DNS *query*.
///
/// The client appends the tunnel domain to the base64url payload labels, so
/// the last `domain` labels are dropped before decoding. Used by the loopback
/// peer in tests and by a future authoritative server.
pub fn decode_query_payload(packet: &[u8], domain: &str) -> Result<Vec<u8>, SlipstreamError> {
    if packet.len() < 12 {
        return Err(SlipstreamError::Malformed(String::from("short header")));
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if question_count == 0 {
        return Err(SlipstreamError::Malformed(String::from("no question")));
    }
    let mut cursor = 12usize;
    let mut labels = Vec::new();
    loop {
        let Some(&length) = packet.get(cursor) else {
            return Err(SlipstreamError::Malformed(String::from("truncated name")));
        };
        cursor += 1;
        if length == 0 {
            break;
        }
        let end = cursor
            .checked_add(usize::from(length))
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| SlipstreamError::Malformed(String::from("truncated label")))?;
        labels.push(String::from_utf8_lossy(&packet[cursor..end]).into_owned());
        cursor = end;
    }
    let domain_labels = domain.trim().trim_end_matches('.').split('.').count();
    if labels.len() <= domain_labels {
        return Err(SlipstreamError::Malformed(String::from(
            "query name has no payload labels",
        )));
    }
    let payload = labels[..labels.len() - domain_labels].concat();
    base32_decode(&payload)
}

/// One `(resolver, packet)` pair ready to be sent by the transport.
pub fn encode_for_resolvers(
    id: u16,
    domain: &str,
    payload: &[u8],
) -> Result<Vec<u8>, SlipstreamError> {
    encode_query(id, domain, payload)
}

/// One DNS-framed fragment of a QUIC datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatagramChunk {
    pub chunk_id: u16,
    pub seq: u8,
    pub total: u8,
    pub data: Vec<u8>,
}

/// Split `datagram` into DNS-sized chunks with per-chunk framing headers.
///
/// `chunk_id` identifies the datagram so chunks from different QUIC packets
/// can share the same socket without being mixed together.
pub fn fragment_datagram(
    chunk_id: u16,
    datagram: &[u8],
) -> Result<Vec<DatagramChunk>, SlipstreamError> {
    if datagram.is_empty() {
        return Err(SlipstreamError::Malformed(String::from(
            "empty QUIC datagram",
        )));
    }
    let total = datagram.len().div_ceil(MAX_CHUNK_DATA);
    if total > usize::from(u8::MAX) {
        return Err(SlipstreamError::PayloadTooLarge);
    }
    Ok(datagram
        .chunks(MAX_CHUNK_DATA)
        .enumerate()
        .map(|(index, data)| DatagramChunk {
            chunk_id,
            seq: index as u8,
            total: total as u8,
            data: data.to_vec(),
        })
        .collect())
}

/// Serialize a chunk into the byte payload that goes inside one DNS query.
pub fn encode_chunk(chunk: &DatagramChunk) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CHUNK_HEADER_LEN + chunk.data.len());
    payload.extend_from_slice(&chunk.chunk_id.to_be_bytes());
    payload.push(chunk.seq);
    payload.push(chunk.total);
    payload.extend_from_slice(&chunk.data);
    payload
}

/// Parse one DNS payload back into a chunk.
pub fn decode_chunk(payload: &[u8]) -> Result<DatagramChunk, SlipstreamError> {
    if payload.len() <= CHUNK_HEADER_LEN {
        return Err(SlipstreamError::Malformed(String::from(
            "chunk header is incomplete",
        )));
    }
    let chunk_id = u16::from_be_bytes([payload[0], payload[1]]);
    let seq = payload[2];
    let total = payload[3];
    if total == 0 || seq >= total {
        return Err(SlipstreamError::Malformed(String::from(
            "chunk sequence is out of range",
        )));
    }
    Ok(DatagramChunk {
        chunk_id,
        seq,
        total,
        data: payload[CHUNK_HEADER_LEN..].to_vec(),
    })
}

/// Fragments a datagram into one DNS query per chunk.
pub fn encode_datagram_queries(
    mid: u16,
    domain: &str,
    chunk_id: u16,
    datagram: &[u8],
) -> Result<Vec<Vec<u8>>, SlipstreamError> {
    let chunks = fragment_datagram(chunk_id, datagram)?;
    let mut queries = Vec::with_capacity(chunks.len());
    for (index, chunk) in chunks.iter().enumerate() {
        let payload = encode_chunk(chunk);
        // The DNS transaction id is derived from the chunk id and sequence so
        // responses can be matched without extra state.
        let id = mid.wrapping_add(index as u16 * 7 + chunk_id);
        queries.push(encode_query(id, domain, &payload)?);
    }
    Ok(queries)
}

/// Reassembles chunked datagrams from DNS responses.
#[derive(Debug, Default)]
pub struct DatagramReassembler {
    pending: std::collections::HashMap<u16, PendingDatagram>,
    max_datagram: usize,
}

#[derive(Debug)]
struct PendingDatagram {
    chunks: Vec<Option<Vec<u8>>>,
    started: std::time::Instant,
}

impl DatagramReassembler {
    pub fn new(max_datagram: usize) -> Self {
        Self {
            pending: std::collections::HashMap::new(),
            max_datagram,
        }
    }

    /// Add a chunk; returns the complete datagram once every chunk arrived.
    pub fn push(&mut self, chunk: DatagramChunk) -> Result<Option<Vec<u8>>, SlipstreamError> {
        if chunk.total == 0 {
            return Err(SlipstreamError::Malformed(String::from(
                "chunk count is zero",
            )));
        }
        let total = usize::from(chunk.total);
        let entry = self
            .pending
            .entry(chunk.chunk_id)
            .or_insert_with(|| PendingDatagram {
                chunks: vec![None; total],
                started: std::time::Instant::now(),
            });
        if entry.chunks.len() != total {
            return Err(SlipstreamError::Malformed(String::from(
                "chunk count changed mid-datagram",
            )));
        }
        entry.chunks[usize::from(chunk.seq)] = Some(chunk.data);

        if entry.chunks.iter().any(Option::is_none) {
            // Drop entries that stalled so a lost chunk cannot leak memory.
            self.pending
                .retain(|_, pending| pending.started.elapsed() < REASSEMBLY_TIMEOUT);
            return Ok(None);
        }

        let pending = self
            .pending
            .remove(&chunk.chunk_id)
            .expect("entry was just inserted");
        let datagram = pending
            .chunks
            .into_iter()
            .flatten()
            .flatten()
            .collect::<Vec<_>>();
        if datagram.len() > self.max_datagram {
            return Err(SlipstreamError::PayloadTooLarge);
        }
        Ok(Some(datagram))
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

/// Give up on an incomplete datagram after this long.
const REASSEMBLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(test)]
mod tests {
    use super::*;

    fn answer_payload(packet: &[u8]) -> Vec<u8> {
        // Round-trip through the decoder, mirroring what the client does.
        decode_response(packet).expect("response decodes")
    }

    #[test]
    fn query_round_trips_through_the_response_framing() {
        let payload = b"quic client hello bytes";
        let query = encode_query(0x1234, "t.example.com", payload).expect("query encodes");
        assert_eq!(&query[..2], &[0x12, 0x34]);
        // 0x0100 => recursion desired, QDCOUNT=1, QTYPE=TXT, QCLASS=IN.
        assert_eq!(&query[2..4], &[0x01, 0x00]);
        assert_eq!(&query[4..6], &[0x00, 0x01]);
        // The question ends before the EDNS0 OPT record (11 trailing bytes).
        assert_eq!(
            &query[query.len() - 15..query.len() - 11],
            &[0x00, 0x10, 0x00, 0x01]
        );

        // The QNAME is length-prefixed rather than dotted: [len][label]...[0].
        let labels = payload_labels(payload).expect("labels");
        let qname = &query[12..query.len() - 4];
        assert_eq!(usize::from(qname[0]), labels[0].len());
        assert_eq!(qname[qname.len() - 1], 0, "names end with a root label");
        let decoded = String::from_utf8_lossy(qname);
        for label in &labels {
            assert!(decoded.contains(label.as_str()), "label {label} missing");
        }
        assert!(decoded.contains("example"), "tunnel domain missing");

        let response = encode_response(0x1234, payload);
        assert_eq!(answer_payload(&response), payload);
    }

    #[test]
    fn dns_reply_header_reports_rcode_and_answer_count() {
        let mut packet = vec![0u8; 12];
        packet[0] = 0x12;
        packet[1] = 0x34;
        packet[2] = 0x81;
        packet[3] = 0x82; // response bit + SERVFAIL
        assert_eq!(describe_dns_reply(&packet), (String::from("SERVFAIL"), 0));
        packet[3] = 0x80; // NOERROR
        packet[6] = 0x00;
        packet[7] = 0x02;
        assert_eq!(describe_dns_reply(&packet), (String::from("NOERROR"), 2));
        packet[3] = 0x83; // NXDOMAIN
        assert_eq!(describe_dns_reply(&packet), (String::from("NXDOMAIN"), 2));
        assert_eq!(
            describe_dns_reply(&packet[..7]),
            (String::from("UNKNOWN"), 0)
        );
    }

    #[test]
    fn payloads_split_into_labels_within_the_one_name_limit() {
        // One DNS name carries at most ~180 bytes: 253 name bytes minus the
        // tunnel domain and the per-label length prefix.
        let payload = vec![0xABu8; 120];
        let labels = payload_labels(&payload).expect("labels");
        assert!(labels.len() >= 2, "120 bytes must span two labels");
        assert!(labels.iter().all(|label| label.len() <= MAX_LABEL_LEN));
        let response = encode_response(7, &payload);
        assert_eq!(decode_response(&response).expect("decodes"), payload);
        assert!(
            encode_query(7, "t.example.com", &payload).is_ok(),
            "120 bytes fit one name"
        );

        // Larger QUIC datagrams need multi-query reassembly, which the
        // transport layer has not implemented; the codec rejects them instead
        // of silently truncating.
        let oversized = vec![0u8; 400];
        assert_eq!(
            encode_query(7, "t.example.com", &oversized).expect_err("oversized"),
            SlipstreamError::PayloadTooLarge
        );
    }

    #[test]
    fn rejects_malformed_packets_and_bad_domains() {
        assert_eq!(
            decode_response(&[0u8; 4]).expect_err("short"),
            SlipstreamError::Malformed(String::from("short header"))
        );
        let mut not_a_response = encode_response(1, b"x");
        not_a_response[2] = 0x00;
        not_a_response[3] = 0x00;
        assert!(decode_response(&not_a_response).is_err());

        assert_eq!(validate_domain(""), Err(SlipstreamError::EmptyDomain));
        assert!(validate_domain("bad domain.com").is_err());
        assert!(validate_domain("t.example.com").is_ok());
        assert!(validate_domain("t.example.com.").is_ok());

        let mut truncated = encode_response(1, b"payload");
        truncated.truncate(truncated.len() - 3);
        assert!(decode_response(&truncated).is_err());
    }

    #[test]
    fn fragments_and_reassembles_a_1250_byte_quic_packet() {
        let datagram: Vec<u8> = (0..1250u32).map(|value| (value % 251) as u8).collect();
        let chunks = fragment_datagram(42, &datagram).expect("fragments");
        assert_eq!(chunks.len(), 1250usize.div_ceil(MAX_CHUNK_DATA));
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.total as usize == chunks.len())
        );
        assert_eq!(
            chunks.iter().map(|chunk| chunk.data.len()).sum::<usize>(),
            datagram.len()
        );

        // Each chunk must fit inside a single DNS name.
        for chunk in &chunks {
            assert!(
                encode_query(7, "t.example.com", &encode_chunk(chunk)).is_ok(),
                "chunk {} did not fit one DNS name",
                chunk.seq
            );
        }

        // Reassemble out of order, exactly like UDP/DNS responses arrive.
        let mut reassembler = DatagramReassembler::new(2048);
        let mut complete = None;
        for chunk in chunks.iter().rev() {
            let payload = encode_chunk(chunk);
            let response = encode_response(9, &payload);
            let decoded = decode_response(&response).expect("response decodes");
            let parsed = decode_chunk(&decoded).expect("chunk decodes");
            if let Some(datagram) = reassembler.push(parsed).expect("chunk accepted") {
                complete = Some(datagram);
            }
        }
        assert_eq!(complete.as_deref(), Some(datagram.as_slice()));
        assert_eq!(
            reassembler.pending_len(),
            0,
            "completed entry must be dropped"
        );

        // One chunk is enough for a small datagram.
        let small = fragment_datagram(43, b"hello").expect("small datagram");
        assert_eq!(small.len(), 1);
        assert_eq!(small[0].total, 1);
        assert_eq!(encode_chunk(&small[0]).len(), 4 + 5);

        // A stalled multi-chunk entry stays bounded until it expires.
        let mut stalled = DatagramReassembler::new(2048);
        let partial = decode_chunk(&encode_chunk(&chunks[0])).expect("chunk");
        assert!(stalled.push(partial).expect("accepted").is_none());
        assert_eq!(stalled.pending_len(), 1);
    }

    #[test]
    fn rejects_corrupt_chunk_headers() {
        assert!(decode_chunk(&[0, 1]).is_err());
        assert!(
            decode_chunk(&[0, 1, 0, 0, 7]).is_err(),
            "total=0 is invalid"
        );
        assert!(
            decode_chunk(&[0, 1, 3, 2, 7]).is_err(),
            "seq must be < total"
        );
        assert_eq!(
            fragment_datagram(1, b"").expect_err("empty datagram"),
            SlipstreamError::Malformed(String::from("empty QUIC datagram"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_socket_relays_a_single_query_datagram_over_udp() {
        // Peer: decodes DNS queries, reassembles the chunks, and answers with a
        // DNS response carrying the same chunked datagram.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("peer bind");
        let peer_addr = peer.local_addr().expect("peer addr");
        let peer_task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            // The single-query wire format needs no reassembly; the peer just
            // decodes one datagram per query.
            let mut seen = Vec::new();
            while let Ok((len, from)) = peer.recv_from(&mut buffer).await {
                let Ok(payload) = decode_query_payload(&buffer[..len], "t.example.com") else {
                    continue;
                };
                // The payload is the raw QUIC datagram (single-query format).
                seen = payload.clone();
                let response = encode_response(9, &payload);
                let _ = peer.send_to(&response, from).await;
                break;
            }
            seen
        });

        let config = SlipstreamConfig {
            domain: String::from("t.example.com"),
            resolvers: vec![peer_addr],
            server: peer_addr,
            server_name: String::from("t.example.com"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("bbr"),
            keep_alive: Duration::from_millis(400),
            authoritative: false,
            token: String::new(),
            bind_ip: None,
            socks_username: String::new(),
            socks_password: String::new(),
            disable_gso: true,
            mtu: None,
        };
        let socket =
            DnsQuicSocket::start(&config, SocketRole::Client, None).expect("slipstream socket");
        // One DNS query carries one raw QUIC datagram; stay inside the QNAME
        // budget the way a real sub-1200-byte Initial does.
        let datagram: Vec<u8> = (0..100u32).map(|value| (value % 241) as u8).collect();
        let transmit = Transmit {
            destination: peer_addr,
            ecn: None,
            contents: &datagram,
            segment_size: None,
            src_ip: None,
        };
        socket.try_send(&transmit).expect("queued for transport");

        let received = tokio::time::timeout(Duration::from_secs(3), async {
            let mut buffer = vec![0u8; 2048];
            std::future::poll_fn(|cx| {
                let mut bufs = [std::io::IoSliceMut::new(&mut buffer)];
                let mut meta = [RecvMeta {
                    addr: peer_addr,
                    len: 0,
                    stride: 0,
                    ecn: None,
                    dst_ip: None,
                }];
                match socket.poll_recv(cx, &mut bufs, &mut meta) {
                    Poll::Ready(Ok(1)) => Poll::Ready(Some(buffer[..meta[0].len].to_vec())),
                    Poll::Ready(Ok(_)) => Poll::Ready(None),
                    Poll::Ready(Err(_)) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        })
        .await
        .expect("datagram must arrive before the timeout")
        .expect("one datagram");

        assert_eq!(received, datagram, "the raw datagram must round-trip");
        let peer_seen = peer_task.await.expect("peer task");
        assert_eq!(peer_seen, datagram, "the peer decoded the single query");
    }

    /// Self-signed test certificate for `t.example.com` (test-only key).
    const TEST_CERT_DER_B64: &str = "MIIDFTCCAf2gAwIBAgIUd/BX2q5mJEgmev268ZYIwD23WRcwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAwwNdC5leGFtcGxlLmNvbTAeFw0yNjEyMDExNDI2NTNaFw0zNjExMjgxNDI2NTNaMBgxFjAUBgNVBAMMDXQuZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCtW9moxR47DGFFIugS/XrZ/PnVcKr8P2jOjy2bWbGzvzhKBtKtiYBCpFgO5hMgAp78gD5nu8IPipmloEn2+vHVVM6oIl0ACh83OX4/3QoB77v0S083Bei2hQSLBlhDcQ5Y0uc+qD6a82sv7dBfyeGMbqxmaAiC3DN9FdjjJ+errPBhWvrYI/oJyRLNJLhzXuXlbD8ZMKX5BXEt5qe9W86yQBCt2FOBY5YmPQoNikjsV2cKGilucpswixG3mUz502RIvOjY9vfu7oZ2x5iUKFqcB0YsrC/P/QCpJit0zuqbf0HUWg6pIvx4S0eVQvpiBHfLwMqPMqce9WXp8EW+p1NZAgMBAAGjVzBVMB0GA1UdDgQWBBSv4mDgJ3hma94BtPK0D1plqzKPcjAPBgNVHRMBAf8EBTADAQH/MCMGA1UdEQQcMBqCDXQuZXhhbXBsZS5jb22CCWxvY2FsaG9zdDANBgkqhkiG9w0BAQsFAAOCAQEABwprLDehWh0bzdT3WnEXZ/19CsZObDFmBUu9No1IFIYXoqohvmxAKZJmVVzn+2Bm4jOVyv2aL4b3hAQI17TjlwNoH7Z3Fg0+QbqMCAblqF8Io87BA54rqTtEEDuzFuIBl781B32m4/MY9A/p9hvwQukmEisWnLKk5lmNSMBxRgcjN6oXreSO3/ZtwRiykRhtB3JNyYxosvuUUTrWZovj1yj+ehL0RTRfNJzFJ7Lf1Ot0oY1yTuICvOEaFDZ+QEKP8YRaPHX3KTfNbOOrrse/SDyvOYDhYdRau9q9JC65SHGl2bqo/H3fv7u6O1RPTA+FNiOApSr66tnapadCl/pYng==";
    const TEST_KEY_DER_B64: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtW9moxR47DGFFIugS/XrZ/PnVcKr8P2jOjy2bWbGzvzhKBtKtiYBCpFgO5hMgAp78gD5nu8IPipmloEn2+vHVVM6oIl0ACh83OX4/3QoB77v0S083Bei2hQSLBlhDcQ5Y0uc+qD6a82sv7dBfyeGMbqxmaAiC3DN9FdjjJ+errPBhWvrYI/oJyRLNJLhzXuXlbD8ZMKX5BXEt5qe9W86yQBCt2FOBY5YmPQoNikjsV2cKGilucpswixG3mUz502RIvOjY9vfu7oZ2x5iUKFqcB0YsrC/P/QCpJit0zuqbf0HUWg6pIvx4S0eVQvpiBHfLwMqPMqce9WXp8EW+p1NZAgMBAAECggEACUTP7mYbp6yRxtCG9/z1hJIyCWdsvO/m+qRNG/E/vwyKRer3eK/RW77Ntn42p498UKPKsmEnjw0qCeD4E2x3YaCXLAYqUsY3xQwd4+w9jLz0n6snIRn/x0J1a7l7Hp/81GLyWjdEoaRCJt3gNj7lAE0qio8lZVnApv90CTEpAdS2rzR4xPQR8pg9HVsvXGNDnLncnYAzZRoPWcTJrgZOmBdOqApSUM2jddiZu4cqFU7SnUNSe8uTPTLwLtKGP7gom1zMae33KQ8O0DWJ8tiuLI/4b8kXvTyIfTui5lpeDbcu4/ASzE8ulpqLLSF7wLWaN0b9m8zhzb1vIbJxkSFQwQKBgQDil+ufQK59Q8DtQg1IwLYSQ7LqLQ7BUOhADNwNqNZgCwuWfPnUaV2L6SdDMgWVVvDayb8+BJm0MNE4LKvWZv0iwLbQNjXOpWfOfseduAmX8L2JRR+o2cAYKcGNpqyl+ieaZUfMqyHsTpjVZIKcIWnP5RtAWk+k1K5KEvukt91QkwKBgQDD21K4a0UOZ8WJqgv8lmm0EiCvkASaoB4JGuTxi8FLs6HdmWsuyuBSdXuBlnwb4LtNagDt0NtPkDl04map1+vbk1GChMXB6AySnaw+C9rjBEOHJo97+poBgEK1CfMwKuVYTT9aze67k2eA03rASLARVZvU0MJ0EjlPVkGKji074wKBgQCrZ65WFlCn8yOyld+EpDpWUJ27pP/fXjuBj/i54HjhyBko6jr14gpgdqs7mlA86rphVnFzEXnPo4nwS2JlWhysOElR8V/8hISk4KRRe1DOfc5yUzaivK0h2hxO8cDyAOwKUAjjGqUbo0zbRx/ByUjIeY+Gu4o5rqR05i0zKd6hPwKBgE00ZZVA48Xb7ihoGbWF7UEIbE4IbWgueeiI63qz5oxa0RGzambVnjujB/57PY0Xt326rYcRb4IbjiqfHG0TKmwx1E2o3POk71/UO5NxxOT8R0o9Tw5GKPMyhhkrROvV3PZD7Rd0WgkjAAfuVVL61DzhDD6F1EFA9cpqbAecKASVAoGBAJTOT76GAN/olK4UShvTwkN9eUMXm8qH0/3HyIm9u6mFVyl5BRPTOG5Nu6jCwRDDrXgdssrtHqWQNshSXyYpdztw6RULYTSU/pUPkunvAAq9YTEq+Y/cMnXf34uwVL99lmDF1dbb7WaT7tHff0iIc6ozdtA2dNI0kDz7O4YGSa5w";

    fn test_server_config() -> quinn::ServerConfig {
        use base64::Engine as _;
        let decode = |value: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(value)
                .expect("test certificate base64")
        };
        let cert = rustls::pki_types::CertificateDer::from(decode(TEST_CERT_DER_B64));
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(decode(TEST_KEY_DER_B64)),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("test certificate");
        tls.alpn_protocols = DEFAULT_SLIPSTREAM_ALPN
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC server config");
        quinn::ServerConfig::with_crypto(Arc::new(crypto))
    }

    fn test_profile(port: u16) -> crate::models::Profile {
        let mut profile = crate::models::Profile::new(
            1,
            crate::models::Protocol::Slipstream,
            "Slipstream test",
            "127.0.0.1",
            port,
        );
        profile.slipstream_domain = String::from("t.example.com");
        profile.slipstream_authoritative = true;
        profile.allow_insecure = true;
        profile.credential = String::from("token");
        profile
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn slipstream_quic_tls_loopback_transfers_payload() {
        let server_config = test_server_config();
        let server_socket = {
            let config = SlipstreamConfig {
                domain: String::from("t.example.com"),
                resolvers: Vec::new(),
                server: SocketAddr::from(([127, 0, 0, 1], 0)),
                server_name: String::from("t.example.com"),
                alpn: DEFAULT_SLIPSTREAM_ALPN
                    .iter()
                    .map(|v| (*v).to_owned())
                    .collect(),
                insecure: true,
                cert_pin: String::new(),
                congestion: String::from("bbr"),
                keep_alive: Duration::from_millis(200),
                authoritative: true,
                token: String::new(),
                bind_ip: None,
                socks_username: String::new(),
                socks_password: String::new(),
                disable_gso: true,
                mtu: None,
            };
            DnsQuicSocket::start(&config, SocketRole::Server, None).expect("server socket")
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("server endpoint");
        let server_addr = endpoint.local_addr().expect("server addr");

        // Keep the server connection alive until the client has read the echo.
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("incoming");
            let connection = incoming.await.expect("QUIC handshake");
            let (mut send, mut recv) = connection.accept_bi().await.expect("bi stream");
            // Upstream streams carry raw bytes (no destination header).
            let mut payload = [0u8; 4];
            recv.read_exact(&mut payload).await.expect("payload");
            send.write_all(&payload).await.expect("echo");
            let _ = send.finish();
            let _ = release_rx.await;
            payload
        });

        let profile = test_profile(server_addr.port());
        let connector =
            SlipstreamConnector::new(&profile, None, Arc::new(TrafficCounters::default()), None)
                .expect("connector");
        let target = Target::new("example.com", 80).expect("target");
        let mut stream = tokio::time::timeout(Duration::from_secs(10), connector.connect(&target))
            .await
            .expect("connect timeout")
            .expect("Slipstream connection");
        stream.write_all(b"ping").await.expect("write payload");
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(&echoed, b"ping", "payload must round-trip through QUIC");

        let _ = release_tx.send(());
        let echoed_at_server = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server timeout")
            .expect("server task");
        assert_eq!(&echoed_at_server, b"ping", "raw payload reached the server");
    }

    #[test]
    fn slipstream_connector_validates_configuration() {
        let traffic = || Arc::new(TrafficCounters::default());

        let mut valid = test_profile(443);
        valid.slipstream_domain = String::from("tunnel.example.com");
        valid.slipstream_resolvers = vec![String::from("8.8.8.8:53")];
        valid.slipstream_congestion = String::from("cubic");
        assert!(SlipstreamConnector::new(&valid, None, traffic(), None).is_ok());

        let mut missing_domain = valid.clone();
        missing_domain.slipstream_domain.clear();
        let error = match SlipstreamConnector::new(&missing_domain, None, traffic(), None) {
            Ok(_) => panic!("a domain is required"),
            Err(error) => error,
        };
        assert!(error.contains("tunnel domain"), "{error}");

        let mut bad_resolver = valid.clone();
        bad_resolver.slipstream_resolvers = vec![String::from("dns.google")];
        let error = match SlipstreamConnector::new(&bad_resolver, None, traffic(), None) {
            Ok(_) => panic!("resolvers must be ip:port"),
            Err(error) => error,
        };
        assert!(error.contains("resolver"), "{error}");

        let mut bad_pin = valid.clone();
        bad_pin.allow_insecure = false;
        bad_pin.slipstream_cert_pin = String::from("sha256:not-a-digest");
        let error = match SlipstreamConnector::new(&bad_pin, None, traffic(), None) {
            Ok(_) => panic!("invalid pins are rejected"),
            Err(error) => error,
        };
        assert!(error.contains("pin"), "{error}");

        let mut bad_cc = valid.clone();
        bad_cc.slipstream_congestion = String::from("reno");
        let error = match SlipstreamConnector::new(&bad_cc, None, traffic(), None) {
            Ok(_) => panic!("unknown congestion control"),
            Err(error) => error,
        };
        assert!(error.contains("bbr"), "{error}");
    }

    #[test]
    fn slipstream_ssh_connector_validates_credentials_and_builds() {
        let mut profile = test_profile(443);
        profile.protocol = crate::models::Protocol::SlipstreamSsh;
        profile.ssh_username = String::from("deploy");
        profile.ssh_password = String::from("secret");
        assert!(
            SlipstreamSshConnector::new(&profile, None, Arc::new(TrafficCounters::default()), None)
                .is_ok(),
            "a valid Slipstream + SSH profile must build"
        );

        let mut no_user = profile.clone();
        no_user.ssh_username.clear();
        let error = match SlipstreamSshConnector::new(
            &no_user,
            None,
            Arc::new(TrafficCounters::default()),
            None,
        ) {
            Ok(_) => panic!("a username is required"),
            Err(error) => error,
        };
        assert!(error.contains("SSH username"), "{error}");

        let mut no_auth = profile.clone();
        no_auth.ssh_password.clear();
        let error = match SlipstreamSshConnector::new(
            &no_auth,
            None,
            Arc::new(TrafficCounters::default()),
            None,
        ) {
            Ok(_) => panic!("a password or key is required"),
            Err(error) => error,
        };
        assert!(error.contains("password or private key"), "{error}");
    }

    #[test]
    fn tun_mode_binds_the_slipstream_udp_socket_to_the_physical_ip() {
        // Both connectors must carry the TUN-mode physical bind so encapsulated
        // packets never loop back into the virtual interface.
        let physical = Some(std::net::Ipv4Addr::new(192, 0, 2, 10));
        let mut plain = test_profile(443);
        plain.protocol = crate::models::Protocol::Slipstream;
        let connector =
            SlipstreamConnector::new(&plain, physical, Arc::new(TrafficCounters::default()), None)
                .expect("connector");
        assert_eq!(connector.config.bind_ip, physical);

        let mut ssh = test_profile(443);
        ssh.protocol = crate::models::Protocol::SlipstreamSsh;
        ssh.ssh_username = String::from("deploy");
        ssh.ssh_password = String::from("secret");
        let connector =
            SlipstreamSshConnector::new(&ssh, physical, Arc::new(TrafficCounters::default()), None)
                .expect("ssh connector");
        assert_eq!(
            connector.core.config.bind_ip, physical,
            "the inner QUIC socket must bind the physical address too"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks5_username_password_auth_runs_inside_the_stream() {
        // Minimal SOCKS5 server: requests username/password, validates it, then
        // accepts CONNECT and echoes one payload.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("socks bind");
        let addr = listener.local_addr().expect("socks addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 4];
            socket.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            socket.write_all(&[0x05, 0x02]).await.expect("method");

            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.expect("auth head");
            assert_eq!(head[0], 0x01);
            let mut user = vec![0u8; usize::from(head[1])];
            socket.read_exact(&mut user).await.expect("user");
            let mut plen = [0u8; 1];
            socket.read_exact(&mut plen).await.expect("pass len");
            let mut pass = vec![0u8; usize::from(plen[0])];
            socket.read_exact(&mut pass).await.expect("pass");
            assert_eq!(user, b"alice");
            assert_eq!(pass, b"secret");
            socket.write_all(&[0x01, 0x00]).await.expect("auth ok");

            let mut request = [0u8; 4];
            socket.read_exact(&mut request).await.expect("request");
            assert_eq!(request, [0x05, 0x01, 0x00, 0x01]);
            let mut target = [0u8; 6];
            socket.read_exact(&mut target).await.expect("target");
            assert_eq!(&target[..4], &[93, 184, 216, 34]);
            assert_eq!(u16::from_be_bytes([target[4], target[5]]), 80);
            socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
                .await
                .expect("connect ok");

            let mut payload = [0u8; 5];
            socket.read_exact(&mut payload).await.expect("payload");
            socket.write_all(&payload).await.expect("echo");
            (user, pass)
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("client connect");
        socks5_connect(&mut stream, "93.184.216.34", 80, "alice", "secret")
            .await
            .expect("handshake");
        stream.write_all(b"hello").await.expect("write");
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"hello");
        let (user, pass) = server.await.expect("server");
        assert_eq!(
            (user.as_slice(), pass.as_slice()),
            (b"alice".as_slice(), b"secret".as_slice())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks5_auth_rejection_and_no_auth_selection_are_handled() {
        // Server rejects the credentials.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 4];
            let _ = socket.read_exact(&mut greeting).await;
            let _ = socket.write_all(&[0x05, 0x02]).await;
            let mut head = [0u8; 2];
            let _ = socket.read_exact(&mut head).await;
            let mut rest = vec![0u8; 32];
            let _ = socket.read(&mut rest).await;
            let _ = socket.write_all(&[0x01, 0x01]).await;
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let error = socks5_connect(&mut stream, "example.com", 80, "alice", "wrong")
            .await
            .expect_err("rejected credentials must fail");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        // Server selects no-auth even though credentials were configured.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 4];
            let _ = socket.read_exact(&mut greeting).await;
            let _ = socket.write_all(&[0x05, 0x00]).await;
            let mut request = [0u8; 4];
            let _ = socket.read_exact(&mut request).await;
            let mut rest = vec![0u8; 16];
            let _ = socket.read(&mut rest).await;
            let _ = socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        socks5_connect(&mut stream, "example.com", 80, "alice", "secret")
            .await
            .expect("no-auth selection is accepted");
    }

    #[test]
    fn transport_config_applies_gso_and_every_congestion_controller() {
        for congestion in ["bbr", "cubic", "dcubic"] {
            for disable_gso in [true, false] {
                let config = SlipstreamConfig {
                    domain: String::from("t.example.com"),
                    resolvers: Vec::new(),
                    server: SocketAddr::from(([127, 0, 0, 1], 443)),
                    server_name: String::from("t.example.com"),
                    alpn: DEFAULT_SLIPSTREAM_ALPN
                        .iter()
                        .map(|v| (*v).to_owned())
                        .collect(),
                    insecure: true,
                    cert_pin: String::new(),
                    congestion: String::from(congestion),
                    keep_alive: Duration::from_millis(400),
                    authoritative: true,
                    token: String::new(),
                    bind_ip: None,
                    socks_username: String::new(),
                    socks_password: String::new(),
                    disable_gso,
                    mtu: None,
                };
                assert!(
                    transport_config(&config).is_ok(),
                    "{congestion} with gso disabled={disable_gso} must build"
                );
                assert!(quinn_client_config(&config).is_ok());
            }
        }
    }

    #[test]
    fn udp_bind_address_matches_the_resolver_family() {
        let mut config = SlipstreamConfig {
            domain: String::from("t.example.com"),
            resolvers: Vec::new(),
            server: SocketAddr::from(([127, 0, 0, 1], 53)),
            server_name: String::from("t.example.com"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("bbr"),
            keep_alive: Duration::from_millis(400),
            authoritative: false,
            token: String::new(),
            bind_ip: Some(std::net::Ipv4Addr::LOCALHOST),
            socks_username: String::new(),
            socks_password: String::new(),
            disable_gso: true,
            mtu: None,
        };
        config.resolvers = vec!["1.1.1.1:53".parse().expect("IPv4 resolver")];
        assert_eq!(
            config.udp_bind_addr(),
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        );
        config.bind_ip = None;
        assert!(config.udp_bind_addr().is_ipv4());
        config.resolvers = vec!["[2606:4700:4700::1111]:53".parse().expect("IPv6 resolver")];
        assert!(config.udp_bind_addr().is_ipv6());
    }

    #[test]
    fn base32_round_trips_and_respects_the_dns_name_limit() {
        for payload in [
            b"hello".as_slice(),
            &[0u8, 1, 2, 253, 254, 255],
            &[0x5Au8; 99],
        ] {
            let encoded = base32_encode(payload);
            assert!(
                encoded
                    .chars()
                    .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit()),
                "base32 must use the RFC 4648 alphabet: {encoded}"
            );
            assert_eq!(base32_decode(&encoded).expect("decodes"), payload);
        }
        // Case-insensitive decode; padding is rejected.
        assert!(base32_decode("NBSWY3DP==").is_err(), "padding is rejected");
        assert_eq!(
            base32_decode("nbswy3dp").expect("lowercase"),
            b"hello".to_vec()
        );

        // The DNS name limit: a payload at the computed maximum fits, one more
        // byte does not.
        let domain = "t.example.com";
        let max = max_datagram_for_domain(domain);
        assert!((16..200).contains(&max), "unexpected capacity {max}");
        assert!(encode_query(1, domain, &vec![7u8; max]).is_ok());
        assert_eq!(
            encode_query(1, domain, &vec![7u8; max + 40]).expect_err("too large"),
            SlipstreamError::PayloadTooLarge
        );
        assert!(fits_single_query(domain, &vec![0u8; max]));
        assert!(!fits_single_query(domain, &vec![0u8; max + 1]));
    }

    #[test]
    fn a_single_quic_datagram_round_trips_in_one_dns_query() {
        let datagram = vec![0xA5u8; 96];
        let query = encode_query(0x4242, "t.example.com", &datagram).expect("query");
        assert!(
            query.len() < 253,
            "query name must fit DNS: {} bytes",
            query.len()
        );
        assert_eq!(
            decode_query_payload(&query, "t.example.com").expect("payload"),
            datagram,
            "the raw QUIC datagram must be carried verbatim"
        );
        // No chunk wrapper on the upstream-compatible path.
        let payload = decode_query_payload(&query, "t.example.com").expect("payload");
        assert_eq!(payload.len(), datagram.len());
    }

    #[test]
    fn upstream_wire_layout_matches_slipstream() {
        let query = encode_query(0x1234, "t.example.com", &[0xA5u8; 60]).expect("query");
        // Header: RD set, QDCOUNT=1, ARCOUNT=1 (EDNS0 OPT).
        assert_eq!(u16::from_be_bytes([query[2], query[3]]) & 0x0100, 0x0100);
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        assert_eq!(u16::from_be_bytes([query[10], query[11]]), 1, "ARCOUNT");
        // QTYPE TXT + QCLASS IN frame the question, then the OPT record:
        // root name, type 41, payload 1232, TTL 0, empty rdata.
        let opt_at = query
            .windows(2)
            .rposition(|window| window == [0x00, 0x29])
            .expect("OPT type");
        assert_eq!(opt_at % 2, 0, "OPT type is 16-bit aligned");
        let tail = &query[query.len() - 11..];
        assert_eq!(&tail[..3], &[0x00, 0x00, 0x29], "root + type 41");
        assert_eq!(&tail[3..5], &[0x04, 0xD0], "EDNS UDP payload 1232");
        assert_eq!(&tail[5..9], &[0, 0, 0, 0], "OPT TTL");
        assert_eq!(&tail[9..11], &[0, 0], "OPT rdata length");
        // Upstream dotify: 57-character labels.
        let labels = payload_labels(&[0xA5u8; 60]).expect("labels");
        assert_eq!(labels[0].len(), 57, "first label is 57 chars");
        assert!(labels.last().is_some_and(|label| label.len() <= 57));
        // MTU formula: (240 - domain_len) / 1.6.
        assert_eq!(max_datagram_for_domain("t.example.com"), 141);
        assert_eq!(max_datagram_for_domain("ms.khartoshtop.qzz.io"), 136);
        // ALPN matches upstream exactly.
        assert_eq!(DEFAULT_SLIPSTREAM_ALPN, ["picoquic_sample"]);
    }

    /// The engine's own `tracing` events must reach the profile log sink, and
    /// must not drag in unrelated crates' events or DEBUG-level chatter.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn engine_logs_are_forwarded_to_the_log_sink() {
        use std::sync::{Arc, Mutex};

        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink: crate::core::ssh_tunnel::LogSink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |level: crate::models::LogLevel, message: String| {
                lines
                    .lock()
                    .expect("log lines")
                    .push(format!("{} {message}", level.label()));
            })
        };
        let subscriber = super::engine_logs::subscriber(sink);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "slipstream::runtime", resolver = %"8.8.8.8", "hello {}", 1);
            tracing::debug!(target: "slipstream::runtime", "filtered debug");
            tracing::info!(target: "other::crate", "not ours");
        });
        let lines = lines.lock().expect("log lines");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("INFO "), "{lines:?}");
        assert!(
            lines[0].contains("slipstream::runtime: hello 1"),
            "{lines:?}"
        );
        assert!(lines[0].contains("resolver=8.8.8.8"), "{lines:?}");
    }

    /// Readiness must not open a tunnel stream of its own: the check behind it
    /// reads the kernel table instead of connecting.
    #[cfg(target_os = "linux")]
    #[test]
    fn listener_readiness_parses_the_kernel_table() {
        let table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0
   1: 0100007F:1F90 0100007F:C001 01 00000000:00000000 00:00000000 00000000  1000        0 1 1 20 4 30 10 -1
";
        assert!(proc_tcp_listening(table, 0x1F90), "LISTEN port must match");
        assert!(
            !proc_tcp_listening(table, 0x1F91),
            "another port must not match"
        );
        let established_only = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 0100007F:C001 01 00000000:00000000 00:00000000 00000000  1000        0 1 1 20 4 30 10 -1
";
        assert!(
            !proc_tcp_listening(established_only, 0x1F90),
            "an established connection is not a listener"
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind a probe port");
        let port = listener.local_addr().expect("local address").port();
        assert!(
            upstream_listener_ready(port),
            "a bound listener must be reported as ready"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn upstream_client_config_maps_the_profile() {
        let config = SlipstreamConfig {
            domain: String::from("ms.khartoshtop.qzz.io"),
            resolvers: vec![SocketAddr::from(([8, 8, 8, 8], 53))],
            server: SocketAddr::from(([1, 1, 1, 1], 53)),
            server_name: String::from("ms.khartoshtop.qzz.io"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("dcubic"),
            keep_alive: Duration::from_millis(500),
            authoritative: false,
            token: String::new(),
            bind_ip: Some(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            socks_username: String::from("khartosh"),
            socks_password: String::from("king"),
            disable_gso: true,
            mtu: None,
        };
        let resolvers = [slipstream_ffi::ResolverSpec {
            resolver: slipstream_core::HostPort {
                host: String::from("8.8.8.8"),
                port: 53,
                family: slipstream_core::AddressFamily::V4,
            },
            mode: slipstream_ffi::ResolverMode::Recursive,
        }];
        let flag = std::sync::atomic::AtomicBool::new(false);
        let upstream = upstream_client_config(&config, 34567, &resolvers, &flag);
        assert_eq!(upstream.tcp_listen_host, "127.0.0.1");
        assert_eq!(upstream.tcp_listen_port, 34567);
        assert_eq!(upstream.domain, "ms.khartoshtop.qzz.io");
        assert_eq!(upstream.congestion_control, Some("dcubic"));
        assert!(!upstream.gso, "-gso must invert upstream's gso flag");
        assert_eq!(upstream.keep_alive_interval, 500);
        assert_eq!(
            upstream.physical_bind_ipv4,
            Some(std::net::Ipv4Addr::new(192, 0, 2, 10))
        );
        assert!(upstream.shutdown.is_some());
        assert_eq!(upstream.resolvers[0].resolver.host, "8.8.8.8");
        assert_eq!(
            upstream.resolvers[0].mode,
            slipstream_ffi::ResolverMode::Recursive
        );
    }

    #[test]
    fn upstream_client_config_forwards_each_congestion_algorithm() {
        let base = SlipstreamConfig {
            domain: String::from("example.com"),
            resolvers: vec![SocketAddr::from(([8, 8, 8, 8], 53))],
            server: SocketAddr::from(([1, 1, 1, 1], 53)),
            server_name: String::from("example.com"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("bbr"),
            keep_alive: Duration::from_millis(500),
            authoritative: false,
            token: String::new(),
            bind_ip: None,
            socks_username: String::new(),
            socks_password: String::new(),
            disable_gso: true,
            mtu: None,
        };
        let flag = std::sync::atomic::AtomicBool::new(false);
        let resolvers = upstream_resolvers(&base);
        for algorithm in ["bbr", "cubic", "dcubic"] {
            let mut config = base.clone();
            config.congestion = String::from(algorithm);
            let upstream = upstream_client_config(&config, 34567, &resolvers, &flag);
            assert_eq!(
                upstream.congestion_control,
                Some(algorithm),
                "the profile's congestion algorithm must reach the upstream client"
            );
        }
    }

    #[test]
    fn picoquic_resolves_bbr_and_cubic_to_distinct_algorithms() {
        use std::ffi::CString;
        let bbr = CString::new("bbr").expect("bbr");
        let cubic = CString::new("cubic").expect("cubic");
        let bbr_alg =
            unsafe { slipstream_ffi::picoquic::picoquic_get_congestion_algorithm(bbr.as_ptr()) };
        let cubic_alg =
            unsafe { slipstream_ffi::picoquic::picoquic_get_congestion_algorithm(cubic.as_ptr()) };
        assert!(!bbr_alg.is_null(), "picoquic must register BBR");
        assert!(!cubic_alg.is_null(), "picoquic must register CUBIC");
        assert_ne!(
            bbr_alg, cubic_alg,
            "BBR and CUBIC must remain distinct picoquic algorithms"
        );
    }

    #[test]
    fn upstream_resolvers_forward_every_configured_resolver() {
        let mut config = SlipstreamConfig {
            domain: String::from("example.com"),
            resolvers: vec![
                SocketAddr::from(([8, 8, 8, 8], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
                SocketAddr::from(([9, 9, 9, 9], 53)),
            ],
            server: SocketAddr::from(([1, 1, 1, 1], 53)),
            server_name: String::from("example.com"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("bbr"),
            keep_alive: Duration::from_millis(500),
            authoritative: false,
            token: String::new(),
            bind_ip: None,
            socks_username: String::new(),
            socks_password: String::new(),
            disable_gso: true,
            mtu: None,
        };
        let resolvers = upstream_resolvers(&config);
        assert_eq!(resolvers.len(), 3);
        assert_eq!(resolvers[0].resolver.host, "8.8.8.8");
        assert_eq!(resolvers[1].resolver.host, "1.1.1.1");
        assert_eq!(resolvers[2].resolver.host, "9.9.9.9");

        // Without a resolver list the authoritative server address is used.
        config.resolvers.clear();
        config.authoritative = true;
        let fallback = upstream_resolvers(&config);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].resolver.host, "1.1.1.1");
        assert_eq!(
            fallback[0].mode,
            slipstream_ffi::ResolverMode::Authoritative
        );
    }

    #[test]
    fn slipstream_timeout_and_multipath_defaults_are_safe() {
        assert!(
            UPSTREAM_HANDSHAKE_TIMEOUT >= Duration::from_secs(15),
            "the upstream SOCKS5/TLS handshake must survive high-RTT tunnels"
        );
        let config = SlipstreamConfig {
            domain: String::from("example.com"),
            resolvers: vec![
                SocketAddr::from(([8, 8, 8, 8], 53)),
                SocketAddr::from(([9, 9, 9, 9], 53)),
            ],
            server: SocketAddr::from(([1, 1, 1, 1], 53)),
            server_name: String::from("example.com"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("bbr"),
            keep_alive: Duration::from_millis(crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS),
            authoritative: false,
            token: String::new(),
            bind_ip: None,
            socks_username: String::new(),
            socks_password: String::new(),
            disable_gso: true,
            mtu: None,
        };
        let resolvers = upstream_resolvers(&config);
        assert_eq!(resolvers.len(), 2, "both resolvers must become paths");
        let flag = std::sync::atomic::AtomicBool::new(false);
        let upstream = upstream_client_config(&config, 34567, &resolvers, &flag);
        assert_eq!(upstream.keep_alive_interval, 10);
        assert_eq!(upstream.resolvers.len(), 2);
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn worker_test_config(resolvers: Vec<SocketAddr>) -> SlipstreamConfig {
        SlipstreamConfig {
            domain: String::from("t.example.com"),
            resolvers,
            server: SocketAddr::from(([1, 1, 1, 1], 53)),
            server_name: String::from("t.example.com"),
            alpn: DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect(),
            insecure: true,
            cert_pin: String::new(),
            congestion: String::from("bbr"),
            keep_alive: Duration::from_millis(400),
            authoritative: false,
            token: String::new(),
            bind_ip: None,
            socks_username: String::new(),
            socks_password: String::new(),
            disable_gso: true,
            mtu: None,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn worker_plans_pin_one_resolver_each_and_drop_duplicates() {
        let config = worker_test_config(vec![
            SocketAddr::from(([8, 8, 8, 8], 53)),
            SocketAddr::from(([1, 1, 1, 1], 53)),
            SocketAddr::from(([8, 8, 8, 8], 53)),
        ]);
        let plans = upstream_worker_resolvers(&config);
        assert_eq!(plans.len(), 2, "duplicate resolvers must not spawn twice");
        for plan in &plans {
            assert_eq!(plan.len(), 1, "each worker is pinned to one resolver");
        }
        assert_eq!(plans[0][0].resolver.host, "8.8.8.8");
        assert_eq!(plans[1][0].resolver.host, "1.1.1.1");

        // No resolver list falls back to the authoritative server address.
        let mut fallback = worker_test_config(Vec::new());
        fallback.authoritative = true;
        let plans = upstream_worker_resolvers(&fallback);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0][0].resolver.host, "1.1.1.1");
        assert_eq!(
            plans[0][0].mode,
            slipstream_ffi::ResolverMode::Authoritative
        );
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn worker_plans_cap_at_six_unique_resolvers() {
        let resolvers = (1..=8)
            .map(|octet| SocketAddr::from(([10, 0, 0, octet], 53)))
            .collect();
        let plans = upstream_worker_resolvers(&worker_test_config(resolvers));
        assert_eq!(plans.len(), MAX_SLIPSTREAM_WORKERS);
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn worker_pool_round_robins_ports_and_fails_over() {
        let workers = (0..3u16)
            .map(|index| UpstreamWorker {
                port: 3000 + index,
                shutdown: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                cooldown_until_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            })
            .collect();
        let pool = UpstreamTunnelPool {
            workers,
            next: AtomicUsize::new(0),
        };
        let selected: Vec<u16> = (0..6)
            .map(|_| {
                let order = pool.worker_attempt_order();
                pool.workers[order[0]].port
            })
            .collect();
        assert_eq!(
            selected,
            vec![3000, 3001, 3002, 3000, 3001, 3002],
            "each dial must advance to the next worker port"
        );

        // A worker whose daemon is restarting is tried only after every
        // healthy sibling, so a normal dial never starts there.
        pool.workers[1].healthy.store(false, Ordering::Relaxed);
        let order = pool.worker_attempt_order();
        assert_eq!(order.len(), 3);
        assert_eq!(order[2], 1, "unhealthy workers are the last resort");
        assert!(!order[..2].contains(&1));

        // If every worker reports unhealthy, all are still tried in rotation.
        for worker in &pool.workers {
            worker.healthy.store(false, Ordering::Relaxed);
        }
        let order = pool.worker_attempt_order();
        assert_eq!(order.len(), pool.workers.len());
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn worker_pool_prefers_least_loaded_and_defers_cooldown() {
        let loads = [
            WorkerLoad {
                healthy: true,
                active: 2,
                cooldown_until_ms: 0,
            },
            WorkerLoad {
                healthy: true,
                active: 0,
                cooldown_until_ms: 0,
            },
            WorkerLoad {
                healthy: true,
                active: 1,
                cooldown_until_ms: 0,
            },
            WorkerLoad {
                healthy: true,
                active: 0,
                cooldown_until_ms: 9_000,
            },
        ];
        assert_eq!(
            worker_attempt_order(&loads, 1_000, 0),
            vec![1, 2, 0, 3],
            "least active healthy worker wins; a cooling worker is last"
        );
        assert_eq!(
            worker_attempt_order(&loads, 10_000, 0),
            vec![1, 3, 2, 0],
            "an expired cooldown returns the worker to the least-loaded order"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn dropping_the_pool_signals_every_worker() {
        let shutdowns: Vec<Arc<std::sync::atomic::AtomicBool>> = (0..3)
            .map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)))
            .collect();
        let workers = shutdowns
            .iter()
            .enumerate()
            .map(|(index, shutdown)| UpstreamWorker {
                port: 3000 + index as u16,
                shutdown: Arc::clone(shutdown),
                healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                cooldown_until_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            })
            .collect();
        let pool = UpstreamTunnelPool {
            workers,
            next: AtomicUsize::new(0),
        };
        drop(pool);
        assert!(
            shutdowns.iter().all(|flag| flag.load(Ordering::Relaxed)),
            "every worker must receive the shutdown signal"
        );
    }

    #[test]
    fn slipstream_mtu_validates_range_and_propagates() {
        let mut profile = crate::models::Profile::new(
            0,
            crate::models::Protocol::Slipstream,
            "mtu",
            "1.1.1.1",
            53,
        );
        profile.slipstream_domain = String::from("t.example.com");
        for mtu in [
            crate::models::MIN_SLIPSTREAM_MTU,
            1300,
            crate::models::MAX_SLIPSTREAM_MTU,
        ] {
            profile.mtu = Some(mtu);
            let config = SlipstreamConfig::from_profile(&profile, None).expect("valid mtu");
            assert_eq!(config.mtu, Some(mtu));
        }
        for mtu in [
            crate::models::MIN_SLIPSTREAM_MTU - 1,
            crate::models::MAX_SLIPSTREAM_MTU + 1,
        ] {
            profile.mtu = Some(mtu);
            assert!(
                SlipstreamConfig::from_profile(&profile, None).is_err(),
                "mtu {mtu} must be rejected"
            );
        }
        profile.mtu = None;
        let config = SlipstreamConfig::from_profile(&profile, None).expect("default mtu");
        assert_eq!(config.mtu, None);
    }

    #[test]
    fn effective_mtu_is_capped_by_the_dns_qname_budget() {
        let mut profile = crate::models::Profile::new(
            0,
            crate::models::Protocol::Slipstream,
            "mtu cap",
            "1.1.1.1",
            53,
        );
        profile.slipstream_domain = String::from("ms.khartoshtop.qzz.io");
        for requested in [Some(512), Some(1400), None] {
            profile.mtu = requested;
            let config = SlipstreamConfig::from_profile(&profile, None).expect("valid mtu");
            assert_eq!(
                effective_mtu(&config),
                136,
                "the QNAME budget must cap requested {requested:?}"
            );
        }

        // A domain that leaves less than one minimum QUIC datagram is rejected
        // instead of silently producing queries the encoder cannot send.
        profile.slipstream_domain = format!("{}.example.com", "a".repeat(40));
        profile.mtu = None;
        let error = SlipstreamConfig::from_profile(&profile, None)
            .expect_err("a domain without enough QNAME budget must be rejected");
        assert!(error.contains("too long for DNS framing"), "{error}");
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn slipstream_mtu_reaches_the_upstream_client_config() {
        let mut config = upstream_worker_config_for_mtu_test();
        config.mtu = Some(1300);
        let flag = std::sync::atomic::AtomicBool::new(false);
        let upstream = upstream_client_config(&config, 34567, &[], &flag);
        assert_eq!(upstream.mtu, Some(1300));
        config.mtu = None;
        let upstream = upstream_client_config(&config, 34567, &[], &flag);
        assert_eq!(
            upstream.mtu, None,
            "unset MTU stays unset so the client applies its 1200-byte default"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn upstream_worker_config_for_mtu_test() -> SlipstreamConfig {
        worker_test_config(vec![SocketAddr::from(([8, 8, 8, 8], 53))])
    }

    #[test]
    fn parses_resolver_endpoints() {
        assert_eq!(
            parse_resolver("8.8.8.8:53").expect("ipv4"),
            "8.8.8.8:53".parse::<SocketAddr>().expect("addr")
        );
        assert_eq!(
            parse_resolver("1.1.1.1").expect("default port"),
            "1.1.1.1:53".parse::<SocketAddr>().expect("addr")
        );
        assert!(parse_resolver("dns.google").is_err());
        assert!(parse_resolver("").is_err());
    }
}

// ---------------------------------------------------------------------------
// Native transport: DNS-framed quinn socket, TLS configuration, connector
// ---------------------------------------------------------------------------

use std::io;
use std::pin::Pin;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc;

use crate::core::ssh_tunnel::LogSink;
use crate::core::xray_engine::{
    BoxedStream, ConnectError, OutboundConnector, Target, TrafficCounters,
};
use crate::models::LogLevel;

/// Emit a Slipstream transport diagnostic when the host installed a log sink.
fn slipstream_log(log: &Option<LogSink>, level: LogLevel, message: impl Into<String>) {
    if let Some(sink) = log {
        sink(level, message.into());
    }
}

/// Default ALPN list advertised to the Slipstream server.
pub const DEFAULT_SLIPSTREAM_ALPN: [&str; 1] = ["picoquic_sample"];
/// Version byte of the per-stream destination header.
const STREAM_HEADER_VERSION: u8 = 1;
/// Largest DNS-framed datagram accepted from the network.
const MAX_DNS_DATAGRAM: usize = 4096;

/// Resolved Slipstream configuration for one profile.
#[derive(Clone, Debug)]
pub struct SlipstreamConfig {
    pub domain: String,
    pub resolvers: Vec<SocketAddr>,
    pub server: SocketAddr,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub cert_pin: String,
    pub congestion: String,
    pub keep_alive: Duration,
    pub authoritative: bool,
    pub token: String,
    pub bind_ip: Option<std::net::Ipv4Addr>,
    pub socks_username: String,
    pub socks_password: String,
    pub disable_gso: bool,
    /// Requested QUIC MTU; `None` uses the 1200-byte runtime default.
    pub mtu: Option<u16>,
}

impl SlipstreamConfig {
    /// Validate profile fields into a transport configuration.
    pub fn from_profile(
        profile: &crate::models::Profile,
        bind_ip: Option<std::net::Ipv4Addr>,
    ) -> Result<Self, String> {
        validate_domain(&profile.slipstream_domain).map_err(|error| error.to_string())?;
        let domain = profile.slipstream_domain.trim().trim_end_matches('.');
        let qname_mtu = max_datagram_for_domain(domain);
        if qname_mtu < MIN_DNS_DATAGRAM_MTU {
            return Err(format!(
                "Slipstream tunnel domain {domain} is too long for DNS framing: one QNAME carries {qname_mtu} bytes, but {MIN_DNS_DATAGRAM_MTU} are required"
            ));
        }
        let server: SocketAddr = format!("{}:{}", profile.address.trim(), profile.port)
            .parse()
            .map_err(|_| {
                format!(
                    "Slipstream server {}:{} must be a literal IP address",
                    profile.address.trim(),
                    profile.port
                )
            })?;
        let mut resolvers = Vec::new();
        for resolver in &profile.slipstream_resolvers {
            resolvers.push(parse_resolver(resolver)?);
        }
        let server_name = if !profile.sni.trim().is_empty() {
            profile.sni.trim().to_owned()
        } else {
            profile
                .slipstream_domain
                .trim()
                .trim_end_matches('.')
                .to_owned()
        };
        let alpn = profile
            .alpn
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let alpn = if alpn.is_empty() {
            DEFAULT_SLIPSTREAM_ALPN
                .iter()
                .map(|v| (*v).to_owned())
                .collect()
        } else {
            alpn
        };
        let mtu = match profile.mtu {
            Some(mtu)
                if !(crate::models::MIN_SLIPSTREAM_MTU..=crate::models::MAX_SLIPSTREAM_MTU)
                    .contains(&mtu) =>
            {
                return Err(format!(
                    "Slipstream MTU must be between {} and {}",
                    crate::models::MIN_SLIPSTREAM_MTU,
                    crate::models::MAX_SLIPSTREAM_MTU
                ));
            }
            mtu => mtu,
        };
        let congestion = profile.slipstream_congestion.trim().to_ascii_lowercase();
        if !matches!(congestion.as_str(), "bbr" | "cubic" | "dcubic") {
            return Err(String::from(
                "congestion control must be bbr, cubic, or dcubic",
            ));
        }
        // Validate the pin here rather than in the TLS builder: the Linux path
        // hands TLS to picoquic, which never sees the pin, and a malformed pin
        // must still be rejected instead of being silently ignored.
        let cert_pin = profile.slipstream_cert_pin.trim().to_owned();
        if !cert_pin.is_empty() {
            parse_cert_pin(&cert_pin)?;
        }
        Ok(Self {
            domain: domain.to_owned(),
            resolvers,
            server,
            server_name,
            alpn,
            insecure: profile.allow_insecure,
            cert_pin,
            congestion,
            keep_alive: Duration::from_millis(profile.slipstream_keep_alive_ms.clamp(
                crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS,
                crate::models::MAX_SLIPSTREAM_KEEP_ALIVE_MS,
            )),
            authoritative: profile.slipstream_authoritative,
            token: profile.credential.trim().to_owned(),
            bind_ip,
            socks_username: profile.slipstream_socks_username.trim().to_owned(),
            socks_password: profile.slipstream_socks_password.clone(),
            disable_gso: profile.slipstream_disable_gso,
            mtu,
        })
    }

    fn send_targets(&self) -> Vec<SocketAddr> {
        if self.authoritative || self.resolvers.is_empty() {
            vec![self.server]
        } else {
            self.resolvers.clone()
        }
    }

    /// UDP bind address whose family matches the first DNS destination.
    ///
    /// Android treats a wildcard IPv6 socket as IPv6-only on many carrier
    /// networks, so `[::]:0` for an IPv4 resolver such as `1.1.1.1:53`
    /// blackholes every QUIC datagram. Bind `0.0.0.0:0` for IPv4 targets and
    /// `[::]:0` only when the first target is IPv6.
    fn udp_bind_addr(&self) -> SocketAddr {
        let ipv6 = matches!(self.send_targets().first(), Some(SocketAddr::V6(_)));
        // TUN mode passes the physical IPv4 explicitly. Fall back to the
        // shared pin state for any caller that only installed the interface
        // pin; without the source bind Windows could stamp Wintun's
        // 198.19.255.1 on the DNS-framed QUIC socket.
        let bind_ip = self
            .bind_ip
            .or_else(crate::core::outbound_iface::local_ipv4);
        match (bind_ip, ipv6) {
            (Some(ip), false) => SocketAddr::new(std::net::IpAddr::V4(ip), 0),
            (_, true) => SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
            (None, false) => {
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            }
        }
    }
}

/// One outbound QUIC datagram waiting to be fragmented and DNS-encoded.
struct OutboundDatagram {
    chunk_id: u16,
    datagram: Vec<u8>,
}

/// A `quinn::AsyncUdpSocket` that carries QUIC datagrams inside DNS packets.
/// Which side of the DNS tunnel a socket serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketRole {
    Client,
    /// Authoritative server: answers DNS queries with DNS responses.
    Server,
}

#[derive(Debug)]
pub struct DnsQuicSocket {
    outbound: mpsc::UnboundedSender<OutboundDatagram>,
    inbound: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    waker: Arc<Mutex<Option<std::task::Waker>>>,
    local: SocketAddr,
    remote: Arc<Mutex<SocketAddr>>,
    next_chunk: AtomicU16,
    domain: String,
}

impl DnsQuicSocket {
    /// Create the socket pair and spawn the UDP driver on the current runtime.
    ///
    /// The driver owns the `UdpSocket`, encodes outbound QUIC datagrams into
    /// DNS queries, decodes DNS responses, and reassembles chunked datagrams.
    fn start(
        config: &SlipstreamConfig,
        role: SocketRole,
        log: Option<LogSink>,
    ) -> io::Result<Arc<Self>> {
        // Mirror the destination family. An IPv4 resolver reached from a
        // wildcard IPv6 socket is blackholed on many Android carrier networks.
        let bind = config.udp_bind_addr();
        let mut targets: Vec<SocketAddr> = config
            .send_targets()
            .into_iter()
            .filter(|target| target.is_ipv4() == bind.is_ipv4())
            .collect();
        if targets.is_empty() {
            targets = config.send_targets();
        }
        slipstream_log(
            &log,
            LogLevel::Info,
            format!(
                "Slipstream: binding the DNS-framed UDP socket to {bind} for {} {} target(s).",
                targets.len(),
                if bind.is_ipv4() { "IPv4" } else { "IPv6" },
            ),
        );
        let std_socket = std::net::UdpSocket::bind(bind).map_err(|error| {
            let message = format!("cannot bind the Slipstream UDP socket on {bind}: {error}");
            slipstream_log(&log, LogLevel::Error, message.clone());
            io::Error::new(error.kind(), message)
        })?;
        // Windows TUN mode needs one more step than the address bind: the
        // unicast-interface option keeps the QUIC socket on the physical NIC
        // even when Wintun owns a matching route. No-op outside TUN mode and
        // on other platforms.
        let pinned = if bind.is_ipv4() {
            crate::core::outbound_iface::pin_ipv4(&std_socket)
        } else {
            crate::core::outbound_iface::pin_ipv6(&std_socket)
        };
        if let Err(error) = pinned {
            let message =
                format!("cannot pin the Slipstream UDP socket to the physical interface: {error}");
            slipstream_log(&log, LogLevel::Error, message.clone());
            return Err(io::Error::new(error.kind(), message));
        }
        // The DNS tunnel's QUIC socket leaves through the physical network;
        // protect it before it starts sending on a mobile VPN host. Without
        // this, every resolver packet loops back into tun0 and the QUIC
        // handshake fails with no useful diagnostic.
        #[cfg(unix)]
        {
            let fd = std::os::fd::AsRawFd::as_raw_fd(&std_socket);
            let protected = crate::core::socket_protect::protect_socket(&std_socket);
            slipstream_log(
                &log,
                LogLevel::Info,
                format!("Slipstream: protect_socket({fd}) returned {protected}."),
            );
            if !protected {
                let message =
                    format!("VpnService.protect rejected the Slipstream UDP socket (fd {fd})");
                slipstream_log(&log, LogLevel::Error, message.clone());
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
            }
        }
        slipstream_log(
            &log,
            LogLevel::Info,
            if crate::core::socket_protect::protection_enabled() {
                "Slipstream: UDP socket protected with VpnService.protect; resolver traffic bypasses tun0."
            } else {
                "Slipstream: no host socket protector installed; the UDP socket uses the physical network."
            },
        );
        std_socket.set_nonblocking(true).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot make the Slipstream UDP socket non-blocking: {error}"),
            )
        })?;
        let socket = tokio::net::UdpSocket::from_std(std_socket).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot register the Slipstream UDP socket: {error}"),
            )
        })?;
        let local = socket.local_addr()?;

        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let waker: Arc<Mutex<Option<std::task::Waker>>> = Arc::new(Mutex::new(None));
        let remote = Arc::new(Mutex::new(config.server));
        let driver = DnsDriver {
            socket,
            outbound: out_rx,
            inbound: in_tx,
            waker: Arc::clone(&waker),
            remote: Arc::clone(&remote),
            targets,
            domain: config.domain.clone(),
            next_target: 0,
            reassembler: DatagramReassembler::new(MAX_DNS_DATAGRAM),
            role,
            peer: None,
            // Upstream polls aggressively right after the Initial so a
            // recursive resolver relays the server's Initial+Handshake before
            // its ~2 s SERVFAIL window.
            keep_alive: config
                .keep_alive
                .min(Duration::from_millis(40))
                .max(Duration::from_millis(20)),
            poll_counter: 0,
            log,
            sent_packets: 0,
            received_packets: 0,
            send_failures: 0,
            recv_failures: 0,
            encode_failures: 0,
            decode_failures: 0,
            first_reply_logged: AtomicBool::new(false),
        };
        tokio::spawn(driver.run());
        Ok(Arc::new(Self {
            outbound: out_tx,
            inbound: Mutex::new(in_rx),
            waker,
            local,
            remote,
            next_chunk: AtomicU16::new(1),
            domain: config.domain.clone(),
        }))
    }
}

impl AsyncUdpSocket for DnsQuicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        #[derive(Debug)]
        struct AlwaysWritable;
        impl UdpPoller for AlwaysWritable {
            fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
                // Datagrams are queued, never dropped: the driver always
                // accepts another packet.
                Poll::Ready(Ok(()))
            }
        }
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // Android rejects sendmsg control headers such as IP_TOS/IPV6_TCLASS.
        // Quinn's ECN hint is intentionally dropped: the driver sends each
        // datagram with a plain send_to on the protected UDP socket.
        let chunk_id = self.next_chunk.fetch_add(1, Ordering::Relaxed);
        self.outbound
            .send(OutboundDatagram {
                chunk_id,
                datagram: transmit.contents.to_vec(),
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "slipstream driver stopped"))
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut inbound = self.inbound.lock().expect("slipstream inbound lock");
        let mut count = 0usize;
        while count < bufs.len() {
            match inbound.try_recv() {
                Ok(datagram) => {
                    let len = datagram.len().min(bufs[count].len());
                    bufs[count][..len].copy_from_slice(&datagram[..len]);
                    meta[count] = RecvMeta {
                        addr: *self.remote.lock().expect("slipstream remote lock"),
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                }
                Err(_) => break,
            }
        }
        if count > 0 {
            return Poll::Ready(Ok(count));
        }
        *self.waker.lock().expect("slipstream waker lock") = Some(cx.waker().clone());
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// UDP driver: DNS framing in both directions plus chunk reassembly.
struct DnsDriver {
    socket: tokio::net::UdpSocket,
    outbound: mpsc::UnboundedReceiver<OutboundDatagram>,
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    waker: Arc<Mutex<Option<std::task::Waker>>>,
    remote: Arc<Mutex<SocketAddr>>,
    targets: Vec<SocketAddr>,
    domain: String,
    next_target: usize,
    reassembler: DatagramReassembler,
    role: SocketRole,
    peer: Option<SocketAddr>,
    keep_alive: Duration,
    poll_counter: u16,
    /// Engine log sink for handshake-phase diagnostics.
    log: Option<LogSink>,
    sent_packets: u64,
    received_packets: u64,
    send_failures: u64,
    recv_failures: u64,
    encode_failures: u64,
    decode_failures: u64,
    /// Set on the first received UDP packet so its diagnostic is logged once
    /// per socket, not once per packet.
    first_reply_logged: AtomicBool,
}

impl DnsDriver {
    async fn run(mut self) {
        let mut buffer = vec![0u8; 4096];
        let mut poller = tokio::time::interval(self.keep_alive);
        poller.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = poller.tick(), if self.role == SocketRole::Client => {
                    // DNS is request/response: a recursive resolver can only
                    // hand back pending server packets in response to a query.
                    // A lightweight poll nudges it while quinn waits for the
                    // handshake/ACKs.
                    if self.targets.is_empty() {
                        continue;
                    }
                    self.poll_counter = self.poll_counter.wrapping_add(1);
                    let target = self.targets[self.next_target % self.targets.len()];
                    self.next_target = self.next_target.wrapping_add(1);
                    if let Ok(query) = encode_query(self.poll_counter, &self.domain, &[]) {
                        let _ = self.socket.send_to(&query, target).await;
                    }
                }
                outbound = self.outbound.recv() => {
                    let Some(OutboundDatagram { chunk_id, datagram }) = outbound else {
                        break;
                    };
                    match self.role {
                        SocketRole::Client => {
                            // Upstream Slipstream wire format: the raw QUIC
                            // datagram is Base32-encoded into a single query.
                            let query = match encode_query(chunk_id, &self.domain, &datagram) {
                                Ok(query) => query,
                                Err(error) => {
                                    self.encode_failures =
                                        self.encode_failures.saturating_add(1);
                                    if self.encode_failures == 1 {
                                        slipstream_log(
                                            &self.log,
                                            LogLevel::Warn,
                                            format!(
                                                "Slipstream: dropping a {} byte QUIC datagram that does not fit one DNS query ({error}); the QNAME budget is {} bytes.",
                                                datagram.len(),
                                                max_datagram_for_domain(&self.domain),
                                            ),
                                        );
                                    }
                                    continue;
                                }
                            };
                            if self.targets.is_empty() {
                                continue;
                            }
                            let target = self.targets[self.next_target % self.targets.len()];
                            self.next_target = self.next_target.wrapping_add(1);
                            match self.socket.send_to(&query, target).await {
                                Ok(_) => {
                                    self.sent_packets = self.sent_packets.saturating_add(1);
                                    if self.sent_packets == 1 {
                                        slipstream_log(
                                            &self.log,
                                            LogLevel::Info,
                                            format!(
                                                "Slipstream: first QUIC datagram sent through DNS ({} bytes framed as a {} byte query to {target}).",
                                                datagram.len(),
                                                query.len(),
                                            ),
                                        );
                                    }
                                }
                                Err(error) => {
                                    self.send_failures = self.send_failures.saturating_add(1);
                                    if self.send_failures == 1 {
                                        slipstream_log(
                                            &self.log,
                                            LogLevel::Warn,
                                            format!(
                                                "Slipstream: first DNS-encoded QUIC send to {target} failed: {error}"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        SocketRole::Server => {
                            let Some(peer) = self.peer else {
                                continue;
                            };
                            let response = encode_response(chunk_id, &datagram);
                            let _ = self.socket.send_to(&response, peer).await;
                        }
                    }
                }
                received = self.socket.recv_from(&mut buffer) => {
                    let (len, from) = match received {
                        Ok(reply) => reply,
                        Err(error) => {
                            self.recv_failures = self.recv_failures.saturating_add(1);
                            if self.recv_failures == 1 {
                                slipstream_log(
                                    &self.log,
                                    LogLevel::Warn,
                                    format!("Slipstream: first UDP reply receive failed: {error}"),
                                );
                            }
                            continue;
                        }
                    };
                    *self.remote.lock().expect("slipstream remote lock") = from;
                    if !self.first_reply_logged.swap(true, Ordering::Relaxed) {
                        // Include the DNS header verdict: a resolver that
                        // answers SERVFAIL/REFUSED (or a domain the resolver
                        // rejects) otherwise looks like a silent QUIC stall.
                        let (rcode, answers) = describe_dns_reply(&buffer[..len]);
                        slipstream_log(
                            &self.log,
                            LogLevel::Info,
                            format!(
                                "Slipstream: first UDP reply from {from} carried {len} bytes (DNS RCODE {rcode}, {answers} answer(s))."
                            ),
                        );
                    }
                    let payload = match self.role {
                        SocketRole::Client => decode_response(&buffer[..len]),
                        SocketRole::Server => {
                            self.peer = Some(from);
                            decode_query_payload(&buffer[..len], &self.domain)
                        }
                    };
                    let payload = match payload {
                        Ok(payload) => payload,
                        Err(error) => {
                            self.decode_failures = self.decode_failures.saturating_add(1);
                            if self.decode_failures == 1 {
                                slipstream_log(
                                    &self.log,
                                    LogLevel::Debug,
                                    format!(
                                        "Slipstream: ignoring a DNS reply that does not carry a QUIC datagram: {error}"
                                    ),
                                );
                            }
                            continue;
                        }
                    };
                    self.received_packets = self.received_packets.saturating_add(1);
                    if self.received_packets == 1 {
                        slipstream_log(
                            &self.log,
                            LogLevel::Info,
                            format!(
                                "Slipstream: first DNS reply decoded into a {} byte QUIC datagram.",
                                payload.len(),
                            ),
                        );
                    }
                    {
                        if self.inbound.send(payload).is_err() {
                            break;
                        }
                        if let Some(waker) = self
                            .waker
                            .lock()
                            .expect("slipstream waker")
                            .take()
                        {
                            waker.wake();
                        }
                    }
                }
            }
        }
    }
}

/// rustls verifier that accepts any certificate (`allow_insecure`).
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// rustls verifier that pins the leaf certificate's SHA-256 digest.
#[derive(Debug)]
struct PinnedServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pin: Vec<u8>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerCert {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = {
            use sha2::{Digest, Sha256};
            Sha256::digest(end_entity.as_ref())
        };
        if digest.as_slice() == self.pin.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(String::from(
                "Slipstream certificate pin does not match",
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Parse a hex or base64 SHA-256 certificate pin.
pub fn parse_cert_pin(pin: &str) -> Result<Vec<u8>, String> {
    let trimmed = pin
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| pin.trim().strip_prefix("SHA256:"))
        .unwrap_or(pin.trim());
    let hex = trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) && trimmed.len() == 64;
    if hex {
        let mut bytes = Vec::with_capacity(32);
        for index in (0..64).step_by(2) {
            bytes.push(
                u8::from_str_radix(&trimmed[index..index + 2], 16)
                    .map_err(|_| String::from("invalid hex certificate pin"))?,
            );
        }
        return Ok(bytes);
    }
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| String::from("certificate pin must be hex or base64 SHA-256"))?;
    if bytes.len() != 32 {
        return Err(String::from(
            "certificate pin must be a 32-byte SHA-256 digest",
        ));
    }
    Ok(bytes)
}

fn tls_client_config(config: &SlipstreamConfig) -> Result<rustls::ClientConfig, String> {
    // Build with an explicit ring provider instead of relying on the
    // process-wide default: Android hosts load several TLS stacks, and
    // `CryptoProvider::install_default` can already have been claimed by
    // another one before the first Slipstream connection.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("Slipstream TLS versions: {error}"))?;

    let verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>> = if config.insecure {
        Some(Arc::new(AcceptAnyServerCert(Arc::clone(&provider))))
    } else if !config.cert_pin.is_empty() {
        Some(Arc::new(PinnedServerCert {
            provider: Arc::clone(&provider),
            pin: parse_cert_pin(&config.cert_pin)?,
        }))
    } else {
        None
    };

    let mut tls = match verifier {
        Some(verifier) => builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        None => {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            // Android has no OpenSSL-style trust directory, so
            // `load_native_certs` yields nothing and every QUIC handshake
            // fails. The bundled Mozilla roots are the platform's fallback;
            // on a desktop they fill the same gap when the store is empty.
            if roots.is_empty() || cfg!(target_os = "android") {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
    };
    tls.alpn_protocols = config.alpn.iter().map(|v| v.as_bytes().to_vec()).collect();
    Ok(tls)
}

/// QUIC configuration: TLS, ALPN, congestion control, and keep-alive.
fn quinn_client_config(config: &SlipstreamConfig) -> Result<quinn::ClientConfig, String> {
    let tls = tls_client_config(config)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| format!("Slipstream QUIC TLS config: {error}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(Arc::new(transport_config(config)?));
    Ok(client)
}

/// Effective QUIC datagram MTU: the requested/default value capped by the
/// domain's DNS QNAME budget, so every datagram fits one Base32 query.
fn effective_mtu(config: &SlipstreamConfig) -> u16 {
    let framing_mtu = max_datagram_for_domain(&config.domain).min(u16::MAX as usize) as u16;
    let requested = config
        .mtu
        .unwrap_or(crate::models::DEFAULT_SLIPSTREAM_MTU)
        .max(MIN_DNS_DATAGRAM_MTU as u16);
    requested.min(framing_mtu)
}

/// Build the QUIC transport settings: keep-alive, idle timeout, congestion
/// controller, and UDP segmentation offload.
///
/// `dcubic` maps to quinn's Cubic controller: quinn does not ship a distinct
/// dynamic-cubic implementation, and Cubic is the closest available behaviour.
fn transport_config(config: &SlipstreamConfig) -> Result<quinn::TransportConfig, String> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(config.keep_alive));
    // The vendored `quinn-proto` lets an explicitly configured session go below
    // the usual 1200-byte Initial floor, so every QUIC datagram (including the
    // Initial) fits one Base32 DNS QNAME. The domain's QNAME budget is a hard
    // ceiling; a larger requested MTU would be rejected by the encoder.
    //
    // Apply the same budget on Android. Forcing the IPv6 minimum (1200) there
    // made quinn emit Initial/Handshake packets larger than the QNAME budget,
    // so the encoder dropped every one locally and the handshake never left
    // the device. Path-MTU discovery stays disabled so the handshake never
    // waits on a probe the carrier silently drops.
    let mtu = effective_mtu(config);
    transport.initial_mtu(mtu);
    transport.min_mtu(mtu);
    transport.mtu_discovery_config(None);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30))
            .map_err(|error| format!("Slipstream idle timeout: {error}"))?,
    ));
    transport.congestion_controller_factory(if config.congestion == "bbr" {
        Arc::new(quinn::congestion::BbrConfig::default())
    } else {
        Arc::new(quinn::congestion::CubicConfig::default())
    });
    // `-gso`: segmentation offload is on by default in quinn, so disable it
    // when the profile asks for it. Android kernels and carrier networks
    // routinely drop `sendmsg` batches carrying `UDP_SEGMENT`, and this custom
    // `AsyncUdpSocket` treats one `Transmit` as one DNS query, so a GSO batch
    // could never be decoded. Force it off there regardless of the profile.
    #[cfg(target_os = "android")]
    transport.enable_segmentation_offload(false);
    #[cfg(not(target_os = "android"))]
    transport.enable_segmentation_offload(!config.disable_gso);
    Ok(transport)
}

/// RFC 1928/1929 SOCKS5 greeting, username/password auth, and CONNECT.
///
/// Runs inside an already-open tunnel stream. A server that selects the
/// no-auth method is accepted too, so the same code works for unauthenticated
/// upstreams when credentials are configured by mistake.
async fn socks5_connect<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Greeting: offer no-auth, plus username/password when credentials exist.
    if username.is_empty() {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    }
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 server replied with an unknown version",
        ));
    }
    match method[1] {
        0x00 => {}
        0x02 => {
            let user = username.as_bytes();
            let pass = password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials are longer than 255 bytes",
                ));
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.extend_from_slice(&[0x01, user.len() as u8]);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth).await?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            if reply[0] != 0x01 || reply[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 username/password authentication was rejected",
                ));
            }
        }
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 server accepted none of the offered methods",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 server selected unsupported method {other:#04x}"),
            ));
        }
    }

    // CONNECT request: version 5, command CONNECT, reserved, address, port.
    let mut request = Vec::with_capacity(7 + host.len());
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        Ok(std::net::IpAddr::V6(address)) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 target host is longer than 255 bytes",
                ));
            }
            request.push(0x03);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT was refused with status {:#04x}", reply[1]),
        ));
    }
    // Drain the bound address so the stream starts at the payload boundary.
    let address_len = match reply[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            usize::from(length[0])
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 reply used address type {other:#04x}"),
            ));
        }
    };
    let mut discard = vec![0u8; address_len + 2];
    stream.read_exact(&mut discard).await?;
    Ok(())
}

/// A bidirectional QUIC stream carrying one proxied TCP connection.
pub struct SlipStreamStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for SlipStreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for SlipStreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Translate a netrust profile into the upstream client's configuration.
///
/// Pure so the mapping can be unit-tested without a live server.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn upstream_client_config<'a>(
    config: &'a SlipstreamConfig,
    port: u16,
    resolvers: &'a [slipstream_ffi::ResolverSpec],
    shutdown: &'a std::sync::atomic::AtomicBool,
) -> slipstream_ffi::ClientConfig<'a> {
    slipstream_ffi::ClientConfig {
        tcp_listen_host: "127.0.0.1",
        tcp_listen_port: port,
        resolvers,
        domain: &config.domain,
        cert: None,
        congestion_control: Some(config.congestion.as_str()),
        mtu: config.mtu,
        gso: !config.disable_gso,
        keep_alive_interval: config.keep_alive.as_millis() as usize,
        debug_poll: false,
        debug_streams: false,
        idle_poll_interval_ms: 10_000,
        idle_timeout_ms: 120_000,
        physical_bind_ipv4: config.bind_ip,
        shutdown: Some(shutdown),
    }
}

/// One upstream `run_client` daemon listening on loopback SOCKS5.
///
/// Each worker is pinned to a single resolver, so every resolver gets its own
/// `picoquic` connection and congestion window instead of sharing one across
/// all resolvers (which reordered packets and capped aggregate throughput).
#[cfg(any(target_os = "linux", target_os = "windows"))]
struct UpstreamWorker {
    port: u16,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// Cleared by the worker thread while its daemon is between runs.
    healthy: Arc<std::sync::atomic::AtomicBool>,
    /// Streams currently owned by this worker's loopback daemon.
    active: Arc<std::sync::atomic::AtomicUsize>,
    /// Unix-epoch millisecond deadline before which new dials prefer other workers.
    cooldown_until_ms: Arc<std::sync::atomic::AtomicU64>,
}

/// The independent upstream daemons for one Slipstream profile.
#[cfg(any(target_os = "linux", target_os = "windows"))]
struct UpstreamTunnelPool {
    workers: Vec<UpstreamWorker>,
    next: AtomicUsize,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl Drop for UpstreamTunnelPool {
    fn drop(&mut self) {
        for worker in &self.workers {
            worker
                .shutdown
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

// Keep the method beside the struct in the outer module. It needs the same cfg
// as the struct, WorkerLoad, unix_millis, and the free ordering helper;
// otherwise targets without the native Slipstream daemon already compiled the
// type out and this impl cannot resolve it.
#[cfg(any(target_os = "linux", target_os = "windows"))]
impl UpstreamTunnelPool {
    /// Least-loaded healthy worker first, then the rest in rotation for
    /// failover. The round-robin cursor only breaks ties so equal workers keep
    /// sharing work evenly.
    fn worker_attempt_order(&self) -> Vec<usize> {
        if self.workers.is_empty() {
            return Vec::new();
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        let now = unix_millis();
        let loads: Vec<WorkerLoad> = self
            .workers
            .iter()
            .map(|worker| WorkerLoad {
                healthy: worker.healthy.load(Ordering::Relaxed),
                active: worker.active.load(Ordering::Relaxed),
                cooldown_until_ms: worker.cooldown_until_ms.load(Ordering::Relaxed),
            })
            .collect();
        worker_attempt_order(&loads, now, start)
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WorkerLoad {
    healthy: bool,
    active: usize,
    cooldown_until_ms: u64,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Order workers for one dial: least active healthy worker first, round-robin
/// as the tie-break. A worker in failure cooldown is deferred while any healthy
/// sibling exists, but is still tried when every worker is unavailable.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn worker_attempt_order(loads: &[WorkerLoad], now_ms: u64, start: usize) -> Vec<usize> {
    let count = loads.len();
    if count == 0 {
        return Vec::new();
    }
    let start = start % count;
    let mut order: Vec<usize> = (0..count).collect();
    order.sort_by_key(|&index| {
        let load = loads[index];
        let available = load.healthy && load.cooldown_until_ms <= now_ms;
        (!available, load.active, (index + count - start) % count)
    });
    order
}

/// One worker per unique resolver; the pool never exceeds this many.
#[cfg(any(target_os = "linux", target_os = "windows"))]
const MAX_SLIPSTREAM_WORKERS: usize = 6;

/// New streams prefer another worker for this long after a failed dial. The
/// current dial still fails over immediately to the next worker.
#[cfg(any(target_os = "linux", target_os = "windows"))]
const WORKER_FAILURE_COOLDOWN_MS: u64 = 2_000;

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn ephemeral_loopback_port() -> std::io::Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

/// Whether one `/proc/net/tcp` table lists a LISTEN socket for `port`.
///
/// The line layout is `sl local_address rem_address st ...`, and `st == 0A`
/// marks a listening socket; established connections on the same port must not
/// count.
#[cfg(target_os = "linux")]
fn proc_tcp_listening(table: &str, port: u16) -> bool {
    let wanted = format!(":{port:04X}");
    table.lines().skip(1).any(|line| {
        let mut fields = line.split_whitespace();
        let _slot = fields.next();
        let Some(local) = fields.next() else {
            return false;
        };
        let _remote = fields.next();
        let Some(state) = fields.next() else {
            return false;
        };
        state == "0A" && local.ends_with(&wanted)
    })
}

/// Whether the upstream daemon already listens on the loopback port.
///
/// Readiness must never be probed with a TCP connection: every accepted
/// connection becomes a QUIC stream, and a probe that connects and closes
/// immediately resets that fresh stream. Read the listening state from
/// `/proc/net/tcp` on Linux, and from the TCP table on Windows, falling back
/// to a connect probe only where the table cannot be read.
#[cfg(target_os = "linux")]
fn upstream_listener_ready(port: u16) -> bool {
    match std::fs::read_to_string("/proc/net/tcp") {
        Ok(table) => proc_tcp_listening(&table, port),
        Err(_) => loopback_connect_probe(port),
    }
}

/// Windows readiness probe: list LISTEN sockets through the IP Helper API.
///
/// Like `/proc/net/tcp` on Linux, `GetExtendedTcpTable` reports the listener
/// without opening a stream, so the engine's first accepted connection is
/// never a probe that immediately resets.
#[cfg(target_os = "windows")]
fn upstream_listener_ready(port: u16) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    // SAFETY: `GetExtendedTcpTable` writes into `buffer`, whose length is the
    // byte count it reported. The returned table is read only for the call.
    unsafe {
        let mut size: u32 = 0;
        let mut status = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
            return loopback_connect_probe(port);
        }
        let mut buffer = vec![0u8; size as usize];
        status = GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if status != NO_ERROR {
            return loopback_connect_probe(port);
        }
        let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        // `dwLocalPort` is stored in network byte order in the low 16 bits.
        rows.iter()
            .any(|row| u16::from_be(row.dwLocalPort as u16) == port)
    }
}

/// Last-resort readiness check for platforms where the socket table is not
/// readable. It leaks one accepted stream, so it is only used on error.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn loopback_connect_probe(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(50),
    )
    .is_ok()
}

/// Bridge the vendored engine's `tracing` events into the profile log sink.
///
/// The upstream client logs the resolver it selected, every QUIC connection
/// state change, and each stream reset at INFO/WARN/ERROR. Without a subscriber
/// those events are dropped and the UI only ever shows netrust's own messages,
/// which is why a reset stream looked like an unexplained `ECONNRESET`.
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod engine_logs {
    use std::fmt::Write as _;

    use tracing::field::{Field, Visit};
    use tracing::{Event, Level, Subscriber};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
    use tracing_subscriber::registry::LookupSpan;

    /// Rendered `message` plus the remaining structured fields of one event.
    #[derive(Default)]
    struct Fields {
        message: String,
        rest: String,
    }

    impl Fields {
        fn push(&mut self, field: &Field, rendered: String) {
            if field.name() == "message" {
                self.message = rendered;
            } else {
                if !self.rest.is_empty() {
                    self.rest.push_str(", ");
                }
                let _ = write!(self.rest, "{}={}", field.name(), rendered);
            }
        }
    }

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.push(field, format!("{value:?}"));
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            self.push(field, value.to_owned());
        }

        fn record_i64(&mut self, field: &Field, value: i64) {
            self.push(field, value.to_string());
        }

        fn record_u64(&mut self, field: &Field, value: u64) {
            self.push(field, value.to_string());
        }

        fn record_bool(&mut self, field: &Field, value: bool) {
            self.push(field, value.to_string());
        }

        fn record_f64(&mut self, field: &Field, value: f64) {
            self.push(field, value.to_string());
        }
    }

    /// A `tracing` layer that renders engine events into the netrust log sink.
    struct LogSinkLayer {
        sink: crate::core::ssh_tunnel::LogSink,
    }

    impl LogSinkLayer {
        fn new(sink: crate::core::ssh_tunnel::LogSink) -> Self {
            Self { sink }
        }
    }

    impl<S> Layer<S> for LogSinkLayer
    where
        S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    {
        fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
            let metadata = event.metadata();
            let target = metadata.target();
            // Only the Slipstream engine's own noise belongs in the UI log;
            // the GUI and every other dependency keep their own logging.
            if !target.starts_with("slipstream") && !target.starts_with("picoquic") {
                return;
            }
            let level = match *metadata.level() {
                Level::ERROR => crate::models::LogLevel::Error,
                Level::WARN => crate::models::LogLevel::Warn,
                Level::INFO => crate::models::LogLevel::Info,
                _ => crate::models::LogLevel::Debug,
            };
            let mut fields = Fields::default();
            event.record(&mut fields);
            let mut line = String::with_capacity(64 + fields.message.len());
            let _ = write!(line, "{target}: {}", fields.message);
            if !fields.rest.is_empty() {
                let _ = write!(line, " ({})", fields.rest);
            }
            (self.sink)(level, line);
        }
    }

    /// A subscriber that keeps engine INFO/WARN/ERROR events only.
    pub(super) fn subscriber(
        sink: crate::core::ssh_tunnel::LogSink,
    ) -> impl Subscriber + Send + Sync {
        tracing_subscriber::registry()
            .with(tracing_subscriber::filter::LevelFilter::from_level(
                Level::INFO,
            ))
            .with(LogSinkLayer::new(sink))
    }
}

/// Backoff before the upstream engine thread restarts an exited daemon.
#[cfg(any(target_os = "linux", target_os = "windows"))]
const UPSTREAM_RESTART_BACKOFF: Duration = Duration::from_secs(1);

/// Render a `catch_unwind` panic payload as a loggable message.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        String::from("panic with a non-string payload")
    }
}

/// Build the upstream resolver list for a config.
///
/// Every configured resolver becomes its own path; when the profile has no
/// resolvers the authoritative server address is used instead. Keeping this
/// conversion in one place makes it testable without starting the tunnel.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn upstream_resolvers(config: &SlipstreamConfig) -> Vec<slipstream_ffi::ResolverSpec> {
    let mode = upstream_resolver_mode(config);
    let targets: Vec<SocketAddr> = if config.resolvers.is_empty() {
        vec![config.server]
    } else {
        config.resolvers.clone()
    };
    targets
        .into_iter()
        .map(|address| resolver_spec(address, mode))
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn upstream_resolver_mode(config: &SlipstreamConfig) -> slipstream_ffi::ResolverMode {
    if config.authoritative {
        slipstream_ffi::ResolverMode::Authoritative
    } else {
        slipstream_ffi::ResolverMode::Recursive
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn resolver_spec(
    address: SocketAddr,
    mode: slipstream_ffi::ResolverMode,
) -> slipstream_ffi::ResolverSpec {
    slipstream_ffi::ResolverSpec {
        resolver: slipstream_core::HostPort {
            host: address.ip().to_string(),
            port: address.port(),
            family: if address.is_ipv4() {
                slipstream_core::AddressFamily::V4
            } else {
                slipstream_core::AddressFamily::V6
            },
        },
        mode,
    }
}

/// One worker plan per unique resolver, each pinned to that resolver alone.
///
/// Independent daemons give every resolver its own QUIC connection and
/// congestion window; a single client previously shared one connection across
/// all resolvers, which reordered packets and capped aggregate throughput.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn upstream_worker_resolvers(config: &SlipstreamConfig) -> Vec<Vec<slipstream_ffi::ResolverSpec>> {
    let mode = upstream_resolver_mode(config);
    let source: Vec<SocketAddr> = if config.resolvers.is_empty() {
        vec![config.server]
    } else {
        config.resolvers.clone()
    };
    let mut targets: Vec<SocketAddr> = Vec::new();
    for address in source {
        if targets.contains(&address) {
            continue;
        }
        targets.push(address);
        if targets.len() == MAX_SLIPSTREAM_WORKERS {
            break;
        }
    }
    targets
        .into_iter()
        .map(|address| vec![resolver_spec(address, mode)])
        .collect()
}

/// Start one `run_client` daemon for `resolvers` on `port`.
///
/// The worker reports through the profile's log sink; a connector built
/// without one (tests, an SSH bridge without a sink) still prints to stderr so
/// the reason for a failure is never lost. The daemon restarts its run after a
/// crash until `shutdown` is set, and flips `healthy` while a run is live so
/// the pool can steer new connections away from a restarting worker.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn spawn_upstream_worker(
    config: Arc<SlipstreamConfig>,
    resolvers: Vec<slipstream_ffi::ResolverSpec>,
    port: u16,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    healthy: Arc<std::sync::atomic::AtomicBool>,
    log: Option<crate::core::ssh_tunnel::LogSink>,
) -> std::io::Result<()> {
    let thread_shutdown = Arc::clone(&shutdown);
    let thread_config = Arc::clone(&config);
    let thread_log = log.clone();
    std::thread::Builder::new()
        .name(format!("netrust-slipstream-{port}"))
        .spawn(move || {
            // The engine reports through the profile's log sink; a connector
            // built without one (tests, an SSH bridge without a sink) still
            // prints to stderr so the reason for a failure is never lost.
            let sink: crate::core::ssh_tunnel::LogSink = match thread_log.clone() {
                Some(sink) => sink,
                None => Arc::new(|level: crate::models::LogLevel, message: String| {
                    eprintln!("[{}] {message}", level.label());
                }),
            };
            let engine_sink = Arc::clone(&sink);
            let report = move |level: crate::models::LogLevel, message: String| {
                sink(level, message);
            };
            let subscriber = engine_logs::subscriber(engine_sink);
            // The upstream client is a daemon: one run owns the loopback
            // listener and every QUIC stream. If that run ever returns or
            // panics, start a fresh one on the same port until shutdown, so a
            // single failed stream can never leave the profile with a closed
            // listener and every later request refused.
            tracing::subscriber::with_default(subscriber, move || {
                loop {
                    if thread_shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .max_blocking_threads(16)
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(error) => {
                            report(
                                crate::models::LogLevel::Error,
                                format!("Slipstream engine cannot start its runtime: {error}"),
                            );
                            return;
                        }
                    };
                    healthy.store(true, Ordering::Relaxed);
                    let client_config =
                        upstream_client_config(&thread_config, port, &resolvers, &thread_shutdown);
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        runtime.block_on(slipstream_upstream::run_client(&client_config))
                    }));
                    // Dropping the runtime closes the listener and stops its tasks
                    // before the next attempt binds the same port again.
                    drop(runtime);
                    healthy.store(false, Ordering::Relaxed);
                    if thread_shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    let reason = match outcome {
                        Ok(Ok(status)) => {
                            format!("the upstream client exited with status {status}")
                        }
                        Ok(Err(error)) => format!("the upstream client failed: {error}"),
                        Err(payload) => format!(
                            "the upstream client panicked: {}",
                            panic_message(payload.as_ref())
                        ),
                    };
                    report(
                        crate::models::LogLevel::Error,
                        format!("Slipstream engine: {reason}; restarting"),
                    );
                    let deadline = std::time::Instant::now() + UPSTREAM_RESTART_BACKOFF;
                    while std::time::Instant::now() < deadline {
                        if thread_shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            });
        })
        .map(|_| ())
}

/// Start one upstream daemon per resolver and wait for each listener.
///
/// Workers that never bind are stopped and skipped; the pool only fails when no
/// worker at all came up, so one unreachable resolver cannot take the profile
/// down while its siblings are healthy.
#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn start_upstream_pool(
    config: Arc<SlipstreamConfig>,
    log: Option<crate::core::ssh_tunnel::LogSink>,
) -> Result<UpstreamTunnelPool, ConnectError> {
    let plans = upstream_worker_resolvers(&config);
    let mut workers = Vec::with_capacity(plans.len());
    let mut failures = Vec::new();
    for (index, resolvers) in plans.into_iter().enumerate() {
        let port = match ephemeral_loopback_port() {
            Ok(port) => port,
            Err(error) => {
                failures.push(format!("worker {index}: cannot reserve a port: {error}"));
                continue;
            }
        };
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Err(error) = spawn_upstream_worker(
            Arc::clone(&config),
            resolvers,
            port,
            Arc::clone(&shutdown),
            Arc::clone(&healthy),
            log.clone(),
        ) {
            failures.push(format!("worker {index}: cannot spawn thread: {error}"));
            continue;
        }
        let mut ready = false;
        for _ in 0..40 {
            if upstream_listener_ready(port) {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if ready {
            workers.push(UpstreamWorker {
                port,
                shutdown,
                healthy,
                active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                cooldown_until_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            });
        } else {
            shutdown.store(true, Ordering::Relaxed);
            failures.push(format!(
                "worker {index}: upstream client did not listen on 127.0.0.1:{port}"
            ));
        }
    }
    if workers.is_empty() {
        let reason = if failures.is_empty() {
            String::from("no resolver is configured")
        } else {
            failures.join("; ")
        };
        return Err(ConnectError::new(
            "slipstream upstream",
            format!("no upstream worker started: {reason}"),
        ));
    }
    Ok(UpstreamTunnelPool {
        workers,
        next: AtomicUsize::new(0),
    })
}

/// Native Slipstream (QUIC + TLS) outbound connector.
///
/// The QUIC endpoint and the DNS-framed UDP driver are created lazily on the
/// first `connect`, so building the connector never needs a runtime. The
/// connection is pooled and reused for every proxied TCP stream.
pub struct SlipstreamConnector {
    config: Arc<SlipstreamConfig>,
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    client: quinn::ClientConfig,
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    connection: AsyncMutex<Option<quinn::Connection>>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    tunnel: AsyncMutex<Option<Arc<UpstreamTunnelPool>>>,
    traffic: Arc<TrafficCounters>,
    /// Engine log sink; the native QUIC path reports handshake diagnostics and
    /// the upstream daemon reports fatal exits and restarts through it.
    log: Option<LogSink>,
}

impl SlipstreamConnector {
    pub(crate) fn new(
        profile: &crate::models::Profile,
        bind_ip: Option<std::net::Ipv4Addr>,
        traffic: Arc<TrafficCounters>,
        log: Option<crate::core::ssh_tunnel::LogSink>,
    ) -> Result<Self, String> {
        let config = Arc::new(SlipstreamConfig::from_profile(profile, bind_ip)?);
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let client = quinn_client_config(&config)?;
        Ok(Self {
            config,
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            client,
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            connection: AsyncMutex::new(None),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            tunnel: AsyncMutex::new(None),
            traffic,
            log,
        })
    }

    /// Share an existing configuration instead of re-reading a profile. Used by
    /// the SSH bridge so every reconnection reuses the same QUIC settings.
    fn new_from_config(
        config: Arc<SlipstreamConfig>,
        traffic: Arc<TrafficCounters>,
        log: Option<crate::core::ssh_tunnel::LogSink>,
    ) -> Self {
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let client = quinn_client_config(&config).expect("validated Slipstream configuration");
        Self {
            config,
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            client,
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            connection: AsyncMutex::new(None),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            tunnel: AsyncMutex::new(None),
            traffic,
            log,
        }
    }

    /// Return the running worker pool, starting one on demand.
    ///
    /// The daemon threads restart their own `run_client` when they exit, so a
    /// failed stream must never replace the pool here: dropping a healthy
    /// handle stops every worker listener and every concurrent stream with it,
    /// and the replacements are still binding when the next request arrives.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    async fn upstream_tunnel(&self) -> Result<Arc<UpstreamTunnelPool>, ConnectError> {
        let mut guard = self.tunnel.lock().await;
        if let Some(pool) = guard.as_ref() {
            return Ok(Arc::clone(pool));
        }
        let pool = Arc::new(start_upstream_pool(Arc::clone(&self.config), self.log.clone()).await?);
        *guard = Some(Arc::clone(&pool));
        Ok(pool)
    }

    /// Reuse a live connection or dial a new one through the DNS socket.
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    async fn connection(&self) -> Result<quinn::Connection, ConnectError> {
        let mut guard = self.connection.lock().await;
        if let Some(connection) = guard.as_ref()
            && connection.close_reason().is_none()
        {
            return Ok(connection.clone());
        }
        slipstream_log(
            &self.log,
            LogLevel::Info,
            format!(
                "Slipstream: opening a QUIC connection through {} DNS target(s).",
                self.config.send_targets().len(),
            ),
        );
        let socket = DnsQuicSocket::start(&self.config, SocketRole::Client, self.log.clone())
            .map_err(|error| {
                let message = format!("cannot start the Slipstream DNS socket: {error}");
                slipstream_log(&self.log, LogLevel::Error, message.clone());
                ConnectError::new("slipstream socket", message)
            })?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|error| {
            let message = format!("QUIC endpoint: {error}");
            slipstream_log(&self.log, LogLevel::Error, message.clone());
            ConnectError::new("slipstream endpoint", message)
        })?;
        slipstream_log(
            &self.log,
            LogLevel::Debug,
            "Slipstream: QUIC endpoint ready; sending the TLS Initial inside DNS queries.",
        );
        let connection = timeout(
            QUIC_HANDSHAKE_TIMEOUT,
            endpoint
                .connect_with(
                    self.client.clone(),
                    self.config.server,
                    &self.config.server_name,
                )
                .map_err(|error| {
                    ConnectError::new("slipstream connect", format!("cannot start: {error}"))
                })?,
        )
        .await
        .map_err(|_| {
            let message = format!(
                "QUIC handshake timed out after {} seconds",
                QUIC_HANDSHAKE_TIMEOUT.as_secs(),
            );
            slipstream_log(&self.log, LogLevel::Error, message.clone());
            ConnectError::new("slipstream connect", message)
        })?
        .map_err(|error| {
            let message = format!("QUIC handshake: {error}");
            slipstream_log(&self.log, LogLevel::Error, message.clone());
            ConnectError::new("slipstream connect", message)
        })?;
        slipstream_log(
            &self.log,
            LogLevel::Info,
            "Slipstream: QUIC handshake completed.",
        );
        *guard = Some(connection.clone());
        Ok(connection)
    }
}

/// QUIC handshake deadline.
const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for dialling the loopback listener.
#[cfg(any(target_os = "linux", target_os = "windows"))]
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Deadline for the SOCKS5 exchange inside a raw QUIC stream on mobile and
/// other non-desktop targets. The QUIC stream opens before the server's
/// upstream SOCKS5 listener is ready, so an unbounded `CONNECT` could hang the
/// Android latency probe or forwarder forever.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
const SLIPSTREAM_SOCKS_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for the SOCKS5 exchange that runs after the loopback dial.
///
/// The daemon accepts new streams only while its QUIC connection is ready, so a
/// connection made during a reconnect waits in the listener backlog; the
/// timeout turns that wait into one clear error instead of a stuck request.
#[cfg(any(target_os = "linux", target_os = "windows"))]
// High-RTT Slipstream tunnels need room for SOCKS5 auth plus the inner TLS
// handshake; 5s aborted mid-handshake and caused stream resets.
const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Loopback sockets carry every proxied byte. A 256 KiB send/receive buffer
/// absorbs download bursts while the relay is scheduled elsewhere; the default
/// Windows buffer is much smaller and caused `tcp write error` resets.
const LOOPBACK_SOCKET_BUFFER_BYTES: usize = 256 * 1024;

fn tune_loopback_socket(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let socket = socket2::SockRef::from(stream);
    let _ = socket.set_recv_buffer_size(LOOPBACK_SOCKET_BUFFER_BYTES);
    let _ = socket.set_send_buffer_size(LOOPBACK_SOCKET_BUFFER_BYTES);
}

/// A loopback stream that decrements its worker's active count when dropped.
#[cfg(any(target_os = "linux", target_os = "windows"))]
struct WorkerStream {
    inner: tokio::net::TcpStream,
    active: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl AsyncRead for WorkerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.inner), cx, buf)
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl AsyncWrite for WorkerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl Drop for WorkerStream {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Open one proxied connection through the upstream daemon's loopback listener.
///
/// The bool in the error marks a failure that may succeed on a second attempt
/// (the daemon is restarting, or the stream was reset because the QUIC
/// connection flapped). A rejected handshake — wrong SOCKS5 credentials, an
/// unsupported method — is reported as-is and never restarts the daemon.
#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn open_upstream_stream(
    worker: &UpstreamWorker,
    target: &Target,
    config: &SlipstreamConfig,
) -> Result<WorkerStream, (bool, ConnectError)> {
    let mut stream = match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(("127.0.0.1", worker.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            return Err((
                true,
                ConnectError::new(
                    "slipstream upstream",
                    format!("cannot reach the loopback SOCKS5 listener: {error}"),
                ),
            ));
        }
        Err(_) => {
            return Err((
                true,
                ConnectError::new(
                    "slipstream upstream",
                    "the loopback SOCKS5 listener did not answer in time",
                ),
            ));
        }
    };
    tune_loopback_socket(&stream);
    match tokio::time::timeout(
        UPSTREAM_HANDSHAKE_TIMEOUT,
        socks5_connect(
            &mut stream,
            &target.host,
            target.port,
            &config.socks_username,
            &config.socks_password,
        ),
    )
    .await
    {
        Ok(Ok(())) => {
            worker.active.fetch_add(1, Ordering::Relaxed);
            Ok(WorkerStream {
                inner: stream,
                active: Arc::clone(&worker.active),
            })
        }
        Ok(Err(error)) => {
            let retryable = matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            );
            Err((
                retryable,
                ConnectError::new(
                    "slipstream socks5",
                    format!("SOCKS5 CONNECT failed: {error}"),
                ),
            ))
        }
        Err(_) => Err((
            true,
            ConnectError::new(
                "slipstream socks5",
                "SOCKS5 CONNECT timed out waiting for the tunnel",
            ),
        )),
    }
}

#[async_trait::async_trait]
impl OutboundConnector for SlipstreamConnector {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let pool = self.upstream_tunnel().await?;
            let mut last_error = None;
            // Each pass dials workers least-loaded first, so one failed dial
            // fails over immediately to the next healthy sibling. A
            // single-worker pool keeps the original three attempts; a larger
            // pool needs at most two passes before giving up. A retryable dial
            // or SOCKS5 transport failure is retried; an auth rejection is
            // reported as-is instead of restarting a worker.
            let passes = if pool.workers.len() > 1 { 2 } else { 3 };
            for pass in 0..passes {
                for index in pool.worker_attempt_order() {
                    let worker = &pool.workers[index];
                    match open_upstream_stream(worker, target, &self.config).await {
                        Ok(stream) => return Ok(Box::new(stream)),
                        Err((retryable, error)) => {
                            last_error = Some(error);
                            if !retryable {
                                return Err(last_error.take().expect("slipstream error"));
                            }
                            worker.cooldown_until_ms.store(
                                unix_millis().saturating_add(WORKER_FAILURE_COOLDOWN_MS),
                                Ordering::Relaxed,
                            );
                        }
                    }
                }
                if pass + 1 < passes {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            return Err(last_error.unwrap_or_else(|| {
                ConnectError::new("slipstream upstream", "no loopback SOCKS5 listener")
            }));
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let connection = self.connection().await?;
            let (send, recv) = timeout(QUIC_HANDSHAKE_TIMEOUT, connection.open_bi())
                .await
                .map_err(|_| ConnectError::new("slipstream stream", "open timed out"))?
                .map_err(|error| {
                    ConnectError::new("slipstream stream", format!("cannot open: {error}"))
                })?;
            // Upstream Slipstream pipes raw bytes: the server dials its own
            // configured target (its SOCKS5 listener), so there is no custom
            // destination header on the stream. Always run the RFC 1928
            // greeting and CONNECT, even without credentials, to match the
            // desktop daemon path and the server's expected byte stream.
            let mut stream = SlipStreamStream { send, recv };
            timeout(
                SLIPSTREAM_SOCKS_TIMEOUT,
                socks5_connect(
                    &mut stream,
                    &target.host,
                    target.port,
                    &self.config.socks_username,
                    &self.config.socks_password,
                ),
            )
            .await
            .map_err(|_| {
                ConnectError::new(
                    "slipstream socks5",
                    "upstream SOCKS5 handshake timed out waiting for the tunnel",
                )
            })?
            .map_err(|error| {
                ConnectError::new(
                    "slipstream socks5",
                    format!("upstream SOCKS5 handshake failed: {error}"),
                )
            })?;
            Ok(Box::new(stream))
        }
    }

    fn describe(&self) -> String {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            format!(
                "Slipstream picoquic {}/{}",
                self.config.congestion, self.config.domain
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            format!(
                "Slipstream quic+tls {}/{}",
                self.config.congestion, self.config.domain
            )
        }
    }

    fn counts_traffic(&self) -> bool {
        false
    }

    async fn shutdown(&self) {
        // Dropping the only daemon handle flips its shutdown flag, so a probe
        // instance (or a stopped route) never leaves a QUIC session behind.
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let _ = self.tunnel.lock().await.take();
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = self.connection.lock().await.take();
        }
    }
}

// Small helper: a `timeout` import alias keeps the connector code readable.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use tokio::time::timeout;

/// `Slipstream + SSH` (`QUIC + TLS + SSH`) outbound connector.
///
/// The chaining reuses the audited SSH route unchanged: the first connection
/// opens one bidirectional QUIC stream to the server-side SSH endpoint, exposes
/// it on a loopback TCP listener, and points an [`SshRoute`] at that listener.
/// Every proxied target then opens a `direct-tcpip` channel over the pooled SSH
/// session, so the traffic path is `DNS -> QUIC + TLS -> SSH -> target`.
pub struct SlipstreamSshConnector {
    core: SlipstreamConnector,
    ssh: AsyncMutex<Option<Arc<crate::core::ssh_tunnel::SshRoute>>>,
    /// Server-side SSH endpoint reached through the Slipstream tunnel.
    inner: Target,
    traffic: Arc<TrafficCounters>,
    log: Option<crate::core::ssh_tunnel::LogSink>,
    username: String,
    password: String,
    private_key_path: String,
    key_passphrase: String,
    /// The loopback bridge is rebuilt whenever the pooled SSH session dies.
    /// A synchronous mutex lets `Drop` stop it without an async context.
    bridge: Mutex<Option<BridgeHandle>>,
}

/// One loopback bridge: a listener task plus its shutdown switch.
struct BridgeHandle {
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Server-side SSH port reached through the Slipstream tunnel.
const INNER_SSH_PORT: u16 = 22;

impl SlipstreamSshConnector {
    pub(crate) fn new(
        profile: &crate::models::Profile,
        bind_ip: Option<std::net::Ipv4Addr>,
        traffic: Arc<TrafficCounters>,
        log: Option<crate::core::ssh_tunnel::LogSink>,
    ) -> Result<Self, String> {
        if profile.ssh_username.trim().is_empty() {
            return Err(String::from("Slipstream + SSH needs an SSH username"));
        }
        if profile.ssh_password.is_empty() && profile.ssh_private_key_path.trim().is_empty() {
            return Err(String::from(
                "Slipstream + SSH needs an SSH password or private key",
            ));
        }
        let core = SlipstreamConnector::new(profile, bind_ip, Arc::clone(&traffic), log.clone())?;
        let inner = Target::new("127.0.0.1", INNER_SSH_PORT).map_err(|error| error.to_string())?;
        Ok(Self {
            core,
            ssh: AsyncMutex::new(None),
            inner,
            traffic,
            log,
            username: profile.ssh_username.trim().to_owned(),
            password: profile.ssh_password.clone(),
            private_key_path: profile.ssh_private_key_path.trim().to_owned(),
            key_passphrase: profile.ssh_key_passphrase.clone(),
            bridge: Mutex::new(None),
        })
    }

    /// Establish (or reuse) the SSH session over a QUIC stream.
    ///
    /// The loopback bridge accepts repeatedly and opens a fresh QUIC stream per
    /// accepted connection, so the shared SSH route can transparently
    /// reconnect after the QUIC connection or the SSH session drops. A dead
    /// session is detected here and the bridge is rebuilt, which prevents the
    /// stale one-shot listener leak the first implementation had.
    async fn ssh_route(&self) -> Result<Arc<crate::core::ssh_tunnel::SshRoute>, ConnectError> {
        let mut guard = self.ssh.lock().await;
        if let Some(route) = guard.as_ref()
            && route.has_live_session().await
        {
            return Ok(Arc::clone(route));
        }
        // Drop the stale session and its bridge before building a new one.
        *guard = None;
        self.stop_bridge();

        let (bridge, bridge_port) = self.spawn_bridge().await?;
        let mut ssh_profile = self.ssh_profile_shape();
        ssh_profile.port = bridge_port;
        let route = match crate::core::ssh_tunnel::SshRoute::new(
            &ssh_profile,
            Arc::clone(&self.traffic),
            self.log.clone(),
        ) {
            Ok(route) => route,
            Err(error) => {
                // Never leave the listener task behind when the route cannot be
                // built (missing known_hosts, bad key path, ...).
                let _ = bridge.shutdown.send(true);
                bridge.task.abort();
                return Err(ConnectError::new("slipstream ssh", error));
            }
        };
        *self.bridge.lock().expect("slipstream bridge lock") = Some(bridge);
        let route = Arc::new(route);
        *guard = Some(Arc::clone(&route));
        Ok(route)
    }

    /// Bind the loopback bridge and spawn its accept loop.
    async fn spawn_bridge(&self) -> Result<(BridgeHandle, u16), ConnectError> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| {
                ConnectError::new(
                    "slipstream ssh bridge",
                    format!("cannot bind the loopback bridge: {error}"),
                )
            })?;
        let bridge_port = listener
            .local_addr()
            .map_err(|error| {
                ConnectError::new(
                    "slipstream ssh bridge",
                    format!("cannot read the loopback bridge address: {error}"),
                )
            })?
            .port();

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let core = Arc::new(SlipstreamConnector::new_from_config(
            Arc::clone(&self.core.config),
            Arc::clone(&self.traffic),
            self.log.clone(),
        ));
        let inner = self.inner.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => accepted,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                tune_loopback_socket(&socket);
                // One QUIC stream per accepted SSH connection.
                let Ok(mut tunnel) = core.connect(&inner).await else {
                    continue;
                };
                tokio::spawn(async move {
                    // Match the mixed listener: 16 KiB per direction keeps a
                    // busy SSH bridge inside the same per-stream budget.
                    let _ = tokio::io::copy_bidirectional_with_sizes(
                        &mut socket,
                        &mut tunnel,
                        16 * 1024,
                        16 * 1024,
                    )
                    .await;
                });
            }
        });
        Ok((
            BridgeHandle {
                shutdown: shutdown_tx,
                task,
            },
            bridge_port,
        ))
    }

    /// Stop the bridge task, if any. Safe to call from `Drop`.
    fn stop_bridge(&self) {
        if let Ok(mut guard) = self.bridge.lock()
            && let Some(bridge) = guard.take()
        {
            let _ = bridge.shutdown.send(true);
            bridge.task.abort();
        }
    }

    /// The SSH settings of a `Slipstream + SSH` profile expressed as the plain
    /// SSH shape the shared route expects (address/port are replaced by the
    /// loopback bridge).
    fn ssh_profile_shape(&self) -> crate::models::Profile {
        let mut profile = crate::models::Profile::new(
            0,
            crate::models::Protocol::Ssh,
            "Slipstream SSH",
            "127.0.0.1",
            0,
        );
        profile.ssh_username = self.username.clone();
        profile.ssh_password = self.password.clone();
        profile.ssh_private_key_path = self.private_key_path.clone();
        profile.ssh_key_passphrase = self.key_passphrase.clone();
        profile
    }
}

impl Drop for SlipstreamSshConnector {
    fn drop(&mut self) {
        self.stop_bridge();
    }
}

#[async_trait::async_trait]
impl OutboundConnector for SlipstreamSshConnector {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        let route = self.ssh_route().await?;
        OutboundConnector::connect(route.as_ref(), target).await
    }

    fn describe(&self) -> String {
        String::from("Slipstream quic+tls+ssh")
    }

    fn counts_traffic(&self) -> bool {
        false
    }

    async fn shutdown(&self) {
        // One measurement owns this connector: stop its bridge, drop the SSH
        // session, and close the underlying QUIC daemon immediately.
        self.stop_bridge();
        *self.ssh.lock().await = None;
        OutboundConnector::shutdown(&self.core).await;
    }
}
