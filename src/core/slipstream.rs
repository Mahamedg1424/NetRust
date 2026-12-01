//! Slipstream DNS framing: QUIC datagrams carried inside DNS queries.
//!
//! Slipstream tunnels a QUIC connection through DNS. Each QUIC datagram is
//! base64url-encoded, split into DNS labels, and appended to the authoritative
//! tunnel domain; the resulting name is queried as `TXT` at one of the
//! configured resolvers (or sent directly to the server in authoritative
//! mode). A DNS response carries the reverse direction as `TXT`
//! character-strings that are concatenated and base64url-decoded.
//!
//! The framing codec is complete and unit-tested, but the QUIC transport that
//! would consume it is not wired into the engine yet, so the encoder/decoder
//! are exercised only by tests for now.
//!
//! This module implements only the framing. The `quinn`/`rustls` endpoint and
//! the custom `AsyncUdpSocket` bridge that would use it are not wired into the
//! engine yet (see SPEC.md 7.9), so both Slipstream protocols are rejected by
//! the connector builder with an explicit error.

#![allow(dead_code)] // see the module note above

use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Maximum length of one DNS label.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum length of a fully qualified DNS name.
pub const MAX_NAME_LEN: usize = 253;
/// DNS record type for `TXT`.
const TYPE_TXT: u16 = 16;
/// DNS record type for `NULL`, also accepted on decode for raw payloads.
const TYPE_NULL: u16 = 10;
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

/// Split a QUIC datagram into base64url DNS labels (`63` characters each).
pub fn payload_labels(payload: &[u8]) -> Result<Vec<String>, SlipstreamError> {
    let encoded = URL_SAFE_NO_PAD.encode(payload);
    let labels = encoded
        .as_bytes()
        .chunks(MAX_LABEL_LEN)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>();
    Ok(labels)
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

    let mut packet = Vec::with_capacity(12 + name.len() + 4);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&FLAGS_QUERY.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    packet.extend_from_slice(&name);
    packet.extend_from_slice(&TYPE_TXT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(packet)
}

/// Encode a DNS response that carries `payload` in one `TXT` answer.
///
/// Used by the loopback tests and by a future in-process test server; the
/// authoritative server itself is out of scope for the client.
pub fn encode_response(id: u16, payload: &[u8]) -> Vec<u8> {
    let encoded = URL_SAFE_NO_PAD.encode(payload);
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
    URL_SAFE_NO_PAD
        .decode(&encoded)
        .map_err(|error| SlipstreamError::Malformed(format!("bad base64 payload: {error}")))
}

/// One `(resolver, packet)` pair ready to be sent by the transport.
pub fn encode_for_resolvers(
    id: u16,
    domain: &str,
    payload: &[u8],
) -> Result<Vec<u8>, SlipstreamError> {
    encode_query(id, domain, payload)
}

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
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x10, 0x00, 0x01]);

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
