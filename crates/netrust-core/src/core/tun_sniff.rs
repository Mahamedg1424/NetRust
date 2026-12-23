//! Destination-name sniffing for the TUN TCP forwarder.
//!
//! A TUN delivers raw IP packets, so a domain rule such as
//! `gemini.google.com -> Proxy (IPv4 only)` used to see only `142.250.x.y:443`
//! and could never match. The local listener is the only place the first
//! client bytes are visible before the tunnel is dialed, so it peeks a TLS
//! ClientHello SNI or an HTTP `Host` header and routes with that name.
//!
//! The peek is bounded: browsers send the ClientHello immediately, and a
//! connection that produces neither a TLS handshake nor an HTTP head within
//! [`SNIFF_TIMEOUT`] keeps the literal destination it arrived with.

use std::net::IpAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;

/// How long the forwarder waits for the first client bytes.
pub const SNIFF_TIMEOUT: Duration = Duration::from_millis(250);
/// Bytes peeked at once. A ClientHello with a post-quantum key share is still
/// well under this, and one HTTP head fits in a single segment.
const SNIFF_LIMIT: usize = 4 * 1024;
/// Poll interval while a ClientHello is split across segments.
const SNIFF_POLL: Duration = Duration::from_millis(5);
/// TLS handshake record type.
const TLS_HANDSHAKE: u8 = 0x16;
/// TLS ClientHello handshake type.
const TLS_CLIENT_HELLO: u8 = 0x01;
/// Extension carrying the server name.
const TLS_EXTENSION_SERVER_NAME: u16 = 0x0000;

/// Whether `host` is a literal address, i.e. a destination that carries no
/// domain a rule could match.
pub fn is_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// Extract a destination name from the first bytes of a client stream.
///
/// TLS is tried first because port 443 traffic is the case domain rules exist
/// for; anything else is treated as a possible HTTP head.
pub fn domain_from_initial_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.first() == Some(&TLS_HANDSHAKE) {
        return extract_sni(bytes);
    }
    extract_http_host(bytes)
}

/// Extract the SNI from a TLS ClientHello record.
pub fn extract_sni(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 5 || bytes[0] != TLS_HANDSHAKE {
        return None;
    }
    // bytes[1] carries the legacy record version; 0x03 covers TLS 1.0-1.3.
    if bytes[1] != 0x03 {
        return None;
    }
    if u16::from_be_bytes([bytes[3], bytes[4]]) == 0 {
        return None;
    }
    let record_length = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let record = bytes.get(5..5 + record_length)?;
    if record.len() < 4 || record.first() != Some(&TLS_CLIENT_HELLO) {
        return None;
    }
    let body_length = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
    let body = record.get(4..4 + body_length).or_else(|| record.get(4..))?;

    let mut offset = 0;
    offset += 2; // client_version
    offset += 32; // random
    let session_id_length = *body.get(offset)? as usize;
    offset += 1 + session_id_length;
    let cipher_suites_length = u16::from_be_bytes([*body.get(offset)?, *body.get(offset + 1)?]);
    offset += 2 + usize::from(cipher_suites_length);
    let compression_length = *body.get(offset)? as usize;
    offset += 1 + compression_length;
    let extensions_length = u16::from_be_bytes([*body.get(offset)?, *body.get(offset + 1)?]);
    offset += 2;
    let extensions = body.get(offset..offset + usize::from(extensions_length))?;

    let mut cursor = 0;
    while cursor + 4 <= extensions.len() {
        let extension_type = u16::from_be_bytes([extensions[cursor], extensions[cursor + 1]]);
        let extension_length =
            u16::from_be_bytes([extensions[cursor + 2], extensions[cursor + 3]]) as usize;
        cursor += 4;
        let data = extensions.get(cursor..cursor + extension_length)?;
        cursor += extension_length;
        if extension_type != TLS_EXTENSION_SERVER_NAME {
            continue;
        }
        // ServerNameList: list length, then (name_type, name length, name).
        let name_type = *data.get(2)?;
        let name_length = u16::from_be_bytes([*data.get(3)?, *data.get(4)?]) as usize;
        let name = data.get(5..5 + name_length)?;
        if name_type != 0 {
            // An unknown name type is not a host name.
            return None;
        }
        return validated_name(name);
    }
    None
}

/// Extract the `Host` header (or an absolute-form request target) from a plain
/// HTTP head.
pub fn extract_http_host(bytes: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(bytes).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    if let Some(target) = absolute_form_target(request_line)
        && let Some(name) = validated_name(target.as_bytes())
    {
        return Some(name);
    }
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }
        if let Some(valid) = validated_name(host_without_port(value).as_bytes()) {
            return Some(valid);
        }
    }
    None
}

/// `GET http://example.com/path HTTP/1.1` carries the authority in the request
/// line rather than in a `Host` header.
fn absolute_form_target(request_line: &str) -> Option<&str> {
    let mut parts = request_line.split(' ');
    parts.next()?; // method
    let target = parts.next()?;
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(rest)
        .rsplit('@')
        .next()
        .unwrap_or(rest);
    Some(host_without_port(authority))
}

/// Strip `:port` and IPv6 brackets so only the host name is validated.
fn host_without_port(value: &str) -> &str {
    let value = value.trim();
    if let Some(inner) = value.strip_prefix('[')
        && let Some((inner, _)) = inner.split_once(']')
    {
        return inner;
    }
    value
        .rsplit_once(':')
        .filter(|(_, port)| {
            !port.is_empty() && port.chars().all(|character| character.is_ascii_digit())
        })
        .map(|(host, _)| host)
        .unwrap_or(value)
}

/// Accept only a plausible DNS name, so a random TLS record or a garbage head
/// can never be used as a routing key.
fn validated_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let name = std::str::from_utf8(raw).ok()?.trim();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut label_length = 0usize;
    let mut labels = 0usize;
    for character in name.chars() {
        match character {
            '.' => {
                if label_length == 0 {
                    return None;
                }
                label_length = 0;
                labels += 1;
            }
            character
                if character.is_ascii_alphanumeric() || character == '-' || character == '_' =>
            {
                label_length += 1;
                if label_length > 63 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if label_length == 0 || labels == 0 || !name.is_ascii() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// Peek the first client bytes and return the destination name they carry.
///
/// `None` means the connection produced no usable name: the caller keeps the
/// literal destination it already has.
pub async fn peek_domain(stream: &TcpStream) -> Option<String> {
    let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
    let mut buffer = vec![0u8; SNIFF_LIMIT];
    let mut seen = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, stream.peek(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => {
                seen = read;
                if let Some(domain) = domain_from_initial_bytes(&buffer[..read]) {
                    return Some(domain);
                }
                if head_is_complete(&buffer[..read]) {
                    return None;
                }
                // The record may be split across segments; poll for the rest
                // until the sniff budget runs out.
                tokio::time::sleep(SNIFF_POLL).await;
            }
        }
    }
    if seen == 0 {
        None
    } else {
        domain_from_initial_bytes(&buffer[..seen])
    }
}

/// Whether the buffered head is already complete, so no more bytes are needed
/// to decide the destination name.
fn head_is_complete(bytes: &[u8]) -> bool {
    if bytes.first() == Some(&TLS_HANDSHAKE) {
        if bytes.len() < 5 {
            return false;
        }
        let record_length = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        return bytes.len() >= 5 + record_length;
    }
    bytes.windows(4).any(|window| window == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Build a TLS ClientHello record with (or without) a server name.
    fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(sni) = sni {
            let name = sni.as_bytes();
            let mut entry = Vec::new();
            entry.extend_from_slice(&[0x00, 0x00]); // server_name
            let mut data = Vec::new();
            data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            data.push(0x00); // host_name
            data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            data.extend_from_slice(name);
            entry.extend_from_slice(&(data.len() as u16).to_be_bytes());
            entry.extend_from_slice(&data);
            extensions.extend_from_slice(&entry);
        }
        // An unrelated extension keeps the offsets realistic.
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x0a, 0x0a]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0x00); // empty session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // one cipher suite
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(TLS_CLIENT_HELLO);
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(TLS_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_the_client_hello_sni() {
        let hello = client_hello(Some("gemini.google.com"));
        assert_eq!(extract_sni(&hello), Some(String::from("gemini.google.com")));
        assert_eq!(
            domain_from_initial_bytes(&hello),
            Some(String::from("gemini.google.com"))
        );
    }

    #[test]
    fn lowercases_the_sni() {
        let hello = client_hello(Some("Gemini.Google.COM"));
        assert_eq!(extract_sni(&hello), Some(String::from("gemini.google.com")));
    }

    #[test]
    fn ignores_hellos_without_a_server_name() {
        assert_eq!(extract_sni(&client_hello(None)), None);
    }

    #[test]
    fn refuses_truncated_or_invalid_records() {
        let hello = client_hello(Some("gemini.google.com"));
        for cut in [0usize, 3, 5, 9, 12, 20, hello.len() - 1] {
            assert_eq!(extract_sni(&hello[..cut]), None, "cut at {cut}");
        }
        let mut wrong_type = hello.clone();
        wrong_type[0] = 0x17; // application data, not a handshake
        assert_eq!(extract_sni(&wrong_type), None);

        let mut wrong_version = hello;
        wrong_version[1] = 0x02;
        assert_eq!(extract_sni(&wrong_version), None);

        // A handshake record shorter than its 4-byte handshake header must be
        // rejected instead of indexing past the record.
        let short_record = [TLS_HANDSHAKE, 0x03, 0x01, 0x00, 0x01, TLS_CLIENT_HELLO];
        assert_eq!(extract_sni(&short_record), None);
        let short_record = [
            TLS_HANDSHAKE,
            0x03,
            0x01,
            0x00,
            0x03,
            TLS_CLIENT_HELLO,
            0,
            0,
        ];
        assert_eq!(extract_sni(&short_record), None);
    }

    #[test]
    fn extracts_the_http_host_header() {
        let head = b"GET /u/3/app HTTP/1.1\r\nHost: Gemini.Google.com:443\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(
            extract_http_host(head),
            Some(String::from("gemini.google.com"))
        );
    }

    #[test]
    fn extracts_an_absolute_form_authority() {
        let head = b"GET http://aistudio.google.com:8080/app HTTP/1.1\r\n\r\n";
        assert_eq!(
            extract_http_host(head),
            Some(String::from("aistudio.google.com"))
        );
    }

    #[test]
    fn refuses_heads_without_a_usable_host() {
        assert_eq!(extract_http_host(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(
            extract_http_host(b"GET / HTTP/1.1\r\nHost: not a host\r\n\r\n"),
            None
        );
        assert_eq!(extract_http_host(b"GET / HTTP/1.1\r\nHost: \r\n\r\n"), None);
        assert_eq!(extract_http_host(&[0xff, 0xfe, 0xfd]), None);
    }

    #[test]
    fn literal_destinations_are_recognized() {
        assert!(is_literal("142.250.185.78"));
        assert!(is_literal("2a00:1450:4001:80f::200e"));
        assert!(!is_literal("gemini.google.com"));
    }

    #[tokio::test]
    async fn peek_reads_a_client_hello_without_consuming_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let mut client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let (server, _) = listener.accept().await.expect("accept");
        client
            .write_all(&client_hello(Some("bard.google.com")))
            .await
            .expect("write hello");
        assert_eq!(
            peek_domain(&server).await,
            Some(String::from("bard.google.com"))
        );

        // The peek must not swallow the bytes the relay needs to forward.
        let mut buffer = [0u8; 5];
        let mut server = server;
        tokio::io::AsyncReadExt::read_exact(&mut server, &mut buffer)
            .await
            .expect("relay still sees the ClientHello");
        assert_eq!(buffer[0], TLS_HANDSHAKE);
    }

    #[tokio::test]
    async fn peek_gives_up_on_a_silent_client_and_keeps_the_literal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let silence = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let (server, _) = listener.accept().await.expect("accept");
        let started = std::time::Instant::now();
        assert_eq!(peek_domain(&server).await, None);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the sniff must be bounded by the 250ms budget"
        );
        drop(silence);
    }
}
