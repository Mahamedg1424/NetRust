//! Minimal blocking HTTPS text fetcher for built-in feature feeds.
//!
//! Free Nodes resolves subscription pages and feeds over HTTPS. The engine
//! already links Rustls for the update client, so feature fetchers share that
//! backend instead of adding a second HTTP stack. Calls are blocking and must
//! run on a worker thread, never on the egui or Android UI thread.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::StreamOwned;
use url::Url;

const MAX_REDIRECTS: u8 = 6;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Bound on one chunk-size line so a hostile feed cannot make `read_line`
/// allocate without limit before the socket timeout fires.
const MAX_CHUNK_LINE_BYTES: usize = 1024;

#[derive(Clone, Copy)]
struct Timeouts {
    connect: Duration,
    io: Duration,
}

static TLS_CONFIG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();

/// Fetch one HTTPS URL with a caller-provided connect and socket timeout.
pub(crate) fn get_text_with_timeout(
    url: &str,
    user_agent: &str,
    accept: &str,
    accept_language: Option<&str>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, String> {
    get_text_inner(
        url,
        user_agent,
        accept,
        accept_language,
        max_bytes,
        Timeouts {
            connect: timeout,
            io: timeout,
        },
        false,
        0,
    )
}

/// Fetch an HTTPS URL with independent connect/read deadlines and keep at
/// most `max_bytes` of the body, cutting at the last complete line.
pub(crate) fn get_text_prefix_with_timeout(
    url: &str,
    user_agent: &str,
    accept: &str,
    accept_language: Option<&str>,
    max_bytes: usize,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<String, String> {
    get_text_inner(
        url,
        user_agent,
        accept,
        accept_language,
        max_bytes,
        Timeouts {
            connect: connect_timeout,
            io: read_timeout,
        },
        true,
        0,
    )
}

fn get_text_inner(
    url: &str,
    user_agent: &str,
    accept: &str,
    accept_language: Option<&str>,
    max_bytes: usize,
    timeouts: Timeouts,
    truncate: bool,
    redirects: u8,
) -> Result<String, String> {
    if redirects > MAX_REDIRECTS {
        return Err(String::from("feed redirected too many times"));
    }
    let parsed = Url::parse(url).map_err(|_| String::from("invalid feed URL"))?;
    if parsed.scheme() != "https" {
        return Err(String::from("feed URL must use HTTPS"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| String::from("feed URL has no host"))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let mut path = parsed.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let host_header = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\nAccept: {accept}\r\n"
    );
    if let Some(language) = accept_language {
        request.push_str(&format!("Accept-Language: {language}\r\n"));
    }
    request.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");

    let mut stream = connect_tls(host, port, timeouts)?;
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("could not send the feed request: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("could not send the feed request: {error}"))?;

    let mut buffered = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(end) = buffered.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end;
        }
        if buffered.len() > MAX_HEADER_BYTES {
            return Err(String::from("feed response headers are too large"));
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("could not read the feed response: {error}"))?;
        if read == 0 {
            return Err(String::from("feed server closed before sending headers"));
        }
        buffered.extend_from_slice(&chunk[..read]);
    };

    let head = String::from_utf8_lossy(&buffered[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| String::from("feed server sent an empty response"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| String::from("feed server sent an invalid status"))?;

    let mut content_length = None;
    let mut chunked = false;
    let mut location = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => content_length = value.parse::<u64>().ok(),
            "transfer-encoding" => {
                chunked = value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"));
            }
            "location" => location = Some(value.to_owned()),
            _ => {}
        }
    }

    if (300..400).contains(&status) {
        let location = location.ok_or_else(|| String::from("feed redirect had no location"))?;
        let next = parsed
            .join(&location)
            .map_err(|_| String::from("feed redirect was invalid"))?;
        return get_text_inner(
            next.as_str(),
            user_agent,
            accept,
            accept_language,
            max_bytes,
            timeouts,
            truncate,
            redirects + 1,
        );
    }
    if !(200..300).contains(&status) {
        return Err(format!("feed server returned HTTP {status}"));
    }

    let pending = buffered.split_off(header_end + 4);
    let chain = std::io::Cursor::new(pending).chain(stream);
    let mut reader = BufReader::new(chain);
    let body = if chunked {
        read_chunked(&mut reader, max_bytes, truncate)?
    } else {
        read_limited(&mut reader, content_length, max_bytes, truncate)?
    };
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn read_limited(
    reader: &mut impl Read,
    content_length: Option<u64>,
    max_bytes: usize,
    truncate: bool,
) -> Result<Vec<u8>, String> {
    let expected = content_length.unwrap_or(u64::MAX);
    let hard_limit = if truncate {
        max_bytes.saturating_add(1)
    } else {
        max_bytes
    };
    let limit = expected.min(hard_limit as u64);
    let mut out = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let remaining = limit.saturating_sub(out.len() as u64);
        if remaining == 0 {
            break;
        }
        let want = remaining.min(buffer.len() as u64) as usize;
        let read = reader
            .read(&mut buffer[..want])
            .map_err(|error| format!("could not read the feed body: {error}"))?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&buffer[..read]);
    }
    if truncate {
        return Ok(truncate_feed_body(out, max_bytes));
    }
    if out.len() as u64 == limit && expected > limit {
        return Err(String::from("feed is larger than the accepted limit"));
    }
    Ok(out)
}

fn read_chunked(
    reader: &mut BufReader<impl Read>,
    max_bytes: usize,
    truncate: bool,
) -> Result<Vec<u8>, String> {
    let hard_limit = if truncate {
        max_bytes.saturating_add(1)
    } else {
        max_bytes
    };
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let read = reader
            .by_ref()
            .take((MAX_CHUNK_LINE_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|error| format!("could not read the feed chunk header: {error}"))?;
        if read > MAX_CHUNK_LINE_BYTES || !line.ends_with('\n') {
            return Err(String::from("feed sent an oversized chunk header"));
        }
        let size_text = line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        let size = usize::from_str_radix(&size_text, 16)
            .map_err(|_| String::from("feed sent an invalid chunk size"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > hard_limit {
            if truncate {
                let take = hard_limit.saturating_sub(out.len()).min(size);
                let start = out.len();
                out.resize(start + take, 0);
                reader
                    .read_exact(&mut out[start..])
                    .map_err(|error| format!("could not read the feed chunk: {error}"))?;
                break;
            }
            return Err(String::from("feed is larger than the accepted limit"));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|error| format!("could not read the feed chunk: {error}"))?;
        let mut terminator = [0u8; 2];
        reader
            .read_exact(&mut terminator)
            .map_err(|error| format!("could not read the feed chunk terminator: {error}"))?;
        if terminator != *b"\r\n" {
            return Err(String::from("feed sent an invalid chunk terminator"));
        }
    }
    if truncate {
        return Ok(truncate_feed_body(out, max_bytes));
    }
    Ok(out)
}

fn truncate_feed_body(mut body: Vec<u8>, max_bytes: usize) -> Vec<u8> {
    if body.len() <= max_bytes {
        return body;
    }
    body.truncate(max_bytes);
    match body.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => body.truncate(index),
        None => body.clear(),
    }
    body
}

fn connect_tls(
    host: &str,
    port: u16,
    timeouts: Timeouts,
) -> Result<StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let mut last_error = None;
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("could not resolve the feed host: {error}"))?;
    let mut tcp = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeouts.connect) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "could not connect to the feed host: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| String::from("no address"))
        )
    })?;
    tcp.set_read_timeout(Some(timeouts.io))
        .map_err(|error| format!("could not configure the feed socket: {error}"))?;
    tcp.set_write_timeout(Some(timeouts.io))
        .map_err(|error| format!("could not configure the feed socket: {error}"))?;

    let config = tls_config()?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| String::from("feed host name is invalid"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|error| format!("could not start the feed TLS session: {error}"))?;
    Ok(StreamOwned::new(connection, tcp))
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    TLS_CONFIG
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for certificate in native.certs {
                let _ = roots.add(certificate);
            }
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if roots.is_empty() {
                return None;
            }
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .ok()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Some(Arc::new(config))
        })
        .clone()
        .ok_or_else(|| String::from("HTTPS is unavailable: no trusted root certificates"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn chunked_reader_rejects_an_oversized_header_line() {
        let mut input = vec![b'a'; MAX_CHUNK_LINE_BYTES + 10];
        input.extend_from_slice(b"\r\n");
        let mut reader = BufReader::new(Cursor::new(input));
        assert!(read_chunked(&mut reader, 1024, false).is_err());
    }

    #[test]
    fn chunked_reader_rejects_an_invalid_terminator() {
        let mut reader = BufReader::new(Cursor::new(b"4\r\nabcdXX".to_vec()));
        assert!(read_chunked(&mut reader, 1024, false).is_err());
    }

    #[test]
    fn chunked_reader_accepts_a_valid_body() {
        let mut reader = BufReader::new(Cursor::new(b"4\r\nabcd\r\n0\r\n\r\n".to_vec()));
        assert_eq!(
            read_chunked(&mut reader, 1024, false)
                .expect("body")
                .as_slice(),
            b"abcd"
        );
    }
}
