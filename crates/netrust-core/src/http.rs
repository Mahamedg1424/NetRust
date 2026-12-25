//! Minimal blocking HTTPS text fetcher for built-in feature feeds.
//!
//! Free Nodes resolves subscription pages and feeds over HTTPS. The engine
//! already links Rustls for the update client, so feature fetchers share that
//! backend instead of adding a second HTTP stack. Calls are blocking and must
//! run on a worker thread, never on the egui or Android UI thread.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::StreamOwned;
use url::Url;

const MAX_REDIRECTS: u8 = 6;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Bound on one chunk-size line so a hostile feed cannot make `read_line`
/// allocate without limit before the socket timeout fires.
const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Linux/Android `SO_RCVTIMEO` reports EAGAIN as `WouldBlock` ("Try again (os
/// error 11)"). Normalize both socket timeout kinds into one clear message.
const FEED_READ_TIMEOUT_MESSAGE: &str = "request timed out while reading feed";
const FEED_WRITE_TIMEOUT_MESSAGE: &str = "request timed out while sending feed request";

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
        Instant::now() + timeout.saturating_mul(2),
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
        Instant::now() + connect_timeout + read_timeout.saturating_mul(2),
        true,
        0,
    )
}

/// Fetch a non-truncated body bounded by one absolute wall-clock deadline in
/// addition to the per-read socket timeout.
pub(crate) fn get_text_before_deadline(
    url: &str,
    user_agent: &str,
    accept: &str,
    accept_language: Option<&str>,
    max_bytes: usize,
    connect_timeout: Duration,
    read_timeout: Duration,
    deadline: Instant,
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
        deadline,
        false,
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
    deadline: Instant,
    truncate: bool,
    redirects: u8,
) -> Result<String, String> {
    if redirects > MAX_REDIRECTS {
        return Err(String::from("feed redirected too many times"));
    }
    if Instant::now() >= deadline {
        return Err(FEED_READ_TIMEOUT_MESSAGE.to_owned());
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
    let request = build_request(&path, &host_header, user_agent, accept, accept_language);

    let stream = connect_tls(host, port, timeouts, deadline)?;
    match exchange(stream, request.as_bytes(), max_bytes, truncate, deadline)? {
        ExchangeOutcome::Complete(text) => Ok(text),
        ExchangeOutcome::Redirect(location) => {
            let next = parsed
                .join(&location)
                .map_err(|_| String::from("feed redirect was invalid"))?;
            get_text_inner(
                next.as_str(),
                user_agent,
                accept,
                accept_language,
                max_bytes,
                timeouts,
                deadline,
                truncate,
                redirects + 1,
            )
        }
    }
}

fn build_request(
    path: &str,
    host_header: &str,
    user_agent: &str,
    accept: &str,
    accept_language: Option<&str>,
) -> String {
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\nAccept: {accept}\r\n"
    );
    if let Some(language) = accept_language {
        request.push_str(&format!("Accept-Language: {language}\r\n"));
    }
    request.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    request
}

enum ExchangeOutcome {
    Complete(String),
    Redirect(String),
}

fn exchange<S: Read + Write>(
    mut stream: S,
    request: &[u8],
    max_bytes: usize,
    truncate: bool,
    deadline: Instant,
) -> Result<ExchangeOutcome, String> {
    stream.write_all(request).map_err(map_write_error)?;
    stream.flush().map_err(map_write_error)?;

    let mut buffered = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(end) = buffered.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end;
        }
        if buffered.len() > MAX_HEADER_BYTES {
            return Err(String::from("feed response headers are too large"));
        }
        if Instant::now() >= deadline {
            return Err(FEED_READ_TIMEOUT_MESSAGE.to_owned());
        }
        let read = read_feed(&mut stream, &mut chunk)
            .map_err(|error| map_feed_read_error("response", error))?;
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
        return location
            .map(ExchangeOutcome::Redirect)
            .ok_or_else(|| String::from("feed redirect had no location"));
    }
    if !(200..300).contains(&status) {
        return Err(format!("feed server returned HTTP {status}"));
    }

    let pending = buffered.split_off(header_end + 4);
    let chain = io::Cursor::new(pending).chain(stream);
    let mut reader = BufReader::new(chain);
    let body = if chunked {
        read_chunked(&mut reader, max_bytes, truncate)?
    } else {
        read_limited(&mut reader, content_length, max_bytes, truncate)?
    };
    Ok(ExchangeOutcome::Complete(
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

fn map_write_error(error: io::Error) -> String {
    if is_timeout_error(&error) {
        FEED_WRITE_TIMEOUT_MESSAGE.to_owned()
    } else {
        format!("could not send the feed request: {error}")
    }
}

fn map_feed_read_error(context: &str, error: io::Error) -> String {
    if is_timeout_error(&error) {
        FEED_READ_TIMEOUT_MESSAGE.to_owned()
    } else {
        format!("could not read the feed {context}: {error}")
    }
}

fn timeout_io_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

fn is_timeout_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ) || error.raw_os_error() == Some(11)
}

fn read_feed<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if is_timeout_error(&error) => {
                return Err(timeout_io_error(FEED_READ_TIMEOUT_MESSAGE));
            }
            other => return other,
        }
    }
}

/// TCP stream wrapper that refreshes `SO_RCVTIMEO`/`SO_SNDTIMEO` on every
/// syscall to the smaller of the per-I/O timeout and the remaining absolute
/// deadline. Zero-duration socket timeouts mean "infinite" on Linux, so the
/// timeout is always clamped to at least one millisecond.
struct TimedTcpStream {
    inner: TcpStream,
    io_timeout: Duration,
    deadline: Instant,
}

impl TimedTcpStream {
    fn timeout_for(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_io_error(FEED_READ_TIMEOUT_MESSAGE));
        }
        Ok(self.io_timeout.min(remaining).max(Duration::from_millis(1)))
    }
}

impl Read for TimedTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let timeout = self.timeout_for()?;
            self.inner.set_read_timeout(Some(timeout))?;
            match self.inner.read(buf) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if is_timeout_error(&error) => {
                    return Err(timeout_io_error(FEED_READ_TIMEOUT_MESSAGE));
                }
                other => return other,
            }
        }
    }
}

impl Write for TimedTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let timeout = self.timeout_for()?;
            self.inner.set_write_timeout(Some(timeout))?;
            match self.inner.write(buf) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if is_timeout_error(&error) => {
                    return Err(timeout_io_error(FEED_WRITE_TIMEOUT_MESSAGE));
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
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
    let mut timed_out_after_data = false;
    loop {
        let remaining = limit.saturating_sub(out.len() as u64);
        if remaining == 0 {
            break;
        }
        let want = remaining.min(buffer.len() as u64) as usize;
        let read = match read_feed(reader, &mut buffer[..want]) {
            Ok(read) => read,
            Err(error)
                if content_length.is_none()
                    && !out.is_empty()
                    && (is_timeout_error(&error)
                        || error.kind() == io::ErrorKind::UnexpectedEof) =>
            {
                timed_out_after_data = is_timeout_error(&error);
                break;
            }
            Err(error) => return Err(map_feed_read_error("body", error)),
        };
        if read == 0 {
            break;
        }
        out.extend_from_slice(&buffer[..read]);
    }
    // An EOF-delimited server that ignores `Connection: close` can leave the
    // socket open after sending the body. Once idle timeout proves it is idle,
    // keep the complete lines already received instead of failing the feed.
    if timed_out_after_data && !out.ends_with(b"\n") {
        if let Some(last_newline) = out.iter().rposition(|byte| *byte == b'\n') {
            out.truncate(last_newline + 1);
        }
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
            .map_err(|error| map_feed_read_error("chunk header", error))?;
        if read > MAX_CHUNK_LINE_BYTES || !line.ends_with('\n') {
            if read == 0 && !out.is_empty() {
                break;
            }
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
            // Stop immediately at the terminal chunk instead of reading
            // trailers until the socket idle timeout fires.
            break;
        }
        if out.len().saturating_add(size) > hard_limit {
            if truncate {
                let take = hard_limit.saturating_sub(out.len()).min(size);
                let start = out.len();
                out.resize(start + take, 0);
                if let Err(error) = reader.read_exact(&mut out[start..]) {
                    out.truncate(start);
                    if is_timeout_error(&error) && !out.is_empty() {
                        break;
                    }
                    return Err(map_feed_read_error("chunk", error));
                }
                break;
            }
            return Err(String::from("feed is larger than the accepted limit"));
        }
        let start = out.len();
        out.resize(start + size, 0);
        if let Err(error) = reader.read_exact(&mut out[start..]) {
            out.truncate(start);
            if is_timeout_error(&error) && !out.is_empty() {
                break;
            }
            return Err(map_feed_read_error("chunk", error));
        }
        let mut terminator = [0u8; 2];
        if let Err(error) = reader.read_exact(&mut terminator) {
            if is_timeout_error(&error) && !out.is_empty() {
                break;
            }
            return Err(map_feed_read_error("chunk terminator", error));
        }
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
    deadline: Instant,
) -> Result<StreamOwned<rustls::ClientConnection, TimedTcpStream>, String> {
    let mut last_error = None;
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("could not resolve the feed host: {error}"))?;
    let mut tcp = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_error = Some(timeout_io_error(FEED_READ_TIMEOUT_MESSAGE));
            break;
        }
        let connect_timeout = timeouts
            .connect
            .min(remaining)
            .max(Duration::from_millis(1));
        match TcpStream::connect_timeout(&address, connect_timeout) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        let detail = last_error
            .map(|error| map_socket_connect_error(error))
            .unwrap_or_else(|| String::from("no address"));
        format!("could not connect to the feed host: {detail}")
    })?;
    let _ = tcp.set_nodelay(true);
    let initial_timeout = timeouts
        .io
        .min(deadline.saturating_duration_since(Instant::now()))
        .max(Duration::from_millis(1));
    tcp.set_read_timeout(Some(initial_timeout))
        .map_err(|error| format!("could not configure the feed socket: {error}"))?;
    tcp.set_write_timeout(Some(initial_timeout))
        .map_err(|error| format!("could not configure the feed socket: {error}"))?;

    let config = tls_config()?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| String::from("feed host name is invalid"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|error| format!("could not start the feed TLS session: {error}"))?;
    Ok(StreamOwned::new(
        connection,
        TimedTcpStream {
            inner: tcp,
            io_timeout: timeouts.io,
            deadline,
        },
    ))
}

fn map_socket_connect_error(error: io::Error) -> String {
    if is_timeout_error(&error) {
        String::from("connection timed out")
    } else {
        error.to_string()
    }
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
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    struct InterruptedOnce<R> {
        inner: R,
        fired: bool,
    }

    impl<R: Read> Read for InterruptedOnce<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.fired {
                self.fired = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.inner.read(buf)
        }
    }

    fn spawn_one_shot_server(
        response: Vec<u8>,
        hold_open: Duration,
    ) -> (std::net::SocketAddr, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("local address");
        let (request_tx, request_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while request.len() < 8192 {
                match socket.read(&mut byte) {
                    Ok(1) => {
                        request.push(byte[0]);
                        if request.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let _ = request_tx.send(String::from_utf8_lossy(&request).into_owned());
            if socket.write_all(&response).is_ok() {
                let _ = socket.flush();
            }
            thread::sleep(hold_open);
        });
        (address, request_rx)
    }

    fn exchange_tcp(
        address: std::net::SocketAddr,
        io_timeout: Duration,
        overall: Duration,
    ) -> Result<String, String> {
        let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(2)).expect("connect");
        let deadline = Instant::now() + overall;
        let stream = TimedTcpStream {
            inner: tcp,
            io_timeout,
            deadline,
        };
        let request = build_request("/", "example.com", "test-agent", "text/plain", None);
        match exchange(stream, request.as_bytes(), 1024, false, deadline)? {
            ExchangeOutcome::Complete(text) => Ok(text),
            ExchangeOutcome::Redirect(_) => Err(String::from("unexpected redirect")),
        }
    }

    #[test]
    fn request_sends_http11_connection_close() {
        let request = build_request("/feed?x=1", "example.com", "ua", "text/plain", None);
        assert!(request.starts_with("GET /feed?x=1 HTTP/1.1\r\n"));
        assert!(request.contains("\r\nConnection: close\r\n"));
    }

    #[test]
    fn interrupted_reads_retry_cleanly() {
        let mut reader = InterruptedOnce {
            inner: Cursor::new(b"hello".to_vec()),
            fired: false,
        };
        let mut buf = [0u8; 8];
        assert_eq!(read_feed(&mut reader, &mut buf).expect("read"), 5);
        assert_eq!(&buf[..5], b"hello");
    }

    #[test]
    fn content_length_and_chunked_bodies_finish_without_waiting_for_close() {
        let cases = [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nhello world",
                "hello world",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
                "hello",
            ),
        ];
        for (response, expected) in cases {
            let (address, requests) =
                spawn_one_shot_server(response.as_bytes().to_vec(), Duration::from_millis(800));
            let started = Instant::now();
            let body = exchange_tcp(address, Duration::from_millis(200), Duration::from_secs(2))
                .expect("body should complete before timeout");
            assert_eq!(body, expected);
            assert!(
                started.elapsed() < Duration::from_millis(700),
                "framed body waited for socket close: {:?}",
                started.elapsed()
            );
            let request = requests
                .recv_timeout(Duration::from_secs(1))
                .expect("request");
            assert!(request.contains("\r\nConnection: close\r\n"));
        }
    }

    #[test]
    fn eof_delimited_body_salvages_complete_lines_when_keep_alive_times_out() {
        let response = b"HTTP/1.1 200 OK\r\n\r\nvless://id@example.com:443#one\npartial";
        let (address, _) = spawn_one_shot_server(response.to_vec(), Duration::from_millis(600));
        let body = exchange_tcp(address, Duration::from_millis(120), Duration::from_secs(2))
            .expect("partial keep-alive body should use complete lines");
        assert!(body.contains("vless://id@example.com:443#one"));
        assert!(!body.contains("partial"));
    }

    #[test]
    fn socket_read_timeout_maps_eagain_to_clear_timeout_message() {
        let response = b"HTTP/1.1 200 OK\r\nContent-L".to_vec();
        let (address, _) = spawn_one_shot_server(response, Duration::from_millis(500));
        let error = exchange_tcp(address, Duration::from_millis(120), Duration::from_secs(2))
            .expect_err("stalled header read must time out");
        assert!(
            error.contains("request timed out while reading feed"),
            "{error}"
        );
        assert!(!error.contains("os error 11"), "{error}");
        assert!(!error.contains("Try again"), "{error}");
    }

    #[test]
    fn body_read_timeout_maps_wouldblock_without_raw_errno() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec();
        let (address, _) = spawn_one_shot_server(response, Duration::from_millis(500));
        let error = exchange_tcp(address, Duration::from_millis(120), Duration::from_secs(2))
            .expect_err("stalled body read must time out");
        assert_eq!(error, "request timed out while reading feed");
    }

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
