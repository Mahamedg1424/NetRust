//! Bounded HTTP host checks for the Tools page.
//!
//! Every operation runs on the engine runtime and is wrapped in a five-second
//! wall-clock deadline. The Host Checker performs TCP, optional TLS (for
//! `https`), and reads a real HTTP response; profile latency pills use the
//! engine's separate two-phase tunnel RTT probe.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use meow_transport::tls::{TlsConfig, TlsLayer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use url::Url;

use crate::core::socket_protect;
use crate::models::{HostCheckMode, HostCheckResult};

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

/// A failed bounded probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    Timeout,
    Failed(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => formatter.write_str("timed out after 5 seconds"),
            Self::Failed(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Resolve a URL (or bare host) and execute a real HTTP HEAD request.
pub async fn check_host(
    target: &str,
    mode: HostCheckMode,
    proxy_port: u16,
) -> Result<HostCheckResult, ProbeError> {
    let parsed = parse_target(target)?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let started = Instant::now();
    let mut response = request_once(&parsed, mode, proxy_port, "HEAD", deadline).await?;

    // `HEAD` is only a preflight: some valid hosts answer 405 or 501 for it.
    // Retry once with GET on a fresh connection and a fresh budget, then read
    // the headers only, so a large body is never downloaded.
    if matches!(response.status, 405 | 501) {
        let retry_deadline = Instant::now() + PROBE_TIMEOUT;
        if let Ok(retried) = request_once(&parsed, mode, proxy_port, "GET", retry_deadline).await {
            response = retried;
        }
    }

    Ok(HostCheckResult {
        target: target.trim().to_owned(),
        mode,
        status: response.status,
        status_text: response.status_text,
        elapsed_ms: elapsed_ms(started),
        headers: response.headers,
    })
}

struct CheckTarget {
    host: String,
    port: u16,
    path: String,
    tls: bool,
}

impl CheckTarget {
    fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn host_header(&self) -> String {
        if (self.tls && self.port == 443) || (!self.tls && self.port == 80) {
            if self.host.contains(':') {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            }
        } else {
            self.authority()
        }
    }
}

fn parse_target(input: &str) -> Result<CheckTarget, ProbeError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ProbeError::Failed(String::from("enter a URL or host")));
    }
    let with_scheme = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let url = Url::parse(&with_scheme)
        .map_err(|error| ProbeError::Failed(format!("invalid probe URL: {error}")))?;
    let tls = match url.scheme() {
        "https" => true,
        "http" => false,
        scheme => {
            return Err(ProbeError::Failed(format!(
                "unsupported probe scheme {scheme}; use http or https"
            )));
        }
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProbeError::Failed(String::from(
            "probe URLs must not contain credentials",
        )));
    }
    let host = match url.host() {
        Some(url::Host::Domain(domain)) => domain.to_owned(),
        Some(url::Host::Ipv4(address)) => address.to_string(),
        Some(url::Host::Ipv6(address)) => address.to_string(),
        None => return Err(ProbeError::Failed(String::from("probe URL has no host"))),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ProbeError::Failed(String::from("probe URL has no port")))?;
    if port == 0 {
        return Err(ProbeError::Failed(String::from("probe port is zero")));
    }
    let mut path = if url.path().is_empty() {
        String::from("/")
    } else {
        url.path().to_owned()
    };
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok(CheckTarget {
        host,
        port,
        path,
        tls,
    })
}

async fn connect_tcp(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, ProbeError> {
    let addresses: Vec<SocketAddr> = if let Ok(address) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(address, port)]
    } else {
        let budget = remaining(deadline)?;
        timeout(budget, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| ProbeError::Timeout)?
            .map_err(|error| ProbeError::Failed(format!("DNS lookup failed: {error}")))?
            .collect()
    };
    if addresses.is_empty() {
        return Err(ProbeError::Failed(format!("no addresses for {host}")));
    }
    let mut last_error = None;
    for address in addresses {
        let budget = remaining(deadline)?;
        // Host checks dial the real endpoint; a mobile VPN must protect that
        // descriptor or the probe would be captured by its own TUN.
        let attempt = async move {
            if !socket_protect::protection_enabled() {
                return TcpStream::connect(address).await;
            }
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket_protect::guard_socket(&socket)?;
            socket.connect(address).await
        };
        match timeout(budget, attempt).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => return Err(ProbeError::Timeout),
        }
    }
    Err(ProbeError::Failed(match last_error {
        Some(error) => format!("TCP connect failed: {error}"),
        None => String::from("no TCP address could be reached"),
    }))
}

async fn open_stream(
    target: &CheckTarget,
    mode: HostCheckMode,
    proxy_port: u16,
    deadline: Instant,
) -> Result<TcpStream, ProbeError> {
    let (host, port) = match mode {
        HostCheckMode::Direct => (target.host.as_str(), target.port),
        HostCheckMode::ActiveProxy => ("127.0.0.1", proxy_port),
    };
    let mut stream = match connect_tcp(host, port, deadline).await {
        Ok(stream) => stream,
        Err(ProbeError::Timeout) => return Err(ProbeError::Timeout),
        Err(error) if mode == HostCheckMode::ActiveProxy => {
            return Err(ProbeError::Failed(format!(
                "active proxy is not listening on 127.0.0.1:{proxy_port}: {error}"
            )));
        }
        Err(error) => return Err(error),
    };
    stream
        .set_nodelay(true)
        .map_err(|error| ProbeError::Failed(format!("TCP_NODELAY failed: {error}")))?;
    if mode == HostCheckMode::ActiveProxy {
        let authority = target.authority();
        let request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        let budget = remaining(deadline)?;
        timeout(budget, stream.write_all(request.as_bytes()))
            .await
            .map_err(|_| ProbeError::Timeout)?
            .map_err(|error| ProbeError::Failed(format!("proxy CONNECT write failed: {error}")))?;
        let head = read_head(&mut stream, deadline).await?;
        let response = parse_response(&head)?;
        if response.status != 200 {
            return Err(ProbeError::Failed(format!(
                "active proxy CONNECT returned {}",
                response.status_text
            )));
        }
    }
    Ok(stream)
}

/// Perform one HTTP probe over a fresh connection (TLS when the target asks
/// for it) and return only the parsed response head.
async fn request_once(
    target: &CheckTarget,
    mode: HostCheckMode,
    proxy_port: u16,
    method: &str,
    deadline: Instant,
) -> Result<HttpResponse, ProbeError> {
    let mut stream = open_stream(target, mode, proxy_port, deadline).await?;
    if target.tls {
        let config = TlsConfig::new(target.host.clone());
        let layer = TlsLayer::new(&config)
            .map_err(|error| ProbeError::Failed(format!("TLS setup failed: {error}")))?;
        let budget = remaining(deadline)?;
        let mut tls = timeout(budget, layer.connect_typed(stream))
            .await
            .map_err(|_| ProbeError::Timeout)?
            .map_err(|error| {
                ProbeError::Failed(format!("TLS handshake failed: {}", error.into_transport()))
            })?;
        request_head(&mut tls, target, method, deadline).await
    } else {
        request_head(&mut stream, target, method, deadline).await
    }
}

async fn request_head<S>(
    stream: &mut S,
    target: &CheckTarget,
    method: &str,
    deadline: Instant,
) -> Result<HttpResponse, ProbeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: netrust/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        target.path,
        target.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    let budget = remaining(deadline)?;
    timeout(budget, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| ProbeError::Timeout)?
        .map_err(|error| ProbeError::Failed(format!("HTTP write failed: {error}")))?;
    let budget = remaining(deadline)?;
    timeout(budget, stream.flush())
        .await
        .map_err(|_| ProbeError::Timeout)?
        .map_err(|error| ProbeError::Failed(format!("HTTP flush failed: {error}")))?;
    let head = read_head(stream, deadline).await?;
    parse_response(&head)
}

async fn read_head<S>(stream: &mut S, deadline: Instant) -> Result<Vec<u8>, ProbeError>
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(position) = find_header_end(&head) {
            if position + 4 > MAX_HTTP_HEAD {
                return Err(ProbeError::Failed(String::from(
                    "HTTP response headers exceed 16 KiB",
                )));
            }
            head.truncate(position + 4);
            return Ok(head);
        }
        if head.len() >= MAX_HTTP_HEAD {
            return Err(ProbeError::Failed(String::from(
                "HTTP response headers exceed 16 KiB",
            )));
        }
        let remaining = remaining(deadline)?;
        let read = timeout(remaining, stream.read(&mut chunk))
            .await
            .map_err(|_| ProbeError::Timeout)?
            .map_err(|error| ProbeError::Failed(format!("HTTP read failed: {error}")))?;
        if read == 0 {
            return Err(ProbeError::Failed(String::from(
                "connection closed before HTTP headers",
            )));
        }
        head.extend_from_slice(&chunk[..read]);
    }
}

struct HttpResponse {
    status: u16,
    status_text: String,
    headers: Vec<(String, String)>,
}

fn parse_response(head: &[u8]) -> Result<HttpResponse, ProbeError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ProbeError::Failed(String::from("HTTP response has no status line")))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(ProbeError::Failed(String::from("invalid HTTP status line")));
    }
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| ProbeError::Failed(String::from("invalid HTTP status code")))?;
    let reason = parts.next().unwrap_or_default().trim();
    let status_text = if reason.is_empty() {
        status.to_string()
    } else {
        format!("{status} {reason}")
    };
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    Ok(HttpResponse {
        status,
        status_text,
        headers,
    })
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn remaining(deadline: Instant) -> Result<Duration, ProbeError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(ProbeError::Timeout)
    } else {
        Ok(remaining)
    }
}

fn elapsed_ms(started: Instant) -> u32 {
    u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_urls_and_bare_hosts() {
        let target = parse_target("https://example.com/path?q=1").expect("url");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/path?q=1");
        assert!(target.tls);

        let target = parse_target("example.com").expect("bare host");
        assert_eq!(target.port, 443);
        assert!(target.tls);

        let target = parse_target("http://[::1]:8080/").expect("ipv6");
        assert_eq!(target.host, "::1");
        assert_eq!(target.port, 8080);
        assert!(!target.tls);
    }

    #[test]
    fn rejects_non_http_schemes_and_credentials() {
        assert!(parse_target("ftp://example.com").is_err());
        assert!(parse_target("https://user:pass@example.com").is_err());
    }

    #[test]
    fn parses_status_and_headers() {
        let response =
            parse_response(b"HTTP/1.1 204 No Content\r\nServer: test\r\n\r\n").expect("response");
        assert_eq!(response.status, 204);
        assert_eq!(response.status_text, "204 No Content");
        assert_eq!(
            response.headers,
            vec![(String::from("server"), String::from("test"))]
        );
    }

    #[tokio::test]
    async fn host_check_retries_head_with_get_on_405() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let mut methods = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut request = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let read = stream.read(&mut chunk).await.expect("read");
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                methods.push(first_line.clone());
                let reply: &[u8] = if first_line.starts_with("HEAD ") {
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nX-Probe: get\r\n\r\n"
                };
                stream.write_all(reply).await.expect("write");
            }
            methods
        });
        let result = check_host(
            &format!("http://127.0.0.1:{port}/health"),
            HostCheckMode::Direct,
            0,
        )
        .await
        .expect("check should succeed after the GET retry");
        assert_eq!(result.status, 200);
        assert!(
            result
                .headers
                .iter()
                .any(|(name, value)| name == "x-probe" && value == "get"),
            "headers were {:?}",
            result.headers
        );
        let methods = server.await.expect("server task");
        assert_eq!(methods.len(), 2, "exactly one retry: {methods:?}");
        assert!(methods[0].starts_with("HEAD /health"));
        assert!(methods[1].starts_with("GET /health"));
    }

    #[tokio::test]
    async fn host_check_reads_a_real_http_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let read = stream.read(&mut chunk).await.expect("read");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nServer: local-test\r\nX-Probe: yes\r\n\r\n")
                .await
                .expect("write");
        });
        let result = check_host(
            &format!("http://127.0.0.1:{port}/health"),
            HostCheckMode::Direct,
            0,
        )
        .await
        .expect("host check");
        assert_eq!(result.status, 204);
        assert_eq!(result.status_text, "204 No Content");
        assert!(
            result
                .headers
                .iter()
                .any(|(name, value)| name == "x-probe" && value == "yes")
        );
        server.await.expect("server task");
    }
}
