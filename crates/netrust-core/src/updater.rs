//! Release update metadata and verified update downloads.
//!
//! The desktop shell and the Android host read the same release manifest and
//! hash update artifacts before they are handed to the platform installer.
//! This module intentionally uses the blocking Rustls client already linked
//! into the engine instead of adding a second HTTP stack: update checks run on
//! a worker thread, never on the UI thread or an engine network task.

use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::StreamOwned;
use sha2::{Digest, Sha256};

/// Official NetRust Telegram channel shown in both applications.
pub const TELEGRAM_CHANNEL_URL: &str = "https://t.me/net_rust";
/// Release manifest published next to every tagged build.
pub const LATEST_MANIFEST_URL: &str =
    "https://github.com/Mahamedg1424/NetRust/releases/latest/download/latest.json";

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_UPDATE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_REDIRECTS: u8 = 6;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// One downloadable artifact from the release manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateAsset {
    /// HTTPS location of the artifact.
    pub url: String,
    /// Lowercase or uppercase hex SHA-256 digest.
    pub sha256: String,
}

/// Parsed latest.json release manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateManifest {
    /// Release version without a leading v.
    pub version: String,
    /// Monotonic Android version code for the same release.
    pub android_version_code: u64,
    /// Whether the host should force the update.
    pub mandatory: bool,
    /// Release notes shown in the update card.
    pub changelog: String,
    /// Linux desktop archive.
    pub linux: Option<UpdateAsset>,
    /// Windows desktop archive.
    pub windows: Option<UpdateAsset>,
    /// Android APK.
    pub android: Option<UpdateAsset>,
    /// Optional 32-bit ARM download alias for the same release.
    pub android_armv7: Option<UpdateAsset>,
}

/// Result of comparing the running version with the latest release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateCheck {
    /// Version reported by the running application.
    pub current_version: String,
    /// Latest version in the manifest.
    pub latest_version: String,
    /// True only when latest_version is strictly newer.
    pub update_available: bool,
    /// Whether the release is mandatory.
    pub mandatory: bool,
    /// Release notes for the available version.
    pub changelog: String,
    /// Platform artifact URL; empty when the app is up to date.
    pub download_url: String,
    /// Expected SHA-256 for download_url; empty when up to date.
    pub sha256: String,
}

/// Numeric major.minor.patch version used for update ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

/// Parse a strict three-component version, accepting one leading v.
///
/// Pre-release and build metadata suffixes are rejected so a malformed
/// manifest cannot make a string compare decide whether to replace the binary.
pub fn parse_version(input: &str) -> Result<Version, String> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let mut parts = trimmed.split('.');
    let major = parse_component(parts.next(), "major")?;
    let minor = parse_component(parts.next(), "minor")?;
    let patch = parse_component(parts.next(), "patch")?;
    if parts.next().is_some() {
        return Err(String::from("version must have exactly three components"));
    }
    Ok(Version {
        major,
        minor,
        patch,
    })
}

fn parse_component(part: Option<&str>, name: &str) -> Result<u64, String> {
    let part = part.ok_or_else(|| format!("version is missing its {name} component"))?;
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("version {name} must be numeric"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("version {name} is too large"))
}

/// True when candidate is strictly newer than current.
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, String> {
    Ok(parse_version(candidate)? > parse_version(current)?)
}

/// Fetch and parse the latest release manifest.
pub fn fetch_update_manifest() -> Result<UpdateManifest, String> {
    let mut body = open_body(LATEST_MANIFEST_URL)?;
    let bytes = body.read_limited(MAX_MANIFEST_BYTES)?;
    parse_manifest(&bytes)
}

/// Decode a latest.json document and validate its fixed fields.
pub fn parse_manifest(bytes: &[u8]) -> Result<UpdateManifest, String> {
    #[derive(serde::Deserialize)]
    struct RawManifest {
        version: String,
        #[serde(default)]
        android_version_code: u64,
        #[serde(default)]
        mandatory: bool,
        #[serde(default)]
        changelog: String,
        #[serde(default)]
        linux: Option<RawAsset>,
        #[serde(default)]
        windows: Option<RawAsset>,
        #[serde(default)]
        android: Option<RawAsset>,
        #[serde(default)]
        android_armv7: Option<RawAsset>,
    }

    #[derive(serde::Deserialize)]
    struct RawAsset {
        url: String,
        sha256: String,
    }

    fn asset(raw: RawAsset) -> Result<UpdateAsset, String> {
        let url = raw.url.trim();
        if !url.starts_with("https://") {
            return Err(String::from("update artifact URL must use HTTPS"));
        }
        let sha256 = raw.sha256.trim();
        if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(String::from(
                "update artifact SHA-256 must be 64 hex characters",
            ));
        }
        Ok(UpdateAsset {
            url: url.to_owned(),
            sha256: sha256.to_ascii_lowercase(),
        })
    }

    let raw: RawManifest = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid update manifest: {error}"))?;
    let version = raw.version.trim();
    parse_version(version)?;
    Ok(UpdateManifest {
        version: version.strip_prefix('v').unwrap_or(version).to_owned(),
        android_version_code: raw.android_version_code,
        mandatory: raw.mandatory,
        changelog: raw.changelog.trim().to_owned(),
        linux: raw.linux.map(asset).transpose()?,
        windows: raw.windows.map(asset).transpose()?,
        android: raw.android.map(asset).transpose()?,
        android_armv7: raw.android_armv7.map(asset).transpose()?,
    })
}

/// Check the manifest against the running version for this build's platform.
pub fn check_for_update(current_version: &str) -> Result<UpdateCheck, String> {
    let manifest = fetch_update_manifest()?;
    check_for_update_in(current_version, &manifest)
}

/// Run a launch-time update check without surfacing network failures.
///
/// Manual checks call [`check_for_update`] so the UI can explain a failure.
/// This wrapper returns `None` and logs a debug line instead, keeping startup
/// resilient to offline machines and blocked GitHub access.
pub fn check_for_update_silent(current_version: &str) -> Option<UpdateCheck> {
    match check_for_update(current_version) {
        Ok(check) => Some(check),
        Err(error) => {
            eprintln!("[UPDATE][debug] silent update check failed: {error}");
            None
        }
    }
}

/// Compare a running version with an already-fetched manifest.
pub fn check_for_update_in(
    current_version: &str,
    manifest: &UpdateManifest,
) -> Result<UpdateCheck, String> {
    let newer = is_newer_version(current_version, &manifest.version)?;
    if !newer {
        return Ok(UpdateCheck {
            current_version: current_version.trim().trim_start_matches('v').to_owned(),
            latest_version: manifest.version.clone(),
            update_available: false,
            mandatory: manifest.mandatory,
            changelog: manifest.changelog.clone(),
            download_url: String::new(),
            sha256: String::new(),
        });
    }
    let asset = platform_asset(manifest)
        .ok_or_else(|| String::from("the latest release has no package for this platform"))?;
    Ok(UpdateCheck {
        current_version: current_version.trim().trim_start_matches('v').to_owned(),
        latest_version: manifest.version.clone(),
        update_available: true,
        mandatory: manifest.mandatory,
        changelog: manifest.changelog.clone(),
        download_url: asset.url.clone(),
        sha256: asset.sha256.clone(),
    })
}

fn platform_asset(manifest: &UpdateManifest) -> Option<&UpdateAsset> {
    #[cfg(target_os = "android")]
    {
        manifest.android.as_ref()
    }
    #[cfg(target_os = "linux")]
    {
        manifest.linux.as_ref()
    }
    #[cfg(windows)]
    {
        manifest.windows.as_ref()
    }
    // Other desktop targets keep the Windows archive as the historical
    // fallback; no shipped build currently uses this branch.
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    {
        manifest.windows.as_ref()
    }
}

/// Download an update without progress reporting.
pub fn download_verified_update(
    url: &str,
    expected_sha256: &str,
    dest_path: &Path,
) -> Result<u64, String> {
    download_verified_update_with_progress(url, expected_sha256, dest_path, |_, _| {})
}

/// Stream an update to dest_path, reporting bytes, and accept it only after
/// its SHA-256 matches expected_sha256.
///
/// The file is written to a sibling .part path and renamed only after the
/// digest check, so an interrupted or tampered download never replaces a
/// previously verified artifact.
pub fn download_verified_update_with_progress(
    url: &str,
    expected_sha256: &str,
    dest_path: &Path,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    let expected = normalize_sha256(expected_sha256)?;
    let parent = dest_path
        .parent()
        .ok_or_else(|| String::from("update destination has no parent directory"))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("could not create the update directory: {error}"))?;
    let file_name = dest_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| String::from("update destination has no file name"))?;
    let part_path = parent.join(format!("{file_name}.part"));
    let _ = fs::remove_file(&part_path);

    let mut body = open_body(url)?;
    let total = body.content_length();
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|error| format!("could not create the update file: {error}"))?;
    let mut writer = BufWriter::new(file);
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    progress(0, total);

    let result = (|| -> Result<(), String> {
        loop {
            let read = body
                .read(&mut buffer)
                .map_err(|err| format!("Failed reading update stream: {err}"))?;
            if read == 0 {
                break;
            }
            written = written
                .checked_add(read as u64)
                .ok_or_else(|| String::from("update is too large"))?;
            if written > MAX_UPDATE_BYTES {
                return Err(String::from("update exceeds the maximum accepted size"));
            }
            hasher.update(&buffer[..read]);
            writer
                .write_all(&buffer[..read])
                .map_err(|error| format!("could not write the update file: {error}"))?;
            progress(written, total);
        }
        writer
            .flush()
            .map_err(|error| format!("could not flush the update file: {error}"))?;
        let digest = hasher.finalize();
        if format!("{digest:x}") != expected {
            return Err(String::from("update SHA-256 verification failed"));
        }
        Ok(())
    })();

    if let Err(error) = result {
        drop(writer);
        let _ = fs::remove_file(&part_path);
        return Err(error);
    }
    let file = writer
        .into_inner()
        .map_err(|error| format!("could not finish the update file: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("could not sync the update file: {error}"))?;
    drop(file);
    if dest_path.exists() {
        fs::remove_file(dest_path)
            .map_err(|error| format!("could not replace the previous update file: {error}"))?;
    }
    fs::rename(&part_path, dest_path)
        .map_err(|error| format!("could not finalize the update file: {error}"))?;
    Ok(written)
}

fn normalize_sha256(input: &str) -> Result<String, String> {
    let value = input.trim();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(String::from("expected SHA-256 must be 64 hex characters"));
    }
    Ok(value.to_ascii_lowercase())
}

struct BodyStream {
    stream: StreamOwned<rustls::ClientConnection, TcpStream>,
    buffered: Vec<u8>,
    pending: usize,
    content_length: Option<u64>,
    remaining: Option<u64>,
    chunked: bool,
    chunk_remaining: u64,
    chunk_data: bool,
    done: bool,
}

impl BodyStream {
    fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    fn read_limited(&mut self, limit: u64) -> Result<Vec<u8>, String> {
        let mut output = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            let read = self
                .read(&mut buffer)
                .map_err(|error| format!("could not read the update response: {error}"))?;
            if read == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..read]);
            if output.len() as u64 > limit {
                return Err(String::from("update response is too large"));
            }
        }
        Ok(output)
    }

    fn fill(&mut self) -> Result<usize, String> {
        if self.pending == self.buffered.len() {
            self.buffered.clear();
            self.pending = 0;
        } else if self.pending > 0 {
            self.buffered.drain(..self.pending);
            self.pending = 0;
        }
        let mut chunk = [0u8; 8192];
        let read = self
            .stream
            .read(&mut chunk)
            .map_err(|error| format!("could not read the update response: {error}"))?;
        self.buffered.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    fn read_line(&mut self) -> Result<String, String> {
        const MAX_LINE: usize = 8192;
        loop {
            if let Some(end) = self.buffered[self.pending..]
                .windows(2)
                .position(|pair| pair == b"\r\n")
            {
                let end = self.pending + end;
                let line = String::from_utf8_lossy(&self.buffered[self.pending..end]).into_owned();
                self.pending = end + 2;
                return Ok(line);
            }
            if self.buffered.len() - self.pending > MAX_LINE {
                return Err(String::from("update response header line is too long"));
            }
            if self.fill()? == 0 {
                return Err(String::from("unexpected end of the update response"));
            }
        }
    }

    fn read_chunked(&mut self, output: &mut [u8]) -> Result<usize, String> {
        if self.done || output.is_empty() {
            return Ok(0);
        }
        loop {
            if self.chunk_remaining == 0 {
                if self.chunk_data {
                    let line = self.read_line()?;
                    if !line.is_empty() {
                        return Err(String::from("malformed chunked update response"));
                    }
                    self.chunk_data = false;
                }
                let line = self.read_line()?;
                let size = line.split(';').next().unwrap_or("").trim();
                let size = u64::from_str_radix(size, 16)
                    .map_err(|_| String::from("malformed chunk size in update response"))?;
                if size == 0 {
                    loop {
                        if self.read_line()?.is_empty() {
                            break;
                        }
                    }
                    self.done = true;
                    return Ok(0);
                }
                self.chunk_remaining = size;
                self.chunk_data = true;
            }
            if self.pending == self.buffered.len() && self.fill()? == 0 {
                return Err(String::from("unexpected end of chunked update response"));
            }
            let available = self.buffered.len() - self.pending;
            let copy = available
                .min(self.chunk_remaining as usize)
                .min(output.len());
            output[..copy].copy_from_slice(&self.buffered[self.pending..self.pending + copy]);
            self.pending += copy;
            self.chunk_remaining -= copy as u64;
            return Ok(copy);
        }
    }
}

impl Read for BodyStream {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() || self.done {
            return Ok(0);
        }
        if self.chunked {
            return self.read_chunked(output).map_err(std::io::Error::other);
        }
        if self.remaining == Some(0) {
            self.done = true;
            return Ok(0);
        }
        if self.pending < self.buffered.len() {
            let available = self.buffered.len() - self.pending;
            let limit = self
                .remaining
                .map(|remaining| remaining.min(usize::MAX as u64) as usize)
                .unwrap_or(usize::MAX);
            let copy = available.min(output.len()).min(limit);
            output[..copy].copy_from_slice(&self.buffered[self.pending..self.pending + copy]);
            self.pending += copy;
            self.remaining = self.remaining.map(|remaining| remaining - copy as u64);
            return Ok(copy);
        }
        let limit = self
            .remaining
            .map(|remaining| remaining.min(output.len() as u64) as usize)
            .unwrap_or(output.len());
        let read = self.stream.read(&mut output[..limit])?;
        self.remaining = self.remaining.map(|remaining| remaining - read as u64);
        if read == 0 || self.remaining == Some(0) {
            self.done = true;
        }
        Ok(read)
    }
}

/// Open an HTTPS URL and return a streaming response body.
fn open_body(url: &str) -> Result<BodyStream, String> {
    open_body_inner(url, 0)
}

fn open_body_inner(url: &str, redirects: u8) -> Result<BodyStream, String> {
    if redirects > MAX_REDIRECTS {
        return Err(String::from("update download redirected too many times"));
    }
    let parsed = url::Url::parse(url).map_err(|_| String::from("invalid update URL"))?;
    if parsed.scheme() != "https" {
        return Err(String::from("update URL must use HTTPS"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| String::from("update URL has no host"))?;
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
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: NetRust/{}\r\nAccept: application/json, application/octet-stream\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );

    let mut stream = connect_tls(host, port)?;
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("could not send the update request: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("could not send the update request: {error}"))?;

    let mut buffered = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(end) = buffered.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end;
        }
        if buffered.len() > 64 * 1024 {
            return Err(String::from("update response headers are too large"));
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("could not read the update response: {error}"))?;
        if read == 0 {
            return Err(String::from("update server closed before sending headers"));
        }
        buffered.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffered[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| String::from("update server sent an empty response"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| String::from("update server sent an invalid status"))?;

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
        let location = location.ok_or_else(|| String::from("update redirect had no location"))?;
        let next = parsed
            .join(&location)
            .map_err(|_| String::from("update redirect was invalid"))?;
        return open_body_inner(next.as_str(), redirects + 1);
    }
    if status != 200 {
        return Err(format!("update server returned HTTP {status}"));
    }
    if content_length.is_some_and(|length| length > MAX_UPDATE_BYTES) {
        return Err(String::from("update exceeds the maximum accepted size"));
    }
    let pending = header_end + 4;
    Ok(BodyStream {
        stream,
        buffered,
        pending,
        content_length,
        remaining: content_length,
        chunked,
        chunk_remaining: 0,
        chunk_data: false,
        done: false,
    })
}

fn connect_tls(
    host: &str,
    port: u16,
) -> Result<StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let mut last_error = None;
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("could not resolve the update host: {error}"))?;
    let mut tcp = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "could not connect to the update host: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| String::from("no address"))
        )
    })?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|error| format!("could not configure the update socket: {error}"))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|error| format!("could not configure the update socket: {error}"))?;

    let config = tls_config()?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| String::from("update host name is invalid"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|error| format!("could not start the update TLS session: {error}"))?;
    Ok(StreamOwned::new(connection, tcp))
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for certificate in native.certs {
        let _ = roots.add(certificate);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("could not configure update TLS: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Remove a leftover self-update image from a previous run.
///
/// Windows stages netrust.exe.old/netrust.exe.new; Linux stages the
/// extensionless binary as netrust.old/netrust.new.
pub fn cleanup_previous_update() -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("could not locate the running executable: {error}"))?;
    #[cfg(windows)]
    let extensions = ["exe.old", "exe.new"];
    #[cfg(not(windows))]
    let extensions = ["old", "new"];
    for extension in extensions {
        let path = current.with_extension(extension);
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|error| format!("could not remove {}: {error}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_orders_patch_minor_and_major() {
        assert!(!is_newer_version("0.30.1", "0.30.1").unwrap());
        assert!(!is_newer_version("0.30.1", "0.30.0").unwrap());
        assert!(is_newer_version("0.30.1", "0.30.2").unwrap());
        assert!(is_newer_version("0.30.1", "0.31.0").unwrap());
        assert!(is_newer_version("0.30.1", "1.0.0").unwrap());
        assert!(is_newer_version("v0.30.1", "v0.30.2").unwrap());
    }

    #[test]
    fn semver_rejects_malformed_versions() {
        assert!(parse_version("0.30").is_err());
        assert!(parse_version("0.30.1.2").is_err());
        assert!(parse_version("0.30.x").is_err());
        assert!(parse_version("0.30.1-beta").is_err());
        assert!(parse_version("").is_err());
    }

    #[test]
    fn manifest_selects_the_platform_asset() {
        let manifest = parse_manifest(
            br#"{
                "version": "v0.30.2",
                "android_version_code": 3002,
                "mandatory": true,
                "changelog": "Fixes and improvements",
                "linux": { "url": "https://example.test/netrust-linux.zip", "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" },
                "windows": { "url": "https://example.test/netrust-windows.zip", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                "android": { "url": "https://example.test/netrust.apk", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
            }"#,
        )
        .unwrap();
        assert_eq!(manifest.version, "0.30.2");
        assert_eq!(manifest.android_version_code, 3002);
        assert!(manifest.mandatory);
        let check = check_for_update_in("0.30.1", &manifest).unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.30.2");
        #[cfg(target_os = "android")]
        assert_eq!(check.sha256, "b".repeat(64));
        #[cfg(target_os = "linux")]
        assert_eq!(check.sha256, "c".repeat(64));
        #[cfg(windows)]
        assert_eq!(check.sha256, "a".repeat(64));
    }

    #[test]
    fn equal_version_is_up_to_date() {
        let manifest = parse_manifest(
            br#"{"version":"0.30.1","windows":{"url":"https://example.test/a.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#,
        )
        .unwrap();
        let check = check_for_update_in("0.30.1", &manifest).unwrap();
        assert!(!check.update_available);
        assert!(check.download_url.is_empty());
    }

    #[test]
    fn manifest_rejects_non_https_assets() {
        assert!(
            parse_manifest(
                br#"{"version":"0.30.2","windows":{"url":"http://example.test/a.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#,
            )
            .is_err()
        );
    }
}
