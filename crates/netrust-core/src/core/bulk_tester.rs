//! Bulk URI analysis, concurrent latency probing, GeoIP lookup, and country
//! renaming for the desktop Tools page.
//!
//! The module is UI-free: it parses and deduplicates pasted links, runs the
//! engine's real in-process latency probe with a bounded worker pool, resolves
//! each working entry's exit country through that same outbound tunnel, and
//! rewrites profile names plus their URI fragment (or VMess ps) without a GUI
//! dependency.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::models::{Profile, Protocol};
use crate::parser;

/// Default per-entry probe deadline.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default number of probes that may be in flight at once.
pub const DEFAULT_PROBE_CONCURRENCY: usize = 10;
/// Bound on worker-to-UI events. A 512-slot queue applies backpressure to a
/// large paste instead of letting progress events grow without limit while the
/// UI thread is busy with another page.
const BULK_EVENT_BUFFER: usize = 512;
/// Deadline for the exit-country request through a working tunnel.
const GEOIP_TUNNEL_TIMEOUT: Duration = Duration::from_millis(3_500);
/// ip-api.com endpoint fetched through the working tunnel.
const GEOIP_TUNNEL_HOST: &str = "ip-api.com";
const GEOIP_TUNNEL_PATH: &str = "/json/?fields=status,countryCode,country,query";
/// Cloudflare trace endpoint used when the tunneled ip-api request is blocked.
const GEOIP_TRACE_HOST: &str = "1.1.1.1";
const GEOIP_TRACE_PATH: &str = "/cdn-cgi/trace";
/// Upper bound for one GeoIP response body.
const GEOIP_MAX_RESPONSE: usize = 256 * 1024;
/// Deadline for the direct entry-IP fallback when both tunnel lookups fail.
const GEOIP_DIRECT_TIMEOUT: Duration = Duration::from_secs(4);
/// Upper bound for one DNS lookup during the direct fallback.
const GEOIP_DNS_TIMEOUT: Duration = Duration::from_secs(2);

/// Characters escaped in a URI fragment so a renamed profile always parses
/// back to the same display name.
const FRAGMENT_ENCODE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(0x60)
    .add(b'#')
    .add(b'%')
    .add(b'[')
    .add(b']')
    .add(b'(')
    .add(b')');

/// Lifecycle of one bulk entry's latency probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeStatus {
    Pending,
    Testing,
    Working(u32),
    Dead(String),
}

impl ProbeStatus {
    pub fn latency(&self) -> Option<u32> {
        match self {
            Self::Working(milliseconds) => Some(*milliseconds),
            Self::Pending | Self::Testing | Self::Dead(_) => None,
        }
    }

    pub fn is_working(&self) -> bool {
        matches!(self, Self::Working(_))
    }

    pub fn label(&self) -> String {
        match self {
            Self::Pending => String::from("Pending"),
            Self::Testing => String::from("Testing"),
            Self::Working(milliseconds) => format!("{milliseconds} ms"),
            Self::Dead(reason) => format!("Dead: {reason}"),
        }
    }
}

/// Parsed link, its source text, probe state, and resolved country.
#[derive(Clone, Debug)]
pub struct BulkEntry {
    pub profile: Profile,
    pub uri: String,
    pub status: ProbeStatus,
    /// Exit-node country reported from inside the working tunnel.
    pub country_code: String,
    pub country: String,
    /// Exit IP reported by the tunnel, or the entry IP when only the direct
    /// fallback answered.
    pub exit_ip: Option<IpAddr>,
    /// Optional download sample in KiB/s after a successful latency probe.
    pub download_kbps: Option<u32>,
}

impl BulkEntry {
    fn new(mut profile: Profile, uri: String) -> Self {
        let sanitized = sanitize_display_name(&profile.name);
        profile.name = if sanitized.is_empty() {
            profile.endpoint()
        } else {
            sanitized
        };
        // Keep the copied/renamed URI's fragment or VMess `ps` in sync with the
        // sanitized display name, so links never carry a box-drawing fragment.
        let uri = rename_uri(&uri, &profile.name, profile.protocol);
        Self {
            profile,
            uri,
            status: ProbeStatus::Pending,
            // Country stays empty until Test All resolves it through a working
            // tunnel, so a freshly parsed row never shows a misleading default.
            country_code: String::new(),
            country: String::new(),
            exit_ip: None,
            download_kbps: None,
        }
    }
}

/// Make a pasted display name safe for egui's default fonts.
///
/// Server subscriptions frequently carry flag emojis, regional indicator
/// sequences, variation selectors, and decorative symbols. egui on Windows has
/// no glyphs for many of them and draws replacement boxes, so the name is
/// reduced to printable ASCII. Runs of whitespace and punctuation collapse, and
/// the caller substitutes `host:port` when the result is empty.
pub fn sanitize_display_name(raw: &str) -> String {
    // Drop a broken leading bracket artifact (`www.v2nodes.com] …`) before
    // the ASCII reduction; ordinary bracketed labels such as `[DE]-01`
    // survive because the artifact rule only matches host-like tokens.
    let artifact_free = crate::models::strip_leading_bracket_artifact(raw);
    let mut output = String::with_capacity(artifact_free.len());
    let mut previous: Option<char> = None;
    for character in artifact_free.chars() {
        if !character.is_ascii() || character.is_ascii_control() {
            continue;
        }
        let character = if character.is_ascii_whitespace() {
            ' '
        } else if character.is_ascii_graphic() {
            character
        } else {
            continue;
        };
        if character == ' ' {
            if output.is_empty() || previous == Some(' ') {
                continue;
            }
        } else if character.is_ascii_punctuation() && previous == Some(character) {
            continue;
        }
        output.push(character);
        previous = Some(character);
    }
    while output.ends_with(' ') {
        output.pop();
    }
    output
}

/// Maximum retained invalid-line diagnostics. The exact total stays in
/// [`BulkParseReport::error_count`]; this cap only bounds the strings kept
/// for the scrollable error panel.
pub const MAX_BULK_ERROR_DETAILS: usize = 200;

/// Result of parsing one pasted block.
#[derive(Clone, Debug, Default)]
pub struct BulkParseReport {
    pub entries: Vec<BulkEntry>,
    /// First [`MAX_BULK_ERROR_DETAILS`] invalid-line diagnostics.
    pub errors: Vec<parser::BulkImportError>,
    /// Exact number of invalid lines, including diagnostics beyond the cap.
    pub error_count: usize,
    /// Blank lines and comment lines.
    pub skipped: usize,
    /// Duplicates removed by the optional deduplication pass.
    pub duplicates: usize,
}

/// Parse one proxy URI per line, ignoring blanks and comment lines.
///
/// Deduplication compares the protocol, server address, port, credential,
/// legacy username, SNI, path, transport, security, and XHTTP mode/extra so two links that would
/// dial the same endpoint with the same settings collapse to the first one.
pub fn parse_bulk_links(text: &str, deduplicate: bool) -> BulkParseReport {
    let mut report = BulkParseReport::default();
    report.skipped = text
        .lines()
        .filter(|line| {
            let line = line.trim();
            line.is_empty() || line.starts_with('#')
        })
        .count();
    for (line, link) in parser::split_link_lines(text) {
        match parser::parse_uri(&link) {
            Ok(profile) => report.entries.push(BulkEntry::new(profile, link)),
            Err(message) => {
                report.error_count = report.error_count.saturating_add(1);
                if report.errors.len() < MAX_BULK_ERROR_DETAILS {
                    report
                        .errors
                        .push(parser::BulkImportError { line, message });
                }
            }
        }
    }
    if deduplicate {
        report.duplicates = deduplicate_entries(&mut report.entries);
    }
    report
}

/// Remove duplicate endpoints, keeping the first occurrence.
///
/// Returns how many entries were removed.
pub fn deduplicate_entries(entries: &mut Vec<BulkEntry>) -> usize {
    let before = entries.len();
    let mut seen = BTreeSet::new();
    entries.retain(|entry| seen.insert(dedup_key(&entry.profile)));
    before - entries.len()
}

fn dedup_key(profile: &Profile) -> String {
    format!(
        "{:?}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{:?}\u{1f}{:?}\u{1f}{}\u{1f}{}",
        profile.protocol,
        profile.address.trim().to_ascii_lowercase(),
        profile.port,
        profile.credential,
        profile.username,
        profile.sni.trim().to_ascii_lowercase(),
        profile.path.trim(),
        profile.transport,
        profile.security,
        profile.xhttp_mode_value(),
        profile.xhttp_extra.as_deref().unwrap_or_default(),
    )
}

/// Sort working entries fastest-first; pending and dead stay at the bottom in
/// their current order. The sort is stable.
pub fn sort_entries_by_ping(entries: &mut [BulkEntry]) {
    entries.sort_by(
        |left, right| match (left.status.latency(), right.status.latency()) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
    );
}

/// Sort working entries fastest-download-first; unmeasured entries follow.
pub fn sort_entries_by_download(entries: &mut [BulkEntry]) {
    entries.sort_by(|left, right| {
        let left_speed = left
            .status
            .is_working()
            .then_some(left.download_kbps)
            .flatten();
        let right_speed = right
            .status
            .is_working()
            .then_some(right.download_kbps)
            .flatten();
        match (left_speed, right_speed) {
            (Some(a), Some(b)) => b.cmp(&a),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    });
}

/// Drop dead entries and working entries slower than max_ping_ms.
///
/// Pending/testing rows are left in place: the action is named after failed
/// links and the latency cap, not after unprobed input.
pub fn clean_entries(entries: &mut Vec<BulkEntry>, max_ping_ms: u32) -> usize {
    let before = entries.len();
    entries.retain(|entry| match &entry.status {
        ProbeStatus::Working(milliseconds) => *milliseconds <= max_ping_ms,
        ProbeStatus::Dead(_) => false,
        ProbeStatus::Pending | ProbeStatus::Testing => true,
    });
    before - entries.len()
}

/// Rename every remaining entry as `Finland · 01`.
///
/// The full English country name is used when the exit lookup supplied it,
/// followed by a zero-padded sequence within that country. Ping numbers never
/// enter the title, so re-running Test All cannot leave a stale latency behind.
/// Unknown or unprobed entries fall back to their normalized code
/// (`DE · 01`), or `Unknown · 01` when no code was resolved.
/// The parsed
/// `Profile` is preserved as-is except for `name`; its transport, security,
/// SNI, path, ALPN, fingerprint, mux, and other fields are never rebuilt. The
/// raw URI keeps its original endpoint, credentials, and every VMess JSON key;
/// only its display name changes: the fragment for URL-shaped links, `ps`
/// inside the base64 JSON for `vmess://`.
pub fn rename_entries_by_country(entries: &mut [BulkEntry]) {
    let mut sequences: HashMap<String, u32> = HashMap::new();
    for entry in entries.iter_mut() {
        let code = normalize_country_code(&entry.country_code);
        let label = country_display_name(&code, &entry.country);
        let sequence = {
            let counter = sequences.entry(code.clone()).or_insert(0);
            *counter = counter.saturating_add(1);
            *counter
        };
        let name = format!("{label} · {sequence:02}");
        entry.profile.name = name.clone();
        entry.uri = rename_uri(&entry.uri, &name, entry.profile.protocol);
    }
}

/// Full English name for a resolved exit country; the ISO code is the fallback
/// so a partially filled row still gets a stable, non-repetitive title.
fn country_display_name(code: &str, country: &str) -> String {
    let country = country.trim();
    if !country.is_empty() {
        return country.to_owned();
    }
    if code == "UN" {
        String::from("Unknown")
    } else {
        code.to_owned()
    }
}

fn normalize_country_code(value: &str) -> String {
    let code = value.trim().to_ascii_uppercase();
    if code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        code
    } else {
        String::from("UN")
    }
}

/// Rewrite the display name carried by a proxy URI.
pub fn rename_uri(uri: &str, name: &str, protocol: Protocol) -> String {
    if protocol == Protocol::Vmess {
        rename_vmess_uri(uri, name)
    } else {
        append_fragment(uri, name)
    }
}

fn append_fragment(uri: &str, name: &str) -> String {
    let base = uri.split('#').next().unwrap_or(uri);
    format!("{base}#{}", utf8_percent_encode(name, FRAGMENT_ENCODE))
}

fn rename_vmess_uri(uri: &str, name: &str) -> String {
    let lower = uri.to_ascii_lowercase();
    let Some(payload_and_fragment) = uri.get(8..).filter(|_| lower.starts_with("vmess://")) else {
        return append_fragment(uri, name);
    };
    let payload = payload_and_fragment
        .split('#')
        .next()
        .unwrap_or(payload_and_fragment)
        .trim();
    let Some(decoded) = decode_base64(payload) else {
        return append_fragment(uri, name);
    };
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&decoded) else {
        return append_fragment(uri, name);
    };
    let Some(object) = value.as_object_mut() else {
        return append_fragment(uri, name);
    };
    object.insert(
        String::from("ps"),
        serde_json::Value::String(name.to_owned()),
    );
    match serde_json::to_vec(&value) {
        Ok(encoded) => format!("vmess://{}", STANDARD.encode(encoded)),
        Err(_) => append_fragment(uri, name),
    }
}

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        if let Ok(decoded) = engine.decode(value) {
            return Some(decoded);
        }
    }
    None
}

/// Resolved country for one server IP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountryInfo {
    pub code: String,
    pub country: String,
}

impl Default for CountryInfo {
    fn default() -> Self {
        Self {
            code: String::from("UN"),
            country: String::from("Unknown"),
        }
    }
}

/// Options for one bulk latency run.
#[derive(Clone, Copy, Debug)]
pub struct BulkTestOptions {
    pub concurrency: usize,
    pub timeout: Duration,
    /// Fetch one bounded download sample after a successful latency probe.
    pub measure_download: bool,
}

impl Default for BulkTestOptions {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_PROBE_CONCURRENCY,
            timeout: DEFAULT_PROBE_TIMEOUT,
            measure_download: false,
        }
    }
}

/// Cancellation handle for a running bulk probe batch.
#[derive(Clone, Debug)]
pub struct BulkTestHandle {
    cancel: Arc<AtomicBool>,
}

impl BulkTestHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, AtomicOrdering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(AtomicOrdering::SeqCst)
    }
}

/// Progress emitted by the bulk probe worker.
#[derive(Clone, Debug)]
pub enum BulkTestEvent {
    Testing {
        index: usize,
    },
    Result {
        index: usize,
        status: ProbeStatus,
        /// Exit country resolved through the tunnel after a successful probe.
        /// `None` for dead entries or when every lookup failed.
        country: Option<CountryInfo>,
        exit_ip: Option<IpAddr>,
        /// Optional download sample in KiB/s.
        download_kbps: Option<u32>,
    },
    Finished {
        cancelled: bool,
        error: Option<String>,
    },
}

/// Start probing entries on a dedicated thread with its own Tokio runtime.
///
/// The returned receiver is polled by the UI. Cancelling the handle aborts
/// every in-flight probe, which drops its TCP/TLS/XHTTP stream immediately
/// instead of letting a doomed handshake run to the probe deadline.
pub fn spawn_bulk_test(
    entries: Vec<BulkEntry>,
    options: BulkTestOptions,
) -> (BulkTestHandle, mpsc::Receiver<BulkTestEvent>) {
    let cancel = Arc::new(AtomicBool::new(false));
    let handle = BulkTestHandle {
        cancel: Arc::clone(&cancel),
    };
    let (sender, receiver) = mpsc::sync_channel(BULK_EVENT_BUFFER);
    let failure_sender = sender.clone();
    let spawned = std::thread::Builder::new()
        .name(String::from("netrust-bulk-test"))
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("netrust-bulk-probe")
                .max_blocking_threads(16)
                .thread_stack_size(1024 * 1024)
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = sender.send(BulkTestEvent::Finished {
                        cancelled: false,
                        error: Some(format!("could not start the probe runtime: {error}")),
                    });
                    return;
                }
            };
            runtime.block_on(run_bulk_test(entries, options, cancel, sender));
        });
    if let Err(error) = spawned {
        let _ = failure_sender.send(BulkTestEvent::Finished {
            cancelled: false,
            error: Some(format!("could not start the probe thread: {error}")),
        });
    }
    (handle, receiver)
}

async fn run_bulk_test(
    entries: Vec<BulkEntry>,
    options: BulkTestOptions,
    cancel: Arc<AtomicBool>,
    sender: mpsc::SyncSender<BulkTestEvent>,
) {
    let semaphore = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    let mut cancelled = false;

    for (index, entry) in entries.into_iter().enumerate() {
        if cancel.load(AtomicOrdering::SeqCst) {
            cancelled = true;
            break;
        }
        let permit = tokio::select! {
            _ = wait_for_cancel(&cancel) => {
                cancelled = true;
                break;
            }
            permit = Arc::clone(&semaphore).acquire_owned() => {
                match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            }
        };
        if sender.send(BulkTestEvent::Testing { index }).is_err() {
            cancelled = true;
            break;
        }
        let task_sender = sender.clone();
        let task_cancel = Arc::clone(&cancel);
        let timeout = options.timeout;
        let measure_download = options.measure_download;
        tasks.spawn(async move {
            let work = async {
                let (status, download_kbps) =
                    probe_entry(&entry.profile, timeout, measure_download).await;
                let (country, exit_ip) = if status.is_working() {
                    lookup_exit_country(&entry.profile).await
                } else {
                    (None, None)
                };
                (status, country, exit_ip, download_kbps)
            };
            // Cancellation drops the probe future itself, closing its TCP /
            // TLS / XHTTP sockets immediately instead of waiting for the
            // 5-second probe deadline.
            let outcome = tokio::select! {
                _ = wait_for_cancel(&task_cancel) => None,
                outcome = work => Some(outcome),
            };
            if let Some((status, country, exit_ip, download_kbps)) = outcome {
                let _ = task_sender.send(BulkTestEvent::Result {
                    index,
                    status,
                    country,
                    exit_ip,
                    download_kbps,
                });
            }
            drop(permit);
        });
    }

    if cancelled || cancel.load(AtomicOrdering::SeqCst) {
        cancelled = true;
        tasks.abort_all();
    }
    while tasks.join_next().await.is_some() {}
    let _ = sender.send(BulkTestEvent::Finished {
        cancelled,
        error: None,
    });
}

async fn wait_for_cancel(cancel: &AtomicBool) {
    while !cancel.load(AtomicOrdering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Probe one entry with the same real outbound tunnel probe Profiles uses.
///
/// The engine builds the protocol connector, performs the proxy handshake,
/// and times one `generate_204` request over the established stream. A failed
/// handshake or HTTP check is Dead immediately; there is deliberately no raw
/// TCP/TLS fallback, because an open port says nothing about a working proxy
/// and previously produced false-positive pings that later failed in Profiles.
async fn probe_entry(
    profile: &Profile,
    timeout: Duration,
    measure_download: bool,
) -> (ProbeStatus, Option<u32>) {
    let budget = timeout
        + if measure_download {
            super::xray_engine::SPEED_PROBE_TIMEOUT
        } else {
            Duration::ZERO
        };
    match tokio::time::timeout(
        budget,
        super::xray_engine::probe_profile_metrics(profile, None, measure_download),
    )
    .await
    {
        Ok(Ok(metrics)) => (
            ProbeStatus::Working(metrics.latency_ms),
            metrics.download_kbps,
        ),
        Ok(Err(error)) => (ProbeStatus::Dead(short_reason(&error)), None),
        Err(_) => (ProbeStatus::Dead(String::from("probe timed out")), None),
    }
}

fn short_reason(reason: &str) -> String {
    const MAX_CHARS: usize = 180;
    let trimmed = reason.trim();
    if trimmed.chars().count() <= MAX_CHARS {
        return trimmed.to_owned();
    }
    let mut short: String = trimmed.chars().take(MAX_CHARS).collect();
    short.push('…');
    short
}

/// Resolve the true exit country for one working entry.
///
/// Multi-hop bridges answer the GeoIP request from their exit node, so the
/// country matches where traffic actually leaves rather than the relay IP the
/// host machine sees. The Cloudflare trace endpoint is tried first: it is one
/// plain HTTP request with no inner TLS, and its volume stays clear of
/// ip-api.com's 45-request/minute free limit during a 10-worker scan. ip-api
/// is the fallback when the trace fails or answers `XX`. Only when both
/// tunneled lookups fail does the entry host's own IP answer.
async fn lookup_exit_country(profile: &Profile) -> (Option<CountryInfo>, Option<IpAddr>) {
    if let Some((country, ip)) = fetch_trace_through_tunnel(profile).await {
        return (Some(country), ip);
    }
    if let Some((country, ip)) = fetch_geo_through_tunnel(profile).await {
        return (Some(country), ip);
    }
    fetch_entry_country(profile).await
}

async fn fetch_geo_through_tunnel(profile: &Profile) -> Option<(CountryInfo, Option<IpAddr>)> {
    let response = super::xray_engine::tunnel_http_get(
        profile,
        GEOIP_TUNNEL_HOST,
        80,
        GEOIP_TUNNEL_PATH,
        GEOIP_MAX_RESPONSE,
        GEOIP_TUNNEL_TIMEOUT,
    )
    .await
    .ok()?;
    let payload = decode_http_response(response).ok()?;
    let record: GeoRecord = serde_json::from_slice(&payload).ok()?;
    let country = record.country_info()?;
    Some((country, record.exit_ip()))
}

async fn fetch_trace_through_tunnel(profile: &Profile) -> Option<(CountryInfo, Option<IpAddr>)> {
    let response = super::xray_engine::tunnel_http_get(
        profile,
        GEOIP_TRACE_HOST,
        80,
        GEOIP_TRACE_PATH,
        GEOIP_MAX_RESPONSE,
        GEOIP_TUNNEL_TIMEOUT,
    )
    .await
    .ok()?;
    let payload = decode_http_response(response).ok()?;
    let trace = TraceRecord::parse(&payload)?;
    let name = country_name(&trace.code)?;
    Some((
        CountryInfo {
            code: trace.code,
            country: name.to_owned(),
        },
        trace.ip,
    ))
}

/// One ip-api.com JSON reply. The tunnel lookup returns the exit IP in
/// `query`, which becomes the row's exit IP.
#[derive(Debug, Deserialize)]
struct GeoRecord {
    #[serde(default)]
    query: String,
    #[serde(default, rename = "countryCode")]
    country_code: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    status: String,
}

impl GeoRecord {
    fn country_info(&self) -> Option<CountryInfo> {
        if !self.status.eq_ignore_ascii_case("success") {
            return None;
        }
        let code = normalize_country_code(&self.country_code);
        if code == "UN" {
            return None;
        }
        let name = self.country.trim();
        Some(CountryInfo {
            code: code.clone(),
            country: if name.is_empty() {
                country_name(&code).unwrap_or("Unknown").to_owned()
            } else {
                name.to_owned()
            },
        })
    }

    fn exit_ip(&self) -> Option<IpAddr> {
        self.query.trim().parse().ok()
    }
}

/// Parsed subset of the Cloudflare trace response: `loc=` plus the public
/// source address in `ip=`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TraceRecord {
    code: String,
    ip: Option<IpAddr>,
}

impl TraceRecord {
    fn parse(body: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(body).ok()?;
        let mut code = None;
        let mut ip = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("loc=") {
                let normalized = normalize_country_code(value.trim());
                if normalized != "UN" {
                    code = Some(normalized);
                }
            } else if let Some(value) = line.strip_prefix("ip=") {
                ip = value.trim().parse::<IpAddr>().ok();
            }
        }
        Some(Self { code: code?, ip })
    }
}

/// Map an ISO 3166-1 alpha-2 code to its English country name.
fn country_name(code: &str) -> Option<&'static str> {
    const NAMES: &[(&str, &str)] = &[
        ("AD", "Andorra"),
        ("AE", "United Arab Emirates"),
        ("AF", "Afghanistan"),
        ("AG", "Antigua and Barbuda"),
        ("AI", "Anguilla"),
        ("AL", "Albania"),
        ("AM", "Armenia"),
        ("AO", "Angola"),
        ("AQ", "Antarctica"),
        ("AR", "Argentina"),
        ("AS", "American Samoa"),
        ("AT", "Austria"),
        ("AU", "Australia"),
        ("AW", "Aruba"),
        ("AX", "Aland Islands"),
        ("AZ", "Azerbaijan"),
        ("BA", "Bosnia and Herzegovina"),
        ("BB", "Barbados"),
        ("BD", "Bangladesh"),
        ("BE", "Belgium"),
        ("BF", "Burkina Faso"),
        ("BG", "Bulgaria"),
        ("BH", "Bahrain"),
        ("BI", "Burundi"),
        ("BJ", "Benin"),
        ("BL", "Saint Barthelemy"),
        ("BM", "Bermuda"),
        ("BN", "Brunei"),
        ("BO", "Bolivia"),
        ("BQ", "Caribbean Netherlands"),
        ("BR", "Brazil"),
        ("BS", "Bahamas"),
        ("BT", "Bhutan"),
        ("BV", "Bouvet Island"),
        ("BW", "Botswana"),
        ("BY", "Belarus"),
        ("BZ", "Belize"),
        ("CA", "Canada"),
        ("CC", "Cocos (Keeling) Islands"),
        ("CD", "DR Congo"),
        ("CF", "Central African Republic"),
        ("CG", "Republic of the Congo"),
        ("CH", "Switzerland"),
        ("CI", "Ivory Coast"),
        ("CK", "Cook Islands"),
        ("CL", "Chile"),
        ("CM", "Cameroon"),
        ("CN", "China"),
        ("CO", "Colombia"),
        ("CR", "Costa Rica"),
        ("CU", "Cuba"),
        ("CV", "Cape Verde"),
        ("CW", "Curacao"),
        ("CX", "Christmas Island"),
        ("CY", "Cyprus"),
        ("CZ", "Czechia"),
        ("DE", "Germany"),
        ("DJ", "Djibouti"),
        ("DK", "Denmark"),
        ("DM", "Dominica"),
        ("DO", "Dominican Republic"),
        ("DZ", "Algeria"),
        ("EC", "Ecuador"),
        ("EE", "Estonia"),
        ("EG", "Egypt"),
        ("EH", "Western Sahara"),
        ("ER", "Eritrea"),
        ("ES", "Spain"),
        ("ET", "Ethiopia"),
        ("FI", "Finland"),
        ("FJ", "Fiji"),
        ("FK", "Falkland Islands"),
        ("FM", "Micronesia"),
        ("FO", "Faroe Islands"),
        ("FR", "France"),
        ("GA", "Gabon"),
        ("GB", "United Kingdom"),
        ("GD", "Grenada"),
        ("GE", "Georgia"),
        ("GF", "French Guiana"),
        ("GG", "Guernsey"),
        ("GH", "Ghana"),
        ("GI", "Gibraltar"),
        ("GL", "Greenland"),
        ("GM", "Gambia"),
        ("GN", "Guinea"),
        ("GP", "Guadeloupe"),
        ("GQ", "Equatorial Guinea"),
        ("GR", "Greece"),
        ("GS", "South Georgia and the South Sandwich Islands"),
        ("GT", "Guatemala"),
        ("GU", "Guam"),
        ("GW", "Guinea-Bissau"),
        ("GY", "Guyana"),
        ("HK", "Hong Kong"),
        ("HM", "Heard Island and McDonald Islands"),
        ("HN", "Honduras"),
        ("HR", "Croatia"),
        ("HT", "Haiti"),
        ("HU", "Hungary"),
        ("ID", "Indonesia"),
        ("IE", "Ireland"),
        ("IL", "Israel"),
        ("IM", "Isle of Man"),
        ("IN", "India"),
        ("IO", "British Indian Ocean Territory"),
        ("IQ", "Iraq"),
        ("IR", "Iran"),
        ("IS", "Iceland"),
        ("IT", "Italy"),
        ("JE", "Jersey"),
        ("JM", "Jamaica"),
        ("JO", "Jordan"),
        ("JP", "Japan"),
        ("KE", "Kenya"),
        ("KG", "Kyrgyzstan"),
        ("KH", "Cambodia"),
        ("KI", "Kiribati"),
        ("KM", "Comoros"),
        ("KN", "Saint Kitts and Nevis"),
        ("KP", "North Korea"),
        ("KR", "South Korea"),
        ("KW", "Kuwait"),
        ("KY", "Cayman Islands"),
        ("KZ", "Kazakhstan"),
        ("LA", "Laos"),
        ("LB", "Lebanon"),
        ("LC", "Saint Lucia"),
        ("LI", "Liechtenstein"),
        ("LK", "Sri Lanka"),
        ("LR", "Liberia"),
        ("LS", "Lesotho"),
        ("LT", "Lithuania"),
        ("LU", "Luxembourg"),
        ("LV", "Latvia"),
        ("LY", "Libya"),
        ("MA", "Morocco"),
        ("MC", "Monaco"),
        ("MD", "Moldova"),
        ("ME", "Montenegro"),
        ("MF", "Saint Martin"),
        ("MG", "Madagascar"),
        ("MH", "Marshall Islands"),
        ("MK", "North Macedonia"),
        ("ML", "Mali"),
        ("MM", "Myanmar"),
        ("MN", "Mongolia"),
        ("MO", "Macau"),
        ("MP", "Northern Mariana Islands"),
        ("MQ", "Martinique"),
        ("MR", "Mauritania"),
        ("MS", "Montserrat"),
        ("MT", "Malta"),
        ("MU", "Mauritius"),
        ("MV", "Maldives"),
        ("MW", "Malawi"),
        ("MX", "Mexico"),
        ("MY", "Malaysia"),
        ("MZ", "Mozambique"),
        ("NA", "Namibia"),
        ("NC", "New Caledonia"),
        ("NE", "Niger"),
        ("NF", "Norfolk Island"),
        ("NG", "Nigeria"),
        ("NI", "Nicaragua"),
        ("NL", "Netherlands"),
        ("NO", "Norway"),
        ("NP", "Nepal"),
        ("NR", "Nauru"),
        ("NU", "Niue"),
        ("NZ", "New Zealand"),
        ("OM", "Oman"),
        ("PA", "Panama"),
        ("PE", "Peru"),
        ("PF", "French Polynesia"),
        ("PG", "Papua New Guinea"),
        ("PH", "Philippines"),
        ("PK", "Pakistan"),
        ("PL", "Poland"),
        ("PM", "Saint Pierre and Miquelon"),
        ("PN", "Pitcairn Islands"),
        ("PR", "Puerto Rico"),
        ("PS", "Palestine"),
        ("PT", "Portugal"),
        ("PW", "Palau"),
        ("PY", "Paraguay"),
        ("QA", "Qatar"),
        ("RE", "Reunion"),
        ("RO", "Romania"),
        ("RS", "Serbia"),
        ("RU", "Russia"),
        ("RW", "Rwanda"),
        ("SA", "Saudi Arabia"),
        ("SB", "Solomon Islands"),
        ("SC", "Seychelles"),
        ("SD", "Sudan"),
        ("SE", "Sweden"),
        ("SG", "Singapore"),
        ("SH", "Saint Helena"),
        ("SI", "Slovenia"),
        ("SJ", "Svalbard and Jan Mayen"),
        ("SK", "Slovakia"),
        ("SL", "Sierra Leone"),
        ("SM", "San Marino"),
        ("SN", "Senegal"),
        ("SO", "Somalia"),
        ("SR", "Suriname"),
        ("SS", "South Sudan"),
        ("ST", "Sao Tome and Principe"),
        ("SV", "El Salvador"),
        ("SX", "Sint Maarten"),
        ("SY", "Syria"),
        ("SZ", "Eswatini"),
        ("TC", "Turks and Caicos Islands"),
        ("TD", "Chad"),
        ("TF", "French Southern Territories"),
        ("TG", "Togo"),
        ("TH", "Thailand"),
        ("TJ", "Tajikistan"),
        ("TK", "Tokelau"),
        ("TL", "Timor-Leste"),
        ("TM", "Turkmenistan"),
        ("TN", "Tunisia"),
        ("TO", "Tonga"),
        ("TR", "Turkey"),
        ("TT", "Trinidad and Tobago"),
        ("TV", "Tuvalu"),
        ("TW", "Taiwan"),
        ("TZ", "Tanzania"),
        ("UA", "Ukraine"),
        ("UG", "Uganda"),
        ("UM", "United States Minor Outlying Islands"),
        ("US", "United States"),
        ("UY", "Uruguay"),
        ("UZ", "Uzbekistan"),
        ("VA", "Vatican City"),
        ("VC", "Saint Vincent and the Grenadines"),
        ("VE", "Venezuela"),
        ("VG", "British Virgin Islands"),
        ("VI", "U.S. Virgin Islands"),
        ("VN", "Vietnam"),
        ("VU", "Vanuatu"),
        ("WF", "Wallis and Futuna"),
        ("WS", "Samoa"),
        ("YE", "Yemen"),
        ("YT", "Mayotte"),
        ("ZA", "South Africa"),
        ("ZM", "Zambia"),
        ("ZW", "Zimbabwe"),
    ];
    NAMES
        .iter()
        .find_map(|(candidate, name)| (*candidate == code).then_some(*name))
}

/// Direct fallback used only after the working tunnel answered but both
/// tunneled GeoIP endpoints failed. Looks up the entry host's own address.
async fn fetch_entry_country(profile: &Profile) -> (Option<CountryInfo>, Option<IpAddr>) {
    let Some(ip) = resolve_entry_ip(&profile.address).await else {
        return (None, None);
    };
    let country = tokio::time::timeout(GEOIP_DIRECT_TIMEOUT, fetch_direct_geo(ip))
        .await
        .ok()
        .flatten();
    (country, Some(ip))
}

async fn resolve_entry_ip(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let addresses = tokio::time::timeout(GEOIP_DNS_TIMEOUT, super::dns::resolve(host, 0))
        .await
        .ok()?
        .ok()?;
    addresses
        .iter()
        .map(|address| address.ip())
        .find(IpAddr::is_ipv4)
        .or_else(|| addresses.first().map(|address| address.ip()))
}

async fn fetch_direct_geo(ip: IpAddr) -> Option<CountryInfo> {
    let addresses = super::dns::resolve(GEOIP_TUNNEL_HOST, 80).await.ok()?;
    let address = addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4())
        .or_else(|| addresses.first().copied())?;
    let mut stream = TcpStream::connect(address).await.ok()?;
    let _ = stream.set_nodelay(true);
    let path = format!("/json/{ip}?fields=status,countryCode,country,query");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {GEOIP_TUNNEL_HOST}\r\nUser-Agent: netrust/{}\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION"),
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    stream.flush().await.ok()?;
    let mut response = Vec::new();
    (&mut stream)
        .take(GEOIP_MAX_RESPONSE as u64)
        .read_to_end(&mut response)
        .await
        .ok()?;
    let payload = decode_http_response(response).ok()?;
    let record: GeoRecord = serde_json::from_slice(&payload).ok()?;
    record.country_info()
}

fn decode_http_response(response: Vec<u8>) -> Result<Vec<u8>, String> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| String::from("GeoIP response has no header terminator"))?;
    let head = String::from_utf8_lossy(&response[..header_end]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| String::from("GeoIP response has no status line"))?;
    if status != 200 {
        return Err(format!("GeoIP endpoint returned HTTP {status}"));
    }
    let mut payload = response[header_end + 4..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        payload = decode_chunked(&payload)?;
    }
    Ok(payload)
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut remaining = input;
    let mut output = Vec::new();
    loop {
        let line_end = remaining
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| String::from("chunked GeoIP response is truncated"))?;
        let size_text = std::str::from_utf8(&remaining[..line_end])
            .map_err(|error| format!("chunk size is not UTF-8: {error}"))?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|error| format!("invalid chunk size: {error}"))?;
        remaining = &remaining[line_end + 2..];
        if size == 0 {
            break;
        }
        let Some(chunk_end) = size.checked_add(2) else {
            return Err(String::from(
                "chunked GeoIP response has an oversized chunk",
            ));
        };
        if remaining.len() < chunk_end {
            return Err(String::from("chunked GeoIP response is truncated"));
        }
        if &remaining[size..chunk_end] != b"\r\n" {
            return Err(String::from(
                "chunked GeoIP response has an invalid chunk terminator",
            ));
        }
        output.extend_from_slice(&remaining[..size]);
        remaining = &remaining[chunk_end..];
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Security, Transport};

    fn vless(name: &str, address: &str) -> BulkEntry {
        BulkEntry::new(
            Profile::new(1, Protocol::Vless, name, address, 443),
            format!("vless://id@example.com:443#{name}"),
        )
    }

    /// VMess payload with every transport/TLS field the parser understands,
    /// plus legacy JSON keys (alterId, scy, type) that must survive renaming
    /// even though `Profile` only models the modern fields.
    fn vmess_fixture_uri() -> String {
        let json = r#"{"v":"2","ps":"Node A","add":"vmess.example.com","port":"443","id":"00000000-0000-4000-8000-000000000003","aid":"0","alterId":"0","scy":"auto","net":"ws","type":"none","headerType":"none","tls":"tls","host":"cdn.example.com","path":"/ray","sni":"sni.example.com","fp":"chrome","alpn":"h2,http/1.1","mux":true,"mux_concurrency":"4"}"#;
        format!("vmess://{}", STANDARD.encode(json))
    }

    #[test]
    fn deduplicates_the_same_endpoint_and_keeps_the_first() {
        let mut entries = vec![
            vless("first", "Example.com"),
            vless("second", "example.com"),
            vless("third", "other.example"),
        ];
        let removed = deduplicate_entries(&mut entries);
        assert_eq!(removed, 1);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].profile.name, "first");
    }

    #[test]
    fn parse_bulk_links_skips_comments_and_reports_bad_lines() {
        let report = parse_bulk_links(
            "\n# comment\nvless://id@example.com:443#One\nnonsense\nvless://id@example.com:443#Two\n",
            true,
        );
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.duplicates, 1);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].line, 4);
        assert_eq!(report.error_count, 1);
        assert!(report.skipped >= 2);
    }

    #[test]
    fn chunked_geoip_decoder_rejects_overflow_and_bad_terminators() {
        assert!(decode_chunked(b"ffffffffffffffff\r\n").is_err());
        assert!(decode_chunked(b"4\r\nabcdXX").is_err());
        assert_eq!(
            decode_chunked(b"4\r\nabcd\r\n0\r\n\r\n")
                .expect("valid chunked body")
                .as_slice(),
            b"abcd"
        );
    }

    #[test]
    fn invalid_diagnostics_are_capped_but_the_exact_count_is_kept() {
        const LINES: usize = 10_000;
        let mut input = String::with_capacity(LINES * 9);
        for _ in 0..LINES {
            input.push_str("nonsense\n");
        }
        let report = parse_bulk_links(&input, false);
        assert_eq!(report.error_count, LINES);
        assert_eq!(report.errors.len(), MAX_BULK_ERROR_DETAILS);
        assert_eq!(report.errors[0].line, 1);
        assert_eq!(
            report.errors[MAX_BULK_ERROR_DETAILS - 1].line,
            MAX_BULK_ERROR_DETAILS
        );
    }

    #[test]
    fn parsed_entries_start_without_a_country() {
        let report = parse_bulk_links("vless://id@example.com:443#One", false);
        assert_eq!(report.entries.len(), 1);
        assert!(report.entries[0].country_code.is_empty());
        assert!(report.entries[0].country.is_empty());
    }

    #[test]
    fn ip_api_records_map_exit_country_fields_and_reject_failures() {
        let record: GeoRecord = serde_json::from_str(
            r#"{"status":"success","countryCode":"AT","country":"Austria","query":"203.0.113.7"}"#,
        )
        .expect("fixture should parse");
        assert_eq!(
            record.country_info(),
            Some(CountryInfo {
                code: String::from("AT"),
                country: String::from("Austria"),
            })
        );
        assert_eq!(
            record.exit_ip(),
            Some("203.0.113.7".parse().expect("valid IP"))
        );
        let failed: GeoRecord =
            serde_json::from_str(r#"{"status":"fail","message":"reserved range"}"#)
                .expect("failure fixture should parse");
        assert_eq!(failed.country_info(), None);
    }

    #[test]
    fn cloudflare_trace_parses_location_and_exit_ip() {
        let trace = TraceRecord::parse(
            b"fl=1f2\nh=1.1.1.1\nip=203.0.113.9\nts=1\nvisit_scheme=https\n\
              uag=netrust\ncolo=VIE\nloc=AT\ntls=TLSv1.3\n",
        )
        .expect("trace fixture should parse");
        assert_eq!(trace.code, "AT");
        assert_eq!(trace.ip, Some("203.0.113.9".parse().expect("valid IP")));
        assert_eq!(country_name(&trace.code), Some("Austria"));
    }

    #[test]
    fn iso_codes_map_to_english_country_names() {
        assert_eq!(country_name("DE"), Some("Germany"));
        assert_eq!(country_name("SG"), Some("Singapore"));
        assert_eq!(country_name("RU"), Some("Russia"));
        assert_eq!(country_name("US"), Some("United States"));
        assert_eq!(country_name("GB"), Some("United Kingdom"));
        assert_eq!(country_name("ZZ"), None);
    }

    #[test]
    fn sorts_working_entries_and_drops_dead_and_slow_ones() {
        let mut entries = vec![
            vless("slow", "slow.example"),
            vless("dead", "dead.example"),
            vless("fast", "fast.example"),
            vless("pending", "pending.example"),
        ];
        entries[0].status = ProbeStatus::Working(420);
        entries[1].status = ProbeStatus::Dead(String::from("connect timeout"));
        entries[2].status = ProbeStatus::Working(80);

        sort_entries_by_ping(&mut entries);
        assert_eq!(entries[0].profile.name, "fast");
        assert_eq!(entries[1].profile.name, "slow");

        let removed = clean_entries(&mut entries, 300);
        assert_eq!(removed, 2);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].profile.name, "fast");
        assert_eq!(entries[1].profile.name, "pending");
    }

    #[test]
    fn renames_fragments_with_country_names_and_no_stale_ping() {
        let mut entries = vec![vless("old", "de.example")];
        entries[0].country_code = String::from("de");
        entries[0].country = String::from("Germany");
        entries[0].status = ProbeStatus::Working(110);
        rename_entries_by_country(&mut entries);
        assert_eq!(entries[0].profile.name, "Germany · 01");
        let reparsed = parser::parse_uri(&entries[0].uri).expect("renamed URI should parse");
        assert_eq!(reparsed.name, "Germany · 01");
        assert!(!entries[0].profile.name.contains("110"));
    }

    #[test]
    fn rename_sequences_repeat_per_country_without_duplicate_codes() {
        let mut entries = vec![
            vless("one", "at.example"),
            vless("two", "de.example"),
            vless("three", "de.example"),
        ];
        entries[0].country_code = String::from("AT");
        entries[0].country = String::from("Austria");
        entries[1].country_code = String::from("DE");
        entries[1].country = String::from("Germany");
        entries[2].country_code = String::from("DE");
        entries[2].country = String::from("Germany");
        rename_entries_by_country(&mut entries);
        assert_eq!(entries[0].profile.name, "Austria · 01");
        assert_eq!(entries[1].profile.name, "Germany · 01");
        assert_eq!(entries[2].profile.name, "Germany · 02");
        for entry in &entries {
            assert!(!entry.profile.name.contains('['));
        }
    }

    #[test]
    fn renames_vmess_ps_in_the_base64_json() {
        let json = r#"{"v":"2","ps":"Old","add":"vmess.example.com","port":"443","id":"00000000-0000-4000-8000-000000000003","net":"ws","tls":"tls","sni":"vmess.example.com","host":"cdn.example.com","path":"/ray","fp":"chrome"}"#;
        let uri = format!("vmess://{}", STANDARD.encode(json));
        let mut profile = parser::parse_uri(&uri).expect("fixture VMess URI should parse");
        assert_eq!(profile.protocol, Protocol::Vmess);
        let mut entries = vec![BulkEntry::new(profile.clone(), uri)];
        entries[0].country_code = String::from("JP");
        entries[0].country = String::from("Japan");
        entries[0].status = ProbeStatus::Working(90);
        rename_entries_by_country(&mut entries);

        let payload = entries[0]
            .uri
            .strip_prefix("vmess://")
            .expect("vmess URI keeps its scheme");
        let decoded = decode_base64(payload).expect("renamed payload stays base64");
        let value: serde_json::Value =
            serde_json::from_slice(&decoded).expect("renamed payload stays JSON");
        assert_eq!(value["ps"], "Japan · 01");
        profile = parser::parse_uri(&entries[0].uri).expect("renamed vmess URI should parse");
        assert_eq!(profile.name, "Japan · 01");
    }

    #[test]
    fn renaming_preserves_every_parsed_profile_field_and_vmess_json_key() {
        let uri = vmess_fixture_uri();
        let profile = parser::parse_uri(&uri).expect("fixture VMess URI should parse");
        assert_eq!(profile.transport, Transport::Ws);
        assert_eq!(profile.security, Security::Tls);
        assert_eq!(profile.host, "cdn.example.com");
        assert_eq!(profile.path, "/ray");
        assert_eq!(profile.sni, "sni.example.com");
        assert_eq!(profile.fingerprint, "chrome");
        assert_eq!(profile.alpn, "h2,http/1.1");
        assert!(profile.mux_enabled);
        assert_eq!(profile.mux_concurrency, 4);

        let mut expected = profile.clone();
        let mut entries = vec![BulkEntry::new(profile, uri)];
        entries[0].country_code = String::from("DE");
        entries[0].country = String::from("Germany");
        entries[0].status = ProbeStatus::Working(110);
        rename_entries_by_country(&mut entries);
        expected.name = String::from("Germany · 01");
        assert_eq!(
            entries[0].profile, expected,
            "renaming may change the name but no other Profile field"
        );

        let payload = entries[0]
            .uri
            .strip_prefix("vmess://")
            .expect("vmess URI keeps its scheme");
        let decoded = decode_base64(payload).expect("renamed payload stays base64");
        let value: serde_json::Value =
            serde_json::from_slice(&decoded).expect("renamed payload stays JSON");
        for (key, expected) in [
            ("alterId", "0"),
            ("scy", "auto"),
            ("net", "ws"),
            ("type", "none"),
            ("headerType", "none"),
            ("tls", "tls"),
            ("host", "cdn.example.com"),
            ("path", "/ray"),
            ("sni", "sni.example.com"),
            ("fp", "chrome"),
            ("alpn", "h2,http/1.1"),
        ] {
            assert_eq!(value[key], expected, "VMess JSON key {key} was dropped");
        }
        assert_eq!(value["ps"], "Germany · 01");
    }

    #[test]
    fn group_import_changes_only_id_and_group() {
        let uri = vmess_fixture_uri();
        let profile = parser::parse_uri(&uri).expect("fixture VMess URI should parse");
        let mut state = crate::models::AppState::new();
        assert_eq!(
            state.add_profiles_to_group(vec![profile.clone()], "Tested"),
            1
        );
        let stored = &state.profiles[0];
        let mut expected = profile;
        expected.id = stored.id;
        expected.set_group("Tested");
        assert_eq!(
            stored, &expected,
            "group import may change only id and group"
        );
        assert_eq!(stored.transport, Transport::Ws);
        assert_eq!(stored.security, Security::Tls);
        assert_eq!(stored.alpn, "h2,http/1.1");
        assert_eq!(stored.fingerprint, "chrome");
    }

    #[test]
    fn unknown_country_codes_fall_back_to_un() {
        let mut entries = vec![vless("old", "unknown.example")];
        entries[0].country_code = String::from("?");
        rename_entries_by_country(&mut entries);
        assert_eq!(entries[0].profile.name, "Unknown · 01");
    }

    #[test]
    fn sanitizes_flags_decorative_symbols_and_box_glyphs() {
        assert_eq!(sanitize_display_name("🇷🇺 ★ RU-Server □□"), "RU-Server");
        assert_eq!(sanitize_display_name("  Ready---Set!!  "), "Ready-Set!");
        assert_eq!(sanitize_display_name("[DE]-01"), "[DE]-01");
        assert_eq!(sanitize_display_name("www.v2nodes.com] Berlin"), "Berlin");
        assert_eq!(sanitize_display_name("[www.v2nodes.com] Berlin"), "Berlin");
        assert!(sanitize_display_name("Тест 🇩🇪").is_empty());
    }

    #[test]
    fn falls_back_to_host_port_when_the_name_has_no_printable_ascii() {
        let report = parse_bulk_links("vless://id@example.com:443#%F0%9F%87%B7%F0%9F%87%BA", false);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].profile.name, "example.com:443");
    }

    #[test]
    fn transport_is_part_of_the_dedup_key() {
        let mut first = vless("first", "example.com");
        first.profile.transport = Transport::Ws;
        let mut second = vless("second", "example.com");
        second.profile.transport = Transport::Tcp;
        let mut entries = vec![first, second];
        assert_eq!(deduplicate_entries(&mut entries), 0);
    }
}
