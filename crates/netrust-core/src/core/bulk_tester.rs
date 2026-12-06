//! Bulk URI analysis, concurrent latency probing, GeoIP lookup, and country
//! renaming for the desktop Tools page.
//!
//! The module is UI-free: it parses and deduplicates pasted links, runs the
//! engine's real in-process latency probe with a bounded worker pool, resolves
//! unique hosts to IPs, queries ip-api.com in chunks, and rewrites profile
//! names plus their URI fragment (or VMess ps) without a GUI dependency.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
/// Largest number of IPs one ip-api.com/batch request may carry.
pub const GEOIP_BATCH_SIZE: usize = 100;
/// Deadline for one GeoIP batch request.
pub const GEOIP_TIMEOUT: Duration = Duration::from_secs(4);
/// Host that answers the batch country lookup.
const GEOIP_HOST: &str = "ip-api.com";
/// Requested fields plus the endpoint path; keep the response small.
const GEOIP_PATH: &str = "/batch?fields=query,countryCode,country,status";
/// Upper bound for one GeoIP response body.
const GEOIP_MAX_RESPONSE: u64 = 1024 * 1024;
/// Upper bound for one DNS lookup during the country pass.
const GEOIP_DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Concurrent hostname resolutions for the country pass.
const GEOIP_RESOLVE_CONCURRENCY: usize = 10;
/// Host for the per-IP HTTPS fallback when the batch endpoint is unreachable.
const GEOIP_FALLBACK_HOST: &str = "ipwho.is";
/// Deadline for one HTTPS fallback lookup.
const GEOIP_FALLBACK_TIMEOUT: Duration = Duration::from_secs(4);
/// Concurrent per-IP fallback lookups.
const GEOIP_FALLBACK_CONCURRENCY: usize = 4;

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
    pub country_code: String,
    pub country: String,
    pub resolved_ip: Option<IpAddr>,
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
            // Country stays empty until Test All starts the GeoIP lookup, so a
            // freshly parsed row never shows a misleading default country.
            country_code: String::new(),
            country: String::new(),
            resolved_ip: None,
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
    let mut output = String::with_capacity(raw.len());
    let mut previous: Option<char> = None;
    for character in raw.chars() {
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

/// Result of parsing one pasted block.
#[derive(Clone, Debug, Default)]
pub struct BulkParseReport {
    pub entries: Vec<BulkEntry>,
    pub errors: Vec<parser::BulkImportError>,
    /// Blank lines and comment lines.
    pub skipped: usize,
    /// Duplicates removed by the optional deduplication pass.
    pub duplicates: usize,
}

/// Parse one proxy URI per line, ignoring blanks and comment lines.
///
/// Deduplication compares the protocol, server address, port, credential,
/// legacy username, SNI, path, transport, and security so two links that would
/// dial the same endpoint with the same settings collapse to the first one.
pub fn parse_bulk_links(text: &str, deduplicate: bool) -> BulkParseReport {
    let mut report = BulkParseReport::default();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            report.skipped += 1;
            continue;
        }
        match parser::parse_uri(line) {
            Ok(profile) => report
                .entries
                .push(BulkEntry::new(profile, line.to_owned())),
            Err(message) => report.errors.push(parser::BulkImportError {
                line: index + 1,
                message,
            }),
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
        "{:?}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{:?}\u{1f}{:?}",
        profile.protocol,
        profile.address.trim().to_ascii_lowercase(),
        profile.port,
        profile.credential,
        profile.username,
        profile.sni.trim().to_ascii_lowercase(),
        profile.path.trim(),
        profile.transport,
        profile.security,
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

/// Rename every remaining entry as [CC] CC-01 (123ms).
///
/// Working entries include their ping; pending/dead entries omit it. Names are
/// plain ASCII so egui on Windows never draws a missing flag glyph. The parsed
/// `Profile` is preserved as-is except for `name`; its transport, security,
/// SNI, path, ALPN, fingerprint, mux, and other fields are never rebuilt. The
/// raw URI keeps its original endpoint, credentials, and every VMess JSON key;
/// only its display name changes: the fragment for URL-shaped links, `ps`
/// inside the base64 JSON for `vmess://`.
pub fn rename_entries_by_country(entries: &mut [BulkEntry]) {
    let mut sequences: HashMap<String, u32> = HashMap::new();
    for entry in entries.iter_mut() {
        let code = normalize_country_code(&entry.country_code);
        let sequence = {
            let counter = sequences.entry(code.clone()).or_insert(0);
            *counter = counter.saturating_add(1);
            *counter
        };
        let name = match entry.status.latency() {
            Some(milliseconds) => format!("[{code}] {code}-{sequence:02} ({milliseconds}ms)"),
            None => format!("[{code}] {code}-{sequence:02}"),
        };
        entry.profile.name = name.clone();
        entry.uri = rename_uri(&entry.uri, &name, entry.profile.protocol);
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
}

impl Default for BulkTestOptions {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_PROBE_CONCURRENCY,
            timeout: DEFAULT_PROBE_TIMEOUT,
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
    },
    Finished {
        cancelled: bool,
        error: Option<String>,
    },
}

/// Start probing entries on a dedicated thread with its own Tokio runtime.
///
/// The returned receiver is polled by the UI; the worker stops scheduling new
/// probes as soon as the handle is cancelled and lets in-flight probes finish
/// so connectors still run their bounded shutdown.
pub fn spawn_bulk_test(
    entries: Vec<BulkEntry>,
    options: BulkTestOptions,
) -> (BulkTestHandle, mpsc::Receiver<BulkTestEvent>) {
    let cancel = Arc::new(AtomicBool::new(false));
    let handle = BulkTestHandle {
        cancel: Arc::clone(&cancel),
    };
    let (sender, receiver) = mpsc::channel();
    let failure_sender = sender.clone();
    let spawned = std::thread::Builder::new()
        .name(String::from("netrust-bulk-test"))
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("netrust-bulk-probe")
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
    sender: mpsc::Sender<BulkTestEvent>,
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
        let timeout = options.timeout;
        tasks.spawn(async move {
            let status = probe_entry(&entry.profile, timeout).await;
            let _ = task_sender.send(BulkTestEvent::Result { index, status });
            drop(permit);
        });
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
async fn probe_entry(profile: &Profile, timeout: Duration) -> ProbeStatus {
    match tokio::time::timeout(
        timeout,
        super::xray_engine::probe_profile_latency(profile, None),
    )
    .await
    {
        Ok(Ok(milliseconds)) => ProbeStatus::Working(milliseconds),
        Ok(Err(error)) => ProbeStatus::Dead(short_reason(&error)),
        Err(_) => ProbeStatus::Dead(String::from("probe timed out")),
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

/// Cancellation handle for a country lookup.
#[derive(Clone, Debug)]
pub struct GeoLookupHandle {
    cancel: Arc<AtomicBool>,
}

impl GeoLookupHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, AtomicOrdering::SeqCst);
    }
}

/// One resolved host or the end of the lookup.
#[derive(Clone, Debug)]
pub enum GeoEvent {
    Resolved {
        host: String,
        ip: Option<IpAddr>,
        info: CountryInfo,
    },
    Finished {
        cancelled: bool,
    },
}

/// Resolve unique hosts and query ip-api.com/batch in chunks of 100.
///
/// Name-resolution or API failures degrade to UN/Unknown instead of failing
/// the batch.
pub fn spawn_geo_lookup(hosts: Vec<String>) -> (GeoLookupHandle, mpsc::Receiver<GeoEvent>) {
    let cancel = Arc::new(AtomicBool::new(false));
    let handle = GeoLookupHandle {
        cancel: Arc::clone(&cancel),
    };
    let (sender, receiver) = mpsc::channel();
    let failure_sender = sender.clone();
    let spawned = std::thread::Builder::new()
        .name(String::from("netrust-bulk-geoip"))
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(_) => {
                    let _ = sender.send(GeoEvent::Finished { cancelled: false });
                    return;
                }
            };
            runtime.block_on(run_geo_lookup(hosts, cancel, sender));
        });
    if spawned.is_err() {
        let _ = failure_sender.send(GeoEvent::Finished { cancelled: false });
    }
    (handle, receiver)
}

async fn run_geo_lookup(
    hosts: Vec<String>,
    cancel: Arc<AtomicBool>,
    sender: mpsc::Sender<GeoEvent>,
) {
    let unique: BTreeSet<String> = hosts
        .into_iter()
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
        .collect();
    if unique.is_empty() {
        let _ = sender.send(GeoEvent::Finished { cancelled: false });
        return;
    }

    let resolved = resolve_hosts(&unique, &cancel).await;
    if cancel.load(AtomicOrdering::SeqCst) {
        let _ = sender.send(GeoEvent::Finished { cancelled: true });
        return;
    }

    let ips: Vec<IpAddr> = resolved
        .values()
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut countries: HashMap<IpAddr, CountryInfo> = HashMap::new();
    for chunk in ips.chunks(GEOIP_BATCH_SIZE) {
        if cancel.load(AtomicOrdering::SeqCst) {
            break;
        }
        let queries: Vec<String> = chunk.iter().map(IpAddr::to_string).collect();
        match tokio::time::timeout(GEOIP_TIMEOUT, fetch_geo_batch(&queries)).await {
            Ok(Ok(records)) => {
                for record in records {
                    if let Ok(ip) = record.query.parse::<IpAddr>() {
                        countries.insert(ip, record.country_info());
                    }
                }
            }
            // The API is advisory: one failed chunk moves on to the HTTPS
            // fallback instead of holding the UI on a retry loop.
            Ok(Err(_)) | Err(_) => break,
        }
    }

    // ip-api.com is HTTP-only on its free tier. Some networks block port 80,
    // so look up any public IP that the batch endpoint did not resolve.
    let missing: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| is_public_ip(*ip))
        .filter(|ip| countries.get(ip).is_none_or(|info| info.code == "UN"))
        .collect();
    if !missing.is_empty() && !cancel.load(AtomicOrdering::SeqCst) {
        countries.extend(fetch_geo_fallback(&missing, &cancel).await);
    }

    for (host, ip) in &resolved {
        let info = (*ip)
            .and_then(|ip| countries.get(&ip).cloned())
            .unwrap_or_default();
        let _ = sender.send(GeoEvent::Resolved {
            host: host.clone(),
            ip: *ip,
            info,
        });
    }
    let _ = sender.send(GeoEvent::Finished {
        cancelled: cancel.load(AtomicOrdering::SeqCst),
    });
}

async fn resolve_hosts(
    hosts: &BTreeSet<String>,
    cancel: &AtomicBool,
) -> BTreeMap<String, Option<IpAddr>> {
    let mut resolved = BTreeMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let semaphore = Arc::new(Semaphore::new(GEOIP_RESOLVE_CONCURRENCY));
    for host in hosts {
        let permit_source = Arc::clone(&semaphore);
        let host = host.clone();
        tasks.spawn(async move {
            let _permit = permit_source.acquire_owned().await.ok();
            let ip = resolve_host(&host).await;
            (host, ip)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        if cancel.load(AtomicOrdering::SeqCst) {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            break;
        }
        if let Ok((host, ip)) = joined {
            resolved.insert(host, ip);
        }
    }
    resolved
}

async fn resolve_host(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let lookup = super::dns::resolve(host, 0);
    let addresses = tokio::time::timeout(GEOIP_DNS_TIMEOUT, lookup)
        .await
        .ok()?
        .ok()?;
    addresses
        .iter()
        .map(|address| address.ip())
        .find(IpAddr::is_ipv4)
        .or_else(|| addresses.first().map(|address| address.ip()))
}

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
    fn country_info(&self) -> CountryInfo {
        let code = normalize_country_code(&self.country_code);
        if self.status.eq_ignore_ascii_case("success") && code != "UN" {
            CountryInfo {
                code,
                country: if self.country.trim().is_empty() {
                    String::from("Unknown")
                } else {
                    self.country.trim().to_owned()
                },
            }
        } else {
            CountryInfo::default()
        }
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified())
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local())
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpWhoRecord {
    #[serde(default)]
    success: bool,
    #[serde(default, rename = "country_code")]
    country_code: String,
    #[serde(default)]
    country: String,
}

impl IpWhoRecord {
    fn country_info(&self) -> Option<CountryInfo> {
        if !self.success {
            return None;
        }
        let code = normalize_country_code(&self.country_code);
        if code == "UN" {
            return None;
        }
        Some(CountryInfo {
            code,
            country: if self.country.trim().is_empty() {
                String::from("Unknown")
            } else {
                self.country.trim().to_owned()
            },
        })
    }
}

/// Per-IP HTTPS fallback used when the batch endpoint fails or returns nothing.
async fn fetch_geo_fallback(
    ips: &[IpAddr],
    cancel: &Arc<AtomicBool>,
) -> HashMap<IpAddr, CountryInfo> {
    let semaphore = Arc::new(Semaphore::new(GEOIP_FALLBACK_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for ip in ips.iter().copied() {
        let permit_source = Arc::clone(&semaphore);
        tasks.spawn(async move {
            let _permit = permit_source.acquire_owned().await.ok()?;
            let info = tokio::time::timeout(GEOIP_FALLBACK_TIMEOUT, fetch_geo_ip(ip))
                .await
                .ok()??;
            Some((ip, info))
        });
    }

    let mut countries = HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        if cancel.load(AtomicOrdering::SeqCst) {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            break;
        }
        if let Ok(Some((ip, info))) = joined {
            countries.insert(ip, info);
        }
    }
    countries
}

async fn fetch_geo_ip(ip: IpAddr) -> Option<CountryInfo> {
    let addresses = tokio::time::timeout(
        GEOIP_DNS_TIMEOUT,
        super::dns::resolve(GEOIP_FALLBACK_HOST, 443),
    )
    .await
    .ok()?
    .ok()?;
    let address = addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4())
        .or_else(|| addresses.first().copied())?;
    let stream = TcpStream::connect(address).await.ok()?;
    let _ = stream.set_nodelay(true);
    let config = meow_transport::tls::TlsConfig::new(GEOIP_FALLBACK_HOST.to_owned());
    let layer = meow_transport::tls::TlsLayer::new(&config).ok()?;
    let mut stream = layer.connect_typed(stream).await.ok()?;

    let request = format!(
        "GET /{ip} HTTP/1.1\r\nHost: {GEOIP_FALLBACK_HOST}\r\nUser-Agent: netrust/{}\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION"),
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    stream.flush().await.ok()?;

    let mut response = Vec::new();
    (&mut stream)
        .take(GEOIP_MAX_RESPONSE)
        .read_to_end(&mut response)
        .await
        .ok()?;
    let payload = decode_http_response(response).ok()?;
    let record: IpWhoRecord = serde_json::from_slice(&payload).ok()?;
    record.country_info()
}

async fn fetch_geo_batch(queries: &[String]) -> Result<Vec<GeoRecord>, String> {
    let body = serde_json::to_vec(queries)
        .map_err(|error| format!("could not encode the GeoIP request: {error}"))?;
    let addresses = super::dns::resolve(GEOIP_HOST, 80)
        .await
        .map_err(|error| format!("could not resolve {GEOIP_HOST}: {error}"))?;
    let address = addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4())
        .or_else(|| addresses.first().copied())
        .ok_or_else(|| format!("no address for {GEOIP_HOST}"))?;
    let response = http_post(address, GEOIP_PATH, &body).await?;
    serde_json::from_slice::<Vec<GeoRecord>>(&response)
        .map_err(|error| format!("invalid GeoIP response: {error}"))
}

async fn http_post(
    address: std::net::SocketAddr,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("GeoIP connect failed: {error}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {GEOIP_HOST}\r\nUser-Agent: netrust/{}\r\n\
         Content-Type: application/json\r\nAccept: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION"),
        body.len(),
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("GeoIP request write failed: {error}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|error| format!("GeoIP body write failed: {error}"))?;
    stream
        .flush()
        .await
        .map_err(|error| format!("GeoIP request flush failed: {error}"))?;

    let mut response = Vec::new();
    (&mut stream)
        .take(GEOIP_MAX_RESPONSE)
        .read_to_end(&mut response)
        .await
        .map_err(|error| format!("GeoIP response read failed: {error}"))?;
    decode_http_response(response)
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
        if remaining.len() < size + 2 {
            return Err(String::from("chunked GeoIP response is truncated"));
        }
        output.extend_from_slice(&remaining[..size]);
        remaining = &remaining[size + 2..];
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
        let json = r#"{"v":"2","ps":"Node A","add":"vmess.example.com","port":"443","id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","aid":"0","alterId":"0","scy":"auto","net":"ws","type":"none","headerType":"none","tls":"tls","host":"cdn.example.com","path":"/ray","sni":"sni.example.com","fp":"chrome","alpn":"h2,http/1.1","mux":true,"mux_concurrency":"4"}"#;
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
        assert!(report.skipped >= 2);
    }

    #[test]
    fn parsed_entries_start_without_a_country() {
        let report = parse_bulk_links("vless://id@example.com:443#One", false);
        assert_eq!(report.entries.len(), 1);
        assert!(report.entries[0].country_code.is_empty());
        assert!(report.entries[0].country.is_empty());
    }

    #[test]
    fn ipwho_records_map_country_fields_and_reject_failures() {
        let record: IpWhoRecord =
            serde_json::from_str(r#"{"success":true,"country_code":"DE","country":"Germany"}"#)
                .expect("fixture should parse");
        assert_eq!(
            record.country_info(),
            Some(CountryInfo {
                code: String::from("DE"),
                country: String::from("Germany"),
            })
        );
        let failed: IpWhoRecord =
            serde_json::from_str(r#"{"success":false,"message":"reserved range"}"#)
                .expect("failure fixture should parse");
        assert_eq!(failed.country_info(), None);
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
    fn renames_fragments_with_ascii_country_tags() {
        let mut entries = vec![vless("old", "de.example")];
        entries[0].country_code = String::from("de");
        entries[0].status = ProbeStatus::Working(110);
        rename_entries_by_country(&mut entries);
        assert_eq!(entries[0].profile.name, "[DE] DE-01 (110ms)");
        let reparsed = parser::parse_uri(&entries[0].uri).expect("renamed URI should parse");
        assert_eq!(reparsed.name, "[DE] DE-01 (110ms)");
    }

    #[test]
    fn renames_vmess_ps_in_the_base64_json() {
        let json = r#"{"v":"2","ps":"Old","add":"vmess.example.com","port":"443","id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","net":"ws","tls":"tls","sni":"vmess.example.com","host":"cdn.example.com","path":"/ray","fp":"chrome"}"#;
        let uri = format!("vmess://{}", STANDARD.encode(json));
        let mut profile = parser::parse_uri(&uri).expect("fixture VMess URI should parse");
        assert_eq!(profile.protocol, Protocol::Vmess);
        let mut entries = vec![BulkEntry::new(profile.clone(), uri)];
        entries[0].country_code = String::from("JP");
        entries[0].status = ProbeStatus::Working(90);
        rename_entries_by_country(&mut entries);

        let payload = entries[0]
            .uri
            .strip_prefix("vmess://")
            .expect("vmess URI keeps its scheme");
        let decoded = decode_base64(payload).expect("renamed payload stays base64");
        let value: serde_json::Value =
            serde_json::from_slice(&decoded).expect("renamed payload stays JSON");
        assert_eq!(value["ps"], "[JP] JP-01 (90ms)");
        profile = parser::parse_uri(&entries[0].uri).expect("renamed vmess URI should parse");
        assert_eq!(profile.name, "[JP] JP-01 (90ms)");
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
        entries[0].status = ProbeStatus::Working(110);
        rename_entries_by_country(&mut entries);
        expected.name = String::from("[DE] DE-01 (110ms)");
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
        assert_eq!(value["ps"], "[DE] DE-01 (110ms)");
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
        assert_eq!(entries[0].profile.name, "[UN] UN-01");
    }

    #[test]
    fn sanitizes_flags_decorative_symbols_and_box_glyphs() {
        assert_eq!(sanitize_display_name("🇷🇺 ★ RU-Server □□"), "RU-Server");
        assert_eq!(sanitize_display_name("  Ready---Set!!  "), "Ready-Set!");
        assert_eq!(sanitize_display_name("[DE]-01"), "[DE]-01");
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
