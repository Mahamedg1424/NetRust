//! UniFFI bridge between the native NetRust engine and Android hosts.
//!
//! The Android application owns the `VpnService` lifecycle: it establishes the
//! TUN descriptor, then hands ownership of that descriptor to [`NetRustEngine`]
//! together with a host callback object. Every outbound socket the engine dials
//! is reported through `VpnService.protect(fd)` so VPN recursion is impossible,
//! and all engine events are forwarded to the host as plain strings and
//! counters. No Android, JNI, or Kotlin type is referenced from Rust, which
//! keeps this crate testable on the host.
//!
//! This crate is intentionally a thin adapter: protocol parsing, routing, TUN
//! bridging, and logging semantics live in `netrust-core`.

use std::collections::VecDeque;
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle as ThreadJoinHandle;
use std::time::{Duration, Instant};

use netrust_core::core::config_fingerprint::TunnelSettingsFingerprint;
use netrust_core::core::hotspot::HotspotTunRuntime;
use netrust_core::core::lifecycle::LifecycleReason;
use netrust_core::core::profile_file;
use netrust_core::core::socket_protect::SocketProtector;
use netrust_core::core::tun_mode::{LogSink, TUN_MTU, TunOptions};
use netrust_core::core::xray_engine::{
    EngineControl, EngineEvent, EngineHandle, TrafficCounters, probe_profile_latency_with_log,
};
use netrust_core::install_socket_protector;
use netrust_core::models::{
    CompiledRoutingPolicy, ConnectionMode, DEFAULT_TUN_DNS, DEFAULT_TUN_DNS_SECONDARY,
    LanCredentials, LatencyMode, LogLevel, MAX_ROUTING_RULES, MIN_LOCAL_PORT, NetworkOptions,
    Profile, RouteAction, RoutingPolicy, RoutingRule, SplitDnsRule, normalize_tun_mtu,
    validate_rule_pattern,
};
use netrust_core::parser;
use tokio::sync::watch;
use tokio::task::JoinHandle as TaskJoinHandle;

uniffi::setup_scaffolding!();

/// Android-selected HTTP/2 latency profile (`0` Balanced, `1` LowLatency).
static FFI_LATENCY_MODE: AtomicU8 = AtomicU8::new(0);
/// Split DNS rules configured by the Android Settings tab for the next start.
static FFI_SPLIT_DNS_RULES: OnceLock<Mutex<Vec<SplitDnsRule>>> = OnceLock::new();
/// Ordered Auto-Failover candidate profiles configured by the Android host.
static FFI_FAILOVER_PROFILES: OnceLock<Mutex<Vec<Profile>>> = OnceLock::new();

/// How long `start_vpn` waits for the engine to report `Connected`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
/// How long the latency probe may take end to end.
///
/// The probe budget covers a 3.5 s handshake and a 2.5 s warm-up plus timed
/// request; keep a generous end-to-end bound for slow mobile networks.
const PING_TIMEOUT: Duration = Duration::from_secs(30);
/// Cadence at which the event pump drains the engine channel.
const EVENT_POLL: Duration = Duration::from_millis(80);
/// Startup wait cadence so Connected and failure events reach the Android host
/// promptly without making the long-lived stats pump wake more often.
const CONNECT_EVENT_POLL: Duration = Duration::from_millis(10);
/// Upper bound for tearing the TUN bridge down during `stop_vpn`.
///
/// Android removes the VpnService and its status-bar key as soon as the host
/// stops the foreground service, but the `tun` descriptor only disappears when
/// the last owner drops it. Keep this well under a second: the old eight-second
/// grace period let the system keep routing traffic into a closed service.
const TUN_STOP_TIMEOUT: Duration = Duration::from_millis(900);
/// Upper bound for waiting on the event-pump thread during session teardown.
/// The pump exits on its own flag, but a wedged host callback must not keep
/// the detached stop worker (or repeated stop calls) blocked behind it.
const PUMP_STOP_TIMEOUT: Duration = Duration::from_secs(1);
/// Fixed-capacity native log ring retained for bounded resume snapshots.
const LOG_RING_CAPACITY: usize = 500;
/// Tail size returned to the UI on resume.
const MAX_LOG_TAIL: usize = 100;

/// Callbacks implemented by the Android host.
///
/// Methods are invoked from NetRust worker threads, never from the UI thread,
/// so implementations must be thread-safe and must not block for long. The
/// engine never passes credentials, profile URIs, or keys to this interface.
#[uniffi::export(callback_interface)]
pub trait AndroidVpnHost: Send + Sync {
    /// Protect one engine-created socket from the VPN using
    /// `VpnService.protect(fd)`. Returning `false` fails the dial closed.
    fn protect_fd(&self, fd: i32) -> bool;

    /// Best-effort bind to the active non-VPN physical network. Returning
    /// `false` is recorded for diagnostics and does not fail the dial.
    fn bind_fd(&self, fd: i32) -> bool;

    /// Resolve a hostname through the active non-VPN physical network's DNS
    /// configuration (`android.net.Network.getAllByName`). Returned IPv4
    /// literals are used before the engine's public-resolver UDP fallback;
    /// an empty list means the platform lookup was unavailable or failed.
    fn resolve_ipv4(&self, host: String) -> Vec<String>;

    /// One log line. `level` is `debug`, `info`, `success`, `warn`, or `error`.
    fn on_log(&self, level: String, tag: String, message: String);

    /// Live counters and connection state. `state` is `connecting`,
    /// `connected`, `disconnected`, or `error`.
    fn on_stats(&self, bytes_up: u64, bytes_down: u64, state: String);

    /// Structured lifecycle evidence from the engine supervisor. `scope` is
    /// `"engine"` or `"ffi"`; `reason` is a stable [`LifecycleReason`] label.
    /// Implementations must persist/forward this off the UI thread.
    fn on_lifecycle(&self, scope: String, reason: String, detail: String);
}

/// Errors surfaced to Kotlin as a single `FfiException` with a readable message.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    /// The input was neither a supported profile URI nor profile JSON.
    #[error("invalid profile: {message}")]
    InvalidProfile {
        /// Human-readable detail; never contains credentials.
        message: String,
    },
    /// The routing policy JSON could not be decoded or a rule is malformed.
    #[error("invalid routing policy: {message}")]
    InvalidRouting {
        /// Human-readable detail.
        message: String,
    },
    /// A scalar argument is out of range.
    #[error("invalid argument: {message}")]
    InvalidArgument {
        /// Human-readable detail.
        message: String,
    },
    /// A session is already active; call `stop_vpn` first.
    #[error("the VPN bridge is already running")]
    AlreadyRunning,
    /// A stop request cancelled the startup before it published a session.
    #[error("cancelled: {message}")]
    Cancelled {
        /// Human-readable detail.
        message: String,
    },
    /// The engine rejected or failed the connection.
    #[error("engine error: {message}")]
    Engine {
        /// Human-readable detail.
        message: String,
    },
    /// The TUN bridge could not attach to the VpnService descriptor.
    #[error("TUN bridge error: {message}")]
    Tun {
        /// Human-readable detail.
        message: String,
    },
    /// A bounded wait expired.
    #[error("timed out: {message}")]
    Timeout {
        /// Human-readable detail.
        message: String,
    },
    /// The operation needs the Android target build.
    #[error("unsupported platform: {message}")]
    Unsupported {
        /// Human-readable detail.
        message: String,
    },
    /// The latency probe failed.
    #[error("latency probe failed: {message}")]
    Probe {
        /// Human-readable detail.
        message: String,
    },
    /// The update manifest, download, or checksum step failed.
    #[error("update failed: {message}")]
    Update {
        /// Human-readable detail; never contains a signed download URL.
        message: String,
    },
    /// The free-node directory or its source list could not be loaded.
    #[error("free nodes error: {message}")]
    FreeNodes {
        /// Human-readable detail; never contains subscription keys.
        message: String,
    },
    /// The independent secondary proxy could not start or stop.
    #[error("secondary proxy error: {message}")]
    SecondaryProxy {
        /// Human-readable detail; never contains profile credentials.
        message: String,
    },
}

/// Canonical tunnel configuration hashes exposed to the Android lifecycle
/// owner. Display fields, inactive routing rules, and irrelevant LAN settings
/// are excluded before hashing.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TunnelConfigHashes {
    pub profile: String,
    pub routing: String,
    pub settings: String,
    pub combined: String,
}

fn redacted_if_present(value: &str) -> &'static str {
    if value.is_empty() { "" } else { "<redacted>" }
}

/// Decoded `.nr` archive handed to the Android preview/import flow.
///
/// `profiles_json` contains credentials and must stay in app-private storage;
/// it is never logged. Display previews can read names, protocols and
/// endpoints from the array without persisting the raw document.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProfileFileImport {
    pub encrypted: bool,
    pub exported_at: u64,
    pub app_version: String,
    /// Optional user note that was sealed with the archive payload.
    pub note: String,
    pub profiles_json: String,
}

impl std::fmt::Debug for ProfileFileImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileFileImport")
            .field("encrypted", &self.encrypted)
            .field("exported_at", &self.exported_at)
            .field("app_version", &self.app_version)
            .field("note", &redacted_if_present(&self.note))
            .field("profiles_json", &"<redacted>")
            .finish()
    }
}

/// One artifact advertised by the selected release manifest.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UpdateAssetInfo {
    /// Manifest key (`android`, `android_armv7`, `windows_setup`, ...).
    pub kind: String,
    /// HTTPS artifact location on a trusted GitHub host.
    pub url: String,
    /// Expected lowercase hex SHA-256.
    pub sha256: String,
}

/// One available release reported to the Android host.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UpdateCheck {
    /// Version installed on this device.
    pub current_version: String,
    /// Newest published version.
    pub latest_version: String,
    /// Monotonic Android version code of the selected release.
    pub latest_version_code: u64,
    /// True only when the published version is strictly newer.
    pub update_available: bool,
    /// Whether the host should force the install.
    pub mandatory: bool,
    /// Release notes for the available version.
    pub changelog: String,
    /// HTTPS APK URL; empty when the installed version is current.
    pub download_url: String,
    /// Expected APK SHA-256; empty when the installed version is current.
    pub sha256: String,
    /// Selected channel (`stable` or `nightly`).
    pub channel: String,
    /// Human-readable status line, including no-downgrade notices.
    pub status_message: String,
    /// GitHub release page for manual download/fallback.
    pub release_url: String,
    /// Every artifact in the selected manifest.
    pub assets: Vec<UpdateAssetInfo>,
}

/// One free node returned to the Android directory.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FreeNodeInfo {
    /// Opaque node identifier used by `ping_free_nodes`.
    pub id: String,
    /// Normalized profile JSON (contains credentials; never log it).
    pub profile_json: String,
    /// ISO 3166-1 alpha-2 exit country.
    pub country_code: String,
    /// English country name.
    pub country_name: String,
    /// Feed that supplied the node.
    pub source_name: String,
    /// Last measured latency, when the host has measured it.
    pub latency_ms: Option<u32>,
    /// Whether the profile carries a non-empty `host` header override.
    pub has_host: bool,
    /// Whether the profile carries a non-empty TLS server name (SNI).
    pub has_sni: bool,
}

impl std::fmt::Debug for FreeNodeInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreeNodeInfo")
            .field("id", &self.id)
            .field("profile_json", &"<redacted>")
            .field("country_code", &self.country_code)
            .field("country_name", &self.country_name)
            .field("source_name", &self.source_name)
            .field("latency_ms", &self.latency_ms)
            .field("has_host", &self.has_host)
            .field("has_sni", &self.has_sni)
            .finish()
    }
}

fn compact_free_node_info(
    node: &netrust_core::free_nodes::CompactFreeNode,
) -> Result<FreeNodeInfo, FfiError> {
    let profile = node
        .to_profile()
        .map_err(|message| FfiError::FreeNodes { message })?;
    let profile_json = serde_json::to_string(&profile).map_err(|error| FfiError::FreeNodes {
        message: format!("could not encode a free node profile: {error}"),
    })?;
    Ok(FreeNodeInfo {
        id: node.id.to_string(),
        profile_json,
        country_code: node.country_code().to_owned(),
        country_name: node.country_name().to_owned(),
        source_name: node.source_name().unwrap_or("").to_owned(),
        latency_ms: node.latency_ms,
        has_host: node.has_host,
        has_sni: node.has_sni,
    })
}

/// Multi-source Free Nodes catalog result with non-fatal source warnings.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FreeNodeCatalogReportInfo {
    /// Materialized node summaries (credentials stay inside `profile_json`).
    pub nodes: Vec<FreeNodeInfo>,
    /// Display names of enabled sources that failed or timed out.
    pub failed_sources: Vec<String>,
    /// True when last-good cached rows supplied the catalog instead of live feeds.
    pub from_cache: bool,
    /// True when a requested refresh failed and cached rows stood in for it.
    pub refresh_failed: bool,
}

/// Live status of the independent secondary SOCKS5/HTTP listener.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SecondaryProxyStatusInfo {
    pub active: bool,
    pub port: u16,
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub error: Option<String>,
}

/// Every displayable field of one free-node profile.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FreeNodeDetailsInfo {
    pub protocol_type: String,
    pub server: String,
    pub port: String,
    pub credential: String,
    pub method: String,
    pub flow: String,
    pub encryption: String,
    pub security: String,
    pub sni: String,
    pub alpn: String,
    pub network: String,
    pub fingerprint: String,
    pub header_type: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub path: String,
    pub host_header: String,
    pub service_name: String,
    pub mode: String,
    pub remark: String,
    pub share_uri: String,
}

impl std::fmt::Debug for FreeNodeDetailsInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreeNodeDetailsInfo")
            .field("protocol_type", &self.protocol_type)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("credential", &redacted_if_present(&self.credential))
            .field("method", &self.method)
            .field("flow", &self.flow)
            .field("encryption", &self.encryption)
            .field("security", &self.security)
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("network", &self.network)
            .field("fingerprint", &self.fingerprint)
            .field("header_type", &self.header_type)
            .field("reality_public_key", &self.reality_public_key)
            .field("reality_short_id", &self.reality_short_id)
            .field("path", &self.path)
            .field("host_header", &self.host_header)
            .field("service_name", &self.service_name)
            .field("mode", &self.mode)
            .field("remark", &self.remark)
            .field("share_uri", &redacted_if_present(&self.share_uri))
            .finish()
    }
}

/// One free-node latency result.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FreeNodePingInfo {
    /// Node id that was measured.
    pub id: String,
    /// Steady-state tunnel RTT, or `None` on timeout.
    pub latency_ms: Option<u32>,
    /// Optional download sample in KiB/s; `None` when not requested.
    pub download_kbps: Option<u32>,
}

/// One user-managed fallback subscription source.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FreeNodeSourceInfo {
    /// Display name.
    pub name: String,
    /// HTTPS subscription URL.
    pub url: String,
    /// Disabled sources are kept but skipped during a fetch.
    pub enabled: bool,
}

impl std::fmt::Debug for FreeNodeSourceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreeNodeSourceInfo")
            .field("name", &self.name)
            .field("url", &redacted_if_present(&self.url))
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// One entry in the country selector.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FreeNodeCountryInfo {
    /// ISO 3166-1 alpha-2 code.
    pub code: String,
    /// English country name.
    pub name: String,
}

/// Progress and cancellation callback used by the Android APK download.
#[uniffi::export(callback_interface)]
pub trait DownloadProgress: Send + Sync {
    /// Bytes written so far and the expected total, or zero when unknown.
    fn on_progress(&self, downloaded: u64, total: u64);
    /// Polled between chunks; returning true aborts and deletes temp files.
    fn is_cancelled(&self) -> bool;
}

/// Export normalized profile JSON records as a versioned `.nr` archive.
///
/// An empty or absent password produces an unlocked archive. A non-empty
/// password enables Argon2id + AES-256-GCM encryption. This is a bounded,
/// pure computation over the supplied JSON and may run on the UI I/O pool.
#[uniffi::export]
pub fn export_profile_file(
    profiles_json: String,
    password: Option<String>,
) -> Result<Vec<u8>, FfiError> {
    export_profile_file_with_note(profiles_json, password, None)
}

/// Export an explicit profile array with an optional note. This free function
/// is used by scoped host exports; it never reads the app's global profile list.
#[uniffi::export]
pub fn export_profile_file_with_note(
    profiles_json: String,
    password: Option<String>,
    note: Option<String>,
) -> Result<Vec<u8>, FfiError> {
    let profiles: Vec<Profile> =
        serde_json::from_str(&profiles_json).map_err(|_| FfiError::InvalidProfile {
            message: String::from("profile export JSON must be an array of profiles"),
        })?;
    profile_file::export_profiles_with_note(&profiles, password.as_deref(), note.as_deref())
        .map_err(|error| FfiError::InvalidProfile {
            message: error.to_string(),
        })
}

/// Decrypt and validate a `.nr` archive without touching the live VPN.
///
/// The returned profile array is normalized JSON for a preview and save path;
/// the app must allocate fresh IDs before persisting imported records.
#[uniffi::export]
pub fn import_profile_file(
    bytes: Vec<u8>,
    password: Option<String>,
) -> Result<ProfileFileImport, FfiError> {
    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        profile_file::import_profiles(&bytes, password.as_deref())
    }))
    .map_err(|_| FfiError::InvalidProfile {
        message: String::from("the profile file parser rejected malformed input"),
    })?
    .map_err(|error| FfiError::InvalidProfile {
        message: error.to_string(),
    })?;
    let profiles_json =
        serde_json::to_string(&parsed.profiles).map_err(|_| FfiError::InvalidProfile {
            message: String::from("could not prepare imported profiles"),
        })?;
    Ok(ProfileFileImport {
        encrypted: parsed.encrypted,
        exported_at: parsed.exported_at,
        app_version: parsed.app_version,
        note: parsed.note,
        profiles_json,
    })
}

/// Sanitize a group/profile label for the native Save dialog's default name.
#[uniffi::export]
pub fn profile_export_file_name(label: String) -> String {
    profile_file::export_file_name(&label)
}

/// Export a normalized profile as the canonical share URI for QR codes.
///
/// The returned string contains credentials; hosts must only render it in a
/// trusted QR sheet and must never log it.
#[uniffi::export]
pub fn export_profile_uri(profile_json: String) -> Result<String, FfiError> {
    let profile = parse_profile(&profile_json)?;
    parser::export_uri(&profile).map_err(|message| FfiError::InvalidProfile { message })
}

/// Compute canonical hashes for the tunnel-affecting subset of one start
/// request. Android compares `combined` before ever touching the live engine.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn tunnel_config_hashes(
    profile_json: String,
    routing_json: String,
    primary_dns: String,
    secondary_dns: String,
    mtu: u16,
    ipv6_leak_block: bool,
    block_quic_udp: bool,
    bypass_packages: Vec<String>,
    allow_lan: bool,
    lan_port: u16,
    lan_username: String,
    lan_password: String,
) -> Result<TunnelConfigHashes, FfiError> {
    let profile = parse_profile(&profile_json)?;
    let routing = parse_routing(&routing_json)?;
    let settings = TunnelSettingsFingerprint {
        primary_dns,
        secondary_dns,
        mtu,
        ipv6_leak_block,
        block_quic_udp,
        bypass_packages,
        allow_lan,
        lan_port,
        lan_username,
        lan_password,
    };
    let hashes =
        netrust_core::core::config_fingerprint::tunnel_config_hashes(&profile, &routing, &settings)
            .map_err(|message| FfiError::InvalidArgument { message })?;
    Ok(TunnelConfigHashes {
        profile: hashes.profile,
        routing: hashes.routing,
        settings: hashes.settings,
        combined: hashes.combined,
    })
}

/// Official Telegram channel shown in the Android About card.
#[uniffi::export]
pub fn telegram_channel_url() -> String {
    String::from(netrust_core::updater::TELEGRAM_CHANNEL_URL)
}

/// Public GitHub repository linked from the Info tab.
#[uniffi::export]
pub fn github_repo_url() -> String {
    String::from(netrust_core::updater::GITHUB_REPO_URL)
}

/// GitHub Releases page used for manual update downloads.
#[uniffi::export]
pub fn github_releases_url() -> String {
    String::from(netrust_core::updater::GITHUB_RELEASES_URL)
}

fn update_check_record(check: netrust_core::updater::UpdateCheck) -> UpdateCheck {
    UpdateCheck {
        current_version: check.current_version,
        latest_version: check.latest_version,
        latest_version_code: check.latest_version_code,
        update_available: check.update_available,
        mandatory: check.mandatory,
        changelog: check.changelog,
        download_url: check.download_url,
        sha256: check.sha256,
        channel: check.channel,
        status_message: check.status_message,
        release_url: check.release_url,
        assets: check
            .assets
            .into_iter()
            .map(|asset| UpdateAssetInfo {
                kind: asset.kind,
                url: asset.url,
                sha256: asset.sha256,
            })
            .collect(),
    }
}

/// Fetch the selected channel(s) with ETag caching and compare SemVer 2.0.0.
///
/// `target` is `android-arm64`, `android-armv7`, or `android-x86_64`; missing
/// ABI-split assets fall back to the sibling universal APK.
#[uniffi::export]
pub fn check_for_update_channel(
    current_version: String,
    current_version_code: Option<u64>,
    receive_nightly: bool,
    target: String,
) -> Result<UpdateCheck, FfiError> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<netrust_core::updater::UpdateCache>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(Default::default()));
    let mut cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    netrust_core::updater::check_for_update_with_cache(
        &current_version,
        current_version_code,
        receive_nightly,
        Some(&target),
        &mut cache,
    )
    .map(update_check_record)
    .map_err(|message| FfiError::Update { message })
}

/// Live V2Nodes countries plus countries with cached nodes; hosts add `All`.
#[uniffi::export]
pub fn free_node_countries() -> Vec<FreeNodeCountryInfo> {
    netrust_core::free_nodes::free_node_countries()
        .into_iter()
        .map(|country| FreeNodeCountryInfo {
            code: country.code,
            name: country.name,
        })
        .collect()
}

/// Fetch the release manifest and compare it with the installed version.
#[uniffi::export]
pub fn check_for_update_silent(current_version: String) -> Option<UpdateCheck> {
    netrust_core::updater::check_for_update_silent(&current_version).map(update_check_record)
}

#[uniffi::export]
pub fn check_for_update(current_version: String) -> Result<UpdateCheck, FfiError> {
    netrust_core::updater::check_for_update(&current_version)
        .map(update_check_record)
        .map_err(|message| FfiError::Update { message })
}

/// Download an update and accept it only when its SHA-256 matches.
#[uniffi::export]
pub fn download_verified_update(
    url: String,
    expected_sha256: String,
    dest_path: String,
) -> Result<(), FfiError> {
    netrust_core::updater::download_verified_update(
        &url,
        &expected_sha256,
        std::path::Path::new(&dest_path),
    )
    .map(|_| ())
    .map_err(|message| FfiError::Update { message })
}

/// Download an update with live byte progress for the Android dialog.
#[uniffi::export]
pub fn download_verified_update_with_progress(
    url: String,
    expected_sha256: String,
    dest_path: String,
    progress: Box<dyn DownloadProgress>,
) -> Result<(), FfiError> {
    netrust_core::updater::download_verified_update_cancellable(
        &url,
        &expected_sha256,
        std::path::Path::new(&dest_path),
        |downloaded, total| progress.on_progress(downloaded, total.unwrap_or(0)),
        || progress.is_cancelled(),
    )
    .map(|_| ())
    .map_err(|message| FfiError::Update { message })
}

/// Cumulative byte counters for the current route.
///
/// Android polls this once per second instead of deriving totals from the
/// lossy `on_stats` event stream, which only carries per-sample deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EngineTrafficStats {
    /// Bytes written from the client into the tunnel.
    pub tx_bytes: u64,
    /// Bytes read from the tunnel back to the client.
    pub rx_bytes: u64,
}

/// Non-secret stability counters for Copy diagnostics and lifecycle telemetry.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct EngineStabilitySnapshot {
    pub protect_fail: u64,
    pub bind_fail: u64,
    pub dns_err: u64,
    pub ws_ping_timeout: u64,
    pub stream_timeout: u64,
    pub half_open_reset: u64,
    pub active_flows: u64,
    pub dropped_flows_full: u64,
    pub reconnect_count: u64,
    pub backoff_ms: u64,
    pub mtu: u16,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub udp_err: u64,
    pub quic_drop: u64,
    pub dns_timeout: u64,
    pub tun_write_err: u64,
    pub route_rebuild_count: u64,
    pub enetunreach_count: u64,
    pub direct_v6_unreach: u64,
    pub dial_family: String,
    pub dial_stage: String,
    pub server_pin: bool,
    pub last_err_class: String,
    pub udp_queue_drops: u64,
    pub accept_overflow: u64,
    pub max_active_udp_flows: u64,
    pub max_active_tcp_flows: u64,
    pub tcp_read_buffer_bytes: u64,
    pub tcp_max_unacked_bytes: u64,
}

/// Compact, lock-free status snapshot fetched by the Android UI off the main
/// thread. All counters are cumulative for the current or last route.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EngineStatusSnapshot {
    pub connection_state: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub uptime_secs: u64,
    pub active_connections: u64,
    pub last_error: String,
}

fn monotonic_ms() -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    u64::try_from(ORIGIN.get_or_init(Instant::now).elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

#[derive(Clone)]
struct StatusStrings {
    state: Arc<str>,
    last_error: Arc<str>,
}

struct EngineStatus {
    strings_tx: watch::Sender<StatusStrings>,
    strings_rx: watch::Receiver<StatusStrings>,
    connected_since_ms: AtomicU64,
}

impl EngineStatus {
    fn new() -> Arc<Self> {
        let (strings_tx, strings_rx) = watch::channel(StatusStrings {
            state: Arc::from("disconnected"),
            last_error: Arc::from(""),
        });
        Arc::new(Self {
            strings_tx,
            strings_rx,
            connected_since_ms: AtomicU64::new(0),
        })
    }

    fn set_state(&self, state: &str, error: Option<String>) {
        let previous = self.strings_tx.borrow().clone();
        let was_connected = previous.state.as_ref() == "connected";
        let last_error = error.map_or(previous.last_error, Arc::from);
        self.strings_tx.send_replace(StatusStrings {
            state: Arc::from(state),
            last_error,
        });
        if state == "connected" {
            // `Connected` can be replayed by the event pump. Keep the first
            // timestamp so the UI uptime does not jump back to zero.
            if !was_connected || self.connected_since_ms.load(Ordering::Relaxed) == 0 {
                self.connected_since_ms
                    .store(monotonic_ms(), Ordering::Relaxed);
            }
        } else {
            self.connected_since_ms.store(0, Ordering::Relaxed);
        }
    }

    fn state_label(&self) -> String {
        self.strings_tx.borrow().state.to_string()
    }

    fn uptime_secs(&self) -> u64 {
        let since = self.connected_since_ms.load(Ordering::Relaxed);
        if since == 0 {
            0
        } else {
            monotonic_ms().saturating_sub(since) / 1000
        }
    }
}

/// Bounded native log ring. Producers drop the oldest line once full, so a
/// backgrounded Android session never accumulates an unbounded backlog.
struct LogRing {
    entries: Mutex<VecDeque<String>>,
}

impl LogRing {
    fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(LOG_RING_CAPACITY)),
        }
    }

    fn push(&self, level: &str, tag: &str, message: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() >= LOG_RING_CAPACITY {
            entries.pop_front();
        }
        entries.push_back(format!("[{level}] {tag}: {message}"));
    }

    fn tail(&self, max_lines: usize) -> Vec<String> {
        let limit = max_lines.min(MAX_LOG_TAIL);
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let start = entries.len().saturating_sub(limit);
        entries.iter().skip(start).cloned().collect()
    }
}

/// Records every host-visible log line in the bounded ring before forwarding
/// it asynchronously to the Android callback.
struct ObservedHost {
    inner: Arc<dyn AndroidVpnHost>,
    logs: Arc<LogRing>,
}

impl AndroidVpnHost for ObservedHost {
    fn protect_fd(&self, fd: i32) -> bool {
        self.inner.protect_fd(fd)
    }

    fn bind_fd(&self, fd: i32) -> bool {
        self.inner.bind_fd(fd)
    }

    fn resolve_ipv4(&self, host: String) -> Vec<String> {
        self.inner.resolve_ipv4(host)
    }

    fn on_log(&self, level: String, tag: String, message: String) {
        self.logs.push(&level, &tag, &message);
        self.inner.on_log(level, tag, message);
    }

    fn on_stats(&self, bytes_up: u64, bytes_down: u64, state: String) {
        self.inner.on_stats(bytes_up, bytes_down, state);
    }

    fn on_lifecycle(&self, scope: String, reason: String, detail: String) {
        self.inner.on_lifecycle(scope, reason, detail);
    }
}

/// Adapts the UniFFI callback object to the engine's process-wide protector.
struct HostProtector(Arc<dyn AndroidVpnHost>);

impl SocketProtector for HostProtector {
    fn protect_fd(&self, fd: i32) -> bool {
        self.0.protect_fd(fd)
    }

    fn bind_fd(&self, fd: i32) -> bool {
        self.0.bind_fd(fd)
    }
}

/// Adapts the UniFFI callback object to the core's platform-resolver hook.
struct HostResolverAdapter(Arc<dyn AndroidVpnHost>);

impl netrust_core::core::host_resolver::HostResolver for HostResolverAdapter {
    fn resolve_ipv4(&self, host: &str) -> Vec<std::net::Ipv4Addr> {
        self.0
            .resolve_ipv4(host.to_owned())
            .into_iter()
            .filter_map(|address| address.parse().ok())
            .collect()
    }
}

/// Thread-safe controller for one Android VPN session.
#[derive(uniffi::Object)]
pub struct NetRustEngine {
    host: Arc<dyn AndroidVpnHost>,
    session: Mutex<Option<Session>>,
    /// Serializes session publication and removal so start/stop cannot race.
    lifecycle: Mutex<()>,
    /// Published by [`NetRustEngine::stop_vpn`] before it waits for anything,
    /// so a startup that is still dialing observes it and tears itself down
    /// instead of publishing a tunnel the host already stopped.
    stop_requested: AtomicBool,
    /// Set while [`NetRustEngine::start_vpn_with_mtu`] is dialing so two starts
    /// cannot own the engine; a stop publishes `stop_requested` instead of
    /// waiting on such a startup.
    starting: AtomicBool,
    /// Cloneable cancellation hub for the committed session. `stop_vpn`
    /// clones and fires it before acquiring any session lock, so cancelling a
    /// dialing or established tunnel never waits behind lock holders.
    stop_signals: Mutex<Option<SessionSignals>>,
    /// Loopback port of the active mixed listener, `0` while stopped.
    active_port: AtomicU32,
    /// Secondary Direct L3 bridge bridge for the Shizuku test-network hotspot.
    hotspot: Mutex<Option<HotspotTunRuntime>>,
    /// Counters shared with the engine route; polled by the Android meter.
    traffic: Arc<TrafficCounters>,
    /// Monotonic callback generation. A pump from an older session must not
    /// publish late Connected/Error/Log events after a stop or replacement.
    callback_epoch: Arc<AtomicU64>,
    /// Lock-free/shared status published by event pumps and stop/start.
    status: Arc<EngineStatus>,
    /// Fixed-size ring of the most recent host-visible log lines.
    logs: Arc<LogRing>,
}

/// Resources owned by one running VPN session.
/// Owned Android TUN descriptor; the bridge takes it over before any fallible work.
#[cfg(target_os = "android")]
type TunDescriptor = std::os::fd::OwnedFd;
#[cfg(not(target_os = "android"))]
type TunDescriptor = i32;

/// Cloneable cancellation signals for one session. Every sender is cheap to
/// clone, so `stop_vpn` can publish the stop through a cloned hub before it
/// acquires the session locks that ownership transfer requires.
#[derive(Clone)]
struct SessionSignals {
    pump_stop: Arc<AtomicBool>,
    /// Cloned from the engine before its event pump takes ownership. Sending
    /// here wakes `run_engine` without waiting for the 80 ms pump poll.
    engine_stop: watch::Sender<bool>,
    /// Cloneable command handle so Android can ask the supervisor to rebuild
    /// the upstream route immediately after a physical-network handoff.
    engine_control: Option<EngineControl>,
    tun_stop: watch::Sender<bool>,
}

impl SessionSignals {
    fn signal_stop(&self) {
        self.signal_stop_with_reason(LifecycleReason::EngineShutdown);
    }

    fn signal_stop_with_reason(&self, reason: LifecycleReason) {
        self.pump_stop.store(true, Ordering::Release);
        if let Some(control) = &self.engine_control {
            let _ = control.disconnect_with_reason(reason);
        }
        let _ = self.engine_stop.send(true);
        let _ = self.tun_stop.send(true);
    }
}

struct Session {
    signals: SessionSignals,
    pump: Option<ThreadJoinHandle<()>>,
    /// Signalled by the pump thread as its last action; teardown waits with
    /// a bound instead of joining unconditionally.
    pump_done: Option<std::sync::mpsc::Receiver<()>>,
    tun_task: Option<TaskJoinHandle<()>>,
}

impl Session {
    /// Signal the bridge, bound the TUN teardown, and join the event pump.
    ///
    /// Android keeps the `tun` interface and its status-bar key alive until the
    /// descriptor is closed, so teardown is capped at [`TUN_STOP_TIMEOUT`] and
    /// a bridge that misses that bound is aborted outright. The core's
    /// `TunRuntime::stop` owns the kernel descriptor and closes it before it
    /// waits on Direct L3 bridge, so a wedged bridge can no longer hold the VPN key
    /// open. Dropping the runtime below then releases the remaining task.
    fn shut_down(&mut self) {
        self.signals.signal_stop();
        netrust_core::core::runtime::block_on(async {
            if let Some(task) = self.tun_task.take() {
                // `TunRuntime::stop` cancels and aborts the bridge itself; wait
                // for that bounded hand-off, never for an unbounded drain.
                let mut task = Box::pin(task);
                if tokio::time::timeout(TUN_STOP_TIMEOUT, task.as_mut())
                    .await
                    .is_err()
                {
                    task.as_mut().abort();
                    let _ = task.as_mut().await;
                }
            }
        });
        // The pump was already signalled above. Wait for its completion
        // signal with a bound: a pump wedged in a host callback or in the
        // engine-thread join is detached instead of blocking teardown.
        let pump_finished = match self.pump_done.take() {
            Some(done) => done.recv_timeout(PUMP_STOP_TIMEOUT).is_ok(),
            None => false,
        };
        if let Some(pump) = self.pump.take()
            && pump_finished
        {
            let _ = pump.join();
        }
    }
}

#[uniffi::export]
impl NetRustEngine {
    /// Build a controller and install `host` as the process-wide socket
    /// protector.
    ///
    /// Android hosts must create exactly one engine per process: the core
    /// installs one protector and the first engine wins. Later instances log a
    /// warning through their own `on_log` and keep working without
    /// `VpnService.protect`.
    #[uniffi::constructor]
    pub fn new(host: Box<dyn AndroidVpnHost>) -> Arc<Self> {
        let base: Arc<dyn AndroidVpnHost> = Arc::from(host);
        let logs = Arc::new(LogRing::new());
        let host: Arc<dyn AndroidVpnHost> = Arc::new(ObservedHost {
            inner: base,
            logs: Arc::clone(&logs),
        });
        if !install_socket_protector(Arc::new(HostProtector(Arc::clone(&host)))) {
            host.on_log(
                String::from("warn"),
                String::from("CORE"),
                String::from(
                    "A socket protector is already installed; VpnService.protect will not be used for new sockets.",
                ),
            );
        }
        let _ = netrust_core::core::host_resolver::install_host_resolver(Arc::new(
            HostResolverAdapter(Arc::clone(&host)),
        ));
        Arc::new(Self {
            host,
            session: Mutex::new(None),
            lifecycle: Mutex::new(()),
            stop_requested: AtomicBool::new(false),
            starting: AtomicBool::new(false),
            stop_signals: Mutex::new(None),
            active_port: AtomicU32::new(0),
            hotspot: Mutex::new(None),
            traffic: Arc::new(TrafficCounters::default()),
            callback_epoch: Arc::new(AtomicU64::new(0)),
            status: EngineStatus::new(),
            logs,
        })
    }

    /// Cumulative `(tx, rx)` byte counters for the active or last session.
    ///
    /// Returns zeros after a stop. Android polls this once per second so the
    /// Home cards show stable totals even when traffic events are coalesced.
    pub fn traffic_snapshot(&self) -> EngineTrafficStats {
        let (tx_bytes, rx_bytes) = self.traffic.snapshot();
        EngineTrafficStats { tx_bytes, rx_bytes }
    }

    /// Bounded, lock-free health counters for diagnostics. Contains no
    /// endpoints, credentials, or payload data.
    pub fn stability_snapshot(&self) -> EngineStabilitySnapshot {
        let snapshot = self.traffic.stability_snapshot();
        EngineStabilitySnapshot {
            protect_fail: snapshot.protect_fail,
            bind_fail: snapshot.bind_fail,
            dns_err: snapshot.dns_err,
            ws_ping_timeout: snapshot.ws_ping_timeout,
            stream_timeout: snapshot.stream_timeout,
            half_open_reset: snapshot.half_open_reset,
            active_flows: snapshot.active_flows,
            dropped_flows_full: snapshot.dropped_flows_full,
            reconnect_count: snapshot.reconnect_count,
            backoff_ms: snapshot.backoff_ms,
            mtu: snapshot.mtu,
            active_tcp: snapshot.active_tcp,
            active_udp: snapshot.active_udp,
            udp_err: snapshot.udp_err,
            quic_drop: snapshot.quic_drop,
            dns_timeout: snapshot.dns_timeout,
            tun_write_err: snapshot.tun_write_err,
            route_rebuild_count: snapshot.route_rebuild_count,
            enetunreach_count: snapshot.enetunreach_count,
            direct_v6_unreach: snapshot.direct_v6_unreach,
            dial_family: snapshot.dial_family.to_string(),
            dial_stage: snapshot.dial_stage.to_string(),
            server_pin: snapshot.server_pin,
            last_err_class: snapshot.last_err_class.to_string(),
            udp_queue_drops: snapshot.udp_queue_drops,
            accept_overflow: snapshot.accept_overflow,
            max_active_udp_flows: snapshot.max_active_udp_flows,
            max_active_tcp_flows: snapshot.max_active_tcp_flows,
            tcp_read_buffer_bytes: snapshot.tcp_read_buffer_bytes,
            tcp_max_unacked_bytes: snapshot.tcp_max_unacked_bytes,
        }
    }

    /// Compact lock-free status snapshot for Android resume/reopen.
    ///
    /// Reads only atomics and a dedicated watch channel: it never touches the
    /// session, lifecycle, hotspot, engine, DNS, or forwarding locks, so it
    /// returns immediately even under full tunnel throughput.
    pub fn status_snapshot(&self) -> EngineStatusSnapshot {
        let strings = self.status.strings_rx.borrow();
        let (tx_bytes, rx_bytes) = self.traffic.snapshot();
        EngineStatusSnapshot {
            connection_state: strings.state.to_string(),
            rx_bytes,
            tx_bytes,
            uptime_secs: self.status.uptime_secs(),
            active_connections: self.traffic.active_connections(),
            last_error: strings.last_error.to_string(),
        }
    }

    /// Return at most the last 100 native log lines from a bounded 500-entry
    /// ring. Never returns a session dump or unbounded backlog.
    pub fn recent_logs(&self, max_lines: u32) -> Vec<String> {
        self.logs.tail(max_lines as usize)
    }

    /// Port the live mixed listener is bound to, or `0` while stopped.
    ///
    /// The Shizuku hotspot bridge points Direct L3 bridge at this exact port. Reading
    /// it back from the engine is required when LAN sharing is off because the
    /// loopback listener then uses an ephemeral port rather than the saved LAN
    /// port.
    pub fn active_listener_port(&self) -> u16 {
        u16::try_from(self.active_port.load(Ordering::Acquire)).unwrap_or_default()
    }

    /// Tell the Rust supervisor that Android's physical network changed.
    ///
    /// The supervisor tears down only the upstream route and rebuilds new
    /// protected sockets on the active network; the VpnService TUN descriptor
    /// stays attached to the same local listener port. Returns `false` when no
    /// committed engine route can accept the notification.
    pub fn notify_network_changed(&self) -> bool {
        self.notify_network_changed_with_handle(0)
    }

    /// Tell the supervisor that the physical network identity changed. The
    /// Android owner compares handles before calling this method; the engine
    /// repeats the same-handle guard so duplicate callbacks cannot rebuild a
    /// live transport.
    pub fn notify_network_changed_with_handle(&self, network_handle: u64) -> bool {
        let control = self
            .stop_signals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .and_then(|signals| signals.engine_control.clone());
        control.is_some_and(|control| control.notify_network_changed(network_handle))
    }

    /// Tell the engine whether the active physical network currently has a
    /// globally reachable IPv6 address (excluding link-local and ULA). Android
    /// derives this from `LinkProperties`; direct IPv6 dials are skipped while
    /// the network is known IPv4-only.
    pub fn set_physical_ipv6_available(&self, available: bool) {
        netrust_core::core::xray_engine::set_physical_ipv6_available(available);
    }

    /// Attach the Shizuku test-network TUN descriptor to a second Direct L3 bridge
    /// bridge.
    ///
    /// `tun_fd` must come from `TestNetworkInterface.getFileDescriptor()` and
    /// the host must detach it exactly once. `local_socks_port` is normally
    /// [`Self::active_listener_port`]. The bridge uses `primary_dns` for
    /// DNS-over-TCP interception and logs `secondary_dns` for diagnostics.
    /// Calling this while a hotspot bridge is already running replaces it.
    pub fn start_hotspot_tun(
        &self,
        tun_fd: i32,
        local_socks_port: u16,
        primary_dns: String,
        secondary_dns: String,
    ) -> Result<(), FfiError> {
        if tun_fd < 0 {
            return Err(FfiError::InvalidArgument {
                message: format!("tun_fd must be a test-network descriptor, got {tun_fd}"),
            });
        }
        // SAFETY: the host detaches the descriptor exactly once and hands it
        // to this method. Wrapping it before any fallible work closes it on
        // every error path instead of leaking a kernel handle.
        #[cfg(unix)]
        let descriptor =
            unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(tun_fd) };
        if !(MIN_LOCAL_PORT..=u16::MAX).contains(&local_socks_port) {
            return Err(FfiError::InvalidArgument {
                message: format!(
                    "local_socks_port must be between {MIN_LOCAL_PORT} and 65535, got {local_socks_port}"
                ),
            });
        }
        let primary = parse_dns(&primary_dns, DEFAULT_TUN_DNS)?;
        let secondary = parse_dns(&secondary_dns, DEFAULT_TUN_DNS_SECONDARY)?;

        #[cfg(unix)]
        {
            let log_host = Arc::clone(&self.host);
            let logs: LogSink = Arc::new(move |level, message| {
                log_host.on_log(
                    log_level_label(level).to_owned(),
                    String::from("HOTSPOT"),
                    message,
                );
            });
            let runtime = netrust_core::core::hotspot::start(
                descriptor,
                local_socks_port,
                primary,
                secondary,
                logs,
            )
            .map_err(|message| FfiError::Tun { message })?;
            // Do not tear down a previous bridge while holding the mutex:
            // its native stop can block for up to 500 ms, and stop_vpn must
            // never wait behind that lock.
            let previous = self
                .hotspot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(previous) = previous {
                previous.stop();
            }
            let mut slot = self
                .hotspot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // `stop_vpn` publishes the flag before it takes this lock, so a
            // bridge that raced the stop can never be published after the host
            // was told the tunnel is gone.
            if self.stop_requested.load(Ordering::Acquire) {
                drop(slot);
                runtime.stop();
                return Err(cancelled_startup());
            }
            *slot = Some(runtime);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (tun_fd, primary, secondary);
            Err(FfiError::Unsupported {
                message: String::from("the Shizuku hotspot TUN bridge requires an Android build"),
            })
        }
    }

    /// Stop the Shizuku hotspot bridge and close its test-network descriptor.
    ///
    /// Idempotent and independent of the primary VPN session: the main
    /// VpnService tunnel keeps running.
    pub fn stop_hotspot_tun(&self) {
        let runtime = self
            .hotspot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(runtime) = runtime {
            runtime.stop();
        }
    }

    /// Establish the outbound profile, then attach the VpnService TUN
    /// descriptor to the engine.
    ///
    /// `tun_fd` must come from `ParcelFileDescriptor.detachFd()`; ownership
    /// transfers to the bridge. `profile_uri_or_json` accepts any URI supported
    /// by [`netrust_core::parser`] or a normalized profile JSON object.
    /// `routing_json` is `{"default_action": ..., "rules": [...]}` and may be
    /// empty for an all-proxy policy. `dns_server` is the primary resolver the
    /// host put into the `VpnService.Builder` (empty means `1.1.1.1`). The
    /// secondary resolver is left at its default (`1.0.0.1`).
    ///
    /// Returns once the engine reports `Connected` and the TUN bridge is
    /// attached. Android-only.
    ///
    /// This keeps the original 6-argument FFI signature. Hosts whose interface
    /// MTU differs from the engine default should call
    /// [`Self::start_vpn_with_mtu`] instead.
    pub fn start_vpn(
        &self,
        profile_uri_or_json: String,
        routing_json: String,
        tun_fd: i32,
        dns_server: String,
        ipv6_leak_block: bool,
        block_quic_udp: bool,
    ) -> Result<(), FfiError> {
        self.start_vpn_with_mtu(
            profile_uri_or_json,
            routing_json,
            tun_fd,
            dns_server,
            String::new(),
            TUN_MTU,
            ipv6_leak_block,
            block_quic_udp,
        )
    }

    /// Select the HTTP/2 flow-control profile used by new connections:
    /// `balanced` (default) or `low_latency`.
    pub fn set_latency_mode(&self, mode: String) -> Result<(), FfiError> {
        let value = match mode.trim().to_ascii_lowercase().as_str() {
            "balanced" => 0,
            "low_latency" | "low-latency" | "lowlatency" => 1,
            _ => {
                return Err(FfiError::InvalidArgument {
                    message: String::from("latency mode must be balanced or low_latency"),
                });
            }
        };
        FFI_LATENCY_MODE.store(value, Ordering::Relaxed);
        Ok(())
    }

    /// Replace the Split DNS suffix rules applied to the next Android start.
    pub fn set_split_dns_rules(&self, rules_json: String) -> Result<(), FfiError> {
        let mut rules: Vec<SplitDnsRule> =
            serde_json::from_str(&rules_json).map_err(|error| FfiError::InvalidArgument {
                message: format!("split DNS rules JSON is invalid: {error}"),
            })?;
        rules.retain(|rule| {
            !rule.pattern.trim().is_empty()
                && (rule.resolver().is_some() || rule.server.trim().is_empty())
        });
        rules.truncate(64);
        let store = FFI_SPLIT_DNS_RULES.get_or_init(|| Mutex::new(Vec::new()));
        *store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = rules;
        Ok(())
    }

    /// Replace the ordered Auto-Failover candidates for the next Android start.
    pub fn set_auto_failover_profiles(&self, profiles_json: Vec<String>) -> Result<(), FfiError> {
        let mut parsed = Vec::with_capacity(profiles_json.len().min(16));
        for raw in profiles_json.into_iter().take(16) {
            parsed.push(parse_profile(&raw)?);
        }
        let store = FFI_FAILOVER_PROFILES.get_or_init(|| Mutex::new(Vec::new()));
        *store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = parsed;
        Ok(())
    }

    /// Swap the active Android VPN upstream profile without recreating the
    /// VpnService descriptor, engine listener, or Direct L3 bridge. Existing
    /// connections drain on the previous upstream; new flows use the
    /// replacement profile.
    pub fn hot_switch_vpn_profile(
        &self,
        profile_uri_or_json: String,
        routing_json: String,
    ) -> Result<(), FfiError> {
        let profile = parse_profile(&profile_uri_or_json)?;
        let routing = parse_routing(&routing_json)?;
        let routing_plan = Arc::new(CompiledRoutingPolicy::compile(&routing));
        let control = self
            .stop_signals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(|signals| signals.engine_control.clone())
            .ok_or_else(|| FfiError::Engine {
                message: String::from("no active VPN session to switch"),
            })?;
        let failover_profiles = FFI_FAILOVER_PROFILES
            .get()
            .and_then(|profiles| profiles.lock().ok().map(|guard| guard.clone()))
            .unwrap_or_default();
        if !control.hot_switch_profile(profile, failover_profiles, routing_plan) {
            return Err(FfiError::Engine {
                message: String::from("the engine command queue is full"),
            });
        }
        Ok(())
    }

    /// Stable profile-id entry point used by Android list rows and the Home
    /// quick-switch menu while the VpnService stays connected.
    pub fn switch_profile_live(
        &self,
        profile_id: u64,
        profile_uri_or_json: String,
        routing_json: String,
    ) -> Result<(), FfiError> {
        let _ = profile_id;
        self.hot_switch_vpn_profile(profile_uri_or_json, routing_json)
    }

    // UniFFI exposes a flat argument list; keeping the Builder values explicit
    // is worth the extra parameter at this single boundary.
    /// Same as [`Self::start_vpn`], with explicit primary/secondary resolvers
    /// and a `VpnService.Builder` MTU (1280–1500) so the TUN buffer and
    /// Android interface agree on the packet size.
    ///
    /// LAN sharing is off; call [`Self::start_vpn_with_lan`] to bind
    /// `0.0.0.0:<lan_port>`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_vpn_with_mtu(
        &self,
        profile_uri_or_json: String,
        routing_json: String,
        tun_fd: i32,
        dns_server: String,
        dns_server_secondary: String,
        mtu: u16,
        ipv6_leak_block: bool,
        block_quic_udp: bool,
    ) -> Result<(), FfiError> {
        self.start_vpn_with_lan(
            profile_uri_or_json,
            routing_json,
            tun_fd,
            dns_server,
            dns_server_secondary,
            mtu,
            ipv6_leak_block,
            block_quic_udp,
            false,
            netrust_core::models::DEFAULT_LAN_PORT,
            String::new(),
            String::new(),
        )
    }

    /// Same as [`Self::start_vpn_with_mtu`], plus the rootless LAN/hotspot
    /// listener options.
    ///
    /// When `allow_lan` is true the engine binds the mixed SOCKS5/HTTP
    /// listener on `0.0.0.0:<lan_port>` (range `1024..=65535`). Optional
    /// credentials are enforced on non-loopback clients only; the VpnService
    /// bridge keeps using loopback without authentication. A partial
    /// username/password pair is rejected instead of silently disabling auth.
    // UniFFI exposes a flat argument list; each value maps to one Settings
    // control on Android.
    #[allow(clippy::too_many_arguments)]
    pub fn start_vpn_with_lan(
        &self,
        profile_uri_or_json: String,
        routing_json: String,
        tun_fd: i32,
        dns_server: String,
        dns_server_secondary: String,
        mtu: u16,
        ipv6_leak_block: bool,
        block_quic_udp: bool,
        allow_lan: bool,
        lan_port: u16,
        lan_username: String,
        lan_password: String,
    ) -> Result<(), FfiError> {
        self.start_vpn_with_lifecycle(
            profile_uri_or_json,
            routing_json,
            tun_fd,
            dns_server,
            dns_server_secondary,
            mtu,
            ipv6_leak_block,
            block_quic_udp,
            allow_lan,
            lan_port,
            lan_username,
            lan_password,
            String::from("UserStart"),
            0,
        )
    }

    /// Same as [`Self::start_vpn_with_lan`], plus the canonical lifecycle
    /// reason and the physical-network handle selected by the Android owner.
    /// The lifecycle owner is responsible for suppressing duplicate starts;
    /// this method still rejects overlapping starts at the FFI boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn start_vpn_with_lifecycle(
        &self,
        profile_uri_or_json: String,
        routing_json: String,
        tun_fd: i32,
        dns_server: String,
        dns_server_secondary: String,
        mtu: u16,
        ipv6_leak_block: bool,
        block_quic_udp: bool,
        allow_lan: bool,
        lan_port: u16,
        lan_username: String,
        lan_password: String,
        reason: String,
        network_handle: u64,
    ) -> Result<(), FfiError> {
        let start_epoch = self.callback_epoch.load(Ordering::Acquire);
        if tun_fd < 0 {
            return Err(FfiError::InvalidArgument {
                message: format!("tun_fd must be a VpnService descriptor, got {tun_fd}"),
            });
        }
        // SAFETY: `detachFd()` transfers the descriptor to the caller exactly
        // once. Wrap it immediately so every later error closes it instead of
        // leaking a kernel handle when the Android service retries.
        #[cfg(target_os = "android")]
        let tun_fd: TunDescriptor = unsafe { std::os::fd::FromRawFd::from_raw_fd(tun_fd) };
        #[cfg(not(target_os = "android"))]
        let tun_fd: TunDescriptor = tun_fd;
        if !(1280..=1500).contains(&mtu) {
            return Err(FfiError::InvalidArgument {
                message: format!("mtu must be between 1280 and 1500, got {mtu}"),
            });
        }
        if allow_lan && !(MIN_LOCAL_PORT..=u16::MAX).contains(&lan_port) {
            return Err(FfiError::InvalidArgument {
                message: format!(
                    "lan_port must be between {MIN_LOCAL_PORT} and 65535, got {lan_port}"
                ),
            });
        }
        let username = lan_username.trim();
        let lan_auth = match (username.is_empty(), lan_password.is_empty()) {
            (true, true) => None,
            (false, false) => Some(LanCredentials {
                username: username.to_owned(),
                password: lan_password,
            }),
            _ => {
                return Err(FfiError::InvalidArgument {
                    message: String::from(
                        "provide both a LAN username and password, or leave both empty",
                    ),
                });
            }
        };

        let profile = parse_profile(&profile_uri_or_json)?;
        let routing = parse_routing(&routing_json)?;
        let dns = parse_dns(&dns_server, DEFAULT_TUN_DNS)?;
        let dns_secondary = parse_dns(&dns_server_secondary, DEFAULT_TUN_DNS_SECONDARY)?;
        let reason = LifecycleReason::from_label(&reason).unwrap_or(LifecycleReason::UserStart);

        // A new start supersedes an earlier stop request, but only once it owns
        // the engine: clearing the flag before winning `starting` would revive a
        // concurrent startup that a stop already cancelled. `starting` rejects
        // overlapping starts, so only one dialing attempt owns the engine; a
        // stop that lands mid-dial is observed by `begin_session` and tears that
        // attempt down instead of publishing a tunnel the user stopped.
        if self.starting.swap(true, Ordering::AcqRel) {
            return Err(FfiError::AlreadyRunning);
        }
        // Clears `starting` on every return path below.
        let _starting = StartingGuard {
            flag: &self.starting,
        };
        if self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
        {
            return Err(FfiError::AlreadyRunning);
        }
        self.stop_requested.store(false, Ordering::Release);
        if self.callback_epoch.load(Ordering::Acquire) != start_epoch {
            return Err(cancelled_startup());
        }
        self.begin_session(
            profile,
            routing,
            tun_fd,
            dns,
            dns_secondary,
            mtu,
            ipv6_leak_block,
            block_quic_udp,
            allow_lan,
            lan_port,
            lan_auth,
            reason,
            network_handle,
        )
    }

    /// Stop the TUN bridge and the engine, then report `disconnected`.
    ///
    /// The request and every cancellation signal are published before any
    /// blocking join, so a [`Self::start_vpn_with_mtu`] that is still dialing
    /// aborts instead of publishing a session after the host stopped. The
    /// method resets the host-visible state and returns immediately; the
    /// Session/hotspot teardown runs on the detached `netrust-stop-vpn`
    /// worker. This keeps the Android stop path independent of network state.
    ///
    /// Idempotent: calling it with no active session still resets counters and
    /// reports `disconnected`.
    pub fn stop_vpn(&self) {
        self.stop_vpn_with_reason(String::from("UserStop"));
    }

    /// Stop with an explicit structured lifecycle reason. The Android owner
    /// records the same reason before calling this method; keeping it on the
    /// FFI boundary makes direct/native callers auditable too.
    pub fn stop_vpn_with_reason(&self, reason: String) {
        let reason = LifecycleReason::from_label(&reason).unwrap_or(LifecycleReason::UserStop);
        // Invalidate every pump from the session being retired before any
        // callback or lock is touched. A replacement start allocates a fresh
        // epoch, so a late event from this session cannot reach the new host.
        self.callback_epoch.fetch_add(1, Ordering::AcqRel);
        self.host.on_lifecycle(
            String::from("ffi"),
            reason.label().to_owned(),
            String::from("stop_vpn requested"),
        );
        // Publish the request first: the Android service has already told the
        // user the tunnel is going away, and a dialing start must lose.
        self.stop_requested.store(true, Ordering::Release);
        // Fire every cancellation signal through the cloned hub before any
        // session lock is acquired. The hub lock is only ever held to clone
        // or store the Arc — never across a dial, handshake, or join — so a
        // stop for a still-dialing startup aborts it immediately instead of
        // queueing behind whoever holds session state.
        let signals = self
            .stop_signals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(signals) = &signals {
            signals.signal_stop_with_reason(reason);
        }
        let session = {
            // `lifecycle` is only ever held for the short session commit/take;
            // no tunnel dial, handshake, or relay runs under it.
            let _lifecycle = self
                .lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // A newer start may have cleared the request after this stop was
            // issued; the stop is then stale and must not remove a fresh
            // session.
            if self.stop_requested.load(Ordering::Acquire) {
                let session = self
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                // Ownership moved to the stop worker below; clear the hub
                // slot for this session so a later stop cannot re-signal a
                // torn-down bridge. Commit stores session and hub together
                // under this same lifecycle lock, so they always agree.
                if session.is_some() {
                    *self
                        .stop_signals
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                }
                self.active_port.store(0, Ordering::Release);
                session
            } else {
                None
            }
        };
        // Take the hotspot bridge too, but never wait for its binder/native
        // teardown inline. `start_hotspot_tun` no longer holds this mutex while
        // stopping a previous bridge.
        let hotspot = self
            .hotspot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();

        // The host-visible state resets immediately, even when a dialing start
        // has not committed a Session yet. The blocking joins and route cleanup
        // run on a detached worker below.
        self.traffic.reset();
        self.status.set_state("disconnected", Some(String::new()));
        self.host.on_stats(0, 0, String::from("disconnected"));
        if session.is_none() && hotspot.is_none() {
            // A startup that is still dialing observes `stop_requested` and
            // tears itself down. Waiting for it here would reintroduce the
            // hanging disconnect this method exists to prevent.
            return;
        }

        self.host.on_log(
            String::from("info"),
            String::from("CORE"),
            String::from("Stopping the NetRust VPN bridge."),
        );
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-stop-vpn"))
            .spawn(move || {
                if let Some(runtime) = hotspot {
                    runtime.stop();
                }
                if let Some(mut session) = session {
                    // Session::shut_down owns all bounded joins, TUN cleanup,
                    // and the engine-thread shutdown. It never touches the
                    // host callback state again.
                    session.shut_down();
                }
            });
        if let Err(error) = spawned {
            // A thread-spawn failure is exceptional. Dropping the owned
            // resources still drops the Tokio runtime and closes the VpnService
            // descriptor; the host has already been reset to Disconnected.
            eprintln!("[CORE] could not spawn the VPN stop worker: {error}");
        }
    }

    /// Normalize a profile URI (or pass through profile JSON) as JSON.
    ///
    /// The returned JSON contains credentials; hosts must not log it.
    pub fn parse_profile_uri(&self, uri: String) -> Result<String, FfiError> {
        let profile = parse_profile(&uri)?;
        serde_json::to_string(&profile).map_err(|error| FfiError::InvalidProfile {
            message: format!("could not encode the normalized profile: {error}"),
        })
    }

    /// Measure the profile's steady-state tunnel RTT in milliseconds.
    ///
    /// Probes the profile through a temporary connector, even while a TUN
    /// session is active. The listener CONNECT path depends on a second
    /// loopback connection and reports the listener's HTTP error (for example
    /// `502`) instead of the profile's real RTT on Android, so it is never used
    /// for Android latency checks.
    pub fn test_profile_ping(&self, profile_json: String) -> Result<u32, FfiError> {
        let profile = parse_profile(&profile_json)?;
        netrust_core::core::runtime::block_on(async {
            match tokio::time::timeout(
                PING_TIMEOUT,
                probe_profile_latency_with_log(&profile, None, None),
            )
            .await
            {
                Ok(Ok(milliseconds)) => Ok(milliseconds),
                Ok(Err(message)) => {
                    self.host.on_log(
                        String::from("debug"),
                        String::from("PROBE"),
                        format!("latency probe failed: {message}"),
                    );
                    Err(FfiError::Probe { message })
                }
                Err(_) => Err(FfiError::Timeout {
                    message: format!(
                        "the latency probe did not finish within {} seconds",
                        PING_TIMEOUT.as_secs()
                    ),
                }),
            }
        })
    }

    /// Fetch one Free Nodes source for the global feed or one country feed.
    ///
    /// `source_filter` is `v2nodes` (default) or `all`; both select the
    /// built-in V2Nodes source. Runs blocking HTTPS work with hard deadlines;
    /// call from a background coroutine.
    pub fn fetch_free_nodes(
        &self,
        country_code: Option<String>,
        source_filter: String,
    ) -> Result<Vec<FreeNodeInfo>, FfiError> {
        let nodes = netrust_core::free_nodes::fetch_free_nodes(country_code, &source_filter)
            .map_err(|message| FfiError::FreeNodes { message })?;
        nodes.iter().map(compact_free_node_info).collect()
    }

    /// Load or refresh the multi-source Free Nodes catalog for Android.
    ///
    /// With `force_refresh == false`, an existing on-disk snapshot for the
    /// requested country is returned immediately without network I/O; otherwise
    /// every enabled source is fetched concurrently with per-source isolation.
    /// Only a total failure with no usable cache returns an error.
    pub fn fetch_free_node_catalog_report(
        &self,
        country_code: Option<String>,
        force_refresh: bool,
    ) -> Result<FreeNodeCatalogReportInfo, FfiError> {
        let report =
            netrust_core::free_nodes::fetch_free_node_catalog_report(country_code, force_refresh)
                .map_err(|message| FfiError::FreeNodes { message })?;
        let nodes = report
            .nodes
            .iter()
            .map(compact_free_node_info)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(FreeNodeCatalogReportInfo {
            nodes,
            failed_sources: report.failed_sources,
            from_cache: report.from_cache,
            refresh_failed: report.refresh_failed,
        })
    }

    /// Built-in default Free Nodes sources (used by Sources -> Reset defaults).
    pub fn default_free_node_sources(&self) -> Vec<FreeNodeSourceInfo> {
        netrust_core::free_nodes::default_free_node_sources()
            .into_iter()
            .map(|source| FreeNodeSourceInfo {
                name: source.name,
                url: source.url,
                enabled: source.enabled,
            })
            .collect()
    }

    /// Drop the per-source Free Nodes cache before a user Refresh.
    pub fn clear_free_node_cache(&self) {
        netrust_core::free_nodes::clear_free_node_cache();
    }

    /// Start or hot-switch the independent secondary proxy listener.
    pub fn start_secondary_proxy(&self, profile_id: String, port: u16) -> Result<(), FfiError> {
        netrust_core::core::secondary_proxy::start_secondary_proxy(&profile_id, port)
            .map_err(|message| FfiError::SecondaryProxy { message })
    }

    /// Stop the secondary listener and remove its TUN bypass route.
    pub fn stop_secondary_proxy(&self) {
        netrust_core::core::secondary_proxy::stop_secondary_proxy();
    }

    /// Read the live secondary proxy status for the Routing card.
    pub fn get_secondary_proxy_status(&self) -> SecondaryProxyStatusInfo {
        let status = netrust_core::core::secondary_proxy::get_secondary_proxy_status();
        SecondaryProxyStatusInfo {
            active: status.active,
            port: status.port,
            profile_id: status.profile_id,
            profile_name: status.profile_name,
            error: status.error,
        }
    }

    /// Build the inspector view for a free-node profile JSON.
    pub fn free_node_details(&self, profile_json: String) -> Result<FreeNodeDetailsInfo, FfiError> {
        let profile: netrust_core::models::Profile =
            serde_json::from_str(&profile_json).map_err(|error| FfiError::FreeNodes {
                message: format!("could not decode a free node profile: {error}"),
            })?;
        let details = netrust_core::free_nodes::FreeNodeDetails::from_profile(&profile);
        Ok(FreeNodeDetailsInfo {
            protocol_type: details.protocol_type,
            server: details.server,
            port: details.port,
            credential: details.credential,
            method: details.method,
            flow: details.flow,
            encryption: details.encryption,
            security: details.security,
            sni: details.sni,
            alpn: details.alpn,
            network: details.network,
            fingerprint: details.fingerprint,
            header_type: details.header_type,
            reality_public_key: details.reality_public_key,
            reality_short_id: details.reality_short_id,
            path: details.path,
            host_header: details.host_header,
            service_name: details.service_name,
            mode: details.mode,
            remark: details.remark,
            share_uri: details.share_uri,
        })
    }

    /// Stable saved-state identifier for a free-node profile JSON.
    pub fn free_node_id(&self, profile_json: String) -> Result<String, FfiError> {
        let profile: netrust_core::models::Profile =
            serde_json::from_str(&profile_json).map_err(|error| FfiError::FreeNodes {
                message: format!("could not decode a free node profile: {error}"),
            })?;
        Ok(netrust_core::free_nodes::free_node_id(&profile))
    }

    /// Measure TCP latency for fetched free nodes from this device.
    ///
    /// Runs blocking socket work; call from a background coroutine.
    pub fn ping_free_nodes(&self, node_ids: Vec<String>) -> Vec<FreeNodePingInfo> {
        netrust_core::free_nodes::ping_free_nodes(node_ids)
            .into_iter()
            .map(|ping| FreeNodePingInfo {
                id: ping.id,
                latency_ms: ping.latency_ms,
                download_kbps: ping.download_kbps,
            })
            .collect()
    }

    /// Load the persisted fallback subscription sources.
    pub fn get_free_node_sources(&self) -> Result<Vec<FreeNodeSourceInfo>, FfiError> {
        netrust_core::free_nodes::get_free_node_sources()
            .map(|sources| {
                sources
                    .into_iter()
                    .map(|source| FreeNodeSourceInfo {
                        name: source.name,
                        url: source.url,
                        enabled: source.enabled,
                    })
                    .collect()
            })
            .map_err(|message| FfiError::FreeNodes { message })
    }

    /// Persist the fallback subscription sources.
    pub fn save_free_node_sources(&self, sources: Vec<FreeNodeSourceInfo>) -> Result<(), FfiError> {
        netrust_core::free_nodes::save_free_node_sources(
            sources
                .into_iter()
                .map(|source| netrust_core::free_nodes::FreeNodeSource {
                    name: source.name,
                    url: source.url,
                    enabled: source.enabled,
                })
                .collect(),
        )
        .map_err(|message| FfiError::FreeNodes { message })
    }

    /// Routing rules that force Google/Gemini via IPv4 while everything else
    /// follows the default action. Returns a JSON rule array; wrap it as
    /// `{"rules": [...]}` for `start_vpn`.
    pub fn default_gemini_ipv4_rules_json(&self) -> String {
        serde_json::to_string(&RoutingRule::google_gemini_ipv4_rules(1))
            .unwrap_or_else(|_| String::from("[]"))
    }
}

impl NetRustEngine {
    /// Platform check, engine startup, event pump, and TUN attach.
    #[allow(clippy::too_many_arguments)]
    fn begin_session(
        &self,
        profile: Profile,
        routing: RoutingPolicy,
        tun_fd: TunDescriptor,
        dns: IpAddr,
        dns_secondary: IpAddr,
        mtu: u16,
        ipv6_leak_block: bool,
        block_quic_udp: bool,
        allow_lan: bool,
        lan_port: u16,
        lan_auth: Option<LanCredentials>,
        reason: LifecycleReason,
        network_handle: u64,
    ) -> Result<(), FfiError> {
        // A VpnService descriptor exists only on Android; the check is a
        // constant so the whole flow still type-checks and tests on the host.
        if !cfg!(target_os = "android") {
            let _ = tun_fd;
            return Err(FfiError::Unsupported {
                message: String::from(
                    "attaching a VpnService TUN descriptor requires an Android build",
                ),
            });
        }

        let configured_port = if allow_lan {
            lan_port
        } else {
            free_loopback_port()?
        };
        let callback_epoch = self
            .callback_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.status.set_state("connecting", Some(String::new()));
        let mut engine = EngineHandle::spawn_with_traffic(Arc::clone(&self.traffic));
        let network = NetworkOptions {
            local_port: configured_port,
            allow_lan,
            lan_auth,
            tun_dns: dns,
            tun_dns_secondary: dns_secondary,
            bypass_lan: true,
            block_ipv6_in_tun: ipv6_leak_block,
            block_quic: block_quic_udp,
            tun_mtu: normalize_tun_mtu(mtu),
            latency_mode: if FFI_LATENCY_MODE.load(Ordering::Relaxed) == 1 {
                LatencyMode::LowLatency
            } else {
                LatencyMode::Balanced
            },
            split_dns_rules: FFI_SPLIT_DNS_RULES
                .get()
                .and_then(|rules| rules.lock().ok().map(|guard| guard.clone()))
                .unwrap_or_default(),
        };
        let failover_profiles = FFI_FAILOVER_PROFILES
            .get()
            .and_then(|profiles| profiles.lock().ok().map(|guard| guard.clone()))
            .unwrap_or_default();
        let routing_plan = Arc::new(CompiledRoutingPolicy::compile(&routing));
        if !engine.connect_with_failover(
            profile,
            failover_profiles,
            ConnectionMode::Proxy,
            network,
            routing_plan,
            None,
            network_handle,
            reason,
        ) {
            engine.shutdown();
            self.status.set_state(
                "error",
                Some(String::from(
                    "the engine rejected the profile before dialing",
                )),
            );
            return Err(FfiError::Engine {
                message: String::from("the engine rejected the profile before dialing"),
            });
        }
        let (mut engine, local_port) = match await_connected(
            engine,
            &self.host,
            &self.stop_requested,
            &self.status,
            &self.callback_epoch,
            callback_epoch,
        ) {
            Ok(connected) => connected,
            Err(error) => return Err(error),
        };
        let engine_stop = engine.stop_watch();
        let engine_control = engine.control();
        if self.stop_requested.load(Ordering::Acquire) {
            engine.shutdown();
            return Err(cancelled_startup());
        }

        let pump_stop = Arc::new(AtomicBool::new(false));
        let pump_host = Arc::clone(&self.host);
        let pump_flag = Arc::clone(&pump_stop);
        let pump_status = Arc::clone(&self.status);
        let (pump_done_tx, pump_done_rx) = std::sync::mpsc::channel();
        let pump_epoch = Arc::clone(&self.callback_epoch);
        let pump = match std::thread::Builder::new()
            .name(String::from("netrust-ffi-events"))
            .spawn(move || {
                pump_events(
                    engine,
                    pump_host,
                    pump_flag,
                    pump_done_tx,
                    pump_status,
                    pump_epoch,
                    callback_epoch,
                )
            }) {
            Ok(pump) => pump,
            Err(error) => {
                let message = format!("failed to spawn the engine event pump: {error}");
                self.status.set_state("error", Some(message.clone()));
                return Err(FfiError::Engine { message });
            }
        };

        if self.stop_requested.load(Ordering::Acquire) {
            pump_stop.store(true, Ordering::Release);
            let _ = pump.join();
            return Err(cancelled_startup());
        }

        let options = TunOptions {
            socks_port: local_port,
            dns_server: dns,
            bypass_lan: true,
            block_ipv6: ipv6_leak_block,
            block_quic: block_quic_udp,
            mtu: normalize_tun_mtu(mtu),
        };
        let log_host = Arc::clone(&self.host);
        let log_sink: LogSink = Arc::new(move |level, message| {
            log_host.on_log(
                log_level_label(level).to_owned(),
                String::from("TUN"),
                message,
            );
        });
        let (tun_stop, tun_stop_rx) = watch::channel(false);
        // Hand the descriptor to the core exactly once. `start_with_fd`
        // wraps it in its own close-on-drop guard, so dropping the bridge
        // closes it; Kotlin must not close the raw fd it detached.
        #[cfg(target_os = "android")]
        let tun_fd = std::os::fd::IntoRawFd::into_raw_fd(tun_fd);
        let tun_task = match netrust_core::core::runtime::block_on(attach_tun(
            tun_fd,
            mtu,
            options,
            log_sink,
            Arc::clone(&self.host),
            Arc::clone(&self.status),
            tun_stop_rx,
        )) {
            Ok(task) => task,
            Err(message) => {
                pump_stop.store(true, Ordering::Release);
                let _ = pump.join();
                self.status.set_state("error", Some(message.clone()));
                return Err(FfiError::Tun { message });
            }
        };

        let mut pending = Some(Session {
            signals: SessionSignals {
                pump_stop,
                engine_stop,
                engine_control,
                tun_stop,
            },
            pump: Some(pump),
            pump_done: Some(pump_done_rx),
            tun_task: Some(tun_task),
        });
        let committed = {
            let _lifecycle = self
                .lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.stop_requested.load(Ordering::Acquire) {
                false
            } else {
                // Publish the stop hub together with the session, under the
                // same lifecycle lock, so `stop_vpn` always signals exactly
                // the session that is committed.
                let hub = pending.as_ref().map(|session| session.signals.clone());
                *self
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = pending.take();
                *self
                    .stop_signals
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = hub;
                self.active_port
                    .store(u32::from(local_port), Ordering::Release);
                true
            }
        };
        if !committed {
            // The host stopped while the descriptor was being attached. Release
            // everything this attempt built and report cancellation so the
            // service can finish its stop without an orphaned tunnel.
            if let Some(mut session) = pending.take() {
                session.shut_down();
            }
            return Err(cancelled_startup());
        }
        self.host.on_log(
            String::from("info"),
            String::from("CORE"),
            if allow_lan {
                format!("VpnService descriptor attached; mixed listener on 0.0.0.0:{local_port}.")
            } else {
                format!("VpnService descriptor attached; mixed listener on 127.0.0.1:{local_port}.")
            },
        );
        self.host.on_stats(0, 0, String::from("connected"));
        self.status.set_state("connected", Some(String::new()));
        Ok(())
    }
}

impl Drop for NetRustEngine {
    /// Best-effort teardown. Hosts should call `stop_vpn` for ordered shutdown;
    /// dropping the object only signals workers and releases the resources.
    fn drop(&mut self) {
        self.stop_hotspot_tun();
        let session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(session) = session else {
            return;
        };
        session.signals.signal_stop();
    }
}

/// Error reported when a stop request won the race against a startup.
fn cancelled_startup() -> FfiError {
    FfiError::Cancelled {
        message: String::from("the VPN start was stopped before it completed"),
    }
}

/// Clears [`NetRustEngine::starting`] on every return path.
struct StartingGuard<'a> {
    flag: &'a AtomicBool,
}

impl Drop for StartingGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Wait for the first terminal startup event.
///
/// A stop request cancels the wait even when the engine reports `Connected` on
/// the same tick: the host already told the user the tunnel is going down, so a
/// half-built session must not be published.
fn await_connected(
    mut engine: EngineHandle,
    host: &Arc<dyn AndroidVpnHost>,
    stop_requested: &AtomicBool,
    status: &EngineStatus,
    callback_epoch: &Arc<AtomicU64>,
    epoch: u64,
) -> Result<(EngineHandle, u16), FfiError> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        if stop_requested.load(Ordering::Acquire) {
            // The host already told the user the tunnel is going away; hand
            // the joining shutdown to a detached thread so this JNI start
            // call (and the Android locks around it) can never block behind
            // a wedged dial.
            engine.shutdown_in_background();
            return Err(cancelled_startup());
        }
        if callback_epoch.load(Ordering::Acquire) != epoch {
            engine.shutdown_in_background();
            return Err(cancelled_startup());
        }
        while let Some(event) = engine.try_event() {
            if callback_epoch.load(Ordering::Acquire) != epoch {
                engine.shutdown_in_background();
                return Err(cancelled_startup());
            }
            match event {
                EngineEvent::Connected { local_port } => {
                    return Ok((engine, local_port));
                }
                EngineEvent::Failed(message) => {
                    status.set_state("error", Some(message.clone()));
                    engine.shutdown();
                    return Err(FfiError::Engine { message });
                }
                event => forward_event(host, event, status, &engine),
            }
        }
        if Instant::now() >= deadline {
            engine.shutdown_in_background();
            let message = format!(
                "the engine did not connect within {} seconds",
                CONNECT_TIMEOUT.as_secs()
            );
            status.set_state("error", Some(message.clone()));
            return Err(FfiError::Timeout { message });
        }
        std::thread::sleep(CONNECT_EVENT_POLL);
    }
}

/// Drain engine events for the lifetime of the session, then shut the engine
/// down. Runs on its own thread so it never blocks a host callback.
fn pump_events(
    mut engine: EngineHandle,
    host: Arc<dyn AndroidVpnHost>,
    stop: Arc<AtomicBool>,
    done: std::sync::mpsc::Sender<()>,
    status: Arc<EngineStatus>,
    callback_epoch: Arc<AtomicU64>,
    epoch: u64,
) {
    while !stop.load(Ordering::Acquire) && callback_epoch.load(Ordering::Acquire) == epoch {
        while let Some(event) = engine.try_event() {
            if stop.load(Ordering::Acquire) || callback_epoch.load(Ordering::Acquire) != epoch {
                break;
            }
            forward_event(&host, event, &status, &engine);
        }
        std::thread::sleep(EVENT_POLL);
    }
    engine.shutdown();
    let _ = done.send(());
}

/// Translate one engine event into the Android callback surface.
///
/// Traffic events carry per-sample deltas; the callback receives the shared
/// cumulative totals instead so a coalesced event never loses bytes from the
/// Home meter.
fn forward_event(
    host: &Arc<dyn AndroidVpnHost>,
    event: EngineEvent,
    status: &EngineStatus,
    engine: &EngineHandle,
) {
    match event {
        EngineEvent::Connecting => {
            status.set_state("connecting", Some(String::new()));
            host.on_stats(0, 0, status.state_label());
        }
        EngineEvent::Reconnecting { reason, detail } => {
            status.set_state("reconnecting", Some(String::new()));
            host.on_lifecycle(String::from("engine"), reason.label().to_owned(), detail);
            host.on_stats(0, 0, status.state_label());
        }
        EngineEvent::Lifecycle { reason, detail } => {
            host.on_lifecycle(String::from("engine"), reason.label().to_owned(), detail);
        }
        EngineEvent::Connected { .. } => {
            status.set_state("connected", Some(String::new()));
            host.on_stats(0, 0, status.state_label());
        }
        EngineEvent::Disconnected => {
            status.set_state("disconnected", None);
            host.on_stats(0, 0, status.state_label());
        }
        EngineEvent::Log {
            level,
            target,
            message,
        } => host.on_log(
            log_level_label(level).to_owned(),
            target.to_owned(),
            message,
        ),
        EngineEvent::Traffic { .. } => {
            let (uploaded, downloaded) = engine.traffic_snapshot();
            host.on_stats(uploaded, downloaded, status.state_label());
        }
        EngineEvent::Failed(message) => {
            status.set_state("error", Some(message.clone()));
            host.on_log(String::from("error"), String::from("CORE"), message);
            host.on_stats(0, 0, status.state_label());
        }
        EngineEvent::SudoAuthFailed => host.on_log(
            String::from("error"),
            String::from("SUDO"),
            String::from(
                "The engine requested sudo credentials; the Android bridge never supplies them.",
            ),
        ),
        _ => {}
    }
}

/// Attach the VpnService descriptor and watch the bridge for late failures.
#[cfg(target_os = "android")]
async fn attach_tun(
    fd: i32,
    mtu: u16,
    options: TunOptions,
    logs: LogSink,
    host: Arc<dyn AndroidVpnHost>,
    status: Arc<EngineStatus>,
    mut stop: watch::Receiver<bool>,
) -> Result<TaskJoinHandle<()>, String> {
    let tun = netrust_core::core::tun_mode::start_with_fd(fd, mtu, options, logs).await?;
    let task = tokio::spawn(async move {
        let mut failure = tun.failure_receiver();
        tokio::select! {
            _ = stop.wait_for(|value| *value) => {}
            message = wait_for_bridge_failure(&mut failure) => {
                status.set_state("error", Some(message.clone()));
                host.on_log(String::from("error"), String::from("TUN"), message);
                host.on_stats(0, 0, String::from("error"));
            }
        }
        tun.stop().await;
    });
    Ok(task)
}

/// Host builds cannot own a VpnService descriptor.
#[cfg(not(target_os = "android"))]
async fn attach_tun(
    _fd: i32,
    _mtu: u16,
    _options: TunOptions,
    _logs: LogSink,
    _host: Arc<dyn AndroidVpnHost>,
    _status: Arc<EngineStatus>,
    _stop: watch::Receiver<bool>,
) -> Result<TaskJoinHandle<()>, String> {
    Err(String::from(
        "attaching a VpnService TUN descriptor is only supported on Android",
    ))
}

/// Resolve once the Direct L3 bridge bridge reports that it exited after startup.
#[cfg(target_os = "android")]
async fn wait_for_bridge_failure(
    failure: &mut tokio::sync::watch::Receiver<Option<String>>,
) -> String {
    loop {
        if let Some(message) = failure.borrow().as_ref() {
            return message.clone();
        }
        if failure.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Bind a loopback socket on port 0 to reserve a candidate listener port.
fn free_loopback_port() -> Result<u16, FfiError> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|error| FfiError::Engine {
        message: format!("no loopback port is available for the engine: {error}"),
    })?;
    let port = listener
        .local_addr()
        .map_err(|error| FfiError::Engine {
            message: format!("could not read the loopback port: {error}"),
        })?
        .port();
    drop(listener);
    Ok(port)
}

/// Decode a profile from a supported URI or from profile JSON.
///
/// The parser is fuzzed and defensive, but a malformed clipboard value must
/// never unwind through the JNI frame. Catch a panic here and turn it into a
/// regular [`FfiError`] instead of letting JNA observe an aborted native call.
fn parse_profile(input: &str) -> Result<Profile, FfiError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_profile_inner(input))) {
        Ok(result) => result,
        Err(_) => Err(FfiError::InvalidProfile {
            message: String::from("the profile parser panicked on malformed input"),
        }),
    }
}

fn parse_profile_inner(input: &str) -> Result<Profile, FfiError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(FfiError::InvalidProfile {
            message: String::from("no profile URI or profile JSON was provided"),
        });
    }
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).map_err(|error| FfiError::InvalidProfile {
            message: format!("profile JSON is invalid: {error}"),
        });
    }
    match parser::parse_uri(trimmed) {
        Ok(profile) => Ok(profile),
        Err(uri_error) => {
            serde_json::from_str(trimmed).map_err(|_json_error| FfiError::InvalidProfile {
                message: format!("not a supported profile URI: {uri_error}"),
            })
        }
    }
}

/// Routing policy wire format accepted from the Android UI.
#[derive(serde::Deserialize)]
struct RoutingJson {
    #[serde(default)]
    default_action: RouteAction,
    #[serde(default)]
    rules: Vec<RoutingRule>,
}

/// Decode and validate the routing JSON; an empty string is the default policy.
fn parse_routing(input: &str) -> Result<RoutingPolicy, FfiError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(RoutingPolicy::default());
    }
    let parsed: RoutingJson =
        serde_json::from_str(trimmed).map_err(|error| FfiError::InvalidRouting {
            message: format!("routing JSON is invalid: {error}"),
        })?;
    if parsed.rules.len() > MAX_ROUTING_RULES {
        return Err(FfiError::InvalidRouting {
            message: format!(
                "routing policy has {} rules; the limit is {MAX_ROUTING_RULES}",
                parsed.rules.len()
            ),
        });
    }
    let mut rules = Vec::with_capacity(parsed.rules.len());
    for (index, mut rule) in parsed.rules.into_iter().enumerate() {
        rule.pattern = rule.pattern.trim().to_owned();
        validate_rule_pattern(rule.match_type, &rule.pattern).map_err(|error| {
            FfiError::InvalidRouting {
                message: format!("rule {} is invalid: {error}", index + 1),
            }
        })?;
        rule.name = rule.name.trim().to_owned();
        if rule.name.is_empty() {
            rule.name = rule.pattern.clone();
        }
        rules.push(rule);
    }
    Ok(RoutingPolicy {
        default_action: parsed.default_action,
        rules,
    })
}

/// Parse a builder DNS literal as IPv4 or IPv6; empty means `default`.
fn parse_dns(input: &str, default: &str) -> Result<IpAddr, FfiError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(default
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))));
    }
    trimmed.parse().map_err(|_| FfiError::InvalidArgument {
        message: format!("dns_server must be an IPv4 or IPv6 address, got {trimmed:?}"),
    })
}

/// Stable lowercase level string for the Android log surface.
const fn log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Success => "success",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netrust_core::models::{Protocol, RuleMatchType};

    #[derive(Default)]
    struct FakeHost {
        logs: Mutex<Vec<(String, String, String)>>,
        stats: Mutex<Vec<(u64, u64, String)>>,
        lifecycle: Mutex<Vec<(String, String, String)>>,
    }

    impl AndroidVpnHost for FakeHost {
        fn protect_fd(&self, _fd: i32) -> bool {
            true
        }

        fn bind_fd(&self, _fd: i32) -> bool {
            true
        }

        fn resolve_ipv4(&self, _host: String) -> Vec<String> {
            Vec::new()
        }

        fn on_log(&self, level: String, tag: String, message: String) {
            self.logs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((level, tag, message));
        }

        fn on_stats(&self, bytes_up: u64, bytes_down: u64, state: String) {
            self.stats
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((bytes_up, bytes_down, state));
        }

        fn on_lifecycle(&self, scope: String, reason: String, detail: String) {
            self.lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((scope, reason, detail));
        }
    }

    fn engine() -> Arc<NetRustEngine> {
        NetRustEngine::new(Box::new(FakeHost::default()))
    }

    #[derive(Clone)]
    struct SharedHost(Arc<FakeHost>);

    impl AndroidVpnHost for SharedHost {
        fn protect_fd(&self, fd: i32) -> bool {
            self.0.protect_fd(fd)
        }

        fn bind_fd(&self, fd: i32) -> bool {
            self.0.bind_fd(fd)
        }

        fn resolve_ipv4(&self, host: String) -> Vec<String> {
            self.0.resolve_ipv4(host)
        }

        fn on_log(&self, level: String, tag: String, message: String) {
            self.0.on_log(level, tag, message);
        }

        fn on_stats(&self, bytes_up: u64, bytes_down: u64, state: String) {
            self.0.on_stats(bytes_up, bytes_down, state);
        }

        fn on_lifecycle(&self, scope: String, reason: String, detail: String) {
            self.0.on_lifecycle(scope, reason, detail);
        }
    }

    fn engine_with_host() -> (Arc<NetRustEngine>, Arc<FakeHost>) {
        let host = Arc::new(FakeHost::default());
        let engine = NetRustEngine::new(Box::new(SharedHost(Arc::clone(&host))));
        (engine, host)
    }

    fn socks_uri() -> String {
        String::from("socks://127.0.0.1:1080")
    }

    #[test]
    fn engine_installs_the_socket_protector() {
        let _engine = engine();
        assert!(netrust_core::socket_protector().is_some());
    }

    fn synthetic_export_profile(id: u64, name: &str, domain: &str) -> Profile {
        let mut profile = Profile::new(
            id,
            Protocol::Vless,
            domain,
            "00000000-0000-4000-8000-000000000001",
            443,
        );
        profile.name = name.to_owned();
        profile
    }

    #[test]
    fn export_profile_file_json_array_round_trips_single_multi_and_group() {
        let alpha = synthetic_export_profile(11, "Alpha", "alpha.example.com");
        let beta = synthetic_export_profile(12, "Beta", "beta.example.com");
        let gamma = synthetic_export_profile(13, "Gamma", "gamma.example.com");

        let single_json = serde_json::to_string(&vec![alpha.clone()]).expect("single JSON");
        let plain_single = export_profile_file(single_json, None).expect("plaintext single export");
        let unlocked = import_profile_file(plain_single, None).expect("import single");
        assert!(!unlocked.encrypted);
        let back_single: Vec<Profile> =
            serde_json::from_str(&unlocked.profiles_json).expect("single back");
        assert_eq!(back_single, vec![alpha.clone()]);

        let alpha_json = serde_json::to_string(&vec![alpha.clone()]).expect("alpha JSON");
        let locked_single = export_profile_file_with_note(
            alpha_json,
            Some(String::from("pw-alpha-19")),
            Some(String::from("Alpha note")),
        )
        .expect("locked single export");
        let unlocked_locked = import_profile_file(locked_single, Some(String::from("pw-alpha-19")))
            .expect("unlock single");
        assert!(unlocked_locked.encrypted);
        assert_eq!(unlocked_locked.note, "Alpha note");
        let back_locked: Vec<Profile> =
            serde_json::from_str(&unlocked_locked.profiles_json).expect("locked back");
        assert_eq!(back_locked, vec![alpha.clone()]);

        let multi_json = serde_json::to_string(&vec![alpha.clone(), beta.clone(), gamma.clone()])
            .expect("group array JSON");
        let plain_group =
            export_profile_file_with_note(multi_json, None, None).expect("group plain");
        let back_group = import_profile_file(plain_group, None).expect("import group plain");
        let back_group_vec: Vec<Profile> =
            serde_json::from_str(&back_group.profiles_json).expect("group back vec");
        assert_eq!(back_group_vec, vec![alpha.clone(), beta.clone(), gamma]);

        let pair_json =
            serde_json::to_string(&vec![alpha.clone(), beta.clone()]).expect("pair JSON");
        let locked_pair = export_profile_file(pair_json, Some(String::from("pw-pair-19")))
            .expect("locked pair export");
        let back_pair = import_profile_file(locked_pair, Some(String::from("pw-pair-19")))
            .expect("unlock pair");
        let back_pair_vec: Vec<Profile> =
            serde_json::from_str(&back_pair.profiles_json).expect("pair back vec");
        assert_eq!(back_pair_vec, vec![alpha, beta]);
    }

    #[test]
    fn export_profile_file_rejects_non_array_and_string_elements_with_exact_error() {
        let alpha = synthetic_export_profile(21, "Alpha", "alpha.example.com");
        let object_json = serde_json::to_string(&alpha).expect("object JSON");
        let wrapped_json = format!("{{\"profiles\":[{object_json}]}}");
        // Array of quoted JSON strings (the nightly.18 double-encoding shape).
        let quoted_elements =
            serde_json::to_string(&vec![object_json.clone()]).expect("quoted JSON");
        for bad in ["{}".to_owned(), object_json, wrapped_json, quoted_elements] {
            let error = export_profile_file(bad, None).expect_err("must reject non-profile-array");
            match error {
                FfiError::InvalidProfile { message } => {
                    assert_eq!(message, "profile export JSON must be an array of profiles");
                }
                other => panic!("unexpected error variant: {other}"),
            }
        }
    }

    #[test]
    fn parse_profile_uri_normalizes_uri_to_json() {
        let engine = engine();
        let json = engine
            .parse_profile_uri(socks_uri())
            .expect("valid profile URI");
        let value: serde_json::Value = serde_json::from_str(&json).expect("profile JSON");
        assert_eq!(value["address"], "127.0.0.1");
        assert_eq!(value["port"], 1080);
        assert!(json.contains("\"protocol\""));
    }

    #[test]
    fn parse_profile_uri_accepts_profile_json() {
        let engine = engine();
        let profile = Profile::new(
            7,
            Protocol::Socks5,
            String::from("json profile"),
            String::from("127.0.0.1"),
            1080,
        );
        let input = serde_json::to_string(&profile).expect("profile JSON");
        let normalized = engine.parse_profile_uri(input).expect("profile JSON");
        let decoded: Profile = serde_json::from_str(&normalized).expect("normalized JSON");
        assert_eq!(decoded.id, 7);
        assert_eq!(decoded.address, "127.0.0.1");
    }

    #[test]
    fn parse_profile_uri_rejects_garbage() {
        let engine = engine();
        let error = engine
            .parse_profile_uri(String::from("not a profile"))
            .expect_err("garbage must be rejected");
        assert!(error.to_string().contains("invalid profile"));
    }

    #[test]
    fn parse_profile_uri_never_panics_on_hostile_inputs() {
        let engine = engine();
        for input in [
            "",
            "vless://",
            "vless://%ZZ@host:443",
            "ss://@@@",
            "vmess://not-base64",
            "trojan://host:0",
            "http://[::1",
            "{\"port\":",
            "not a profile",
        ] {
            // Any Err/Ok is fine; the call must simply return.
            let _ = engine.parse_profile_uri(String::from(input));
        }
    }

    #[test]
    fn routing_json_is_validated_and_normalized() {
        let policy = parse_routing("").expect("empty routing JSON");
        assert_eq!(policy.default_action, RouteAction::ProxyAuto);
        assert!(policy.rules.is_empty());

        let policy = parse_routing(
            r#"{"rules":[{"id":1,"enabled":true,"name":"","match_type":"domain_suffix","pattern":" example.com ","action":"proxy_ipv4_only"}]}"#,
        )
        .expect("valid rule");
        assert_eq!(policy.default_action, RouteAction::ProxyAuto);
        assert_eq!(policy.rules[0].pattern, "example.com");
        assert_eq!(policy.rules[0].name, "example.com");
        assert_eq!(policy.rules[0].action, RouteAction::ProxyIpv4Only);

        assert!(parse_routing(r#"{"rules":[{"pattern":""}]}"#).is_err());
        assert!(parse_routing("{").is_err());
    }

    #[test]
    fn dns_pair_accepts_ipv4_ipv6_and_defaults() {
        assert_eq!(
            parse_dns("", DEFAULT_TUN_DNS).expect("empty primary"),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))
        );
        assert_eq!(
            parse_dns(" ", DEFAULT_TUN_DNS_SECONDARY).expect("blank secondary"),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1))
        );
        assert_eq!(
            parse_dns("2001:db8::1111", DEFAULT_TUN_DNS).expect("IPv6 resolver"),
            "2001:db8::1111".parse::<IpAddr>().expect("literal")
        );
        assert!(parse_dns("not-an-ip", DEFAULT_TUN_DNS).is_err());
    }

    #[test]
    fn gemini_rules_are_a_valid_routing_json_fragment() {
        let engine = engine();
        let rules = engine.default_gemini_ipv4_rules_json();
        assert!(rules.starts_with('['));
        let policy = parse_routing(&format!(r#"{{"rules":{rules}}}"#)).expect("gemini rules");
        assert!(!policy.rules.is_empty());
        assert!(policy.rules.iter().all(|rule| {
            rule.action == RouteAction::ProxyIpv4Only
                && matches!(
                    rule.match_type,
                    RuleMatchType::DomainSuffix
                        | RuleMatchType::DomainExact
                        | RuleMatchType::DomainKeyword
                )
        }));
    }

    #[test]
    fn stop_vpn_is_idempotent() {
        let engine = engine();
        engine.stop_vpn();
        engine.stop_vpn();
    }

    #[test]
    fn stop_vpn_forwards_the_structured_lifecycle_reason() {
        let (engine, host) = engine_with_host();
        engine.stop_vpn_with_reason(String::from("ServiceOnDestroy"));
        let lifecycle = host
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            lifecycle
                .iter()
                .any(|(scope, reason, _)| { scope == "ffi" && reason == "ServiceOnDestroy" }),
            "the FFI boundary must record the caller's explicit reason"
        );
    }

    #[test]
    fn canonical_tunnel_hashes_ignore_display_fields_but_track_tunnel_fields() {
        let mut profile = Profile::new(
            7,
            Protocol::Socks5,
            String::from("first display name"),
            String::from("127.0.0.1"),
            1080,
        );
        profile.group = Some(String::from("group one"));
        profile.country_code = Some(String::from("US"));
        let first = serde_json::to_string(&profile).expect("profile JSON");

        profile.id = 99;
        profile.name = String::from("renamed display name");
        profile.group = Some(String::from("group two"));
        profile.country_code = Some(String::from("DE"));
        let display_only = serde_json::to_string(&profile).expect("profile JSON");

        let base = tunnel_config_hashes(
            first,
            String::from(
                r#"{"rules":[{"id":1,"enabled":true,"name":"label one","match_type":"domain_suffix","pattern":"example.com","action":"proxy_auto"}]}"#,
            ),
            String::from("203.0.113.53"),
            String::from("203.0.113.54"),
            1380,
            true,
            false,
            vec![String::from("com.example.bypass")],
            false,
            10808,
            String::new(),
            String::new(),
        )
        .expect("base hashes");
        let renamed = tunnel_config_hashes(
            display_only,
            String::from(
                r#"{"rules":[{"id":77,"enabled":true,"name":"renamed label","match_type":"domain_suffix","pattern":"example.com","action":"proxy_auto"}]}"#,
            ),
            String::from("203.0.113.53"),
            String::from("203.0.113.54"),
            1380,
            true,
            false,
            vec![String::from("com.example.bypass")],
            false,
            10808,
            String::new(),
            String::new(),
        )
        .expect("display-only hashes");
        assert_eq!(
            base.combined, renamed.combined,
            "display-only changes must not look like a new tunnel configuration"
        );

        let changed = tunnel_config_hashes(
            serde_json::to_string(&Profile::new(
                7,
                Protocol::Socks5,
                String::from("first display name"),
                String::from("127.0.0.1"),
                1081,
            ))
            .expect("changed profile JSON"),
            String::new(),
            String::from("203.0.113.53"),
            String::from("203.0.113.54"),
            1380,
            true,
            false,
            vec![String::from("com.example.bypass")],
            false,
            10808,
            String::new(),
            String::new(),
        )
        .expect("changed hashes");
        assert_ne!(
            base.combined, changed.combined,
            "a real tunnel parameter change must produce a different identity"
        );
    }

    #[test]
    fn start_vpn_rejects_a_detached_descriptor() {
        let engine = engine();
        let error = engine
            .start_vpn_with_mtu(
                socks_uri(),
                String::new(),
                -1,
                String::new(),
                String::new(),
                1500,
                false,
                false,
            )
            .expect_err("negative fd must be rejected");
        assert!(matches!(error, FfiError::InvalidArgument { .. }));
    }

    #[test]
    fn start_vpn_rejects_an_out_of_range_mtu() {
        let engine = engine();
        let error = engine
            .start_vpn_with_mtu(
                socks_uri(),
                String::new(),
                7,
                String::from("203.0.113.53"),
                String::from("203.0.113.8"),
                900,
                false,
                false,
            )
            .expect_err("MTU below 1280 must be rejected");
        assert!(matches!(error, FfiError::InvalidArgument { .. }));
    }

    #[test]
    fn start_vpn_rejects_a_privileged_lan_port() {
        let engine = engine();
        let error = engine
            .start_vpn_with_lan(
                socks_uri(),
                String::new(),
                7,
                String::from("203.0.113.53"),
                String::from("203.0.113.8"),
                1500,
                false,
                false,
                true,
                80,
                String::new(),
                String::new(),
            )
            .expect_err("ports below 1024 need privileges and must be rejected");
        assert!(matches!(error, FfiError::InvalidArgument { .. }));
    }

    #[test]
    fn start_vpn_rejects_a_partial_lan_credential_pair() {
        let engine = engine();
        let error = engine
            .start_vpn_with_lan(
                socks_uri(),
                String::new(),
                7,
                String::from("203.0.113.53"),
                String::from("203.0.113.8"),
                1500,
                false,
                false,
                true,
                10808,
                String::from("lan-user"),
                String::new(),
            )
            .expect_err("a username without a password must be rejected");
        assert!(matches!(error, FfiError::InvalidArgument { .. }));
    }

    #[test]
    fn start_vpn_reports_the_platform_boundary_on_host() {
        if cfg!(target_os = "android") {
            return;
        }
        let engine = engine();
        let error = engine
            .start_vpn_with_mtu(
                socks_uri(),
                String::new(),
                7,
                String::from("203.0.113.53"),
                String::from("203.0.113.8"),
                1500,
                false,
                false,
            )
            .expect_err("host builds cannot attach a VpnService descriptor");
        assert!(matches!(error, FfiError::Unsupported { .. }));
    }

    #[test]
    fn ping_rejects_invalid_profile_json() {
        let engine = engine();
        let error = engine
            .test_profile_ping(String::from("{\"address\":"))
            .expect_err("malformed JSON must be rejected");
        assert!(matches!(error, FfiError::InvalidProfile { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn session_teardown_is_bounded_and_closes_the_descriptor() {
        use std::io::Read as _;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        // A bridge task that ignores its stop request and owns a descriptor:
        // this is the worst case `shut_down` must survive without hanging the
        // Android service and without leaking the `tun` fd.
        let (descriptor, mut peer) = UnixStream::pair().expect("a socket pair should be available");
        let descriptor = OwnedFd::from(descriptor);
        let task = netrust_core::core::runtime::spawn(async move {
            let _device = descriptor;
            std::future::pending::<()>().await;
        });
        let (engine_stop, _engine_stop_rx) = watch::channel(false);
        let (tun_stop, _tun_stop_rx) = watch::channel(false);
        let (pump_tx, pump_done) = std::sync::mpsc::channel();
        drop(pump_tx);
        let mut session = Session {
            signals: SessionSignals {
                pump_stop: Arc::new(AtomicBool::new(false)),
                engine_stop,
                engine_control: None,
                tun_stop,
            },
            pump: None,
            pump_done: Some(pump_done),
            tun_task: Some(task),
        };

        let started = Instant::now();
        session.shut_down();
        assert!(
            started.elapsed() < Duration::from_millis(1_500),
            "teardown must never wait on the retired eight-second drain"
        );

        peer.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("the read timeout should be accepted");
        let mut buffer = [0u8; 1];
        match peer.read(&mut buffer) {
            Ok(0) => {}
            Ok(read) => panic!("the closed TUN descriptor still yielded {read} bytes"),
            Err(error) => panic!("the TUN descriptor was still open after teardown: {error}"),
        }
    }

    #[test]
    fn status_snapshot_does_not_wait_for_session_or_lifecycle_locks() {
        let engine = engine();
        // Holding these guards on this thread would deadlock if a UI status
        // read tried to take either lock.
        let _session = engine
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _lifecycle = engine
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        engine
            .status
            .set_state("connected", Some(String::from("none")));

        let snapshot = engine.status_snapshot();
        assert_eq!(snapshot.connection_state, "connected");
        assert_eq!(snapshot.rx_bytes, 0);
        assert_eq!(snapshot.tx_bytes, 0);
        assert_eq!(snapshot.active_connections, 0);
        assert!(snapshot.uptime_secs < 60);
        assert_eq!(snapshot.last_error, "none");
    }

    #[test]
    fn status_snapshot_stays_fast_under_concurrent_throughput_writers() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let engine = engine();
        let traffic = Arc::clone(&engine.traffic);
        let running = Arc::new(AtomicBool::new(true));
        let mut writers = Vec::new();
        for _ in 0..2 {
            let traffic = Arc::clone(&traffic);
            let running = Arc::clone(&running);
            writers.push(std::thread::spawn(move || {
                while running.load(Ordering::Relaxed) {
                    traffic.record_host_traffic(1024, 2048);
                }
            }));
        }
        // Hold the session/lifecycle guards for the whole measurement too: the
        // status getter must not wait for them while traffic writers run.
        let _session = engine
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _lifecycle = engine
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while traffic.snapshot() == (0, 0) {
            std::thread::yield_now();
        }
        let started = Instant::now();
        for _ in 0..500 {
            let snapshot = engine.status_snapshot();
            assert!(snapshot.tx_bytes > 0 || snapshot.rx_bytes > 0);
        }
        let elapsed = started.elapsed();
        running.store(false, Ordering::Relaxed);
        for writer in writers {
            writer.join().expect("traffic writer thread");
        }
        assert!(
            elapsed < Duration::from_millis(500),
            "500 lock-free status reads took {elapsed:?} under concurrent traffic"
        );
    }

    #[test]
    fn replayed_connected_state_keeps_uptime_and_clears_last_error() {
        let status = EngineStatus::new();
        status.set_state("error", Some(String::from("upstream failed")));
        status.set_state("connected", Some(String::new()));
        let since = status.connected_since_ms.load(Ordering::Relaxed);
        assert_ne!(since, 0);
        assert_eq!(status.strings_tx.borrow().last_error.as_ref(), "");

        status.set_state("connected", Some(String::new()));
        assert_eq!(
            status.connected_since_ms.load(Ordering::Relaxed),
            since,
            "a replayed Connected event must not reset UI uptime"
        );

        status.set_state("reconnecting", Some(String::new()));
        assert_eq!(status.connected_since_ms.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn native_log_ring_drops_oldest_and_bounds_resume_tail() {
        let ring = LogRing::new();
        let total = LOG_RING_CAPACITY + 75;
        for index in 0..total {
            ring.push("info", "UI", &format!("line {index}"));
        }

        let retained = ring
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        assert_eq!(retained, LOG_RING_CAPACITY);

        let tail = ring.tail(LOG_RING_CAPACITY);
        assert_eq!(tail.len(), MAX_LOG_TAIL);
        assert!(tail[0].contains(&format!("line {}", total - MAX_LOG_TAIL)));
        assert!(tail[tail.len() - 1].contains(&format!("line {}", total - 1)));
        assert!(!tail.iter().any(|line| line.ends_with("line 99")));
        assert!(ring.tail(0).is_empty());
    }

    #[test]
    fn cumulative_traffic_totals_feed_both_android_snapshots() {
        let engine = engine();
        engine.traffic.record_host_traffic(1200, 3400);
        engine.traffic.record_host_traffic(800, 600);

        let polled = engine.traffic_snapshot();
        assert_eq!(polled.tx_bytes, 2000, "upload total must accumulate");
        assert_eq!(polled.rx_bytes, 4000, "download total must accumulate");

        let status = engine.status_snapshot();
        assert_eq!(status.tx_bytes, 2000);
        assert_eq!(status.rx_bytes, 4000);
    }

    #[test]
    fn stability_snapshot_exposes_bounded_health_fields_without_a_session() {
        let engine = engine();
        let health = engine.stability_snapshot();
        assert_eq!(health.mtu, 1380);
        assert_eq!(health.active_flows, 0);
        assert_eq!(health.stream_timeout, 0);
        assert_eq!(health.reconnect_count, 0);
        let core_counters = netrust_core::core::xray_engine::TrafficCounters::default();
        let core_snapshot = core_counters.stability_snapshot();
        assert_eq!(health.direct_v6_unreach, core_snapshot.direct_v6_unreach);
        assert_eq!(health.max_active_udp_flows, 1024);
        assert_eq!(health.max_active_tcp_flows, 2048);
        assert_eq!(health.tcp_read_buffer_bytes, 16 * 1024);
        assert_eq!(health.tcp_max_unacked_bytes, 16 * 1024);
        assert_eq!(health.udp_queue_drops, core_snapshot.udp_queue_drops);
        assert_eq!(health.accept_overflow, core_snapshot.accept_overflow);
    }

    #[test]
    fn debug_output_redacts_credentials_and_share_uris() {
        let secret = "synthetic-secret-value";
        let import = ProfileFileImport {
            encrypted: true,
            exported_at: 1,
            app_version: String::from("test"),
            note: String::from(secret),
            profiles_json: String::from(secret),
        };
        let debug = format!("{import:?}");
        assert!(!debug.contains(secret));
        assert!(debug.contains("<redacted>"));

        let node = FreeNodeInfo {
            id: String::from("node"),
            profile_json: String::from(secret),
            country_code: String::from("US"),
            country_name: String::from("United States"),
            source_name: String::from("test"),
            latency_ms: None,
            has_host: false,
            has_sni: false,
        };
        let debug = format!("{node:?}");
        assert!(!debug.contains(secret));

        let details = FreeNodeDetailsInfo {
            protocol_type: String::from("vless"),
            server: String::from("edge.example.com"),
            port: String::from("443"),
            credential: String::from(secret),
            method: String::new(),
            flow: String::new(),
            encryption: String::new(),
            security: String::from("tls"),
            sni: String::new(),
            alpn: String::new(),
            network: String::from("tcp"),
            fingerprint: String::new(),
            header_type: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            path: String::new(),
            host_header: String::new(),
            service_name: String::new(),
            mode: String::new(),
            remark: String::new(),
            share_uri: String::from(secret),
        };
        let debug = format!("{details:?}");
        assert!(!debug.contains(secret));

        let source = FreeNodeSourceInfo {
            name: String::from("test"),
            url: String::from(secret),
            enabled: true,
        };
        let debug = format!("{source:?}");
        assert!(!debug.contains(secret));
    }
}
