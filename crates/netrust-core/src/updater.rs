//! Release update metadata, channel discovery, and verified update downloads.
//!
//! Stable builds read `latest.json` from the latest stable GitHub release.
//! Nightly builds additionally query the GitHub Releases API for the newest
//! non-draft pre-release carrying `nightly.json`, and compare it against
//! `latest.json` with SemVer 2.0.0 so a newer stable release always wins.
//! Checks and downloads run on a host worker thread, never on the UI thread or
//! an engine network task.

use std::cmp::Ordering;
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
/// Public repository page linked from the Info screen.
pub const GITHUB_REPO_URL: &str = "https://github.com/Mahamedg1424/NetRust";
/// Releases page used for manual downloads and rate-limit fallback.
pub const GITHUB_RELEASES_URL: &str = "https://github.com/Mahamedg1424/NetRust/releases";
/// Release manifest published next to every stable tagged build.
pub const LATEST_MANIFEST_URL: &str =
    "https://github.com/Mahamedg1424/NetRust/releases/latest/download/latest.json";
/// GitHub Releases API listing used to discover nightlies.
pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/Mahamedg1424/NetRust/releases?per_page=20";
/// File name of the nightly manifest attached to every nightly pre-release.
pub const NIGHTLY_MANIFEST_NAME: &str = "nightly.json";
/// Background update checks run at most once per six hours.
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// Hosts allowed for update manifests, APIs, redirects, and artifact URLs.
pub const TRUSTED_UPDATE_HOSTS: [&str; 4] = [
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
/// Maximum accepted manifest or release-response metadata size (256 KiB).
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
/// Maximum accepted release-list API payload (1 MiB; not a manifest).
pub const MAX_RELEASES_API_BYTES: u64 = 1024 * 1024;
/// Maximum accepted update artifact size (200 MiB).
pub const MAX_UPDATE_BYTES: u64 = 200 * 1024 * 1024;
/// Error text returned when a user cancels a download.
pub const UPDATE_CANCELLED: &str = "Update download cancelled";

const MAX_REDIRECTS: u8 = 6;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// One downloadable artifact from a release manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateAsset {
    /// HTTPS location of the artifact.
    pub url: String,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Flattened asset entry exposed to hosts, including its manifest key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateAssetEntry {
    /// Manifest key (`linux`, `linux_appimage`, `windows`, `windows_setup`,
    /// `android`, or `android_armv7`).
    pub kind: String,
    /// HTTPS location of the artifact.
    pub url: String,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Parsed `latest.json` or `nightly.json` release manifest.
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
    /// Optional channel marker from nightly manifests.
    pub channel: Option<String>,
    /// True when the manifest was produced by the nightly pipeline.
    pub prerelease: bool,
    /// Optional release tag (`v0.45.0-nightly.7`).
    pub tag: Option<String>,
    /// Linux desktop archive.
    pub linux: Option<UpdateAsset>,
    /// Linux AppImage artifact.
    pub linux_appimage: Option<UpdateAsset>,
    /// Windows desktop archive.
    pub windows: Option<UpdateAsset>,
    /// Windows Inno Setup installer.
    pub windows_setup: Option<UpdateAsset>,
    /// Android ARM64/universal APK.
    pub android: Option<UpdateAsset>,
    /// Optional 32-bit ARM download alias for the same release.
    pub android_armv7: Option<UpdateAsset>,
}

impl UpdateManifest {
    /// Every present artifact keyed by its manifest field name.
    pub fn all_assets(&self) -> Vec<UpdateAssetEntry> {
        let mut assets = Vec::new();
        let mut push = |kind: &str, asset: &Option<UpdateAsset>| {
            if let Some(asset) = asset {
                assets.push(UpdateAssetEntry {
                    kind: kind.to_owned(),
                    url: asset.url.clone(),
                    sha256: asset.sha256.clone(),
                });
            }
        };
        push("linux", &self.linux);
        push("linux_appimage", &self.linux_appimage);
        push("windows", &self.windows);
        push("windows_setup", &self.windows_setup);
        push("android", &self.android);
        push("android_armv7", &self.android_armv7);
        assets
    }

    /// Pick the artifact matching a host install target.
    ///
    /// Universal Android builds serve both ARM ABIs and x86_64 today, so a
    /// missing split falls back to the sibling APK instead of failing the check.
    pub fn asset_for_target(&self, target: &str) -> Option<&UpdateAsset> {
        match target {
            "android" | "android-arm64" => self.android.as_ref().or(self.android_armv7.as_ref()),
            "android-armv7" => self.android_armv7.as_ref().or(self.android.as_ref()),
            "android-x86_64" => self.android.as_ref().or(self.android_armv7.as_ref()),
            "windows-setup" => self.windows_setup.as_ref().or(self.windows.as_ref()),
            "windows" => self.windows.as_ref(),
            "linux-appimage" => self.linux_appimage.as_ref().or(self.linux.as_ref()),
            "linux" => self.linux.as_ref(),
            _ => None,
        }
    }
}

/// Result of comparing the running version with the selected release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateCheck {
    /// Version reported by the running application.
    pub current_version: String,
    /// Version of the selected release manifest.
    pub latest_version: String,
    /// Monotonic Android version code of the selected release.
    pub latest_version_code: u64,
    /// True only when the selected release is strictly newer.
    pub update_available: bool,
    /// Whether the release is mandatory.
    pub mandatory: bool,
    /// Release notes for the selected release.
    pub changelog: String,
    /// Artifact URL for the caller's platform; empty when up to date.
    pub download_url: String,
    /// Expected SHA-256 for download_url; empty when up to date.
    pub sha256: String,
    /// Selected channel (`stable` or `nightly`).
    pub channel: String,
    /// Human-readable channel/status line.
    pub status_message: String,
    /// GitHub release page for manual download.
    pub release_url: String,
    /// All artifacts advertised by the selected manifest.
    pub assets: Vec<UpdateAssetEntry>,
}

/// Cached ETags and parsed manifests used to stay inside GitHub rate limits.
///
/// Hosts may keep one value for the process lifetime; passing a default value
/// performs a normal unconditional check.
#[derive(Clone, Debug, Default)]
pub struct UpdateCache {
    stable_etag: Option<String>,
    stable_manifest: Option<UpdateManifest>,
    api_etag: Option<String>,
    releases: Vec<ReleaseInfo>,
    nightly_etag: Option<String>,
    nightly_url: Option<String>,
    nightly_manifest: Option<UpdateManifest>,
}

impl UpdateCache {
    /// Forget cached manifests and ETags.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// One pre-release entry discovered through the GitHub Releases API.
#[derive(Clone, Debug)]
struct ReleaseInfo {
    nightly_url: String,
    version: Option<Version>,
}

/// SemVer 2.0.0 pre-release identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreReleaseIdentifier {
    /// Numeric identifiers compare numerically (`nightly.10 > nightly.9`).
    Numeric(u64),
    /// Alphanumeric identifiers compare in ASCII order and sort after numeric.
    AlphaNumeric(String),
}

impl Ord for PreReleaseIdentifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(left), Self::Numeric(right)) => left.cmp(right),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(left), Self::AlphaNumeric(right)) => {
                left.as_bytes().cmp(right.as_bytes())
            }
        }
    }
}

impl PartialOrd for PreReleaseIdentifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Strict SemVer 2.0.0 version used for update ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Pre-release identifiers; empty for a final stable release.
    pub pre: Vec<PreReleaseIdentifier>,
}

impl Version {
    /// True when this version carries a SemVer pre-release suffix.
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (left, right) in self.pre.iter().zip(other.pre.iter()) {
                        match left.cmp(right) {
                            Ordering::Equal => continue,
                            ordering => return ordering,
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse a strict SemVer 2.0.0 version, accepting one leading `v`.
///
/// Build metadata (`+...`) is validated and ignored for precedence, as
/// required by SemVer 2.0.0. Malformed versions are rejected so a typo in a
/// manifest cannot decide whether to replace the binary.
pub fn parse_version(input: &str) -> Result<Version, String> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(String::from("version is empty"));
    }
    let core_and_pre = match trimmed.split_once('+') {
        Some((left, build)) => {
            validate_build_metadata(build)?;
            left
        }
        None => trimmed,
    };
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let major = parse_component(parts.next(), "major")?;
    let minor = parse_component(parts.next(), "minor")?;
    let patch = parse_component(parts.next(), "patch")?;
    if parts.next().is_some() {
        return Err(String::from("version must have exactly three components"));
    }
    let pre_identifiers = match pre {
        Some(pre) if pre.is_empty() => {
            return Err(String::from("version pre-release identifiers are empty"));
        }
        Some(pre) => parse_prerelease(pre)?,
        None => Vec::new(),
    };
    Ok(Version {
        major,
        minor,
        patch,
        pre: pre_identifiers,
    })
}

fn parse_prerelease(pre: &str) -> Result<Vec<PreReleaseIdentifier>, String> {
    let mut pre_identifiers = Vec::new();
    for identifier in pre.split('.') {
        if identifier.is_empty() {
            return Err(String::from("version pre-release identifier is empty"));
        }
        if !identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(String::from(
                "version pre-release identifier contains an invalid character",
            ));
        }
        if identifier.bytes().all(|byte| byte.is_ascii_digit()) {
            if identifier.len() > 1 && identifier.starts_with('0') {
                return Err(String::from(
                    "numeric pre-release identifiers must not have leading zeros",
                ));
            }
            let value = identifier
                .parse::<u64>()
                .map_err(|_| String::from("version pre-release number is too large"))?;
            pre_identifiers.push(PreReleaseIdentifier::Numeric(value));
        } else {
            pre_identifiers.push(PreReleaseIdentifier::AlphaNumeric(identifier.to_owned()));
        }
    }
    Ok(pre_identifiers)
}

fn validate_build_metadata(build: &str) -> Result<(), String> {
    if build.is_empty() {
        return Err(String::from("version build metadata is empty"));
    }
    for identifier in build.split('.') {
        if identifier.is_empty()
            || !identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(String::from("version build metadata is malformed"));
        }
    }
    Ok(())
}

fn parse_component(part: Option<&str>, name: &str) -> Result<u64, String> {
    let part = part.ok_or_else(|| format!("version is missing its {name} component"))?;
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("version {name} must be numeric"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("version {name} must not have leading zeros"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("version {name} is too large"))
}

/// True when candidate is strictly newer than current (SemVer 2.0.0 order).
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, String> {
    Ok(parse_version(candidate)? > parse_version(current)?)
}

/// Default channel mode for a build: nightlies opt into nightly updates.
pub fn default_receive_nightly(current_version: &str) -> bool {
    is_nightly_build(current_version)
}

/// True when the version string carries a `-nightly...` pre-release suffix.
pub fn is_nightly_build(version: &str) -> bool {
    version
        .trim()
        .trim_start_matches('v')
        .split_once('-')
        .is_some_and(|(_, pre)| {
            pre.split('.')
                .any(|token| token.eq_ignore_ascii_case("nightly"))
        })
}

/// Resolve a stored user choice, falling back to the build's smart default.
pub fn effective_receive_nightly(current_version: &str, preference: Option<bool>) -> bool {
    preference.unwrap_or_else(|| default_receive_nightly(current_version))
}

/// Host target string used when the caller does not supply one.
pub fn default_update_target() -> &'static str {
    #[cfg(target_os = "android")]
    {
        "android-arm64"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(windows)]
    {
        "windows"
    }
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    {
        "windows"
    }
}

/// Fetch and parse the latest stable release manifest.
pub fn fetch_update_manifest() -> Result<UpdateManifest, String> {
    let mut body = open_body(
        LATEST_MANIFEST_URL,
        "application/json",
        None,
        MAX_MANIFEST_BYTES,
    )?;
    let bytes = body.read_limited(MAX_MANIFEST_BYTES)?;
    parse_manifest(&bytes)
}

/// Decode a `latest.json` / `nightly.json` document and validate its fields.
pub fn parse_manifest(bytes: &[u8]) -> Result<UpdateManifest, String> {
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(String::from("update manifest is too large"));
    }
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
        channel: Option<String>,
        #[serde(default)]
        prerelease: bool,
        #[serde(default)]
        tag: Option<String>,
        #[serde(default)]
        linux: Option<RawAsset>,
        #[serde(default)]
        linux_appimage: Option<RawAsset>,
        #[serde(default)]
        windows: Option<RawAsset>,
        #[serde(default)]
        windows_setup: Option<RawAsset>,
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
        validate_update_url(url)?;
        let sha256 = normalize_sha256(&raw.sha256)
            .map_err(|_| String::from("update artifact SHA-256 must be 64 hex characters"))?;
        Ok(UpdateAsset {
            url: url.to_owned(),
            sha256,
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
        channel: raw
            .channel
            .map(|channel| channel.trim().to_ascii_lowercase())
            .filter(|channel| !channel.is_empty()),
        prerelease: raw.prerelease,
        tag: raw
            .tag
            .map(|tag| tag.trim().to_owned())
            .filter(|tag| !tag.is_empty()),
        linux: raw.linux.map(asset).transpose()?,
        linux_appimage: raw.linux_appimage.map(asset).transpose()?,
        windows: raw.windows.map(asset).transpose()?,
        windows_setup: raw.windows_setup.map(asset).transpose()?,
        android: raw.android.map(asset).transpose()?,
        android_armv7: raw.android_armv7.map(asset).transpose()?,
    })
}

/// Check the stable manifest against the running version.
///
/// Kept for older callers; new hosts should pass their explicit channel choice
/// and Android version code to [`check_for_update_with_cache`].
pub fn check_for_update(current_version: &str) -> Result<UpdateCheck, String> {
    let receive_nightly = default_receive_nightly(current_version);
    let mut cache = UpdateCache::default();
    check_for_update_with_cache(current_version, None, receive_nightly, None, &mut cache)
}

/// Run a launch-time update check without surfacing network failures.
///
/// Manual checks call [`check_for_update_with_cache`] so the UI can explain a
/// failure. This wrapper returns `None` and logs a debug line instead.
pub fn check_for_update_silent(current_version: &str) -> Option<UpdateCheck> {
    match check_for_update(current_version) {
        Ok(check) => Some(check),
        Err(error) => {
            eprintln!("[UPDATE][debug] silent update check failed: {error}");
            None
        }
    }
}

/// Compare a running version with an already-fetched stable manifest.
pub fn check_for_update_in(
    current_version: &str,
    manifest: &UpdateManifest,
) -> Result<UpdateCheck, String> {
    resolve_update_check(current_version, None, false, Some(manifest), None)
}

/// Fetch manifests for the selected channel(s) using cached ETags.
///
/// Stable mode reads only `latest.json`. Nightly mode reads the Releases API
/// for the newest non-draft pre-release carrying `nightly.json`, reads that
/// manifest, and also reads `latest.json` so a final stable release upgrades a
/// nightly installation seamlessly.
pub fn check_for_update_with_cache(
    current_version: &str,
    current_version_code: Option<u64>,
    receive_nightly: bool,
    target: Option<&str>,
    cache: &mut UpdateCache,
) -> Result<UpdateCheck, String> {
    let stable = fetch_stable_manifest(cache)?;
    let nightly = if receive_nightly {
        fetch_nightly_manifest(cache)?
    } else {
        None
    };
    resolve_update_check_for_target(
        current_version,
        current_version_code,
        receive_nightly,
        Some(&stable),
        nightly.as_ref(),
        target,
    )
}

fn fetch_stable_manifest(cache: &mut UpdateCache) -> Result<UpdateManifest, String> {
    let requested_etag = cache.stable_etag.clone();
    let mut fetched = fetch_json(
        LATEST_MANIFEST_URL,
        "application/json",
        requested_etag.as_deref(),
        MAX_MANIFEST_BYTES,
    )?;
    if fetched.not_modified && cache.stable_manifest.is_none() {
        fetched = fetch_json(
            LATEST_MANIFEST_URL,
            "application/json",
            None,
            MAX_MANIFEST_BYTES,
        )?;
    }
    if !fetched.not_modified {
        let manifest = parse_manifest(&fetched.body)?;
        cache.stable_manifest = Some(manifest);
    }
    cache.stable_etag = fetched.etag;
    cache
        .stable_manifest
        .clone()
        .ok_or_else(|| String::from("the stable update manifest is unavailable"))
}

fn fetch_nightly_manifest(cache: &mut UpdateCache) -> Result<Option<UpdateManifest>, String> {
    let requested_etag = cache.api_etag.clone();
    let mut fetched = fetch_json(
        RELEASES_API_URL,
        "application/vnd.github+json",
        requested_etag.as_deref(),
        MAX_RELEASES_API_BYTES,
    )?;
    if fetched.not_modified && cache.releases.is_empty() {
        fetched = fetch_json(
            RELEASES_API_URL,
            "application/vnd.github+json",
            None,
            MAX_RELEASES_API_BYTES,
        )?;
    }
    if !fetched.not_modified {
        cache.releases = parse_releases(&fetched.body)?;
    }
    cache.api_etag = fetched.etag;
    let Some(candidate) = newest_release(&cache.releases).cloned() else {
        cache.nightly_url = None;
        cache.nightly_manifest = None;
        cache.nightly_etag = None;
        return Ok(None);
    };
    if cache.nightly_url.as_deref() != Some(candidate.nightly_url.as_str()) {
        cache.nightly_url = Some(candidate.nightly_url.clone());
        cache.nightly_manifest = None;
        cache.nightly_etag = None;
    }
    let requested_etag = if cache.nightly_manifest.is_some() {
        cache.nightly_etag.clone()
    } else {
        None
    };
    let mut fetched = fetch_json(
        &candidate.nightly_url,
        "application/json",
        requested_etag.as_deref(),
        MAX_MANIFEST_BYTES,
    )?;
    if fetched.not_modified && cache.nightly_manifest.is_none() {
        fetched = fetch_json(
            &candidate.nightly_url,
            "application/json",
            None,
            MAX_MANIFEST_BYTES,
        )?;
    }
    if !fetched.not_modified {
        let manifest = parse_manifest(&fetched.body)?;
        cache.nightly_manifest = Some(manifest);
    }
    cache.nightly_etag = fetched.etag;
    Ok(cache.nightly_manifest.clone())
}

/// Resolve the selected release and compare it with the running build.
///
/// Pure so channel selection, stable/nightly arbitration, skip/no-downgrade
/// behavior, and Android version-code tie-breaking are unit-testable without
/// network access.
pub fn resolve_update_check(
    current_version: &str,
    current_version_code: Option<u64>,
    receive_nightly: bool,
    stable_manifest: Option<&UpdateManifest>,
    nightly_manifest: Option<&UpdateManifest>,
) -> Result<UpdateCheck, String> {
    resolve_update_check_for_target(
        current_version,
        current_version_code,
        receive_nightly,
        stable_manifest,
        nightly_manifest,
        None,
    )
}

/// Target-aware variant of [`resolve_update_check`].
pub fn resolve_update_check_for_target(
    current_version: &str,
    current_version_code: Option<u64>,
    receive_nightly: bool,
    stable_manifest: Option<&UpdateManifest>,
    nightly_manifest: Option<&UpdateManifest>,
    target: Option<&str>,
) -> Result<UpdateCheck, String> {
    let (selected, channel) = if receive_nightly {
        match (stable_manifest, nightly_manifest) {
            (Some(stable), Some(nightly)) => {
                let stable_version = parse_version(&stable.version)?;
                let nightly_version = parse_version(&nightly.version)?;
                if nightly_version > stable_version {
                    (nightly, "nightly")
                } else {
                    (stable, "stable")
                }
            }
            (None, Some(nightly)) => (nightly, "nightly"),
            (Some(stable), None) => (stable, "stable"),
            (None, None) => return Err(String::from("no update manifest is available")),
        }
    } else {
        (
            stable_manifest
                .ok_or_else(|| String::from("the stable update manifest is unavailable"))?,
            "stable",
        )
    };

    let current_parsed = parse_version(current_version)?;
    let latest_parsed = parse_version(&selected.version)?;
    let mut newer = latest_parsed > current_parsed;
    if latest_parsed == current_parsed
        && let Some(code) = current_version_code
    {
        newer = selected.android_version_code > code;
    }
    let current_normalized = current_version.trim().trim_start_matches('v').to_owned();
    let release_url = selected
        .tag
        .as_deref()
        .filter(|tag| {
            !tag.is_empty()
                && tag.len() <= 128
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        })
        .map(|tag| format!("{GITHUB_REPO_URL}/releases/tag/{tag}"))
        .unwrap_or_else(|| GITHUB_RELEASES_URL.to_owned());
    let assets = selected.all_assets();
    if !newer {
        let status_message = if current_parsed > latest_parsed && current_parsed.is_prerelease() {
            "Up to date (running newer pre-release)"
        } else {
            "Up to date"
        };
        return Ok(UpdateCheck {
            current_version: current_normalized,
            latest_version: selected.version.clone(),
            latest_version_code: selected.android_version_code,
            update_available: false,
            mandatory: selected.mandatory,
            changelog: selected.changelog.clone(),
            download_url: String::new(),
            sha256: String::new(),
            channel: channel.to_owned(),
            status_message: status_message.to_owned(),
            release_url,
            assets,
        });
    }
    let target_name = target.unwrap_or_else(|| default_update_target());
    let asset = selected
        .asset_for_target(target_name)
        .ok_or_else(|| String::from("the latest release has no package for this platform"))?;
    Ok(UpdateCheck {
        current_version: current_normalized,
        latest_version: selected.version.clone(),
        latest_version_code: selected.android_version_code,
        update_available: true,
        mandatory: selected.mandatory,
        changelog: selected.changelog.clone(),
        download_url: asset.url.clone(),
        sha256: asset.sha256.clone(),
        channel: channel.to_owned(),
        status_message: format!("Update available: v{}", selected.version),
        release_url,
        assets,
    })
}

/// Parse the GitHub Releases API list and keep eligible nightly pre-releases.
fn parse_releases(bytes: &[u8]) -> Result<Vec<ReleaseInfo>, String> {
    #[derive(serde::Deserialize)]
    struct RawRelease {
        #[serde(default)]
        tag_name: String,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        prerelease: bool,
        #[serde(default)]
        assets: Vec<RawAsset>,
    }

    #[derive(serde::Deserialize)]
    struct RawAsset {
        #[serde(default)]
        name: String,
        #[serde(default)]
        browser_download_url: String,
    }

    let raw: Vec<RawRelease> = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid GitHub release list: {error}"))?;
    let mut releases = Vec::new();
    for release in raw {
        if release.draft || !release.prerelease {
            continue;
        }
        let Some(asset) = release
            .assets
            .into_iter()
            .find(|asset| asset.name.eq_ignore_ascii_case(NIGHTLY_MANIFEST_NAME))
        else {
            continue;
        };
        let url = asset.browser_download_url.trim();
        if validate_update_url(url).is_err() {
            continue;
        }
        releases.push(ReleaseInfo {
            nightly_url: url.to_owned(),
            version: parse_version(&release.tag_name).ok(),
        });
    }
    Ok(releases)
}

fn newest_release(releases: &[ReleaseInfo]) -> Option<&ReleaseInfo> {
    let mut best: Option<&ReleaseInfo> = None;
    for release in releases {
        match best {
            None => best = Some(release),
            Some(current) => {
                let newer = match (&release.version, &current.version) {
                    (Some(candidate), Some(existing)) => candidate > existing,
                    (Some(_), None) => true,
                    (None, Some(_)) | (None, None) => false,
                };
                if newer {
                    best = Some(release);
                }
            }
        }
    }
    best
}

/// Reject non-HTTPS URLs, untrusted hosts, credentials, and non-default ports.
pub fn validate_update_url(url: &str) -> Result<(), String> {
    if url.trim() != url
        || url.is_empty()
        || url
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(String::from("update URL contains invalid whitespace"));
    }
    let parsed = url::Url::parse(url).map_err(|_| String::from("invalid update URL"))?;
    if parsed.scheme() != "https" {
        return Err(String::from("update URL must use HTTPS"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(String::from("update URL must not contain credentials"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| String::from("update URL has no host"))?;
    if !TRUSTED_UPDATE_HOSTS
        .iter()
        .any(|trusted| host.eq_ignore_ascii_case(trusted))
    {
        return Err(format!("untrusted update host: {host}"));
    }
    if parsed.port().is_some_and(|port| port != 443) {
        return Err(String::from("update URL must use the default HTTPS port"));
    }
    Ok(())
}

/// Validate an external link before handing it to the system browser.
pub fn is_safe_external_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed != url
        || trimmed.is_empty()
        || trimmed
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

/// Download an update without progress reporting.
pub fn download_verified_update(
    url: &str,
    expected_sha256: &str,
    dest_path: &Path,
) -> Result<u64, String> {
    download_verified_update_cancellable(url, expected_sha256, dest_path, |_, _| {}, || false)
}

/// Stream an update to dest_path, reporting bytes, and accept it only after
/// its SHA-256 matches expected_sha256.
pub fn download_verified_update_with_progress(
    url: &str,
    expected_sha256: &str,
    dest_path: &Path,
    progress: impl FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    download_verified_update_cancellable(url, expected_sha256, dest_path, progress, || false)
}

/// Cancellable update download.
///
/// The file is written to a sibling `.part` path and renamed only after the
/// digest check, so an interrupted, cancelled, or tampered download never
/// replaces a previously verified artifact. Both the partial file and any
/// destination file are removed immediately on mismatch or error.
pub fn download_verified_update_cancellable(
    url: &str,
    expected_sha256: &str,
    dest_path: &Path,
    mut progress: impl FnMut(u64, Option<u64>),
    cancelled: impl Fn() -> bool,
) -> Result<u64, String> {
    let expected = normalize_sha256(expected_sha256)?;
    validate_update_url(url)?;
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

    let mut body = match open_body(url, "application/octet-stream", None, MAX_UPDATE_BYTES) {
        Ok(body) => body,
        Err(error) => {
            cleanup_failed_download(&part_path, dest_path);
            return Err(error);
        }
    };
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
            if cancelled() {
                return Err(String::from(UPDATE_CANCELLED));
            }
            let read = body
                .read(&mut buffer)
                .map_err(|err| format!("Failed reading update stream: {err}"))?;
            if read == 0 {
                break;
            }
            written = written
                .checked_add(read as u64)
                .ok_or_else(|| String::from("update is too large"))?;
            if !ensure_update_size(written) {
                return Err(String::from("update exceeds the maximum accepted size"));
            }
            hasher.update(&buffer[..read]);
            writer
                .write_all(&buffer[..read])
                .map_err(|error| format!("could not write the update file: {error}"))?;
            progress(written, total);
        }
        if cancelled() {
            return Err(String::from(UPDATE_CANCELLED));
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
        cleanup_failed_download(&part_path, dest_path);
        return Err(error);
    }
    let file = match writer.into_inner() {
        Ok(file) => file,
        Err(error) => {
            cleanup_failed_download(&part_path, dest_path);
            return Err(format!("could not finish the update file: {error}"));
        }
    };
    if let Err(error) = file.sync_all() {
        drop(file);
        cleanup_failed_download(&part_path, dest_path);
        return Err(format!("could not sync the update file: {error}"));
    }
    drop(file);
    if dest_path.exists()
        && let Err(error) = fs::remove_file(dest_path)
    {
        cleanup_failed_download(&part_path, dest_path);
        return Err(format!(
            "could not replace the previous update file: {error}"
        ));
    }
    if let Err(error) = fs::rename(&part_path, dest_path) {
        cleanup_failed_download(&part_path, dest_path);
        return Err(format!("could not finalize the update file: {error}"));
    }
    Ok(written)
}

/// Lowercase hex SHA-256 of an in-memory byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Re-verify a staged update file immediately before it is applied.
///
/// The download path hashes the stream while writing, but the installer must
/// not trust a file that could have been truncated, replaced, or corrupted
/// between download completion and the atomic rename. Returns the verified
/// file size after checking the non-empty bound, maximum size, and SHA-256.
pub fn verify_update_file(path: &Path, expected_sha256: &str) -> Result<u64, String> {
    let expected = normalize_sha256(expected_sha256)?;
    let metadata = fs::metadata(path)
        .map_err(|error| format!("could not inspect the update file: {error}"))?;
    if !metadata.is_file() {
        return Err(String::from("the update file is not a regular file"));
    }
    let size = metadata.len();
    if size == 0 {
        return Err(String::from("the update file is empty"));
    }
    if !ensure_update_size(size) {
        return Err(String::from("update exceeds the maximum accepted size"));
    }
    let mut file =
        fs::File::open(path).map_err(|error| format!("could not open the update file: {error}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut read_total = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("could not read the update file: {error}"))?;
        if read == 0 {
            break;
        }
        read_total = read_total
            .checked_add(read as u64)
            .ok_or_else(|| String::from("update is too large"))?;
        if !ensure_update_size(read_total) {
            return Err(String::from("update exceeds the maximum accepted size"));
        }
        hasher.update(&buffer[..read]);
    }
    if read_total == 0 {
        return Err(String::from("the update file is empty"));
    }
    if read_total != size {
        return Err(String::from(
            "the update file changed while it was verified",
        ));
    }
    let digest = hasher.finalize();
    if format!("{digest:x}") != expected {
        return Err(String::from("update SHA-256 verification failed"));
    }
    Ok(read_total)
}

fn ensure_update_size(written: u64) -> bool {
    written <= MAX_UPDATE_BYTES
}

fn cleanup_failed_download(part_path: &Path, dest_path: &Path) {
    let _ = fs::remove_file(part_path);
    let _ = fs::remove_file(dest_path);
}

fn normalize_sha256(input: &str) -> Result<String, String> {
    let value = input.trim();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(String::from("expected SHA-256 must be 64 hex characters"));
    }
    Ok(value.to_ascii_lowercase())
}

struct FetchResult {
    not_modified: bool,
    etag: Option<String>,
    body: Vec<u8>,
}

fn fetch_json(
    url: &str,
    accept: &str,
    if_none_match: Option<&str>,
    max_bytes: u64,
) -> Result<FetchResult, String> {
    let response = http_get(url, accept, if_none_match, 0, max_bytes)?;
    if response.status == 304 {
        return Ok(FetchResult {
            not_modified: true,
            etag: response.etag,
            body: Vec::new(),
        });
    }
    let mut body = response
        .body
        .ok_or_else(|| String::from("update server returned an empty response"))?;
    let bytes = body.read_limited(max_bytes)?;
    Ok(FetchResult {
        not_modified: false,
        etag: response.etag,
        body: bytes,
    })
}

struct HttpResponse {
    status: u16,
    etag: Option<String>,
    body: Option<BodyStream>,
}

fn open_body(
    url: &str,
    accept: &str,
    if_none_match: Option<&str>,
    max_bytes: u64,
) -> Result<BodyStream, String> {
    let response = http_get(url, accept, if_none_match, 0, max_bytes)?;
    if response.status != 200 {
        return Err(format!(
            "update server returned unexpected HTTP {}",
            response.status
        ));
    }
    response
        .body
        .ok_or_else(|| String::from("update server returned an empty response"))
}

fn http_get(
    url: &str,
    accept: &str,
    if_none_match: Option<&str>,
    redirects: u8,
    max_bytes: u64,
) -> Result<HttpResponse, String> {
    if redirects > MAX_REDIRECTS {
        return Err(String::from("update download redirected too many times"));
    }
    validate_update_url(url)?;
    let parsed = url::Url::parse(url).map_err(|_| String::from("invalid update URL"))?;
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
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetRust/{}\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(etag) = if_none_match {
        let etag: String = etag
            .chars()
            .filter(|character| *character != '\r' && *character != '\n')
            .collect();
        request.push_str(&format!("If-None-Match: {etag}\r\n"));
    }
    request.push_str("\r\n");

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
    let mut etag = None;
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
            "etag" => etag = Some(value.to_owned()),
            _ => {}
        }
    }

    if status == 304 {
        return Ok(HttpResponse {
            status,
            etag: etag.or_else(|| if_none_match.map(str::to_owned)),
            body: None,
        });
    }
    if status == 403 || status == 429 {
        return Err(rate_limit_error(status));
    }
    if (300..400).contains(&status) {
        let location = location.ok_or_else(|| String::from("update redirect had no location"))?;
        let next = parsed
            .join(&location)
            .map_err(|_| String::from("update redirect was invalid"))?;
        return http_get(
            next.as_str(),
            accept,
            if_none_match,
            redirects + 1,
            max_bytes,
        );
    }
    if status != 200 {
        return Err(format!("update server returned HTTP {status}"));
    }
    if content_length.is_some_and(|length| length > max_bytes) {
        return Err(String::from(
            "update response exceeds the maximum accepted size",
        ));
    }
    let pending = header_end + 4;
    Ok(HttpResponse {
        status,
        etag,
        body: Some(BodyStream {
            stream,
            buffered,
            pending,
            content_length,
            remaining: content_length,
            chunked,
            chunk_remaining: 0,
            chunk_data: false,
            done: false,
        }),
    })
}

fn rate_limit_error(status: u16) -> String {
    format!(
        "GitHub rate limit reached (HTTP {status}). Open the Releases page to download manually: {GITHUB_RELEASES_URL}"
    )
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
            if self.chunk_remaining == 0 && self.chunk_data {
                let line = self.read_line()?;
                if !line.is_empty() {
                    return Err(String::from("malformed chunked update response"));
                }
                self.chunk_data = false;
            }
            if self.chunk_remaining == 0 {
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
            let chunk_remaining = usize::try_from(self.chunk_remaining).unwrap_or(usize::MAX);
            let copy = available.min(chunk_remaining).min(output.len());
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

static TLS_CONFIG: std::sync::OnceLock<Result<Arc<rustls::ClientConfig>, String>> =
    std::sync::OnceLock::new();

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    TLS_CONFIG.get_or_init(build_tls_config).clone()
}

fn build_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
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

    fn manifest(version: &str, code: u64) -> UpdateManifest {
        parse_manifest(
            format!(
                r#"{{
                    "version": "{version}",
                    "android_version_code": {code},
                    "mandatory": false,
                    "changelog": "notes",
                    "linux": {{ "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v{version}/linux.zip", "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" }},
                    "linux_appimage": {{ "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v{version}/linux.AppImage", "sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }},
                    "windows": {{ "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v{version}/windows.zip", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }},
                    "windows_setup": {{ "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v{version}/windows-setup.exe", "sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" }},
                    "android": {{ "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v{version}/android-arm64.apk", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }},
                    "android_armv7": {{ "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v{version}/android-armv7.apk", "sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" }}
                }}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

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
    fn semver_orders_prerelease_identifiers_numerically() {
        assert!(is_newer_version("0.45.0-nightly.9", "0.45.0-nightly.10").unwrap());
        assert!(is_newer_version("0.45.0-nightly.6", "0.45.0-nightly.9").unwrap());
        assert!(!is_newer_version("0.45.0-nightly.10", "0.45.0-nightly.9").unwrap());
        assert!(is_newer_version("0.45.0-nightly.99", "0.45.0").unwrap());
        assert!(!is_newer_version("0.45.0", "0.45.0-nightly.99").unwrap());
        assert!(is_newer_version("0.50.0-nightly.1", "0.50.0").unwrap());
        assert!(!is_newer_version("0.50.0", "0.50.0-nightly.1").unwrap());
        assert!(is_newer_version("0.50.0-nightly.1", "0.50.0-nightly.2").unwrap());
        assert!(is_newer_version("0.44.9", "0.45.0-nightly.1").unwrap());
        assert!(is_newer_version("1.0.0-alpha", "1.0.0-alpha.1").unwrap());
        assert!(is_newer_version("1.0.0-alpha.1", "1.0.0-alpha.beta").unwrap());
        assert!(is_newer_version("1.0.0-rc.1", "1.0.0").unwrap());
    }

    #[test]
    fn semver_rejects_malformed_versions() {
        assert!(parse_version("0.30").is_err());
        assert!(parse_version("0.30.1.2").is_err());
        assert!(parse_version("0.30.x").is_err());
        assert!(parse_version("").is_err());
        assert!(parse_version("0.30.01").is_err());
        assert!(parse_version("0.30.1-").is_err());
        assert!(parse_version("0.30.1-01").is_err());
        assert!(parse_version("0.30.1+bad build").is_err());
        assert!(parse_version("0.30.1-beta+build.5").is_ok());
    }

    #[test]
    fn manifest_selects_the_platform_asset() {
        let manifest = manifest("0.30.2", 3002);
        assert_eq!(manifest.version, "0.30.2");
        assert_eq!(manifest.android_version_code, 3002);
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
    fn manifest_ignores_additive_legacy_fields_and_keeps_standard_assets() {
        let manifest = parse_manifest(
            br#"{
                "version": "0.50.0-nightly.9",
                "channel": "nightly",
                "prerelease": true,
                "tag": "v0.50.0-nightly.9",
                "android_version_code": 4909,
                "mandatory": false,
                "changelog": "nightly",
                "android": {
                    "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v0.50.0-nightly.9/netrust-0.50.0-nightly.9-android-arm64.apk",
                    "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                },
                "android_armv7": {
                    "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v0.50.0-nightly.9/netrust-0.50.0-nightly.9-android-armv7.apk",
                    "sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                },
                "android_legacy": {
                    "application_id": "com.netrust.app.legacy",
                    "version_code": 104909,
                    "min_sdk": 24,
                    "target_sdk": 35,
                    "manual_updates_only": true,
                    "arm64": {
                        "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v0.50.0-nightly.9/netrust-legacy-0.50.0-nightly.9-android-arm64-v8a.apk",
                        "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
                    },
                    "armv7": {
                        "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v0.50.0-nightly.9/netrust-legacy-0.50.0-nightly.9-android-armeabi-v7a.apk",
                        "sha256": "2222222222222222222222222222222222222222222222222222222222222222"
                    }
                }
            }"#,
        )
        .expect("additive legacy metadata must parse");
        assert_eq!(manifest.android_version_code, 4909);
        assert_eq!(manifest.all_assets().len(), 2);
        assert!(
            manifest
                .all_assets()
                .iter()
                .all(|asset| !asset.kind.contains("legacy") && !asset.url.contains("legacy"))
        );
        let arm64 = manifest
            .asset_for_target("android-arm64")
            .expect("standard arm64 asset");
        assert!(arm64.url.ends_with("-android-arm64.apk"), "{}", arm64.url);
        assert_eq!(arm64.sha256, "b".repeat(64));
        let armv7 = manifest
            .asset_for_target("android-armv7")
            .expect("standard armv7 asset");
        assert!(armv7.url.ends_with("-android-armv7.apk"), "{}", armv7.url);
        assert_eq!(armv7.sha256, "f".repeat(64));
        assert_eq!(
            manifest
                .asset_for_target("android-x86_64")
                .map(|a| a.url.as_str()),
            Some(arm64.url.as_str())
        );
    }

    #[test]
    fn release_url_rejects_unsafe_manifest_tags() {
        let manifest = parse_manifest(
            br#"{
                "version": "0.30.2",
                "tag": "../../evil?x=1",
                "windows": { "url": "https://github.com/Mahamedg1424/NetRust/releases/download/v0.30.2/windows.zip", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
            }"#,
        )
        .expect("manifest parses");
        let check = resolve_update_check_for_target(
            "0.30.1",
            None,
            false,
            Some(&manifest),
            None,
            Some("windows"),
        )
        .expect("update check");
        assert_eq!(check.release_url, GITHUB_RELEASES_URL);
    }

    #[test]
    fn equal_version_is_up_to_date() {
        let manifest = manifest("0.30.1", 3001);
        let check = check_for_update_in("0.30.1", &manifest).unwrap();
        assert!(!check.update_available);
        assert!(check.download_url.is_empty());
        assert_eq!(check.status_message, "Up to date");
    }

    #[test]
    fn manifest_rejects_non_https_and_untrusted_hosts() {
        let bad_http = br#"{"version":"0.30.2","windows":{"url":"http://github.com/Mahamedg1424/NetRust/a.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
        assert!(parse_manifest(bad_http).is_err());
        let bad_host = br#"{"version":"0.30.2","windows":{"url":"https://example.test/Mahamedg1424/NetRust/a.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
        assert!(parse_manifest(bad_host).is_err());
        let subdomain = br#"{"version":"0.30.2","windows":{"url":"https://github.com.evil.test/a.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
        assert!(parse_manifest(subdomain).is_err());
        let userinfo = br#"{"version":"0.30.2","windows":{"url":"https://user@github.com/a.zip","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
        assert!(parse_manifest(userinfo).is_err());
        assert!(validate_update_url("https://objects.githubusercontent.com/a.zip").is_ok());
        assert!(validate_update_url("https://release-assets.githubusercontent.com/a.zip").is_ok());
        assert!(validate_update_url("https://api.github.com/repos/x/y").is_ok());
    }

    #[test]
    fn manifest_size_limit_is_enforced() {
        let oversized = vec![b' '; (MAX_MANIFEST_BYTES + 1) as usize];
        assert!(parse_manifest(&oversized).is_err());
    }

    #[test]
    fn update_size_limit_is_enforced() {
        assert!(ensure_update_size(MAX_UPDATE_BYTES));
        assert!(!ensure_update_size(MAX_UPDATE_BYTES + 1));
    }

    #[test]
    fn failed_download_cleanup_removes_temp_and_destination() {
        let directory =
            std::env::temp_dir().join(format!("netrust-updater-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&directory);
        let part = directory.join("update.apk.part");
        let dest = directory.join("update.apk");
        fs::write(&part, b"partial").unwrap();
        fs::write(&dest, b"stale").unwrap();
        cleanup_failed_download(&part, &dest);
        assert!(!part.exists());
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn stable_channel_ignores_prereleases_and_never_downgrades() {
        let stable = manifest("0.44.9", 4409);
        let nightly = manifest("0.45.0-nightly.7", 4506);
        let check = resolve_update_check(
            "0.45.0-nightly.6",
            Some(4505),
            false,
            Some(&stable),
            Some(&nightly),
        )
        .unwrap();
        assert!(!check.update_available);
        assert_eq!(check.latest_version, "0.44.9");
        assert_eq!(
            check.status_message,
            "Up to date (running newer pre-release)"
        );
        assert_eq!(check.channel, "stable");

        let check =
            resolve_update_check("0.44.8", Some(4408), false, Some(&stable), Some(&nightly))
                .unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.44.9");
    }

    #[test]
    fn nightly_channel_picks_newest_between_nightly_and_stable() {
        let stable = manifest("0.44.9", 4409);
        let nightly = manifest("0.45.0-nightly.7", 4506);
        let check = resolve_update_check(
            "0.45.0-nightly.6",
            Some(4505),
            true,
            Some(&stable),
            Some(&nightly),
        )
        .unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.45.0-nightly.7");
        assert_eq!(check.channel, "nightly");

        // Once 0.45.0 ships as stable it sorts above 0.45.0-nightly.99.
        let final_stable = manifest("0.45.0", 4500);
        let later_nightly = manifest("0.45.0-nightly.99", 4599);
        let check = resolve_update_check(
            "0.45.0-nightly.7",
            Some(4506),
            true,
            Some(&final_stable),
            Some(&later_nightly),
        )
        .unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.45.0");
        assert_eq!(check.channel, "stable");
    }

    #[test]
    fn higher_core_nightly_beats_older_stable_and_android_code_breaks_ties() {
        let stable = manifest("0.44.9", 4409);
        let nightly = manifest("0.45.0-nightly.1", 4500);
        let check = resolve_update_check("0.44.9", Some(4409), true, Some(&stable), Some(&nightly))
            .unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.45.0-nightly.1");

        let same = manifest("0.45.0-nightly.1", 4501);
        let check = resolve_update_check(
            "0.45.0-nightly.1",
            Some(4500),
            true,
            Some(&stable),
            Some(&same),
        )
        .unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version_code, 4501);

        let older_code = manifest("0.45.0-nightly.1", 4499);
        let check = resolve_update_check(
            "0.45.0-nightly.1",
            Some(4500),
            true,
            Some(&stable),
            Some(&older_code),
        )
        .unwrap();
        assert!(!check.update_available);
    }

    #[test]
    fn smart_default_and_explicit_choice() {
        assert!(default_receive_nightly("0.45.0-nightly.7"));
        assert!(!default_receive_nightly("0.44.9"));
        assert!(effective_receive_nightly("0.44.9", Some(true)));
        assert!(!effective_receive_nightly("0.45.0-nightly.7", Some(false)));
        assert!(is_nightly_build("v0.45.0-nightly.7"));
        assert!(!is_nightly_build("0.45.0"));
    }

    #[test]
    fn desktop_asset_selector_prefers_native_installers() {
        let manifest = manifest("0.45.0-nightly.7", 4506);
        let setup = manifest.asset_for_target("windows-setup").unwrap();
        assert!(setup.url.ends_with("windows-setup.exe"));
        let portable = manifest.asset_for_target("windows").unwrap();
        assert!(portable.url.ends_with("windows.zip"));
        let appimage = manifest.asset_for_target("linux-appimage").unwrap();
        assert!(appimage.url.ends_with("linux.AppImage"));
        let zip = manifest.asset_for_target("linux").unwrap();
        assert!(zip.url.ends_with("linux.zip"));
        let armv7 = manifest.asset_for_target("android-armv7").unwrap();
        assert!(armv7.url.ends_with("android-armv7.apk"));
    }

    #[test]
    fn release_list_selects_newest_eligible_nightly() {
        let releases = parse_releases(
            br#"[
                {"tag_name":"v0.45.0-nightly.9","draft":false,"prerelease":true,"assets":[{"name":"nightly.json","browser_download_url":"https://github.com/Mahamedg1424/NetRust/releases/download/v0.45.0-nightly.9/nightly.json"}]},
                {"tag_name":"v0.45.0-nightly.10","draft":false,"prerelease":true,"assets":[{"name":"nightly.json","browser_download_url":"https://github.com/Mahamedg1424/NetRust/releases/download/v0.45.0-nightly.10/nightly.json"}]},
                {"tag_name":"v0.46.0-nightly.1","draft":true,"prerelease":true,"assets":[{"name":"nightly.json","browser_download_url":"https://github.com/Mahamedg1424/NetRust/releases/download/v0.46.0-nightly.1/nightly.json"}]},
                {"tag_name":"v0.46.0-nightly.2","draft":false,"prerelease":false,"assets":[{"name":"nightly.json","browser_download_url":"https://github.com/Mahamedg1424/NetRust/releases/download/v0.46.0-nightly.2/nightly.json"}]},
                {"tag_name":"v0.45.0-nightly.11","draft":false,"prerelease":true,"assets":[{"name":"other.txt","browser_download_url":"https://github.com/Mahamedg1424/NetRust/releases/download/x/other.txt"}]}
            ]"#,
        )
        .unwrap();
        let newest = newest_release(&releases).unwrap();
        assert!(
            newest
                .nightly_url
                .contains("v0.45.0-nightly.10/nightly.json")
        );
    }

    #[test]
    fn external_links_must_be_https() {
        assert!(is_safe_external_url(GITHUB_REPO_URL));
        assert!(is_safe_external_url(TELEGRAM_CHANNEL_URL));
        assert!(!is_safe_external_url(
            "http://github.com/Mahamedg1424/NetRust"
        ));
        assert!(!is_safe_external_url("javascript:alert(1)"));
        assert!(!is_safe_external_url("https://user@github.com/"));
        assert!(!is_safe_external_url(""));
    }
}
