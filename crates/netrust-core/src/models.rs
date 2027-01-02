//! Shared profile types, connection snapshots, and UI state.
//!
//! This is the dependency boundary of the application: `ui`, `parser`, and
//! `core` may depend on `models`; `models` must not depend on any of them.
//! The UI queues connect/disconnect requests here and applies engine events
//! through the small transition methods on [`AppState`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SOCKS5_PORT: u16 = 10808;
/// Default loopback port for the independent secondary proxy listener.
pub const DEFAULT_SECONDARY_PROXY_PORT: u16 = 10809;
/// Default port for the LAN/Hotspot-facing mixed listener.
pub const DEFAULT_LAN_PORT: u16 = SOCKS5_PORT;
/// AEAD Shadowsocks methods the native adapter is allowed to use. Stream
/// ciphers (for example `rc4-md5`) and SIP003 plugins are out of scope.
pub const SHADOWSOCKS_METHODS: [&str; 7] = [
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Whether `method` is an AEAD cipher this client supports.
pub fn is_supported_shadowsocks_method(method: &str) -> bool {
    let method = method.trim().to_ascii_lowercase();
    SHADOWSOCKS_METHODS.contains(&method.as_str())
}
/// Lowest loopback listener port the settings page accepts.
pub const MIN_LOCAL_PORT: u16 = 1024;
/// Default primary resolver used by the TUN DNS interceptor and the Android
/// `VpnService.Builder`.
pub const DEFAULT_TUN_DNS: &str = "1.1.1.1";
/// Default fallback resolver used when the primary DNS server cannot answer.
pub const DEFAULT_TUN_DNS_SECONDARY: &str = "1.0.0.1";
/// Safe TUN MTU presets exposed by Desktop and Android settings.
pub const TUN_MTU_PRESETS: [u16; 5] = [1280, 1350, 1380, 1420, 1500];
/// Lowest accepted TUN MTU (the IPv6 minimum link MTU).
pub const MIN_TUN_MTU: u16 = 1280;
/// Highest accepted TUN MTU.
pub const MAX_TUN_MTU: u16 = 1500;
/// Default TUN MTU kept from earlier releases.
pub const DEFAULT_TUN_MTU: u16 = 1380;
/// Largest `?ed=` WebSocket early-data hint accepted from a share link.
pub const MAX_WS_EARLY_DATA_BYTES: u16 = 4096;

/// Adaptive HTTP/2 flow-control profile selected in Settings.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LatencyMode {
    /// Proxy-sized 4 MiB stream / 16 MiB connection receive windows.
    #[default]
    Balanced,
    /// Smaller 512 KiB stream / 2 MiB connection windows for smoother
    /// interactive latency on congested links and shared h2mux connections.
    LowLatency,
}

impl LatencyMode {
    pub const ALL: [Self; 2] = [Self::Balanced, Self::LowLatency];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Balanced => "Balanced",
            Self::LowLatency => "Low Latency",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            Self::Balanced => "Large HTTP/2 receive windows for maximum bulk throughput.",
            Self::LowLatency => {
                "Smaller HTTP/2 windows reduce head-of-line buffering for games and calls."
            }
        }
    }
}

/// One Split DNS rule: names matching `pattern` are resolved by `server`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SplitDnsRule {
    pub enabled: bool,
    /// Domain suffix (for example `corp.example.com` matches the domain and its
    /// subdomains).
    pub pattern: String,
    /// IPv4/IPv6 resolver address.
    pub server: String,
}

impl Default for SplitDnsRule {
    fn default() -> Self {
        Self {
            enabled: true,
            pattern: String::new(),
            server: String::new(),
        }
    }
}

impl SplitDnsRule {
    /// Whether this rule applies to `host` (case-insensitive suffix match).
    pub fn matches(&self, host: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let pattern = self
            .pattern
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.');
        if pattern.is_empty() {
            return false;
        }
        let host = host.trim().trim_end_matches('.');
        if host.eq_ignore_ascii_case(pattern) {
            return true;
        }
        let Some(start) = host.len().checked_sub(pattern.len()) else {
            return false;
        };
        host.len() > pattern.len()
            && host.as_bytes().get(start - 1) == Some(&b'.')
            && host
                .get(start..)
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case(pattern))
    }

    /// Parsed resolver address when the rule is valid.
    pub fn resolver(&self) -> Option<IpAddr> {
        self.enabled
            .then(|| self.server.trim().parse::<IpAddr>().ok())
            .flatten()
    }
}

/// Clamp a persisted or user-entered TUN MTU into the safe IPv4/IPv6 range.
pub fn normalize_tun_mtu(mtu: u16) -> u16 {
    mtu.clamp(MIN_TUN_MTU, MAX_TUN_MTU)
}

/// Inline validation message for rejected manual TUN MTU input.
pub const TUN_MTU_RANGE_ERROR: &str = "Enter 1280–1500";

/// Validate a user-entered TUN MTU without clamping it.
///
/// Persisted and worker-supplied values still go through [`normalize_tun_mtu`]
/// so an old or hand-edited file can never hand an invalid MTU to the OS, while
/// the Settings editor can reject the draft and keep the last saved value.
pub fn validate_tun_mtu(mtu: u16) -> Result<u16, String> {
    if (MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        Ok(mtu)
    } else {
        Err(String::from(TUN_MTU_RANGE_ERROR))
    }
}

/// Parse and validate the manual Settings MTU field.
pub fn parse_tun_mtu(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(String::from(TUN_MTU_RANGE_ERROR));
    }
    let parsed = trimmed
        .parse::<u16>()
        .map_err(|_| String::from(TUN_MTU_RANGE_ERROR))?;
    validate_tun_mtu(parsed)
}

fn default_tun_mtu() -> u16 {
    DEFAULT_TUN_MTU
}

/// Parse Xray's `?ed=<bytes>` early-data hint from a WebSocket request path.
///
/// Missing, malformed, or zero values mean early data stays disabled; values
/// above [`MAX_WS_EARLY_DATA_BYTES`] are clamped instead of rejected.
pub fn parse_ws_early_data_query(path: &str) -> u16 {
    let Some((_, query)) = path.split_once('?') else {
        return 0;
    };
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "ed" {
            return value
                .trim()
                .parse::<u64>()
                .map(|value| value.min(u64::from(MAX_WS_EARLY_DATA_BYTES)) as u16)
                .unwrap_or(0);
        }
    }
    0
}
/// Maximum in-flight steady-state RTT probes for one Test All batch.
///
/// Four keeps a group finishing in a couple of waves while limiting how much
/// simultaneous handshaking can inflate each other's measured latency.
pub const PROBE_CONCURRENCY: usize = 4;
pub const MAX_LOG_ENTRIES: usize = 1_000;
/// Longest message kept in one log entry. Longer lines are truncated with an
/// ellipsis so 1,000 buffered lines stay inside the memory budget.
pub const MAX_LOG_MESSAGE_CHARS: usize = 2_000;
/// Relaxed VLESS/VMess id limit. Standard UUIDs are accepted separately.
pub const MAX_CONNECTION_ID_BYTES: usize = 30;
/// Maximum persisted secondary-proxy launch applications.
pub const MAX_SECONDARY_APPS: usize = 16;

/// Top-level navigation destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Home,
    Profiles,
    FreeNodes,
    Routing,
    Tools,
    Logs,
    Settings,
    Info,
}

impl Page {
    pub const ALL: [Self; 8] = [
        Self::Home,
        Self::Profiles,
        Self::FreeNodes,
        Self::Routing,
        Self::Tools,
        Self::Logs,
        Self::Settings,
        Self::Info,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Profiles => "Profiles",
            Self::FreeNodes => "Free Nodes",
            Self::Routing => "Routing",
            Self::Tools => "Tools",
            Self::Logs => "Logs",
            Self::Settings => "Settings",
            Self::Info => "Info",
        }
    }
}

/// True for glyphs subscription remarks frequently carry but egui's default
/// fonts cannot render: regional-indicator flag pairs, pictographs and
/// decorative symbols, variation selectors, ZWJ sequences, and keycap marks.
fn is_stripped_name_glyph(character: char) -> bool {
    let value = character as u32;
    (0x1F1E6..=0x1F1FF).contains(&value)
        || (0x1F300..=0x1FAFF).contains(&value)
        || (0x2600..=0x27BF).contains(&value)
        || (0x2300..=0x23FF).contains(&value)
        || matches!(value, 0xFE0E | 0xFE0F | 0x200D | 0x20E3)
}

/// Strip a broken leading bracket artifact such as `www.v2nodes.com] …` or
/// `[www.v2nodes.com] …` left behind when a feed remark is cut at a bracket.
/// Only host-like tokens (containing a dot, no whitespace) terminated by `]`
/// qualify, so ordinary bracketed labels such as `[DE]-01` survive.
pub(crate) fn strip_leading_bracket_artifact(name: &str) -> String {
    fn is_separator(character: char) -> bool {
        matches!(character, '|' | '-' | '–' | '—' | ':' | '•' | '·')
    }
    let mut rest = name.trim();
    loop {
        rest = rest.trim_start();
        let stripped = rest.trim_start_matches(is_separator);
        if stripped.len() != rest.len() {
            rest = stripped.trim_start();
        }
        if let Some(after) = rest.strip_prefix(']') {
            rest = after.trim_start();
            continue;
        }
        let candidate = rest.strip_prefix('[').unwrap_or(rest);
        let Some(index) = candidate.find(']') else {
            break;
        };
        let token = &candidate[..index];
        let after_ok = candidate[index + ']'.len_utf8()..]
            .chars()
            .next()
            .is_none_or(|next| {
                next.is_whitespace() || is_separator(next) || is_stripped_name_glyph(next)
            });
        if !token.is_empty()
            && token.contains('.')
            && !token.chars().any(char::is_whitespace)
            && after_ok
        {
            rest = candidate[index + ']'.len_utf8()..].trim_start();
            continue;
        }
        break;
    }
    rest.to_owned()
}

/// Proxy URI schemes that begin a new node when concatenated after a remark.
/// `http://` and `https://` are intentionally excluded so channel/source links
/// inside a remark stay intact.
pub const PROXY_URI_SCHEMES: [&str; 14] = [
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hysteria://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "wireguard://",
    "wg://",
    "socks://",
    "socks5://",
    "ssh://",
];

/// Maximum characters kept in a sanitized profile or node display name.
pub const MAX_DISPLAY_NAME_CHARS: usize = 80;

fn normalize_display_whitespace(raw: &str) -> String {
    let mut normalized = String::with_capacity(raw.len());
    for character in raw.chars() {
        if character.is_whitespace() {
            if !normalized.is_empty() && !normalized.ends_with(' ') {
                normalized.push(' ');
            }
        } else if !character.is_control() {
            normalized.push(character);
        }
    }
    normalized.trim().to_owned()
}

fn embedded_proxy_uri_start(name: &str) -> Option<usize> {
    let lower = name.to_ascii_lowercase();
    PROXY_URI_SCHEMES
        .iter()
        .copied()
        .filter_map(|scheme| lower.find(scheme))
        .min()
}

fn strip_embedded_proxy_uri(name: &str) -> String {
    match embedded_proxy_uri_start(name) {
        Some(index) => name[..index].trim_end().to_owned(),
        None => name.to_owned(),
    }
}

fn truncate_display_name(name: &str) -> String {
    if name.chars().count() <= MAX_DISPLAY_NAME_CHARS {
        return name.to_owned();
    }
    let keep = MAX_DISPLAY_NAME_CHARS.saturating_sub(3);
    let mut truncated: String = name.chars().take(keep).collect();
    truncated.push_str("...");
    truncated
}

fn normalize_display_name(raw: &str) -> String {
    let normalized = normalize_display_whitespace(raw);
    let stripped = strip_embedded_proxy_uri(&normalized);
    strip_leading_bracket_artifact(&stripped).trim().to_owned()
}

/// Sanitize a profile or node display name for UI labels and logs.
///
/// Whitespace runs collapse to one space, embedded raw proxy URIs are cut off
/// at the first proxy scheme marker, leading bracket artifacts are removed, and
/// long names are truncated on a UTF-8 character boundary with `...`.
pub fn sanitize_display_name(raw: &str) -> String {
    truncate_display_name(&normalize_display_name(raw))
}

/// Reduce a node/profile remark to a displayable name: flag emojis and
/// pictographs anywhere in the string are removed, whitespace runs collapse,
/// embedded raw proxy URIs are cut off, leading separators and broken bracket
/// artifacts are stripped, and the result is bounded. An empty result means
/// the remark carried no usable text; callers substitute the profile address
/// or endpoint.
pub(crate) fn clean_display_name(name: &str) -> String {
    let normalized = normalize_display_name(name);
    let mut filtered = String::with_capacity(normalized.len());
    for character in normalized.chars() {
        if is_stripped_name_glyph(character) {
            continue;
        }
        if character.is_whitespace() {
            if !filtered.is_empty() && !filtered.ends_with(' ') {
                filtered.push(' ');
            }
        } else {
            filtered.push(character);
        }
    }
    let artifact_free = strip_leading_bracket_artifact(filtered.trim_end());
    let cleaned = artifact_free
        .trim_start_matches(|character: char| {
            character.is_whitespace()
                || matches!(
                    character,
                    '|' | '-' | '–' | '—' | ':' | '•' | '·' | '[' | ']'
                )
        })
        .trim()
        .to_owned();
    truncate_display_name(&cleaned)
}

/// One executable the Routing page can launch through the secondary proxy.
/// `name` is a display label derived from the file stem when the app is
/// added; the launch itself always uses the card's profile and port.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecondaryAppEntry {
    pub path: String,
    pub name: String,
    /// Desktop Entry ID (`org.mozilla.firefox.desktop`) when added from the
    /// XDG application picker; plain executable entries leave it unset.
    #[serde(default)]
    pub desktop_id: Option<String>,
    /// Parsed `Exec=` argv for desktop-entry launches. `None` launches `path`
    /// directly (the schema 8 and earlier behaviour).
    #[serde(default)]
    pub exec: Option<Vec<String>>,
    /// Icon name or absolute PNG path from the desktop entry.
    #[serde(default)]
    pub icon: Option<String>,
}

impl SecondaryAppEntry {
    /// Build an entry from a picked path, deriving the display name from the
    /// file stem (`capy.exe` → `capy`).
    pub fn new(path: impl Into<String>) -> Self {
        let path = path.into();
        let name = Path::new(&path)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(str::trim)
            .filter(|stem| !stem.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                Path::new(&path)
                    .file_name()
                    .and_then(|file_name| file_name.to_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| path.clone());
        Self {
            path,
            name,
            desktop_id: None,
            exec: None,
            icon: None,
        }
    }
}

/// Placeholder used by manual `Debug` implementations for secret fields.
struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// Persisted application settings. The sudo password is only used when TUN
/// mode runs from a non-root GUI process on Linux.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub save_sudo_password: bool,
    pub saved_sudo_password: String,
    /// Apply the local HTTP/SOCKS listeners as the desktop proxy while a
    /// Proxy-mode connection is active.
    pub auto_set_system_proxy: bool,
    /// Loopback port for the mixed SOCKS5/HTTP listener (`10808` by default).
    pub local_socks_port: u16,
    /// Bind the mixed SOCKS5/HTTP listener on `0.0.0.0` so phones and other
    /// devices on the same Wi-Fi network or hotspot can use the tunnel.
    pub allow_lan: bool,
    /// Port for the LAN-facing listener (`10808` by default). Kept at or
    /// above `MIN_LOCAL_PORT` so an unprivileged process can bind it.
    pub lan_port: u16,
    /// Optional RFC 1929 / HTTP Basic username for non-loopback clients.
    pub lan_username: Option<String>,
    /// Optional RFC 1929 / HTTP Basic password for non-loopback clients.
    pub lan_password: Option<String>,
    /// Primary resolver used by the TUN DNS interceptor and the Android
    /// `VpnService.Builder` (`1.1.1.1` by default).
    pub primary_dns: String,
    /// Fallback resolver used when the primary resolver fails (`1.0.0.1` by
    /// default).
    pub secondary_dns: String,
    /// Profile selected on the last run, restored on startup.
    pub selected_profile_id: Option<u64>,
    /// Last profile that actually reached the connected state. Used when the
    /// selected profile was deleted or never selected.
    pub last_connected_profile_id: Option<u64>,
    /// Keep the private-range LAN bypass routes while TUN mode is active.
    pub bypass_lan: bool,
    /// Blackhole IPv6 into the TUN device while TUN mode is active.
    pub block_ipv6_in_tun: bool,
    /// Drop UDP port 443 (QUIC/HTTP3) while the outbound is TCP-based, so the
    /// browser falls back to TLS/TCP instead of reporting
    /// `ERR_QUIC_PROTOCOL_ERROR`.
    #[serde(default)]
    pub block_quic_udp: bool,
    /// TUN interface MTU, clamped to `1280..=1500` on load and save.
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
    /// HTTP/2 flow-control profile. `Balanced` keeps the proxy-sized 4 MiB
    /// stream / 16 MiB connection windows; `LowLatency` uses smaller windows
    /// so a single bulk stream cannot buffer megabytes ahead of interactive
    /// traffic on a shared connection.
    #[serde(default)]
    pub latency_mode: LatencyMode,
    /// Optional Split DNS rules. The first enabled suffix match selects its
    /// resolver for that name while keeping the same policy-filtered A/AAAA
    /// answers; unmatched names use `primary_dns`/`secondary_dns`.
    #[serde(default)]
    pub split_dns_rules: Vec<SplitDnsRule>,
    /// Ordered Auto-Failover candidates (profile ids). When enabled, a route
    /// that repeatedly fails its health probe or rebuild handshake rotates to
    /// the next candidate in this order.
    #[serde(default)]
    pub auto_failover_enabled: bool,
    #[serde(default)]
    pub auto_failover_profile_ids: Vec<u64>,
    /// Hide the window to the tray instead of quitting when it is closed.
    pub minimize_to_tray_on_close: bool,
    /// Routing mode restored on startup and persisted on every switch.
    pub connection_mode: ConnectionMode,
    /// Connect to the last selected profile as soon as the app starts.
    pub auto_connect_on_startup: bool,
    /// Register NetRust to launch automatically when the user signs in
    /// (Linux XDG autostart entry or Windows per-user Run value).
    #[serde(default)]
    pub launch_on_startup: bool,
    /// Ordered outbound rules. The engine walks the list top to bottom and the
    /// first enabled match wins; `default_route_action` handles the rest.
    #[serde(default)]
    pub routing_rules: Vec<RoutingRule>,
    /// Action applied to destinations no rule matched.
    #[serde(default)]
    pub default_route_action: RouteAction,
    /// Keep the independent secondary listener running across UI navigation.
    #[serde(default)]
    pub secondary_proxy_enabled: bool,
    /// Persisted profile id selected for the secondary listener.
    #[serde(default)]
    pub secondary_profile_id: Option<String>,
    /// Loopback port for the independent secondary listener (`10809`).
    #[serde(default)]
    pub secondary_proxy_port: u16,
    /// Executables launched through the secondary listener, in add order.
    #[serde(default)]
    pub secondary_apps: Vec<SecondaryAppEntry>,
    /// Explicit opt-in/opt-out for nightly updates. `None` means never set by
    /// the user, so the build's smart default applies (`true` on nightlies).
    #[serde(default)]
    pub receive_nightly: Option<bool>,
    /// Version the user chose to skip; manual checks still report it.
    #[serde(default)]
    pub skipped_update_version: Option<String>,
    /// Unix epoch seconds of the last completed background update check.
    #[serde(default)]
    pub last_update_check_epoch_secs: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            save_sudo_password: false,
            saved_sudo_password: String::new(),
            auto_set_system_proxy: false,
            local_socks_port: SOCKS5_PORT,
            allow_lan: false,
            lan_port: DEFAULT_LAN_PORT,
            lan_username: None,
            lan_password: None,
            primary_dns: String::from(DEFAULT_TUN_DNS),
            secondary_dns: String::from(DEFAULT_TUN_DNS_SECONDARY),
            selected_profile_id: None,
            last_connected_profile_id: None,
            bypass_lan: true,
            block_ipv6_in_tun: true,
            block_quic_udp: false,
            tun_mtu: DEFAULT_TUN_MTU,
            latency_mode: LatencyMode::Balanced,
            split_dns_rules: Vec::new(),
            auto_failover_enabled: false,
            auto_failover_profile_ids: Vec::new(),
            minimize_to_tray_on_close: true,
            connection_mode: ConnectionMode::Proxy,
            auto_connect_on_startup: false,
            launch_on_startup: false,
            routing_rules: Vec::new(),
            default_route_action: RouteAction::ProxyAuto,
            secondary_proxy_enabled: false,
            secondary_profile_id: None,
            secondary_proxy_port: DEFAULT_SECONDARY_PROXY_PORT,
            secondary_apps: Vec::new(),
            receive_nightly: None,
            skipped_update_version: None,
            last_update_check_epoch_secs: 0,
        }
    }
}

impl AppSettings {
    /// Replace invalid persisted values with their defaults. Settings files
    /// written by an older build, hand-edited files, and negative tests all go
    /// through this path, so the engine never sees an unusable port or host.
    pub fn normalize(&mut self) {
        if !(MIN_LOCAL_PORT..=u16::MAX).contains(&self.local_socks_port) {
            self.local_socks_port = SOCKS5_PORT;
        }
        if !(MIN_LOCAL_PORT..=u16::MAX).contains(&self.lan_port) {
            self.lan_port = DEFAULT_LAN_PORT;
        }
        if !(MIN_LOCAL_PORT..=u16::MAX).contains(&self.secondary_proxy_port) {
            self.secondary_proxy_port = DEFAULT_SECONDARY_PROXY_PORT;
        }
        self.secondary_profile_id = self
            .secondary_profile_id
            .take()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        self.normalize_secondary_apps();
        self.skipped_update_version = self
            .skipped_update_version
            .take()
            .map(|value| value.trim().trim_start_matches('v').to_owned())
            .filter(|value| !value.is_empty());
        self.lan_username = self
            .lan_username
            .take()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        self.lan_password = self.lan_password.take().filter(|value| !value.is_empty());
        self.tun_mtu = normalize_tun_mtu(self.tun_mtu);
        self.normalize_split_dns_rules();
        self.normalize_auto_failover_profiles();
        let (primary, secondary) = self.validated_dns_pair();
        self.primary_dns = primary.to_string();
        self.secondary_dns = secondary.to_string();
        self.normalize_routing_rules();
    }

    fn normalize_split_dns_rules(&mut self) {
        let mut seen = std::collections::HashSet::new();
        self.split_dns_rules.retain_mut(|rule| {
            let pattern = rule
                .pattern
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let server = rule.server.trim().to_owned();
            if pattern.is_empty() || server.parse::<IpAddr>().is_err() {
                return false;
            }
            if !seen.insert((pattern.clone(), server.clone())) {
                return false;
            }
            rule.pattern = pattern;
            rule.server = server;
            true
        });
        self.split_dns_rules.truncate(64);
    }

    fn normalize_auto_failover_profiles(&mut self) {
        let mut seen = std::collections::HashSet::new();
        self.auto_failover_profile_ids
            .retain(|id| *id != 0 && seen.insert(*id));
        self.auto_failover_profile_ids.truncate(16);
    }

    /// Trim, drop blank paths, dedupe, and cap the secondary launch apps.
    /// Display names are re-derived when a hand-edited file leaves them blank.
    fn normalize_secondary_apps(&mut self) {
        let mut seen = std::collections::HashSet::new();
        self.secondary_apps.retain(|entry| {
            let path = entry.path.trim();
            if path.is_empty() {
                return false;
            }
            let key = match entry.desktop_id.as_deref().map(str::trim) {
                Some(id) if !id.is_empty() => format!("desktop:{}", id.to_ascii_lowercase()),
                _ => {
                    #[cfg(windows)]
                    {
                        path.to_ascii_lowercase()
                    }
                    #[cfg(not(windows))]
                    {
                        path.to_owned()
                    }
                }
            };
            seen.insert(key)
        });
        for entry in &mut self.secondary_apps {
            entry.path = entry.path.trim().to_owned();
            entry.name = entry.name.trim().to_owned();
            entry.desktop_id = entry
                .desktop_id
                .take()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            entry.icon = entry
                .icon
                .take()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            entry.exec = entry.exec.take().filter(|argv| {
                let mut argv = argv.iter();
                argv.next()
                    .is_some_and(|program| !program.trim().is_empty())
            });
            if entry.name.is_empty() {
                entry.name = SecondaryAppEntry::new(entry.path.clone()).name;
            }
        }
        self.secondary_apps.truncate(MAX_SECONDARY_APPS);
    }

    /// Drop rules that could never match safely and cap the list length.
    ///
    /// A hand-edited file or a downgraded build can contain a blank pattern or
    /// a malformed CIDR; keeping those would spend work on every connection and
    /// hide the typo behind a rule that silently never fires.
    fn normalize_routing_rules(&mut self) {
        if self.routing_rules.len() > MAX_ROUTING_RULES {
            self.routing_rules.truncate(MAX_ROUTING_RULES);
        }
        self.routing_rules.retain_mut(|rule| {
            let Ok(pattern) = normalize_rule_pattern(rule.match_type, &rule.pattern) else {
                return false;
            };
            rule.pattern = pattern;
            rule.name = rule.name.trim().to_owned();
            if rule.name.is_empty() {
                rule.name = rule.pattern.clone();
            }
            if rule.name.chars().count() > MAX_ROUTING_RULE_NAME_CHARS {
                rule.name = rule
                    .name
                    .chars()
                    .take(MAX_ROUTING_RULE_NAME_CHARS)
                    .collect();
            }
            true
        });
    }

    /// The validated listener port, even if the field was never normalized.
    pub fn listener_port(&self) -> u16 {
        if (MIN_LOCAL_PORT..=u16::MAX).contains(&self.local_socks_port) {
            self.local_socks_port
        } else {
            SOCKS5_PORT
        }
    }

    /// Port the mixed listener actually uses for the next connection.
    /// LAN sharing replaces the loopback port so system-proxy, host-check,
    /// and tray labels never point at a port nothing is listening on.
    pub fn effective_listener_port(&self) -> u16 {
        if self.allow_lan {
            self.validated_lan_port()
        } else {
            self.listener_port()
        }
    }

    /// The validated LAN listener port, even if the field was never
    /// normalized. A privileged or zero port falls back to `10808`.
    pub fn validated_lan_port(&self) -> u16 {
        if (MIN_LOCAL_PORT..=u16::MAX).contains(&self.lan_port) {
            self.lan_port
        } else {
            DEFAULT_LAN_PORT
        }
    }

    /// Optional LAN proxy credentials. Authentication is enabled only when
    /// both fields are present and non-empty, so a half-filled form can never
    /// leave the listener open with a misleading username.
    pub fn lan_credentials(&self) -> Option<LanCredentials> {
        let username = self.lan_username.as_deref()?.trim();
        let password = self.lan_password.as_deref()?;
        if username.is_empty() || password.is_empty() {
            return None;
        }
        Some(LanCredentials {
            username: username.to_owned(),
            password: password.to_owned(),
        })
    }

    /// The validated primary/secondary resolver pair, even if the fields were
    /// never normalized. Invalid or blank values fall back to the defaults so
    /// the engine and the Android builder always receive a usable pair.
    pub fn validated_dns_pair(&self) -> (IpAddr, IpAddr) {
        let primary = self
            .primary_dns
            .trim()
            .parse::<IpAddr>()
            .unwrap_or_else(|_| {
                DEFAULT_TUN_DNS
                    .parse::<IpAddr>()
                    .expect("default TUN DNS is a valid IP address")
            });
        let secondary = self
            .secondary_dns
            .trim()
            .parse::<IpAddr>()
            .unwrap_or_else(|_| {
                DEFAULT_TUN_DNS_SECONDARY
                    .parse::<IpAddr>()
                    .expect("default secondary TUN DNS is a valid IP address")
            });
        (primary, secondary)
    }
}

impl std::fmt::Debug for AppSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppSettings")
            .field("save_sudo_password", &self.save_sudo_password)
            .field("saved_sudo_password", &Redacted)
            .field("auto_set_system_proxy", &self.auto_set_system_proxy)
            .field("local_socks_port", &self.local_socks_port)
            .field("allow_lan", &self.allow_lan)
            .field("lan_port", &self.lan_port)
            .field("lan_username", &self.lan_username)
            .field(
                "lan_password",
                &self.lan_password.as_ref().map(|_| Redacted),
            )
            .field("primary_dns", &self.primary_dns)
            .field("secondary_dns", &self.secondary_dns)
            .field("selected_profile_id", &self.selected_profile_id)
            .field("last_connected_profile_id", &self.last_connected_profile_id)
            .field("bypass_lan", &self.bypass_lan)
            .field("block_ipv6_in_tun", &self.block_ipv6_in_tun)
            .field("block_quic_udp", &self.block_quic_udp)
            .field("minimize_to_tray_on_close", &self.minimize_to_tray_on_close)
            .field("connection_mode", &self.connection_mode)
            .field("auto_connect_on_startup", &self.auto_connect_on_startup)
            .field("launch_on_startup", &self.launch_on_startup)
            .field("routing_rules", &self.routing_rules.len())
            .field("default_route_action", &self.default_route_action)
            .finish()
    }
}

/// Optional username/password applied to non-loopback proxy clients.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LanCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for LanCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LanCredentials")
            .field("username", &self.username)
            .field("password", &Redacted)
            .finish()
    }
}

/// One active non-loopback IPv4 or IPv6 address discovered by
/// [`crate::core::lan::detect_lan_addresses`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanInterfaceInfo {
    /// OS interface name (`wlan0`, `ap0`, `Wi-Fi`, ...).
    pub name: String,
    pub address: IpAddr,
}

impl LanInterfaceInfo {
    /// `<address>:<port>` or `[<address>]:<port>` for a manual proxy on another device.
    pub fn endpoint(&self, port: u16) -> String {
        match self.address {
            IpAddr::V4(address) => format!("{address}:{port}"),
            IpAddr::V6(address) => format!("[{address}]:{port}"),
        }
    }
}

/// Network choices snapshotted for one connection attempt. The engine never
/// reads settings itself, so a running route keeps the values it started with.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NetworkOptions {
    /// Effective mixed-listener port. When `allow_lan` is set this is the
    /// validated LAN port; otherwise it is the loopback listener port.
    pub local_port: u16,
    /// Bind `0.0.0.0` instead of `127.0.0.1`.
    pub allow_lan: bool,
    /// Optional credentials enforced on non-loopback clients only.
    pub lan_auth: Option<LanCredentials>,
    /// Primary resolver used by the TUN DNS interceptor and the Android
    /// builder.
    pub tun_dns: IpAddr,
    /// Fallback resolver used when the primary resolver fails.
    pub tun_dns_secondary: IpAddr,
    pub bypass_lan: bool,
    pub block_ipv6_in_tun: bool,
    /// Drop UDP port 443 while TUN runs over a TCP-only outbound.
    pub block_quic: bool,
    /// TUN interface MTU used for the device, routes, and bridge MSS.
    pub tun_mtu: u16,
    /// Adaptive HTTP/2 window profile applied before building connectors.
    pub latency_mode: LatencyMode,
    /// Split DNS overrides snapshotted for this session.
    pub split_dns_rules: Vec<SplitDnsRule>,
}

impl NetworkOptions {
    pub fn from_settings(settings: &AppSettings) -> Self {
        let (primary, secondary) = settings.validated_dns_pair();
        Self {
            local_port: settings.effective_listener_port(),
            allow_lan: settings.allow_lan,
            lan_auth: settings.lan_credentials(),
            tun_dns: primary,
            tun_dns_secondary: secondary,
            bypass_lan: settings.bypass_lan,
            block_ipv6_in_tun: settings.block_ipv6_in_tun,
            block_quic: settings.block_quic_udp,
            tun_mtu: normalize_tun_mtu(settings.tun_mtu),
            latency_mode: settings.latency_mode,
            split_dns_rules: settings.split_dns_rules.clone(),
        }
    }
}

impl Default for NetworkOptions {
    fn default() -> Self {
        Self::from_settings(&AppSettings::default())
    }
}

/// An open QR export modal. The URI is built by the UI layer (which may use the
/// parser) and kept here so the modal does not re-export every frame.
#[derive(Clone, Debug)]
pub struct QrRequest {
    pub profile_id: u64,
    pub title: String,
    pub uri: String,
}

/// One queued connection attempt. The sudo password is carried separately from
/// the profile and is never written to the log.
#[derive(Clone)]
pub struct ConnectionRequest {
    pub profile: Profile,
    pub mode: ConnectionMode,
    pub network: NetworkOptions,
    /// Routing rules compiled when the attempt is queued. The plan is
    /// pre-parsed and shared with the engine route; once connected, live rule
    /// edits are sent separately through `EngineHandle::update_routing`.
    /// Cloning the request or queueing it behind another retry only bumps an
    /// `Arc`.
    pub routing_plan: Arc<CompiledRoutingPolicy>,
    pub sudo_password: Option<String>,
}

impl std::fmt::Debug for ConnectionRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectionRequest")
            .field("profile", &self.profile.display_name())
            .field("mode", &self.mode)
            .field("network", &self.network)
            .field("routing", &self.routing_plan.rule_count())
            .field(
                "sudo_password",
                &self.sudo_password.as_ref().map(|_| Redacted),
            )
            .finish()
    }
}

/// Draft state for the routing rule add/edit modal.
#[derive(Clone, Debug)]
pub struct RoutingRuleEditor {
    /// Rule being edited; `None` while adding a new one.
    pub editing_id: Option<u64>,
    pub enabled: bool,
    pub name: String,
    pub match_type: RuleMatchType,
    pub pattern: String,
    pub action: RouteAction,
    pub error: Option<String>,
    pub focus_requested: bool,
    /// Running user applications queried on demand for the app picker.
    pub running_apps: Option<Vec<ProcessIdentity>>,
    /// Whether the on-demand running-app scan already ran for this dialog.
    pub running_apps_queried: bool,
}

impl RoutingRuleEditor {
    /// A new rule. The action defaults to the family fix most users need.
    pub fn adding() -> Self {
        Self {
            editing_id: None,
            enabled: true,
            name: String::new(),
            match_type: RuleMatchType::DomainSuffix,
            pattern: String::new(),
            action: RouteAction::ProxyIpv4Only,
            error: None,
            focus_requested: false,
            running_apps: None,
            running_apps_queried: false,
        }
    }

    pub fn editing(rule: &RoutingRule) -> Self {
        Self {
            editing_id: Some(rule.id),
            enabled: rule.enabled,
            name: rule.name.clone(),
            match_type: rule.match_type,
            pattern: rule.pattern.clone(),
            action: rule.action,
            error: None,
            focus_requested: false,
            running_apps: None,
            running_apps_queried: false,
        }
    }

    pub fn is_new(&self) -> bool {
        self.editing_id.is_none()
    }

    /// Validate the draft and produce the rule to store. `fallback_id` is used
    /// for a new rule; an edited rule keeps its own id.
    pub fn into_rule(self, fallback_id: u64) -> Result<RoutingRule, String> {
        let pattern = normalize_rule_pattern(self.match_type, &self.pattern)?;
        let name = self.name.trim();
        let name = if name.is_empty() {
            pattern.clone()
        } else {
            name.chars().take(MAX_ROUTING_RULE_NAME_CHARS).collect()
        };
        Ok(RoutingRule {
            id: self.editing_id.unwrap_or(fallback_id),
            enabled: self.enabled,
            name,
            match_type: self.match_type,
            pattern,
            action: self.action,
        })
    }
}

/// State for the centered sudo authentication prompt.
#[derive(Clone)]
pub struct SudoPrompt {
    pub request: ConnectionRequest,
    pub password: String,
    pub remember: bool,
    pub error: Option<String>,
    pub focus_requested: bool,
}

impl std::fmt::Debug for SudoPrompt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SudoPrompt")
            .field("request", &self.request)
            .field("password", &Redacted)
            .field("remember", &self.remember)
            .field("error", &self.error)
            .field("focus_requested", &self.focus_requested)
            .finish()
    }
}

/// Protocols recognised by the profile editor and URI importer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Protocol {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Ssh,
    Socks5,
    Http,
}

impl Protocol {
    pub const ALL: [Self; 7] = [
        Self::Vless,
        Self::Vmess,
        Self::Trojan,
        Self::Shadowsocks,
        Self::Ssh,
        Self::Socks5,
        Self::Http,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMESS",
            Self::Trojan => "TROJAN",
            Self::Shadowsocks => "SHADOWSOCKS",
            Self::Ssh => "SSH",
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
        }
    }

    pub const fn credential_label(self) -> &'static str {
        match self {
            Self::Vless | Self::Vmess => "ID / UUID",
            Self::Trojan | Self::Shadowsocks | Self::Socks5 | Self::Http => "Password",
            Self::Ssh => "SSH Password",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Ssh => 22,
            Self::Socks5 => 1080,
            Self::Http => 8080,
            Self::Vless | Self::Vmess | Self::Trojan | Self::Shadowsocks => 443,
        }
    }
}

/// Stream transport used by a proxy profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Transport {
    #[default]
    Tcp,
    Ws,
    Grpc,
    Http2,
    /// Xray XHTTP / SplitHTTP transport (`type=xhttp`, `type=splithttp`).
    #[serde(alias = "xhttp", alias = "splithttp")]
    Xhttp,
}

impl Transport {
    pub const ALL: [Self; 5] = [Self::Tcp, Self::Ws, Self::Grpc, Self::Http2, Self::Xhttp];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::Http2 => "h2",
            Self::Xhttp => "xhttp",
        }
    }

    pub const fn display(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Ws => "WS",
            Self::Grpc => "GRPC",
            Self::Http2 => "HTTP2",
            Self::Xhttp => "XHTTP",
        }
    }
}

/// XHTTP modes accepted by Xray-core. `auto` lets the server pick, and the
/// client maps it to `packet-up` (or `stream-one` when only HTTP/1.1 is
/// available).
pub const XHTTP_MODES: [&str; 4] = ["auto", "packet-up", "stream-one", "stream-up"];

/// Normalize an XHTTP `mode=` value; empty and unknown values mean `auto`.
pub fn normalize_xhttp_mode(raw: &str) -> String {
    let mode = raw.trim().to_ascii_lowercase();
    if XHTTP_MODES.contains(&mode.as_str()) {
        mode
    } else {
        String::from("auto")
    }
}

/// Transport security layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Security {
    #[default]
    None,
    Tls,
    Reality,
}

impl Security {
    pub const ALL: [Self; 3] = [Self::None, Self::Tls, Self::Reality];

    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls => "tls",
            Self::Reality => "reality",
        }
    }

    pub const fn display(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Tls => "TLS",
            Self::Reality => "REALITY",
        }
    }
}

/// High-level connection state shown in the title bar and dashboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectionStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// The engine acknowledged STOP and is tearing down the route. Keeping
    /// this distinct from `Connecting` lets the UI swap START for STOPPING
    /// immediately, before the listener or TUN teardown finishes.
    Disconnecting,
}

impl ConnectionStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Starting…",
            Self::Connected => "Connected",
            Self::Disconnecting => "Stopping…",
        }
    }

    pub const fn is_connected(self) -> bool {
        matches!(self, Self::Connected)
    }

    pub const fn is_busy(self) -> bool {
        matches!(self, Self::Connecting | Self::Disconnecting)
    }
}

/// How captured traffic leaves the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionMode {
    #[default]
    Proxy,
    Tun,
}

impl ConnectionMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proxy => "Proxy Mode",
            Self::Tun => "TUN Mode",
        }
    }

    /// Two-to-three character label for tight surfaces such as the rail badge.
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Proxy => "Proxy",
            Self::Tun => "TUN",
        }
    }
}

/// How one routing rule matches the destination the client asked for.
///
/// Matching always runs against the requested host (the SOCKS5 address type may
/// be a name) and never against a resolved address, so a rule keeps working
/// when DNS answers change.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchType {
    /// `google.com` also matches `gemini.google.com`, but not `notgoogle.com`.
    #[default]
    DomainSuffix,
    /// The host must be exactly the pattern (`gemini.google.com`).
    DomainExact,
    /// The host contains the pattern as a substring (`google`).
    DomainKeyword,
    /// The host must be a literal IP inside the pattern (`10.0.0.0/8`).
    IpCidr,
    /// The connecting application's executable basename (`discord`).
    ProcessName,
    /// The connecting application's executable path (`/usr/bin/firefox`).
    ProcessPath,
    /// A case-insensitive substring of the application name or path (`browser`).
    ProcessKeyword,
}

impl RuleMatchType {
    pub const ALL: [Self; 7] = [
        Self::DomainSuffix,
        Self::DomainExact,
        Self::DomainKeyword,
        Self::IpCidr,
        Self::ProcessName,
        Self::ProcessPath,
        Self::ProcessKeyword,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::DomainSuffix => "Domain suffix",
            Self::DomainExact => "Domain exact",
            Self::DomainKeyword => "Domain keyword",
            Self::IpCidr => "IP / CIDR",
            Self::ProcessName => "App / Process",
            Self::ProcessPath => "App / Process path",
            Self::ProcessKeyword => "App / Process keyword",
        }
    }

    /// Whether this rule matches the connecting application rather than the
    /// destination host.
    pub const fn is_process(self) -> bool {
        matches!(
            self,
            Self::ProcessName | Self::ProcessPath | Self::ProcessKeyword
        )
    }

    /// Example shown as the pattern field's hint.
    pub const fn placeholder(self) -> &'static str {
        match self {
            Self::DomainSuffix => "google.com",
            Self::DomainExact => "gemini.google.com",
            Self::DomainKeyword => "google",
            Self::IpCidr => "192.168.0.0/16",
            Self::ProcessName => "firefox or discord",
            Self::ProcessPath => "/usr/bin/firefox",
            Self::ProcessKeyword => "browser",
        }
    }
}

/// The connecting application's identity for App / Process routing rules.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    /// Executable basename (for example `firefox`).
    pub name: String,
    /// Full executable path when the platform can read it.
    pub path: Option<String>,
}

impl ProcessIdentity {
    /// Build an identity from a name and optional path.
    pub fn new(name: impl Into<String>, path: Option<String>) -> Self {
        Self {
            name: name.into(),
            path,
        }
    }

    /// Human-readable label for the running-app picker.
    pub fn display_label(&self) -> String {
        match self.path.as_deref().filter(|path| !path.is_empty()) {
            Some(path) => format!("{}  ·  {path}", self.name),
            None => self.name.clone(),
        }
    }
}

/// What the engine does with a destination that matched a rule.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    /// Tunnel both address families, exactly like a build without rules.
    #[default]
    ProxyAuto,
    /// Tunnel over IPv4 only: only `A` answers are used and IPv6 literals are
    /// rejected so the client falls back to IPv4 immediately.
    ProxyIpv4Only,
    /// Tunnel over IPv6 only: only `AAAA` answers are used and IPv4 literals
    /// are rejected.
    ProxyIpv6Only,
    /// Dial the destination directly, bypassing the tunnel.
    Direct,
    /// Reject the connection before any socket is opened.
    Block,
}

impl RouteAction {
    pub const ALL: [Self; 5] = [
        Self::ProxyAuto,
        Self::ProxyIpv4Only,
        Self::ProxyIpv6Only,
        Self::Direct,
        Self::Block,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::ProxyAuto => "Proxy (auto)",
            Self::ProxyIpv4Only => "Proxy (IPv4 only)",
            Self::ProxyIpv6Only => "Proxy (IPv6 only)",
            Self::Direct => "Direct",
            Self::Block => "Block",
        }
    }

    /// Two-to-six character label for compact badges.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::ProxyAuto => "AUTO",
            Self::ProxyIpv4Only => "IPv4",
            Self::ProxyIpv6Only => "IPv6",
            Self::Direct => "DIRECT",
            Self::Block => "BLOCK",
        }
    }

    /// One-line explanation shared by the UI and the settings page.
    pub const fn detail(self) -> &'static str {
        match self {
            Self::ProxyAuto => "Tunnel both address families with the selected profile.",
            Self::ProxyIpv4Only => {
                "Tunnel over IPv4 only; AAAA answers are skipped and IPv6 literals are refused."
            }
            Self::ProxyIpv6Only => {
                "Tunnel over IPv6 only; A answers are skipped and IPv4 literals are refused."
            }
            Self::Direct => "Dial the destination directly, bypassing the tunnel.",
            Self::Block => "Reject the connection immediately and log it.",
        }
    }
}

/// One ordered outbound rule. The engine evaluates the list top to bottom and
/// the first enabled match wins.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RoutingRule {
    pub id: u64,
    pub enabled: bool,
    /// User-facing label; falls back to the pattern when blank.
    pub name: String,
    pub match_type: RuleMatchType,
    pub pattern: String,
    pub action: RouteAction,
}

impl Default for RoutingRule {
    fn default() -> Self {
        Self {
            id: 0,
            enabled: true,
            name: String::new(),
            match_type: RuleMatchType::DomainSuffix,
            pattern: String::new(),
            action: RouteAction::ProxyAuto,
        }
    }
}

impl RoutingRule {
    /// Whether this enabled rule applies to `host`.
    pub fn matches(&self, host: &str) -> bool {
        self.enabled && Self::pattern_matches(self.match_type, &self.pattern, host)
    }

    /// Whether this enabled rule applies to `process`.
    pub fn matches_process(&self, process: &ProcessIdentity) -> bool {
        self.enabled && Self::process_matches(self.match_type, &self.pattern, process)
    }

    /// Whether this enabled rule applies to the pair of destination host and
    /// connecting process. Domain/IP rules inspect only `host`; process rules
    /// inspect only `process`.
    pub fn matches_target(&self, host: &str, process: Option<&ProcessIdentity>) -> bool {
        if self.match_type.is_process() {
            process.is_some_and(|process| self.matches_process(process))
        } else {
            self.matches(host)
        }
    }

    /// Pure matcher, independent of the rule's `enabled` flag.
    pub fn pattern_matches(match_type: RuleMatchType, pattern: &str, host: &str) -> bool {
        let Ok(pattern) = normalize_rule_pattern(match_type, pattern) else {
            return false;
        };
        let host = trim_fqdn_dot(host.trim());
        if pattern.is_empty() || host.is_empty() {
            return false;
        }
        match match_type {
            RuleMatchType::DomainSuffix => domain_suffix_matches(host, &pattern),
            RuleMatchType::DomainExact => host.eq_ignore_ascii_case(&pattern),
            RuleMatchType::DomainKeyword => contains_ascii_case_insensitive(host, &pattern),
            RuleMatchType::IpCidr => match parse_ip_cidr(&pattern) {
                Some((prefix, bits)) => host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| ip_in_prefix(prefix, bits, address)),
                None => false,
            },
            RuleMatchType::ProcessName
            | RuleMatchType::ProcessPath
            | RuleMatchType::ProcessKeyword => false,
        }
    }

    /// Pure process matcher, independent of the rule's `enabled` flag.
    pub fn process_matches(
        match_type: RuleMatchType,
        pattern: &str,
        process: &ProcessIdentity,
    ) -> bool {
        if !match_type.is_process() {
            return false;
        }
        let Ok(pattern) = normalize_rule_pattern(match_type, pattern) else {
            return false;
        };
        let pattern = pattern.to_ascii_lowercase();
        let name = process.name.trim().to_ascii_lowercase();
        let path = process
            .path
            .as_deref()
            .map(|path| path.trim().replace('\\', "/").to_ascii_lowercase())
            .unwrap_or_default();
        if pattern.is_empty() {
            return false;
        }
        match match_type {
            RuleMatchType::ProcessName => {
                if let Some(prefix) = pattern.strip_suffix('*') {
                    !prefix.is_empty() && name.starts_with(prefix)
                } else {
                    name == pattern
                }
            }
            RuleMatchType::ProcessPath => {
                if path.is_empty() {
                    return false;
                }
                if let Some(prefix) = pattern.strip_suffix('*') {
                    !prefix.is_empty() && path.starts_with(prefix)
                } else {
                    path == pattern
                }
            }
            RuleMatchType::ProcessKeyword => {
                name.contains(&pattern) || (!path.is_empty() && path.contains(&pattern))
            }
            RuleMatchType::DomainSuffix
            | RuleMatchType::DomainExact
            | RuleMatchType::DomainKeyword
            | RuleMatchType::IpCidr => false,
        }
    }

    /// One-click preset: every Google AI endpoint leaves over IPv4 only.
    ///
    /// Gemini, AI Studio, and the Generative Language API answer on both
    /// families, but their IPv6 exits are frequently rejected or blackholed, so
    /// the tunnel must never pick an AAAA path for them.
    pub fn google_gemini_ipv4_rules(start_id: u64) -> Vec<Self> {
        GOOGLE_IPV4_PRESET_DOMAINS
            .iter()
            .enumerate()
            .map(|(offset, domain)| Self {
                id: start_id.saturating_add(offset as u64),
                enabled: true,
                name: format!("Google AI · {domain}"),
                match_type: RuleMatchType::DomainSuffix,
                pattern: String::from(*domain),
                action: RouteAction::ProxyIpv4Only,
            })
            .collect()
    }

    /// One-click preset: private, loopback, and link-local destinations bypass
    /// the tunnel.
    pub fn private_direct_rules(start_id: u64) -> Vec<Self> {
        PRIVATE_DIRECT_PRESET_CIDRS
            .iter()
            .enumerate()
            .map(|(offset, cidr)| Self {
                id: start_id.saturating_add(offset as u64),
                enabled: true,
                name: format!("Private network · {cidr}"),
                match_type: RuleMatchType::IpCidr,
                pattern: String::from(*cidr),
                action: RouteAction::Direct,
            })
            .collect()
    }
}

/// Domains covered by [`RoutingRule::google_gemini_ipv4_rules`].
pub const GOOGLE_IPV4_PRESET_DOMAINS: [&str; 6] = [
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "bard.google.com",
    "accounts.google.com",
    "google.com",
];

/// Ranges covered by [`RoutingRule::private_direct_rules`].
pub const PRIVATE_DIRECT_PRESET_CIDRS: [&str; 8] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// Longest rule name kept in settings.
pub const MAX_ROUTING_RULE_NAME_CHARS: usize = 64;
/// Upper bound on persisted rules, so one hand-edited file cannot slow every
/// connection attempt down.
pub const MAX_ROUTING_RULES: usize = 256;

/// Validates a rule pattern for its match type. `Err` carries a message that is
/// safe to show next to a form field.
pub fn validate_rule_pattern(match_type: RuleMatchType, pattern: &str) -> Result<(), String> {
    normalize_rule_pattern(match_type, pattern).map(|_| ())
}

/// Normalize a rule pattern into the canonical form stored in settings and
/// compiled into the live routing policy.
///
/// Domain patterns trim surrounding whitespace, accept an `http://` or
/// `https://` URL as its hostname, lowercase ASCII letters, drop one trailing
/// root dot, and normalize a leading `*.`/`.` prefix for suffix rules. A URL
/// port or path is discarded with the rest of the URL; a bare `host:port` is
/// rejected. A wildcard prefix on an exact or keyword rule is rejected instead
/// of silently never matching.
pub fn normalize_rule_pattern(match_type: RuleMatchType, pattern: &str) -> Result<String, String> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err(String::from("Pattern cannot be empty"));
    }
    if pattern.len() > 255 {
        return Err(String::from("Pattern is longer than 255 bytes"));
    }
    let has_control = pattern.chars().any(char::is_control);
    if has_control {
        return Err(String::from("Pattern cannot contain control characters"));
    }
    if !match_type.is_process() && pattern.chars().any(char::is_whitespace) {
        return Err(String::from(
            "Pattern cannot contain spaces or control characters",
        ));
    }
    match match_type {
        RuleMatchType::IpCidr => {
            if parse_ip_cidr(pattern).is_none() {
                return Err(String::from(
                    "Enter an IP address or CIDR block, for example 192.168.0.0/16 or fd00::/8",
                ));
            }
            Ok(pattern.to_owned())
        }
        RuleMatchType::ProcessName => {
            if pattern.contains(['/', '\\']) {
                return Err(String::from(
                    "An app name cannot contain path separators; use App / Process path for a full path",
                ));
            }
            let name = pattern.strip_suffix('*').unwrap_or(pattern);
            if name.is_empty() {
                return Err(String::from("Enter an executable name such as firefox"));
            }
            Ok(name.to_ascii_lowercase() + if pattern.ends_with('*') { "*" } else { "" })
        }
        RuleMatchType::ProcessPath => {
            let path = pattern.replace('\\', "/");
            let path = path.trim_end_matches('/');
            let stem = path.strip_suffix('*').unwrap_or(path);
            if stem.is_empty() {
                return Err(String::from(
                    "Enter an executable path such as /usr/bin/firefox",
                ));
            }
            Ok(path.to_ascii_lowercase())
        }
        RuleMatchType::ProcessKeyword => Ok(pattern.to_ascii_lowercase()),
        RuleMatchType::DomainSuffix | RuleMatchType::DomainExact | RuleMatchType::DomainKeyword => {
            let candidate = if pattern.contains("://") {
                let url = url::Url::parse(pattern).map_err(|_| {
                    String::from("Enter a valid http:// or https:// URL or a domain name")
                })?;
                if !matches!(url.scheme(), "http" | "https") {
                    return Err(String::from(
                        "Only http:// and https:// URLs can be normalized to a domain",
                    ));
                }
                url.host_str()
                    .ok_or_else(|| String::from("URL does not contain a hostname"))?
                    .to_owned()
            } else {
                pattern.to_owned()
            };
            if candidate.contains(':') {
                return Err(String::from(
                    "A domain pattern cannot include a port or IP address; enter a hostname such as example.com",
                ));
            }
            if candidate.contains(['/', '\\']) {
                return Err(String::from(
                    "A domain pattern cannot contain path separators",
                ));
            }
            let (has_wildcard, host) = if let Some(rest) = candidate.strip_prefix("*.") {
                (true, rest)
            } else if let Some(rest) = candidate.strip_prefix('.') {
                (true, rest)
            } else {
                (false, candidate.as_str())
            };
            if has_wildcard && match_type != RuleMatchType::DomainSuffix {
                return Err(String::from(
                    "A wildcard prefix is only supported for domain suffix rules",
                ));
            }
            let host = host.trim_end_matches('.');
            if host.is_empty() {
                return Err(String::from("Pattern has no domain after the wildcard"));
            }
            if !host.is_ascii() {
                return Err(String::from(
                    "Use an ASCII or punycode domain, for example xn--abc.example",
                ));
            }
            if host.contains('*') {
                return Err(String::from("A wildcard is only supported as a leading *."));
            }
            Ok(host.to_ascii_lowercase())
        }
    }
}

/// The ordered rule list plus the fallback action, compiled into the plan
/// shared with a running route through [`RoutingPolicyHandle`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoutingPolicy {
    pub default_action: RouteAction,
    pub rules: Vec<RoutingRule>,
}

impl RoutingPolicy {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            default_action: settings.default_route_action,
            rules: settings.routing_rules.clone(),
        }
    }

    /// True when no destination can leave the plain dual-stack proxy path, so
    /// the engine can skip the routing layer entirely.
    pub fn is_passthrough(&self) -> bool {
        self.default_action == RouteAction::ProxyAuto && !self.rules.iter().any(|rule| rule.enabled)
    }

    /// First enabled rule that matches `host`.
    pub fn rule_for(&self, host: &str) -> Option<(usize, &RoutingRule)> {
        self.rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches(host))
    }

    /// First enabled rule that matches the destination and connecting app.
    pub fn rule_for_target(
        &self,
        host: &str,
        process: Option<&ProcessIdentity>,
    ) -> Option<(usize, &RoutingRule)> {
        self.rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches_target(host, process))
    }

    /// Effective action for `host`: the first match, else the default. The
    /// index identifies the winning rule for logging.
    pub fn action_for(&self, host: &str) -> (RouteAction, Option<usize>) {
        match self.rule_for(host) {
            Some((index, rule)) => (rule.action, Some(index)),
            None => (self.default_action, None),
        }
    }

    /// Effective action for a destination and optional connecting application.
    pub fn action_for_target(
        &self,
        host: &str,
        process: Option<&ProcessIdentity>,
    ) -> (RouteAction, Option<usize>) {
        match self.rule_for_target(host, process) {
            Some((index, rule)) => (rule.action, Some(index)),
            None => (self.default_action, None),
        }
    }
}

/// One rule with its match pattern parsed once for repeated destination checks.
#[derive(Clone, Debug)]
struct CompiledRouteRule {
    name: String,
    action: RouteAction,
    enabled: bool,
    matcher: Option<CompiledRouteMatcher>,
}

#[derive(Clone, Debug)]
enum CompiledRouteMatcher {
    DomainSuffix(String),
    DomainExact(String),
    DomainKeyword(String),
    IpCidr(IpAddr, u8),
    ProcessName(String),
    ProcessPath(String),
    ProcessKeyword(String),
}

/// Snapshot of a routing policy with every pattern pre-parsed.
///
/// The engine keeps one of these per route behind an `Arc`; connections only
/// run comparisons and IP prefix checks, never rule-vector clones or CIDR
/// parsing. Rebuilding the plan is the invalidation point when the user edits
/// the routing rules or starts a new connection.
#[derive(Clone, Debug, Default)]
pub struct CompiledRoutingPolicy {
    pub default_action: RouteAction,
    rules: Vec<CompiledRouteRule>,
    /// Original serializable policy retained for the privileged Linux worker
    /// handshake and diagnostics.
    source: RoutingPolicy,
}

impl CompiledRoutingPolicy {
    /// Compile every rule. Disabled or invalid rules stay in place so the
    /// index returned by [`Self::action_for`] still identifies the saved rule.
    pub fn compile(policy: &RoutingPolicy) -> Self {
        let rules = policy
            .rules
            .iter()
            .map(|rule| {
                let matcher = if rule.enabled {
                    compile_route_matcher(rule.match_type, &rule.pattern)
                } else {
                    None
                };
                CompiledRouteRule {
                    name: rule.name.clone(),
                    action: rule.action,
                    enabled: rule.enabled,
                    matcher,
                }
            })
            .collect();
        Self {
            default_action: policy.default_action,
            rules,
            source: policy.clone(),
        }
    }

    /// Original ordered policy before compilation.
    pub fn source(&self) -> &RoutingPolicy {
        &self.source
    }

    /// True when no enabled rule can change the default tunnel path.
    pub fn is_passthrough(&self) -> bool {
        self.default_action == RouteAction::ProxyAuto && !self.rules.iter().any(|rule| rule.enabled)
    }

    /// True when an enabled domain rule needs a sniffed hostname to match a
    /// raw-IP TUN destination.
    pub fn needs_domain_sniff(&self) -> bool {
        self.rules.iter().any(|rule| {
            rule.enabled
                && matches!(
                    rule.matcher,
                    Some(
                        CompiledRouteMatcher::DomainSuffix(_)
                            | CompiledRouteMatcher::DomainExact(_)
                            | CompiledRouteMatcher::DomainKeyword(_)
                    )
                )
        })
    }

    /// Number of rules retained from the source policy, for diagnostics.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Number of enabled rules, for diagnostics.
    pub fn enabled_rule_count(&self) -> usize {
        self.rules.iter().filter(|rule| rule.enabled).count()
    }

    /// True when any enabled rule dials directly, so UDP support must be
    /// advertised even when the wrapped tunnel is TCP-only.
    pub fn has_direct_rule(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && rule.action == RouteAction::Direct)
    }

    /// Human-readable rule name for a decision index.
    pub fn rule_label(&self, index: Option<usize>) -> String {
        match index.and_then(|index| self.rules.get(index)) {
            Some(rule) => format!("rule \"{}\"", rule.name),
            None => format!("the default {} policy", self.default_action.label()),
        }
    }

    /// First enabled match, else the default action.
    pub fn action_for(&self, host: &str) -> (RouteAction, Option<usize>) {
        self.action_for_target(host, None)
    }

    /// Whether any enabled rule needs socket-to-process attribution.
    pub fn has_process_rules(&self) -> bool {
        self.rules.iter().any(|rule| {
            rule.enabled
                && rule
                    .matcher
                    .as_ref()
                    .is_some_and(|matcher| matcher.is_process())
        })
    }

    /// First enabled match for a destination and optional connecting process.
    pub fn action_for_target(
        &self,
        host: &str,
        process: Option<&ProcessIdentity>,
    ) -> (RouteAction, Option<usize>) {
        let host = trim_fqdn_dot(host.trim());
        if host.is_empty() && process.is_none() {
            return (self.default_action, None);
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.enabled
                && rule
                    .matcher
                    .as_ref()
                    .is_some_and(|matcher| matcher.matches(host, process))
            {
                return (rule.action, Some(index));
            }
        }
        (self.default_action, None)
    }
}

/// Shared, live-swappable handle to the active compiled routing policy.
///
/// The engine route and the TUN DNS interceptor keep this handle; the desktop
/// UI sends `UpdateRouting` when saved rules change so new connections and DNS
/// queries see the new plan without reconnecting.
#[derive(Clone, Debug)]
pub struct RoutingPolicyHandle {
    inner: Arc<RwLock<Arc<CompiledRoutingPolicy>>>,
}

impl RoutingPolicyHandle {
    pub fn new(policy: Arc<CompiledRoutingPolicy>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(policy)),
        }
    }

    pub fn current(&self) -> Arc<CompiledRoutingPolicy> {
        Arc::clone(
            &self
                .inner
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    pub fn replace(&self, policy: Arc<CompiledRoutingPolicy>) {
        *self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = policy;
    }
}

impl Default for RoutingPolicyHandle {
    fn default() -> Self {
        Self::new(Arc::new(CompiledRoutingPolicy::default()))
    }
}

impl CompiledRouteMatcher {
    fn is_process(&self) -> bool {
        matches!(
            self,
            Self::ProcessName(_) | Self::ProcessPath(_) | Self::ProcessKeyword(_)
        )
    }

    fn matches(&self, host: &str, process: Option<&ProcessIdentity>) -> bool {
        match self {
            Self::DomainSuffix(suffix) => domain_suffix_matches(host, suffix),
            Self::DomainExact(pattern) => host.eq_ignore_ascii_case(pattern),
            Self::DomainKeyword(pattern) => contains_ascii_case_insensitive(host, pattern),
            Self::IpCidr(prefix, bits) => host
                .parse::<IpAddr>()
                .is_ok_and(|address| ip_in_prefix(*prefix, *bits, address)),
            Self::ProcessName(pattern) => process.is_some_and(|process| {
                RoutingRule::process_matches(RuleMatchType::ProcessName, pattern, process)
            }),
            Self::ProcessPath(pattern) => process.is_some_and(|process| {
                RoutingRule::process_matches(RuleMatchType::ProcessPath, pattern, process)
            }),
            Self::ProcessKeyword(pattern) => process.is_some_and(|process| {
                RoutingRule::process_matches(RuleMatchType::ProcessKeyword, pattern, process)
            }),
        }
    }
}

fn compile_route_matcher(match_type: RuleMatchType, pattern: &str) -> Option<CompiledRouteMatcher> {
    let pattern = normalize_rule_pattern(match_type, pattern).ok()?;
    match match_type {
        RuleMatchType::DomainSuffix => Some(CompiledRouteMatcher::DomainSuffix(pattern)),
        RuleMatchType::DomainExact => Some(CompiledRouteMatcher::DomainExact(pattern)),
        RuleMatchType::DomainKeyword => Some(CompiledRouteMatcher::DomainKeyword(pattern)),
        RuleMatchType::IpCidr => {
            parse_ip_cidr(&pattern).map(|(prefix, bits)| CompiledRouteMatcher::IpCidr(prefix, bits))
        }
        RuleMatchType::ProcessName => Some(CompiledRouteMatcher::ProcessName(pattern)),
        RuleMatchType::ProcessPath => Some(CompiledRouteMatcher::ProcessPath(pattern)),
        RuleMatchType::ProcessKeyword => Some(CompiledRouteMatcher::ProcessKeyword(pattern)),
    }
}

/// Case-insensitive suffix match on a domain-label boundary.
fn domain_suffix_matches(host: &str, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    let host = host.as_bytes();
    let suffix = suffix.as_bytes();
    if host.len() == suffix.len() {
        return host.eq_ignore_ascii_case(suffix);
    }
    if host.len() < suffix.len() + 1 {
        return false;
    }
    let split = host.len() - suffix.len();
    host[split - 1] == b'.' && host[split..].eq_ignore_ascii_case(suffix)
}

/// Drop one trailing root dot so `google.com.` and `google.com` match alike.
fn trim_fqdn_dot(value: &str) -> &str {
    value.strip_suffix('.').unwrap_or(value)
}

/// Parse `addr` or `addr/prefix-len`.
fn parse_ip_cidr(pattern: &str) -> Option<(std::net::IpAddr, u8)> {
    let (address, prefix) = match pattern.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.trim())),
        None => (pattern, None),
    };
    let address: std::net::IpAddr = address.trim().parse().ok()?;
    let max = match address {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    let bits = match prefix {
        Some(prefix) => prefix.parse::<u8>().ok().filter(|bits| *bits <= max)?,
        None => max,
    };
    Some((address, bits))
}

fn ip_in_prefix(network: std::net::IpAddr, bits: u8, address: std::net::IpAddr) -> bool {
    match (network, address) {
        (std::net::IpAddr::V4(network), std::net::IpAddr::V4(address)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            (u32::from(network) & mask) == (u32::from(address) & mask)
        }
        (std::net::IpAddr::V6(network), std::net::IpAddr::V6(address)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            (u128::from(network) & mask) == (u128::from(address) & mask)
        }
        _ => false,
    }
}

/// Route used by the Host Checker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HostCheckMode {
    #[default]
    Direct,
    ActiveProxy,
}

impl HostCheckMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::ActiveProxy => "Active Proxy",
        }
    }
}

/// Severity used by the terminal log view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    #[default]
    Info,
    Success,
    Warn,
    Error,
    Debug,
}

impl LogLevel {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Success => "OK",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Debug => "DEBUG",
        }
    }
}

/// A saved connection profile.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    pub id: u64,
    pub name: String,
    /// Optional server group/folder. `None` (and an empty string) means the
    /// profile is ungrouped and shown under [`DEFAULT_PROFILE_GROUP`]. Older
    /// `profiles.json` files have no such key and deserialize to `None`.
    #[serde(default)]
    pub group: Option<String>,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    /// Legacy saved credential: VLESS/VMess id, Trojan/proxy password, or the SSH
    /// password on profiles created before `ssh_password` existed.
    /// Persisted in `profiles.json` so saved profiles reconnect after restart.
    #[serde(default)]
    pub credential: String,
    /// Legacy SSH login name, kept for profiles created before `ssh_username`.
    #[serde(default)]
    pub username: String,
    /// SSH login name. Empty on profiles created before SSH auth fields existed,
    /// where `username` is still the fallback.
    #[serde(default)]
    pub ssh_username: String,
    /// SSH password. Empty when private-key authentication is used.
    #[serde(default)]
    pub ssh_password: String,
    /// Path to an OpenSSH/PEM private key. Empty when password auth is used.
    #[serde(default)]
    pub ssh_private_key_path: String,
    /// Optional passphrase for `ssh_private_key_path`.
    #[serde(default)]
    pub ssh_key_passphrase: String,
    pub transport: Transport,
    pub security: Security,
    /// Skip TLS certificate and hostname verification for self-signed or
    /// custom-SNI endpoints. Persisted with the profile. New and legacy
    /// profiles default to tolerant TLS so IP-SNI endpoints work out of the
    /// box; share links can explicitly opt out with `insecure=0`.
    #[serde(default = "default_allow_insecure")]
    pub allow_insecure: bool,
    pub sni: String,
    pub fingerprint: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    /// REALITY `spx` / `spiderX`: the path the client requests during the
    /// fallback probe. Preserved for links and configs that carry it; it is
    /// not part of the TLS authentication transcript.
    #[serde(default)]
    pub reality_spider_x: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    /// WebSocket early-data byte limit parsed from `?ed=` in `path`.
    /// `0` (the default) keeps early data disabled for existing profiles.
    #[serde(default)]
    pub ws_early_data: u16,
    /// Opt-in anti-DPI split of the initial TLS ClientHello write.
    #[serde(default)]
    pub tls_client_hello_fragment: bool,
    /// Last resolved exit-node country (ISO 3166-1 alpha-2). Filled by the
    /// Bulk Server Tester when a working server is imported, and optional so
    /// existing profile files deserialize unchanged.
    #[serde(default)]
    pub country_code: Option<String>,
    /// XHTTP mode: `auto`, `packet-up`, `stream-one`, or `stream-up`.
    /// `None` behaves as `auto`; older profiles load with the field absent.
    #[serde(default)]
    pub xhttp_mode: Option<String>,
    /// Raw URL-decoded JSON from an XHTTP `extra=` query parameter
    /// (`xmux`, `xPaddingBytes`, `scMaxEachPostBytes`, `scMinIntervalMs`,
    /// `scMaxBufferedPosts`). Stored verbatim so a round-trip preserves it.
    #[serde(default)]
    pub xhttp_extra: Option<String>,
    /// Explicit HTTP/2 `:authority` for the gRPC transport (`authority=` in a
    /// VLESS URI). Empty means "derive it from `sni`, then `address`"; editors
    /// that do not expose gRPC authority leave it empty.
    #[serde(default)]
    pub grpc_authority: String,
    /// Xray gRPC mode: empty/`gun` uses `/Tun`, `multi` uses `/TunMulti`.
    #[serde(default)]
    pub grpc_mode: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub alpn: String,
    pub custom_payload: String,
    /// Multiplex TCP streams over one outbound session (Mux.Cool / sing-mux).
    #[serde(default)]
    pub mux_enabled: bool,
    /// Maximum concurrent multiplexed streams (`1..=128`).
    #[serde(default = "default_mux_concurrency")]
    pub mux_concurrency: u16,
}

/// Group shown for profiles that are not assigned to a named group.
pub const DEFAULT_PROFILE_GROUP: &str = "Default";

/// Tolerant TLS is the product default. Profiles saved before the field
/// existed and profiles created in an editor without an explicit TLS choice
/// both start with certificate and hostname checks disabled.
fn default_allow_insecure() -> bool {
    true
}

/// Default concurrent streams for a mux session.
pub const DEFAULT_MUX_CONCURRENCY: u16 = 8;
/// Largest accepted mux concurrency.
pub const MAX_MUX_CONCURRENCY: u16 = 128;

fn default_mux_concurrency() -> u16 {
    DEFAULT_MUX_CONCURRENCY
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Profile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("group", &self.group)
            .field("protocol", &self.protocol)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("credential", &Redacted)
            .field("username", &self.username)
            .field("ssh_username", &self.ssh_username)
            .field("ssh_password", &Redacted)
            .field("ssh_private_key_path", &self.ssh_private_key_path)
            .field("ssh_key_passphrase", &Redacted)
            .field("transport", &self.transport)
            .field("security", &self.security)
            .field("allow_insecure", &self.allow_insecure)
            .field("sni", &self.sni)
            .field("fingerprint", &self.fingerprint)
            .field("reality_public_key", &self.reality_public_key)
            .field("reality_short_id", &self.reality_short_id)
            .field("reality_spider_x", &self.reality_spider_x)
            .field("path", &self.path)
            .field("host", &self.host)
            .field("ws_early_data", &self.ws_early_data)
            .field("tls_client_hello_fragment", &self.tls_client_hello_fragment)
            .field("country_code", &self.country_code)
            .field("xhttp_mode", &self.xhttp_mode)
            .field("xhttp_extra", &self.xhttp_extra)
            .field("flow", &self.flow)
            .field("alpn", &self.alpn)
            .field("custom_payload", &self.custom_payload)
            .field("mux_enabled", &self.mux_enabled)
            .field("mux_concurrency", &self.mux_concurrency)
            .finish()
    }
}

impl Profile {
    pub fn new(
        id: u64,
        protocol: Protocol,
        name: impl Into<String>,
        address: impl Into<String>,
        port: u16,
    ) -> Self {
        let profile = Self {
            id,
            name: name.into(),
            group: None,
            protocol,
            address: address.into(),
            port,
            credential: String::new(),
            username: String::new(),
            ssh_username: String::new(),
            ssh_password: String::new(),
            ssh_private_key_path: String::new(),
            ssh_key_passphrase: String::new(),
            transport: Transport::Tcp,
            security: Security::None,
            allow_insecure: default_allow_insecure(),
            sni: String::new(),
            fingerprint: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            reality_spider_x: String::new(),
            path: String::new(),
            host: String::new(),
            ws_early_data: 0,
            tls_client_hello_fragment: false,
            country_code: None,
            xhttp_mode: None,
            xhttp_extra: None,
            grpc_authority: String::new(),
            grpc_mode: String::new(),
            flow: String::new(),
            alpn: String::new(),
            custom_payload: String::new(),
            mux_enabled: false,
            mux_concurrency: DEFAULT_MUX_CONCURRENCY,
        };
        profile
    }

    /// Copy the pre-SSH-fields auth columns into the SSH-specific fields.
    ///
    /// Older `profiles.json` files stored an SSH password in `credential` and
    /// the login name in `username`. Keeping the fallback here means editing a
    /// saved profile shows the real values without rewriting the file on load.
    pub fn migrate_legacy_ssh_auth(&mut self) {
        if self.protocol != Protocol::Ssh {
            return;
        }
        if self.ssh_username.trim().is_empty() {
            self.ssh_username = self.username.clone();
        }
        if self.ssh_password.is_empty() {
            self.ssh_password = self.credential.clone();
        }
    }

    /// Effective SSH login name, honoring the legacy `username` fallback.
    pub fn ssh_login_name(&self) -> &str {
        if self.ssh_username.trim().is_empty() {
            self.username.trim()
        } else {
            self.ssh_username.trim()
        }
    }

    /// Effective SSH password, honoring the legacy `credential` fallback.
    pub fn ssh_auth_password(&self) -> &str {
        if self.ssh_password.is_empty() {
            self.credential.as_str()
        } else {
            self.ssh_password.as_str()
        }
    }

    /// Group this profile is listed under, using [`DEFAULT_PROFILE_GROUP`] when
    /// it is ungrouped or the stored name is blank.
    pub fn group_name(&self) -> &str {
        self.group
            .as_deref()
            .map(str::trim)
            .filter(|group| !group.is_empty())
            .unwrap_or(DEFAULT_PROFILE_GROUP)
    }

    /// Move the profile into `group`. Blank names and the default group name
    /// both store `None`, so an ungrouped profile is represented exactly once.
    pub fn set_group(&mut self, group: &str) {
        let trimmed = group.trim();
        self.group = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE_GROUP) {
            None
        } else {
            Some(trimmed.to_owned())
        };
    }

    pub fn endpoint(&self) -> String {
        if self.address.contains(':') && !self.address.starts_with('[') {
            format!("[{}]:{}", self.address, self.port)
        } else {
            format!("{}:{}", self.address, self.port)
        }
    }

    /// Sanitized display label for UI and logs, falling back to the endpoint
    /// when the stored name is empty or only carried a raw proxy URI.
    pub fn display_name(&self) -> String {
        let sanitized = sanitize_display_name(&self.name);
        if sanitized.is_empty() {
            self.endpoint()
        } else {
            sanitized
        }
    }

    /// Effective XHTTP mode: an absent or blank field means `auto`.
    pub fn xhttp_mode_value(&self) -> &str {
        self.xhttp_mode
            .as_deref()
            .map(str::trim)
            .filter(|mode| !mode.is_empty())
            .unwrap_or("auto")
    }

    /// Whether the current protocol/transport combination can use the mux
    /// layer. gRPC/HTTP2/XHTTP already multiplex streams, and SSH/SOCKS5/HTTP
    /// use single streams, so the saved preference is intentionally preserved
    /// even when it is skipped on this profile.
    pub fn mux_applies(&self) -> bool {
        matches!(
            self.protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
        ) && matches!(self.transport, Transport::Tcp | Transport::Ws)
    }

    /// Whether the initial TLS ClientHello is actually split on this profile.
    pub fn tls_fragment_applies(&self) -> bool {
        matches!(self.security, Security::Tls | Security::Reality)
    }

    pub fn summary(&self) -> String {
        format!(
            "{} | {} | {}",
            self.transport.display(),
            self.security.display(),
            self.protocol.label()
        )
    }
}

/// Normalize a VLESS/VMess connection id.
///
/// Any non-empty value up to 30 bytes is accepted, matching the relaxed
/// importer/editor policy. Canonical 32- or 36-character UUIDs are also
/// accepted even though their textual form is longer than the relaxed limit.
pub fn normalize_connection_id(protocol: Protocol, raw: &str) -> Result<String, String> {
    if !matches!(protocol, Protocol::Vless | Protocol::Vmess) {
        return Ok(raw.trim().to_owned());
    }
    let id = raw.trim();
    if id.is_empty() {
        return Err(format!("{} ID is required", protocol.label()));
    }
    if id.len() > MAX_CONNECTION_ID_BYTES && standard_uuid_bytes(id).is_none() {
        return Err(format!(
            "{} ID must be {MAX_CONNECTION_ID_BYTES} bytes or less",
            protocol.label()
        ));
    }
    Ok(id.to_owned())
}

/// Normalize a VLESS XTLS flow value.
///
/// `none` is the standard VLESS flow and is stored as an empty string so
/// imported `flow=none` links behave exactly like links without a flow.
pub fn normalize_vless_flow(raw: &str) -> String {
    let flow = raw.trim();
    if flow.is_empty() || flow.eq_ignore_ascii_case("none") {
        String::new()
    } else {
        flow.to_owned()
    }
}

/// Parse a canonical 32-hex-digit or 36-character UUID into its 16 bytes.
pub fn standard_uuid_bytes(raw: &str) -> Option<[u8; 16]> {
    let raw = raw.trim();
    let compact: String = match raw.len() {
        32 => raw.to_owned(),
        36 => {
            let bytes = raw.as_bytes();
            for index in [8, 13, 18, 23] {
                if bytes.get(index) != Some(&b'-') {
                    return None;
                }
            }
            raw.chars().filter(|character| *character != '-').collect()
        }
        _ => return None,
    };
    if compact.len() != 32 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let offset = index * 2;
        *byte = u8::from_str_radix(&compact[offset..offset + 2], 16).ok()?;
    }
    Some(bytes)
}

/// Editable draft backing the profile modal.
#[derive(Clone, Debug)]
pub struct ProfileEditor {
    pub profile: Profile,
    /// Group name draft; empty means the default group.
    pub group: String,
    pub is_new: bool,
    pub error: Option<String>,
    pub show_secret: bool,
    pub show_ssh_password: bool,
    pub show_ssh_passphrase: bool,
}

impl ProfileEditor {
    pub fn new(id: u64) -> Self {
        let mut profile = Profile::new(id, Protocol::Vless, "", "", Protocol::Vless.default_port());
        profile.name = String::from("New Profile");
        Self {
            group: String::new(),
            profile,
            is_new: true,
            error: None,
            show_secret: false,
            show_ssh_password: false,
            show_ssh_passphrase: false,
        }
    }

    pub fn existing(mut profile: Profile) -> Self {
        profile.migrate_legacy_ssh_auth();
        let group = profile.group.clone().unwrap_or_default();
        Self {
            group,
            profile,
            is_new: false,
            error: None,
            show_secret: false,
            show_ssh_password: false,
            show_ssh_passphrase: false,
        }
    }
}

/// One profile passed to the engine for a steady-state RTT probe. The profile
/// travels with the request because a disconnected profile needs its real
/// outbound connector; a profile that is already the active route instead
/// carries its loopback listener port so the engine reuses that tunnel.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ProbeTarget {
    pub profile_id: u64,
    pub profile: Profile,
    /// Live loopback listener port when this profile is the connected route.
    /// Probing through it skips a duplicate engine and a second handshake.
    pub via_listener: Option<u16>,
}

/// Which latency action produced a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProbeKind {
    Single,
    All,
}

/// Probe work queued from the UI to the engine.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum ProbeRequest {
    Profiles {
        batch: u64,
        kind: ProbeKind,
        targets: Vec<ProbeTarget>,
    },
    HostCheck {
        batch: u64,
        target: String,
        mode: HostCheckMode,
        /// Loopback listener port used when `mode` is `ActiveProxy`.
        proxy_port: u16,
    },
    CancelProfileProbes,
    CancelHostCheck,
}

/// Steady-state tunnel RTT result returned by the engine.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProbeOutcome {
    Latency(u32),
    Timeout,
    Unreachable(String),
}

impl ProbeOutcome {
    pub const fn latency(&self) -> Option<u32> {
        match self {
            Self::Latency(milliseconds) => Some(*milliseconds),
            Self::Timeout | Self::Unreachable(_) => None,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Latency(milliseconds) => format!("{milliseconds} ms"),
            Self::Timeout => String::from("timeout"),
            Self::Unreachable(_) => String::from("error"),
        }
    }
}

/// Capacity of the rolling successful-RTT window used for Home JITTER.
pub const PROBE_WINDOW_SAMPLES: usize = 8;

/// Bounded single-profile probe telemetry shared by Desktop's Home tiles.
///
/// Successful RTT samples stay in a rolling window of [`PROBE_WINDOW_SAMPLES`];
/// jitter is the mean absolute difference between consecutive samples. Every
/// attempt, including timeouts, unreachable results, and task/queue failures,
/// increments the attempt count, and every failure increments the failure
/// count so LOSS is never computed from successful samples alone.
#[derive(Clone, Debug, Default)]
pub struct ProbeWindow {
    recent_latency_ms: VecDeque<u32>,
    attempts: u32,
    failures: u32,
}

impl ProbeWindow {
    /// Record one probe attempt; `None` always counts as a failed attempt.
    pub fn record(&mut self, latency_ms: Option<u32>) {
        self.attempts = self.attempts.saturating_add(1);
        if let Some(latency) = latency_ms {
            if self.recent_latency_ms.len() >= PROBE_WINDOW_SAMPLES {
                self.recent_latency_ms.pop_front();
            }
            self.recent_latency_ms.push_back(latency);
        } else {
            self.failures = self.failures.saturating_add(1);
        }
    }

    /// Mean absolute difference between consecutive recent successful RTTs.
    pub fn jitter_ms(&self) -> Option<u32> {
        if self.recent_latency_ms.len() < 2 {
            return None;
        }
        let mut total = 0u64;
        let mut count = 0u64;
        let mut previous = None;
        for sample in &self.recent_latency_ms {
            if let Some(last) = previous {
                total += u64::from(sample.abs_diff(last));
                count += 1;
            }
            previous = Some(*sample);
        }
        (count > 0).then(|| (total / count) as u32)
    }

    /// Failed probes as a whole percentage, rounded half up.
    pub fn loss_pct(&self) -> Option<u8> {
        if self.attempts == 0 {
            return None;
        }
        let pct = (u64::from(self.failures) * 100 + u64::from(self.attempts) / 2)
            / u64::from(self.attempts);
        Some(pct.min(100) as u8)
    }

    /// Clear the RTT window and the current profile/session counters.
    pub fn reset(&mut self) {
        self.recent_latency_ms.clear();
        self.attempts = 0;
        self.failures = 0;
    }
}

/// Steady-state tunnel RTT lifecycle for the selected profile.
#[derive(Clone, Debug, Default)]
pub struct PingState {
    pub in_progress: bool,
    pub result: Option<ProbeOutcome>,
    pub profile_id: Option<u64>,
}

/// Concurrent latency probe state for the whole saved profile list.
///
/// Both maps are keyed by profile id. Starting a group or single probe only
/// touches the ids it targets, so existing readings in every other group stay
/// intact. `probing` marks exactly the rows that are waiting for a result.
#[derive(Clone, Debug, Default)]
pub struct PingAllState {
    pub in_progress: bool,
    pub results: BTreeMap<u64, ProbeOutcome>,
    pub probing: BTreeSet<u64>,
}

/// Result rendered by the Host Checker.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HostCheckResult {
    pub target: String,
    pub mode: HostCheckMode,
    pub status: u16,
    pub status_text: String,
    pub elapsed_ms: u32,
    pub headers: Vec<(String, String)>,
}

/// Host Checker form and its last result.
#[derive(Clone, Debug)]
pub struct HostCheckForm {
    pub target: String,
    pub mode: HostCheckMode,
    pub checking: bool,
    pub result: Option<HostCheckResult>,
    pub error: Option<String>,
}

impl Default for HostCheckForm {
    fn default() -> Self {
        Self {
            target: String::from("https://www.cloudflare.com/cdn-cgi/trace"),
            mode: HostCheckMode::Direct,
            checking: false,
            result: None,
            error: None,
        }
    }
}

/// Options for the NetMod-compatible custom HTTP payload generator.
#[derive(Clone, Debug)]
pub struct PayloadOptions {
    pub host: String,
    pub keep_alive: bool,
    pub online_host: bool,
    pub forward_host: bool,
    pub split: bool,
}

impl Default for PayloadOptions {
    fn default() -> Self {
        Self {
            host: String::from("example.com"),
            keep_alive: true,
            online_host: true,
            forward_host: false,
            split: false,
        }
    }
}

impl PayloadOptions {
    pub fn generate(&self) -> String {
        let raw_host = self.host.trim();
        let host = if raw_host.is_empty() {
            "[host]"
        } else {
            raw_host
        };
        let mut out = String::from("CONNECT [host_port] [protocol][crlf]");
        out.push_str("Host: ");
        out.push_str(host);
        out.push_str("[crlf]");
        if self.online_host {
            out.push_str("X-Online-Host: ");
            out.push_str(host);
            out.push_str("[crlf]");
        }
        if self.forward_host {
            out.push_str("X-Forward-Host: ");
            out.push_str(host);
            out.push_str("[crlf]");
        }
        if self.keep_alive {
            out.push_str("Connection: Keep-Alive[crlf]");
        }
        out.push_str("[crlf]");
        if self.split {
            out.push_str("[split]CONNECT [host_port] [protocol][crlf]");
            out.push_str("Host: ");
            out.push_str(host);
            out.push_str("[crlf][crlf]");
        }
        out
    }
}

/// Visible log levels and the text filter for the Logs page. Debug is off by
/// default so the info view stays actionable; every other level is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogFilters {
    pub info: bool,
    pub success: bool,
    pub warn: bool,
    pub error: bool,
    pub debug: bool,
}

impl Default for LogFilters {
    fn default() -> Self {
        Self {
            info: true,
            success: true,
            warn: true,
            error: true,
            debug: false,
        }
    }
}

impl LogFilters {
    pub fn allows(self, level: LogLevel) -> bool {
        match level {
            LogLevel::Info => self.info,
            LogLevel::Success => self.success,
            LogLevel::Warn => self.warn,
            LogLevel::Error => self.error,
            LogLevel::Debug => self.debug,
        }
    }

    /// Toggle one level; a click on an enabled chip disables it.
    pub fn toggle(&mut self, level: LogLevel) {
        let slot = match level {
            LogLevel::Info => &mut self.info,
            LogLevel::Success => &mut self.success,
            LogLevel::Warn => &mut self.warn,
            LogLevel::Error => &mut self.error,
            LogLevel::Debug => &mut self.debug,
        };
        *slot = !*slot;
    }

    pub fn is_on(self, level: LogLevel) -> bool {
        self.allows(level)
    }
}

/// One structured line in the bounded terminal log ring.
///
/// Time and target formatting are deferred until a row is painted or exported,
/// so appending a log entry never allocates timestamp or `[TARGET]` strings.
#[derive(Clone, Debug)]
pub struct LogEntry {
    /// Seconds since the Unix epoch; formatted as `HH:MM:SS` lazily.
    pub time_secs: u64,
    pub level: LogLevel,
    /// Raw module label such as `CORE`; bracketed lazily for display/export.
    pub target: &'static str,
    pub message: String,
}

impl LogEntry {
    /// `HH:MM:SS` timestamp formatted on demand for visible rows or export.
    pub fn time_label(&self) -> String {
        let seconds = self.time_secs;
        let hours = (seconds / 3_600) % 24;
        let minutes = (seconds / 60) % 60;
        let seconds = seconds % 60;
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    }

    /// Bracketed module label formatted on demand for visible rows or export.
    pub fn target_label(&self) -> String {
        format!("[{}]", self.target)
    }

    pub fn write_formatted(&self, out: &mut String) {
        let _ = write!(
            out,
            "{} {:<5} [{}] {}",
            self.time_label(),
            self.level.label(),
            self.target,
            self.message
        );
    }
}

/// Visual tone for transient notifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub kind: ToastKind,
    pub message: String,
    pub until: Instant,
}

/// All state owned by the UI thread. The background engine publishes status,
/// log, and traffic deltas that the UI applies to this shape.
/// Draft state for the multi-line "Import Profiles" modal.
#[derive(Clone, Debug, Default)]
pub struct BulkImportForm {
    pub open: bool,
    /// Group applied to every imported profile; empty means ungrouped.
    pub group: String,
    pub text: String,
    /// One-line result of the last import, e.g. `Imported 3 server(s)`.
    pub summary: Option<String>,
    /// Per-line errors from the last import (`line 4: unknown scheme`).
    pub errors: Vec<String>,
}

/// Counts from one bulk import, used for the summary line and the toast.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BulkImportSummary {
    pub imported: usize,
    pub failed: usize,
    pub skipped: usize,
}

/// App-lifetime traffic attributed to one profile since the process started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProfileTraffic {
    pub profile_id: u64,
    /// Bytes downloaded from the tunnel (RX).
    pub rx_bytes: u64,
    /// Bytes uploaded into the tunnel (TX).
    pub tx_bytes: u64,
}

/// App-lifetime cumulative traffic across every server, reconnect, and
/// hot-switch since the process started. Only a full process exit resets it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LifetimeTrafficSnapshot {
    /// Cumulative downloaded bytes across the whole app lifetime (RX).
    pub rx_bytes: u64,
    /// Cumulative uploaded bytes across the whole app lifetime (TX).
    pub tx_bytes: u64,
    /// Per-profile lifetime bytes, sorted by `profile_id`.
    pub profiles: Vec<ProfileTraffic>,
}

impl LifetimeTrafficSnapshot {
    /// Combined download + upload bytes for the `TOTAL` tile and tooltip.
    pub fn combined_bytes(&self) -> u64 {
        self.rx_bytes.saturating_add(self.tx_bytes)
    }
}

pub struct AppState {
    pub page: Page,
    pub profiles: Vec<Profile>,
    pub selected_profile_id: Option<u64>,
    pub status: ConnectionStatus,
    pub mode: ConnectionMode,
    /// Persisted preference; the desktop proxy is applied only while a Proxy-mode
    /// connection is active.
    pub system_proxy: bool,
    pub connected_since: Option<Instant>,
    pub session_uploaded: u64,
    pub session_downloaded: u64,
    /// Monotonic app-lifetime totals owned by the daemon/core, mirrored here
    /// for the Home `TOTAL` tile. Disconnect, reconnect, and hot-switch never
    /// clear these values; closing/reopening the UI reattaches to the daemon.
    pub lifetime: LifetimeTrafficSnapshot,
    pub upload_kbps: f32,
    pub download_kbps: f32,
    pub logs: VecDeque<LogEntry>,
    pub auto_scroll: bool,
    pub log_filters: LogFilters,
    pub log_search: String,
    pub editor: Option<ProfileEditor>,
    pub delete_confirm: Option<u64>,
    pub qr_request: Option<QrRequest>,
    pub ping: PingState,
    pub ping_all: PingAllState,
    /// Bounded single-profile probe telemetry for the JITTER / LOSS tiles.
    pub probe_window: ProbeWindow,
    pub profile_search: String,
    /// True while the Profiles page search field owns keyboard focus. The
    /// global Ctrl+V importer must not steal paste from an active TextEdit,
    /// while still working when only a button or tab has focus.
    pub profile_search_focused: bool,
    /// Optional protocol filter applied to the Profiles list.
    pub profile_protocol_filter: Option<Protocol>,
    /// Multi-line bulk import modal and its last result.
    pub import: BulkImportForm,
    /// Groups the user collapsed in the profile list.
    pub collapsed_groups: BTreeSet<String>,
    /// Group name pending a delete confirmation.
    pub group_delete_confirm: Option<String>,
    /// `(from, to)` draft of a group rename.
    pub group_rename: Option<(String, String)>,
    pub traffic_history: VecDeque<(f64, f64)>,
    pub host_check: HostCheckForm,
    pub payload: PayloadOptions,
    pub toast: Option<Toast>,
    /// Set by the app shell when a platform tray icon is actually present.
    pub tray_available: bool,
    pub clipboard_import_pending: bool,
    pub clipboard_requested_at: Option<Instant>,
    /// Profile id currently being swapped live while the tunnel stays up.
    pub switching_profile_id: Option<u64>,
    pub settings: AppSettings,
    /// Polled desktop/Android status of the independent secondary listener.
    pub secondary_proxy_active: bool,
    pub secondary_proxy_name: String,
    pub secondary_proxy_port: u16,
    pub secondary_proxy_error: Option<String>,
    /// Inline error from the last launch-on-startup registration attempt.
    pub autostart_error: Option<String>,
    pub sudo_password_draft: String,
    pub sudo_prompt: Option<SudoPrompt>,
    /// Add/edit modal for one outbound routing rule.
    pub routing_editor: Option<RoutingRuleEditor>,
    /// Rule id waiting for a delete confirmation.
    pub routing_delete_confirm: Option<u64>,
    profile_revision: u64,
    /// Bumped on every log append and clear. The desktop log viewer caches
    /// filtered indices and wrapped-row heights and rebuilds only when this
    /// counter (or the filters or width) changes.
    log_revision: u64,
    next_profile_id: u64,
    next_probe_batch: u64,
    pending_probe: Option<ProbeRequest>,
    ping_batch: Option<u64>,
    ping_all_batch: Option<u64>,
    host_check_batch: Option<u64>,
    pending_connect: Option<ConnectionRequest>,
    pending_hot_switch: Option<ConnectionRequest>,
    hot_switch_previous_running: Option<u64>,
    hot_switch_previous_selected: Option<u64>,
    last_auth_request: Option<ConnectionRequest>,
    pending_disconnect: bool,
    /// Status to restore if the disconnect command could not be queued.
    stop_resume: Option<ConnectionStatus>,
    /// Connect request that was still queued when STOP was pressed, restored
    /// alongside `stop_resume` if the engine rejects the disconnect command.
    stop_resume_connect: Option<ConnectionRequest>,
    /// Profile whose tunnel the engine is actually serving. Captured when the
    /// connect request is queued, so selecting another row afterwards cannot
    /// move the ACTIVE badge or the Disconnect affordance onto that row.
    running_profile_id: Option<u64>,
    /// Loopback port the running route actually bound. The settings value can
    /// change while connected (it applies on the next start), so probes must
    /// use the port of the live listener, not the current form value.
    running_local_port: Option<u16>,
    /// Whether the live route bound `0.0.0.0`; the settings value may have
    /// changed since the user pressed START.
    running_allow_lan: bool,
    last_traffic_at: Option<Instant>,
    traffic_history_at: Option<Instant>,
    /// Bumped whenever the saved routing policy changes. The compiled plan is
    /// rebuilt only when this revision differs.
    routing_revision: u64,
    /// Cached pre-parsed routing plan shared with the queued connection.
    routing_plan: Option<(u64, Arc<CompiledRoutingPolicy>)>,
    /// False after an explicit user/update stop; the session watchdog must not
    /// resurrect a tunnel the user just dismissed. Set back to true by every
    /// accepted connect request.
    session_recovery_allowed: bool,
}

/// Case-insensitive ASCII substring test that never allocates.
///
/// The log viewer evaluates the filter for every buffered line on every frame,
/// so lowercasing each message would allocate thousands of short-lived strings
/// per second while a search term is typed. A byte-window comparison returns
/// the same result (`to_ascii_lowercase` is ASCII-only to begin with) for free.
fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

impl AppState {
    pub fn new() -> Self {
        // A first run starts empty: the UI shows onboarding actions instead of
        // invented `netrust.dev` demo endpoints.
        let mut state = Self {
            page: Page::Home,
            selected_profile_id: None,
            profiles: Vec::new(),
            status: ConnectionStatus::Disconnected,
            mode: ConnectionMode::Proxy,
            system_proxy: false,
            connected_since: None,
            session_uploaded: 0,
            session_downloaded: 0,
            lifetime: LifetimeTrafficSnapshot::default(),
            upload_kbps: 0.0,
            download_kbps: 0.0,
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
            auto_scroll: true,
            log_filters: LogFilters::default(),
            log_search: String::new(),
            editor: None,
            delete_confirm: None,
            qr_request: None,
            ping: PingState::default(),
            ping_all: PingAllState::default(),
            probe_window: ProbeWindow::default(),
            profile_search: String::new(),
            profile_search_focused: false,
            profile_protocol_filter: None,
            import: BulkImportForm::default(),
            collapsed_groups: BTreeSet::new(),
            group_delete_confirm: None,
            group_rename: None,
            traffic_history: std::iter::repeat_n((0.0, 0.0), 60).collect(),
            host_check: HostCheckForm::default(),
            payload: PayloadOptions::default(),
            toast: None,
            tray_available: false,
            clipboard_import_pending: false,
            clipboard_requested_at: None,
            switching_profile_id: None,
            settings: AppSettings::default(),
            secondary_proxy_active: false,
            secondary_proxy_name: String::new(),
            secondary_proxy_port: DEFAULT_SECONDARY_PROXY_PORT,
            secondary_proxy_error: None,
            autostart_error: None,
            sudo_password_draft: String::new(),
            sudo_prompt: None,
            routing_editor: None,
            routing_delete_confirm: None,
            profile_revision: 0,
            log_revision: 0,
            next_profile_id: 1,
            next_probe_batch: 0,
            pending_probe: None,
            ping_batch: None,
            ping_all_batch: None,
            host_check_batch: None,
            pending_connect: None,
            pending_hot_switch: None,
            hot_switch_previous_running: None,
            hot_switch_previous_selected: None,
            last_auth_request: None,
            pending_disconnect: false,
            stop_resume: None,
            stop_resume_connect: None,
            running_profile_id: None,
            running_local_port: None,
            running_allow_lan: false,
            last_traffic_at: None,
            traffic_history_at: None,
            routing_revision: 0,
            routing_plan: None,
            session_recovery_allowed: true,
        };
        state.push_log(
            LogLevel::Info,
            "CORE",
            format!("netrust {APP_VERSION} native engine ready"),
        );
        state.push_log(
            LogLevel::Debug,
            "UI",
            "Select a profile and press START to open a tunnel",
        );
        state
    }

    /// Replace the in-memory list with the persisted profiles at startup.
    pub fn restore_profiles(&mut self, profiles: Vec<Profile>) {
        self.next_profile_id = profiles
            .iter()
            .map(|profile| profile.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        // Prefer the last explicit selection, then the last profile that
        // actually connected, and only then the first row. A stale ID from a
        // deleted profile must never leave Home with no endpoint.
        let preferred = [
            self.settings.selected_profile_id,
            self.settings.last_connected_profile_id,
        ]
        .into_iter()
        .flatten()
        .find(|id| profiles.iter().any(|profile| profile.id == *id))
        .or_else(|| profiles.first().map(|profile| profile.id));
        self.selected_profile_id = preferred;
        self.settings.selected_profile_id = preferred;
        self.profiles = profiles;
        self.ping = PingState::default();
        self.ping_all = PingAllState::default();
        self.pending_probe = None;
        self.ping_batch = None;
        self.ping_all_batch = None;
        self.host_check_batch = None;
        self.running_profile_id = None;
        self.profile_search.clear();
        self.profile_protocol_filter = None;
        self.bump_profile_revision();
    }

    /// Whether a log line passes the level toggles and the text filter. The
    /// search is case-insensitive and matches the message, level, and target
    /// so a domain or module name is enough to narrow the view.
    pub fn log_is_visible(&self, entry: &LogEntry) -> bool {
        if !self.log_filters.allows(entry.level) {
            return false;
        }
        let needle = self.log_search.trim();
        if needle.is_empty() {
            return true;
        }
        contains_ascii_case_insensitive(&entry.message, needle)
            || contains_ascii_case_insensitive(entry.target, needle)
            || contains_ascii_case_insensitive(entry.level.label(), needle)
    }

    /// Number of log lines that currently pass the filters.
    pub fn visible_log_count(&self) -> usize {
        self.logs
            .iter()
            .filter(|entry| self.log_is_visible(entry))
            .count()
    }

    /// Set the loopback listener port. Invalid values are rejected so the UI can
    /// explain the accepted range instead of silently clamping.
    pub fn set_local_socks_port(&mut self, port: u16) -> Result<(), String> {
        if !(MIN_LOCAL_PORT..=u16::MAX).contains(&port) {
            return Err(format!("Port must be between {MIN_LOCAL_PORT} and 65535"));
        }
        self.settings.local_socks_port = port;
        Ok(())
    }

    /// Toggle the LAN/Hotspot listener. The next connection snapshot binds
    /// `0.0.0.0:<lan_port>`; a live route keeps its original bind address.
    pub fn set_allow_lan(&mut self, enabled: bool) {
        self.settings.allow_lan = enabled;
    }

    /// Set the LAN listener port. Invalid values are rejected so the UI can
    /// explain the accepted range instead of silently clamping.
    pub fn set_lan_port(&mut self, port: u16) -> Result<(), String> {
        if !(MIN_LOCAL_PORT..=u16::MAX).contains(&port) {
            return Err(format!("Port must be between {MIN_LOCAL_PORT} and 65535"));
        }
        self.settings.lan_port = port;
        Ok(())
    }

    /// Set optional LAN proxy credentials. Both fields must be present or
    /// both empty; a partial pair is rejected instead of silently disabling
    /// authentication.
    pub fn set_lan_credentials(&mut self, username: &str, password: &str) -> Result<(), String> {
        let username = username.trim();
        if username.is_empty() != password.is_empty() {
            return Err(String::from(
                "Enter both a LAN username and password, or leave both empty",
            ));
        }
        self.settings.lan_username = if username.is_empty() {
            None
        } else {
            Some(username.to_owned())
        };
        self.settings.lan_password = if password.is_empty() {
            None
        } else {
            Some(password.to_owned())
        };
        Ok(())
    }

    /// Set the primary and secondary resolvers, accepting IPv4 or IPv6
    /// literals. Both are validated before either field changes so the saved
    /// pair is always usable.
    pub fn set_dns_servers(&mut self, primary: &str, secondary: &str) -> Result<(), String> {
        let primary = primary
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| String::from("Enter a valid primary IPv4 or IPv6 address"))?;
        let secondary = secondary
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| String::from("Enter a valid secondary IPv4 or IPv6 address"))?;
        self.settings.primary_dns = primary.to_string();
        self.settings.secondary_dns = secondary.to_string();
        Ok(())
    }

    /// Invalidate the compiled routing plan after any saved-rule change.
    fn bump_routing_revision(&mut self) {
        self.routing_revision = self.routing_revision.wrapping_add(1);
        // Drop the stale snapshot now; the next connection rebuilds it from
        // the edited list.
        self.routing_plan = None;
    }

    /// Monotonic revision of the saved routing policy.
    pub fn routing_revision(&self) -> u64 {
        self.routing_revision
    }

    /// Return the cached compiled plan, rebuilding it only after a routing
    /// edit. The plan is `Arc`-shared with the live route, so connections do
    /// not clone the rule vector or re-parse CIDRs.
    pub fn compiled_routing(&mut self) -> Arc<CompiledRoutingPolicy> {
        if let Some((revision, plan)) = &self.routing_plan
            && *revision == self.routing_revision
        {
            return Arc::clone(plan);
        }
        // Compile only after an edit; the hot path above returns the shared
        // plan without cloning the saved rule vector.
        let policy = RoutingPolicy::from_settings(&self.settings);
        let plan = Arc::new(CompiledRoutingPolicy::compile(&policy));
        self.routing_plan = Some((self.routing_revision, Arc::clone(&plan)));
        plan
    }

    /// Change the unmatched-destination action and invalidate the plan cache.
    pub fn set_default_route_action(&mut self, action: RouteAction) {
        if self.settings.default_route_action != action {
            self.settings.default_route_action = action;
            self.bump_routing_revision();
        }
    }

    /// Release the log ring's peak capacity after a session ends.
    ///
    /// Entries keep their contents; only spare buckets and over-allocated
    /// strings are returned, so a burst that filled the 1,000-line ring does
    /// not stay resident for the rest of the process lifetime.
    pub fn shrink_log_buffers(&mut self) {
        self.logs.shrink_to_fit();
        for entry in &mut self.logs {
            entry.message.shrink_to_fit();
        }
    }

    /// Shrink UI-only buffers after the window leaves the screen.
    ///
    /// Capacities, not contents, are released: the log ring, traffic chart,
    /// search boxes, bulk-import form, and password draft reopen with the same
    /// data and a fresh allocation only when they grow again.
    pub fn shrink_ui_buffers(&mut self) {
        self.shrink_log_buffers();
        self.traffic_history.shrink_to_fit();
        self.log_search.shrink_to_fit();
        self.profile_search.shrink_to_fit();
        self.sudo_password_draft.shrink_to_fit();
        self.import.text.shrink_to_fit();
        self.import.group.shrink_to_fit();
        self.import.errors.shrink_to_fit();
        for error in &mut self.import.errors {
            error.shrink_to_fit();
        }
        if let Some(summary) = self.import.summary.as_mut() {
            summary.shrink_to_fit();
        }
    }

    /// Next free routing rule id.
    pub fn next_routing_rule_id(&self) -> u64 {
        self.settings
            .routing_rules
            .iter()
            .map(|rule| rule.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Insert a new rule or replace the stored rule with the same id.
    pub fn save_routing_rule(&mut self, rule: RoutingRule) {
        match self
            .settings
            .routing_rules
            .iter_mut()
            .find(|existing| existing.id == rule.id)
        {
            Some(existing) => *existing = rule,
            None => self.settings.routing_rules.push(rule),
        }
        self.bump_routing_revision();
    }

    /// Remove one rule and return it so the caller can name it in a toast.
    pub fn remove_routing_rule(&mut self, id: u64) -> Option<RoutingRule> {
        let index = self
            .settings
            .routing_rules
            .iter()
            .position(|rule| rule.id == id)?;
        let rule = self.settings.routing_rules.remove(index);
        self.bump_routing_revision();
        self.push_log(
            LogLevel::Info,
            "ROUTING",
            format!("Removed rule {} ({})", rule.name, rule.pattern),
        );
        Some(rule)
    }

    /// Move a rule up (`-1`) or down (`+1`) in the evaluation order.
    pub fn move_routing_rule(&mut self, index: usize, delta: isize) {
        let len = self.settings.routing_rules.len();
        let Some(target) = (index as isize).checked_add(delta) else {
            return;
        };
        if index >= len || target < 0 || target >= len as isize {
            return;
        }
        self.settings.routing_rules.swap(index, target as usize);
        self.bump_routing_revision();
    }

    /// Toggle one rule without opening the editor.
    pub fn set_routing_rule_enabled(&mut self, id: u64, enabled: bool) {
        let changed = self
            .settings
            .routing_rules
            .iter_mut()
            .find(|rule| rule.id == id)
            .is_some_and(|rule| {
                let changed = rule.enabled != enabled;
                rule.enabled = enabled;
                changed
            });
        if changed {
            self.bump_routing_revision();
        }
    }

    /// Merge one preset into the saved list.
    ///
    /// A preset owns its `(match_type, pattern)` pairs: pressing the button a
    /// second time replaces those entries instead of appending duplicates, and
    /// every unrelated rule keeps its position.
    pub fn apply_routing_preset(&mut self, rules: Vec<RoutingRule>, label: &str) -> usize {
        if rules.is_empty() {
            return 0;
        }
        let previous_len = self.settings.routing_rules.len();
        self.settings.routing_rules.retain(|existing| {
            !rules.iter().any(|preset| {
                preset.match_type == existing.match_type
                    && preset.pattern.eq_ignore_ascii_case(&existing.pattern)
            })
        });
        let replaced = previous_len.saturating_sub(self.settings.routing_rules.len());
        let added = rules.len();
        self.settings.routing_rules.extend(rules);
        self.settings.normalize_routing_rules();
        self.bump_routing_revision();
        self.notify(ToastKind::Success, format!("{label}: {added} rules"));
        self.push_log(
            LogLevel::Info,
            "ROUTING",
            format!("Preset \"{label}\": {added} rules, {replaced} replaced."),
        );
        added
    }

    /// One-click preset: Google and Gemini endpoints leave over IPv4 only.
    pub fn apply_google_gemini_preset(&mut self) -> usize {
        let rules = RoutingRule::google_gemini_ipv4_rules(self.next_routing_rule_id());
        self.apply_routing_preset(rules, "Google & Gemini → Proxy (IPv4 only)")
    }

    /// One-click preset: loopback, private, and link-local destinations bypass
    /// the tunnel.
    pub fn apply_private_direct_preset(&mut self) -> usize {
        let rules = RoutingRule::private_direct_rules(self.next_routing_rule_id());
        self.apply_routing_preset(rules, "Local & private IPs → Direct")
    }

    /// Store a generated payload on the selected profile. Returns the profile
    /// name so the UI can confirm which endpoint was updated.
    pub fn apply_custom_payload(&mut self, payload: String) -> Result<String, String> {
        let Some(id) = self.selected_profile_id else {
            return Err(String::from("Select a profile before applying a payload"));
        };
        let Some(profile) = self.profiles.iter_mut().find(|profile| profile.id == id) else {
            return Err(String::from("The selected profile no longer exists"));
        };
        profile.custom_payload = payload;
        let name = profile.display_name();
        self.bump_profile_revision();
        Ok(name)
    }

    pub fn set_bypass_lan(&mut self, enabled: bool) {
        self.settings.bypass_lan = enabled;
    }

    pub fn set_block_ipv6_in_tun(&mut self, enabled: bool) {
        self.settings.block_ipv6_in_tun = enabled;
    }

    pub fn set_block_quic_udp(&mut self, enabled: bool) {
        self.settings.block_quic_udp = enabled;
    }

    pub fn set_tun_mtu(&mut self, mtu: u16) {
        self.settings.tun_mtu = normalize_tun_mtu(mtu);
    }

    /// Update the selected profile's persisted Mux preference. Returns the new
    /// value, or `None` when no profile is selected.
    pub fn set_selected_profile_mux(&mut self, enabled: bool) -> Option<bool> {
        let id = self.selected_profile_id?;
        let profile = self.profiles.iter_mut().find(|profile| profile.id == id)?;
        if profile.mux_enabled == enabled {
            return Some(enabled);
        }
        profile.mux_enabled = enabled;
        self.bump_profile_revision();
        self.push_log(
            LogLevel::Info,
            "PROFILES",
            format!(
                "Mux {} for the selected profile",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Some(enabled)
    }

    /// Toggle the selected profile's Mux preference.
    pub fn toggle_selected_profile_mux(&mut self) -> Option<bool> {
        let current = self.selected_profile()?.mux_enabled;
        self.set_selected_profile_mux(!current)
    }

    /// Update the selected profile's persisted TLS Fragment preference.
    pub fn set_selected_profile_tls_fragment(&mut self, enabled: bool) -> Option<bool> {
        let id = self.selected_profile_id?;
        let profile = self.profiles.iter_mut().find(|profile| profile.id == id)?;
        if profile.tls_client_hello_fragment == enabled {
            return Some(enabled);
        }
        profile.tls_client_hello_fragment = enabled;
        self.bump_profile_revision();
        self.push_log(
            LogLevel::Info,
            "PROFILES",
            format!(
                "TLS Fragment {} for the selected profile",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Some(enabled)
    }

    /// Toggle the selected profile's TLS Fragment preference.
    pub fn toggle_selected_profile_tls_fragment(&mut self) -> Option<bool> {
        let current = self.selected_profile()?.tls_client_hello_fragment;
        self.set_selected_profile_tls_fragment(!current)
    }

    pub fn set_minimize_to_tray(&mut self, enabled: bool) {
        self.settings.minimize_to_tray_on_close = enabled;
    }

    /// True when the live route bound the LAN/hotspot listener.
    pub fn lan_sharing_active(&self) -> bool {
        self.status == ConnectionStatus::Connected && self.running_allow_lan
    }

    /// Actual listener port of the live route, or the next configured port.
    pub fn active_listener_port(&self) -> u16 {
        self.running_local_port
            .unwrap_or_else(|| self.settings.effective_listener_port())
    }

    /// Whether the live listener (or the next one, while stopped) binds the
    /// LAN/hotspot interface.
    pub fn listener_uses_lan(&self) -> bool {
        if self.running_local_port.is_some() {
            self.running_allow_lan
        } else {
            self.settings.allow_lan
        }
    }

    /// The profile that the running connection was started with.
    ///
    /// This is deliberately independent of the selection: selecting another
    /// row while a tunnel is up must not move `ACTIVE` or the Disconnect
    /// button onto a profile that is not being served.
    pub fn active_profile_id(&self) -> Option<u64> {
        if self.status == ConnectionStatus::Disconnected {
            None
        } else {
            self.running_profile_id
        }
    }

    /// Loopback port of the live route when `profile_id` owns it.
    ///
    /// Only a fully connected route has a served listener, so a connecting
    /// route never routes a probe at a port that is not accepting yet.
    fn probe_listener_port(&self, profile_id: u64) -> Option<u16> {
        if self.status == ConnectionStatus::Connected && self.running_profile_id == Some(profile_id)
        {
            self.running_local_port
        } else {
            None
        }
    }

    /// Apply settings loaded from disk, normalizing contradictory state.
    pub fn apply_settings(&mut self, mut settings: AppSettings) {
        settings.normalize();
        // The saved sudo password belongs to the Linux privileged worker.
        // Windows elevates the process at launch and never replays a
        // password, so a settings.json copied from a Linux machine must not
        // keep the secret alive in memory there.
        if !cfg!(target_os = "linux") {
            settings.save_sudo_password = false;
            settings.saved_sudo_password.clear();
        } else if !settings.save_sudo_password {
            settings.saved_sudo_password.clear();
        }
        self.system_proxy = settings.auto_set_system_proxy;
        self.sudo_password_draft = settings.saved_sudo_password.clone();
        // Reopen in the routing mode used during the last session.
        self.mode = settings.connection_mode;
        self.settings = settings;
        self.bump_routing_revision();
    }

    /// The saved password, only while the save toggle is enabled.
    pub fn saved_sudo_password(&self) -> Option<&str> {
        if self.settings.save_sudo_password && !self.settings.saved_sudo_password.is_empty() {
            Some(self.settings.saved_sudo_password.as_str())
        } else {
            None
        }
    }

    pub fn set_save_sudo_password(&mut self, enabled: bool) {
        self.settings.save_sudo_password = enabled;
        if !enabled {
            self.settings.saved_sudo_password.clear();
            self.sudo_password_draft.clear();
        }
    }

    pub fn clear_saved_sudo_password(&mut self) {
        self.settings.save_sudo_password = false;
        self.settings.saved_sudo_password.clear();
        self.sudo_password_draft.clear();
    }

    /// Store a password in memory after the Settings page is saved.
    pub fn store_sudo_password(&mut self, password: String) {
        self.settings.save_sudo_password = true;
        self.settings.saved_sudo_password = password.clone();
        self.sudo_password_draft = password;
    }

    pub fn cancel_sudo_prompt(&mut self) {
        self.sudo_prompt = None;
    }

    /// Validate the modal input and queue an authenticated TUN attempt.
    pub fn begin_sudo_connection(&mut self, prompt: SudoPrompt) -> Result<bool, String> {
        if prompt.password.is_empty() {
            return Err(String::from("Enter your sudo password"));
        }
        if prompt.password.contains('\n') || prompt.password.contains('\r') {
            return Err(String::from("Password cannot contain a newline"));
        }
        let SudoPrompt {
            request,
            password,
            remember,
            ..
        } = prompt;
        let mut request = request;
        request.sudo_password = Some(password.clone());
        self.last_auth_request = Some(request.clone());
        if remember {
            self.settings.save_sudo_password = true;
            self.settings.saved_sudo_password = password.clone();
            self.sudo_password_draft = password;
        }
        self.begin_connection(request);
        Ok(remember)
    }

    /// sudo rejected the password. Clear the persisted value, notify, and
    /// reopen the modal for the same profile and mode.
    pub fn handle_sudo_auth_failed(&mut self) {
        let retry = self.last_auth_request.take();
        self.mark_disconnected();
        self.settings.save_sudo_password = false;
        self.settings.saved_sudo_password.clear();
        self.sudo_password_draft.clear();
        self.push_log(
            LogLevel::Error,
            "SUDO",
            "sudo rejected the password; saved credentials were cleared.",
        );
        self.notify(ToastKind::Error, "Incorrect sudo password");
        if let Some(mut request) = retry {
            request.sudo_password = None;
            if self.sudo_prompt.is_none() {
                self.sudo_prompt = Some(SudoPrompt {
                    request,
                    password: String::new(),
                    remember: false,
                    error: Some(String::from("Incorrect sudo password. Try again.")),
                    focus_requested: false,
                });
            }
        }
    }

    fn begin_connection(&mut self, request: ConnectionRequest) {
        self.begin_connection_with_session(request, false);
    }

    /// Enter Connecting for either a new user session or an automatic recovery.
    ///
    /// `preserve_session` keeps the monotonic user-session anchor and session
    /// totals across watchdog reconnects. A rebuilt route is still the same
    /// tunnel session from the user's point of view: wiping `connected_since`
    /// here made SESSION TIME jump back to `00:00:00` after a quiet recovery.
    fn begin_connection_with_session(
        &mut self,
        request: ConnectionRequest,
        preserve_session: bool,
    ) {
        let profile = request.profile.clone();
        self.status = ConnectionStatus::Connecting;
        self.stop_resume = None;
        self.stop_resume_connect = None;
        self.session_recovery_allowed = true;
        if !preserve_session {
            self.connected_since = None;
            self.session_uploaded = 0;
            self.session_downloaded = 0;
            self.traffic_history.clear();
            self.traffic_history
                .extend(std::iter::repeat_n((0.0, 0.0), 60));
            self.traffic_history_at = None;
        }
        self.upload_kbps = 0.0;
        self.download_kbps = 0.0;
        self.pending_disconnect = false;
        self.pending_hot_switch = None;
        self.running_profile_id = Some(profile.id);
        self.settings.selected_profile_id = Some(profile.id);
        self.running_local_port = Some(request.network.local_port);
        self.running_allow_lan = request.network.allow_lan;
        self.pending_connect = Some(request);
        self.push_log(
            LogLevel::Info,
            "CORE",
            format!(
                "Dialing {} over {} ({})",
                profile.endpoint(),
                profile.transport.display(),
                profile.protocol.label()
            ),
        );
        self.push_log(
            LogLevel::Debug,
            "CORE",
            format!("Security layer: {}", profile.security.display()),
        );
    }

    pub fn selected_profile(&self) -> Option<&Profile> {
        let id = self.selected_profile_id?;
        self.profiles.iter().find(|profile| profile.id == id)
    }

    pub fn selected_profile_cloned(&self) -> Option<Profile> {
        self.selected_profile().cloned()
    }

    pub fn select_profile(&mut self, id: u64) {
        if self.selected_profile_id == Some(id) {
            return;
        }
        if self.profiles.iter().any(|profile| profile.id == id) {
            self.selected_profile_id = Some(id);
            self.sync_selection_setting();
            // Moving away from a row aborts its in-flight single probe instead
            // of leaving the engine to finish a measurement the UI will drop.
            if self.ping.in_progress && self.ping.profile_id != Some(id) {
                self.ping_batch = None;
                self.pending_probe = Some(ProbeRequest::CancelProfileProbes);
                self.push_log(
                    LogLevel::Info,
                    "PING",
                    "Cancelling the previous profile ping",
                );
            }
            if self.ping.profile_id != Some(id) {
                if let Some(previous) = self.ping.profile_id {
                    self.ping_all.probing.remove(&previous);
                }
                self.reset_probe_telemetry();
            }
        }
    }

    fn reset_probe_telemetry(&mut self) {
        self.ping = PingState::default();
        self.ping_batch = None;
        self.probe_window.reset();
    }

    /// Monotonic change counter for the profile list and its searchable
    /// fields. The UI uses it to cache filtered rows without borrowing the
    /// state across the row callbacks.
    pub fn profile_revision(&self) -> u64 {
        self.profile_revision
    }

    /// Monotonic change counter for the log ring and its filters' output.
    pub fn log_revision(&self) -> u64 {
        self.log_revision
    }

    fn bump_profile_revision(&mut self) {
        self.profile_revision = self.profile_revision.wrapping_add(1);
    }

    /// Mirror the in-memory selection into the persisted settings and drop a
    /// last-connected ID whose profile no longer exists.
    fn sync_selection_setting(&mut self) {
        self.settings.selected_profile_id = self.selected_profile_id;
        if self
            .settings
            .last_connected_profile_id
            .is_some_and(|id| !self.profiles.iter().any(|profile| profile.id == id))
        {
            self.settings.last_connected_profile_id = None;
        }
    }

    pub fn allocate_profile_id(&mut self) -> u64 {
        let id = self.next_profile_id;
        self.next_profile_id = self.next_profile_id.saturating_add(1);
        id
    }

    pub fn save_profile(&mut self, profile: Profile, is_new: bool) {
        if is_new {
            self.selected_profile_id = Some(profile.id);
            self.sync_selection_setting();
            self.push_log(
                LogLevel::Success,
                "PROFILES",
                format!(
                    "Added profile {} ({})",
                    profile.display_name(),
                    profile.endpoint()
                ),
            );
            self.profiles.push(profile);
            self.bump_profile_revision();
        } else if let Some(existing) = self
            .profiles
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            *existing = profile.clone();
            self.bump_profile_revision();
            self.push_log(
                LogLevel::Info,
                "PROFILES",
                format!(
                    "Saved profile {} ({})",
                    profile.display_name(),
                    profile.endpoint()
                ),
            );
        }
    }

    /// Append profiles produced by a bulk tool, assigning fresh IDs and one
    /// group. Returns how many were added.
    ///
    /// The first profile becomes selected so Home and the Profiles page show
    /// the new group immediately after the caller persists the list.
    pub fn add_profiles_to_group(&mut self, mut profiles: Vec<Profile>, group: &str) -> usize {
        if profiles.is_empty() {
            return 0;
        }
        for profile in &mut profiles {
            profile.id = self.allocate_profile_id();
            profile.set_group(group);
        }
        let count = profiles.len();
        let group_name = profiles[0].group_name().to_owned();
        self.selected_profile_id = Some(profiles[0].id);
        self.profiles.extend(profiles);
        self.sync_selection_setting();
        self.bump_profile_revision();
        self.push_log(
            LogLevel::Success,
            "PROFILES",
            format!("Added {count} bulk-tested profile(s) to group {group_name}"),
        );
        count
    }

    /// Append profiles from a validated `.nr` archive or scanned QR payload.
    ///
    /// Exchange files never get to choose a live ID: each record receives a
    /// fresh local ID while its display name, saved group and every connection
    /// field round-trip unchanged. Returns the number of records added.
    pub fn add_imported_profiles(&mut self, mut profiles: Vec<Profile>) -> usize {
        if profiles.is_empty() {
            return 0;
        }
        for profile in &mut profiles {
            profile.id = self.allocate_profile_id();
        }
        let count = profiles.len();
        let first_id = profiles[0].id;
        self.selected_profile_id = Some(first_id);
        self.profiles.extend(profiles);
        self.sync_selection_setting();
        self.bump_profile_revision();
        self.push_log(
            LogLevel::Success,
            "PROFILES",
            format!("Imported {count} profile(s) from a NetRust profile file"),
        );
        count
    }

    /// Open the QR export modal for a profile, replacing any previous one.
    pub fn show_qr(&mut self, profile_id: u64, title: String, uri: String) {
        self.qr_request = Some(QrRequest {
            profile_id,
            title,
            uri,
        });
    }

    pub fn close_qr(&mut self) {
        self.qr_request = None;
    }

    pub fn delete_profile(&mut self, id: u64) {
        let Some(index) = self.profiles.iter().position(|profile| profile.id == id) else {
            return;
        };
        let removed = self.profiles.remove(index);
        self.bump_profile_revision();
        if self
            .qr_request
            .as_ref()
            .is_some_and(|qr| qr.profile_id == id)
        {
            self.qr_request = None;
        }
        self.ping_all.results.remove(&id);
        self.ping_all.probing.remove(&id);
        // Stop the tunnel when the deleted profile is the one being served, even
        // if the user selected a different row in the meantime; otherwise the
        // engine would keep relaying traffic for a profile that no longer exists.
        if self.running_profile_id == Some(id) {
            if self.status != ConnectionStatus::Disconnected {
                self.stop_connection();
            }
            self.running_profile_id = None;
        }
        if self.selected_profile_id == Some(id) {
            self.selected_profile_id = self.profiles.first().map(|profile| profile.id);
            self.ping = PingState::default();
        }
        self.sync_selection_setting();
        self.push_log(
            LogLevel::Warn,
            "PROFILES",
            format!(
                "Deleted profile {} ({})",
                removed.display_name(),
                removed.endpoint()
            ),
        );
    }

    pub fn start_connection(&mut self) {
        if self.sudo_prompt.is_some() {
            return;
        }
        let Some(profile) = self.selected_profile_cloned() else {
            self.notify(ToastKind::Warning, "Select a profile before connecting");
            self.push_log(LogLevel::Warn, "CORE", "No profile selected");
            return;
        };
        if self.status != ConnectionStatus::Disconnected {
            return;
        }
        let routing_plan = self.compiled_routing();
        let mut request = ConnectionRequest {
            profile,
            mode: self.mode,
            network: NetworkOptions::from_settings(&self.settings),
            routing_plan,
            sudo_password: None,
        };
        if request.mode == ConnectionMode::Tun && crate::core::tun_mode::sudo_required() {
            if let Some(password) = self.saved_sudo_password().map(str::to_owned) {
                request.sudo_password = Some(password);
                self.last_auth_request = Some(request.clone());
                self.push_log(
                    LogLevel::Info,
                    "SUDO",
                    "Using the saved sudo password for TUN mode.",
                );
            } else {
                self.sudo_prompt = Some(SudoPrompt {
                    request,
                    password: String::new(),
                    remember: self.settings.save_sudo_password,
                    error: None,
                    focus_requested: false,
                });
                self.push_log(
                    LogLevel::Info,
                    "SUDO",
                    "Administrator authentication required for TUN mode.",
                );
                return;
            }
        }
        self.begin_connection(request);
    }

    pub fn stop_connection(&mut self) {
        // An explicit stop is final: the session watchdog must not interpret
        // the resulting Disconnected event as a crash and reconnect.
        self.session_recovery_allowed = false;
        self.stop_connection_for_recovery();
    }

    /// Stop the live route without changing the user's connection intent.
    ///
    /// The session watchdog calls this before a reconnect so the engine tears
    /// down the stale listener/TUN while the recovered request remains armed.
    pub fn interrupt_connection_for_recovery(&mut self) {
        self.stop_connection_for_recovery();
    }

    /// Whether an unexpected disconnect may be recovered automatically.
    pub fn session_recovery_allowed(&self) -> bool {
        self.session_recovery_allowed
    }

    /// Re-enter the normal connect path with a request captured earlier. The
    /// profile must still exist; a deleted profile fails closed instead of
    /// dialing a stale credential.
    pub fn resume_connection(&mut self, request: ConnectionRequest) -> bool {
        if !self
            .profiles
            .iter()
            .any(|profile| profile.id == request.profile.id)
        {
            self.push_log(
                LogLevel::Warn,
                "WATCHDOG",
                "The active profile was removed; automatic recovery stopped",
            );
            self.notify(ToastKind::Warning, "Active profile was removed");
            return false;
        }
        // The watchdog is recovering the same user session. Keep the
        // monotonic SESSION TIME anchor and accumulated session totals.
        self.begin_connection_with_session(request, true);
        true
    }

    fn stop_connection_for_recovery(&mut self) {
        if matches!(
            self.status,
            ConnectionStatus::Disconnected | ConnectionStatus::Disconnecting
        ) {
            return;
        }
        self.stop_resume_connect = self.pending_connect.take();
        self.last_auth_request = None;
        self.pending_disconnect = true;
        self.stop_resume = Some(self.status);
        match self.status {
            ConnectionStatus::Disconnected | ConnectionStatus::Disconnecting => {}
            ConnectionStatus::Connecting => {
                self.push_log(LogLevel::Warn, "CORE", "Cancelling the connection attempt");
            }
            ConnectionStatus::Connected => {
                self.push_log(
                    LogLevel::Info,
                    "CORE",
                    "Closing the tunnel; session totals retained",
                );
            }
        }
        // Publish STOPPING before the engine command leaves the queue. The
        // next frame renders the cancel state instead of leaving the START
        // controller live until the route teardown completes.
        self.status = ConnectionStatus::Disconnecting;
    }

    /// Undo the optimistic STOPPING state when the bounded engine queue
    /// rejected the disconnect command. Without this the UI would stay on
    /// Stopping with no pending command to finish it.
    pub fn restore_after_failed_stop(&mut self) {
        if self.status == ConnectionStatus::Disconnecting {
            self.status = self
                .stop_resume
                .take()
                .unwrap_or(ConnectionStatus::Connected);
            if self.status == ConnectionStatus::Connecting {
                self.pending_connect = self.stop_resume_connect.take();
            } else {
                self.stop_resume_connect = None;
            }
        }
    }

    pub fn toggle_connection(&mut self) {
        if self.status == ConnectionStatus::Disconnected {
            self.start_connection();
        } else {
            self.stop_connection();
        }
    }

    /// Queue the automatic startup connection when the preference is on and a
    /// valid profile is selected.
    ///
    /// Returns true when a connection was queued. In TUN mode on a non-root
    /// Linux process this opens the normal sudo prompt instead, which is the
    /// honest equivalent of "trigger the connection". Nothing is dialed here:
    /// the engine receives the request through the usual pending-command path.
    pub fn auto_connect_on_startup(&mut self) -> bool {
        if !self.settings.auto_connect_on_startup {
            return false;
        }
        let Some(id) = self.selected_profile_id else {
            return false;
        };
        if !self.profiles.iter().any(|profile| profile.id == id) {
            return false;
        }
        if self.status != ConnectionStatus::Disconnected || self.pending_connect.is_some() {
            return false;
        }
        // Honor the persisted mode even if settings were applied without the
        // setter (for example a future migration path).
        self.mode = self.settings.connection_mode;
        self.start_connection();
        self.pending_connect.is_some() || self.sudo_prompt.is_some()
    }

    pub fn set_mode(&mut self, mode: ConnectionMode) {
        if self.mode == mode {
            return;
        }
        if self.sudo_prompt.is_some() {
            self.notify(
                ToastKind::Warning,
                "Finish the sudo prompt before changing mode",
            );
            return;
        }
        if self.status != ConnectionStatus::Disconnected {
            self.notify(
                ToastKind::Warning,
                "Stop the connection before changing mode",
            );
            return;
        }
        self.mode = mode;
        self.settings.connection_mode = mode;
        self.push_log(
            LogLevel::Info,
            "NETWORK",
            format!("Traffic mode set to {}", mode.label()),
        );
    }

    pub fn set_system_proxy(&mut self, enabled: bool) {
        if self.system_proxy == enabled {
            return;
        }
        self.system_proxy = enabled;
        self.settings.auto_set_system_proxy = enabled;
        if enabled {
            self.push_log(
                LogLevel::Info,
                "SYSTEM",
                format!(
                    "System proxy enabled; HTTP/SOCKS5 127.0.0.1:{} will be used while connected",
                    self.settings.effective_listener_port()
                ),
            );
        } else {
            self.push_log(LogLevel::Info, "SYSTEM", "System proxy disabled");
        }
    }

    pub fn request_clipboard_import(&mut self) {
        self.clipboard_import_pending = true;
        self.clipboard_requested_at = Some(Instant::now());
        self.push_log(
            LogLevel::Debug,
            "PROFILES",
            "Reading profile URI from clipboard",
        );
    }

    /// Begin a clipboard import from the global Ctrl+V shortcut. Returns false
    /// when an import is already waiting for the OS paste event so repeated
    /// shortcuts cannot queue prompt loops or double-import the same text.
    pub fn begin_clipboard_import_shortcut(&mut self) -> bool {
        if self.clipboard_import_pending {
            return false;
        }
        self.request_clipboard_import();
        true
    }

    /// Import every server in a pasted block, one URI per line.
    ///
    /// Valid lines are added to `group` (blank means ungrouped) and each bad
    /// line is reported with its line number without discarding the rest. The
    /// result is mirrored into [`BulkImportForm`] for the modal's summary.
    pub fn import_profiles(&mut self, text: &str, group: &str) -> BulkImportSummary {
        let report = crate::parser::parse_profiles(text);
        let mut imported = Vec::with_capacity(report.profiles.len());
        for mut profile in report.profiles {
            profile.id = self.allocate_profile_id();
            let cleaned = clean_display_name(&profile.name);
            if !cleaned.is_empty() {
                profile.name = cleaned;
            }
            profile.set_group(group);
            imported.push(profile);
        }
        let summary = BulkImportSummary {
            imported: imported.len(),
            failed: report.errors.len(),
            skipped: report.skipped,
        };
        let group_name = {
            let trimmed = group.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE_GROUP) {
                String::from(DEFAULT_PROFILE_GROUP)
            } else {
                trimmed.to_owned()
            }
        };
        if let Some(first) = imported.first() {
            self.selected_profile_id = Some(first.id);
        }
        if !imported.is_empty() {
            self.profiles.extend(imported);
            self.sync_selection_setting();
            self.bump_profile_revision();
        }
        if summary.imported > 0 {
            self.push_log(
                LogLevel::Success,
                "PROFILES",
                format!(
                    "Imported {} server(s) into group {group_name}",
                    summary.imported
                ),
            );
        }
        // Report the first few bad lines and summarize the rest so one huge
        // paste cannot flood the log ring.
        const MAX_REPORTED_ERRORS: usize = 10;
        for error in report.errors.iter().take(MAX_REPORTED_ERRORS) {
            self.push_log(LogLevel::Error, "PROFILES", error.describe());
        }
        if report.errors.len() > MAX_REPORTED_ERRORS {
            self.push_log(
                LogLevel::Error,
                "PROFILES",
                format!(
                    "{} more line(s) failed to parse",
                    report.errors.len() - MAX_REPORTED_ERRORS
                ),
            );
        }
        let mut summary_text = format!("Imported {} server(s)", summary.imported);
        if summary.failed > 0 {
            let _ = write!(summary_text, "; {} line(s) failed", summary.failed);
        }
        if summary.imported > 0 {
            self.notify(ToastKind::Success, summary_text.clone());
        } else if summary.failed > 0 {
            self.notify(ToastKind::Error, String::from("No valid server URI found"));
        }
        self.import.summary = Some(summary_text);
        self.import.errors = report.errors.iter().map(|e| e.describe()).collect();
        summary
    }

    /// Import a clipboard block into the group currently selected in the
    /// import form. Returns whether anything was added.
    pub fn complete_clipboard_import(&mut self, text: &str) -> bool {
        self.clipboard_import_pending = false;
        self.clipboard_requested_at = None;
        let group = self.import.group.clone();
        let summary = self.import_profiles(text, &group);
        if summary.imported == 1 {
            let name = self
                .profiles
                .last()
                .map(|profile| profile.name.chars().take(64).collect::<String>())
                .unwrap_or_default();
            self.notify(ToastKind::Success, format!("Imported 1 profile: {name}"));
        } else if summary.imported > 1 {
            self.notify(
                ToastKind::Success,
                format!("Imported {} profiles", summary.imported),
            );
        } else {
            self.notify(
                ToastKind::Warning,
                "Clipboard did not contain a supported profile",
            );
        }
        summary.imported > 0
    }

    pub fn open_bulk_import(&mut self) {
        self.import.open = true;
        self.import.summary = None;
        self.import.errors.clear();
    }

    pub fn close_bulk_import(&mut self) {
        self.import.open = false;
        // Cancelling or dismissing the modal discards the draft, so reopening
        // it never shows a stale paste or a previous per-line error list.
        self.import.text.clear();
        self.import.group.clear();
        self.import.summary = None;
        self.import.errors.clear();
    }

    /// Number of saved profiles inside `group`.
    pub fn profiles_in_group(&self, group: &str) -> usize {
        self.profiles
            .iter()
            .filter(|profile| profile.group_name() == group)
            .count()
    }

    /// Rename `from` to `to` for every profile in that group.
    pub fn rename_group(&mut self, from: &str, to: &str) {
        let mut moved = 0usize;
        for profile in self.profiles.iter_mut() {
            if profile.group_name() == from {
                profile.set_group(to);
                moved += 1;
            }
        }
        if moved == 0 {
            return;
        }
        self.bump_profile_revision();
        let mut target = Profile::new(0, Protocol::Vless, "", "", 1);
        target.set_group(to);
        self.push_log(
            LogLevel::Info,
            "PROFILES",
            format!(
                "Renamed group {from} to {} ({moved} profile(s))",
                target.group_name()
            ),
        );
    }

    /// Delete every profile in `group`.
    pub fn delete_group(&mut self, group: &str) {
        let removed_ids: Vec<u64> = self
            .profiles
            .iter()
            .filter(|profile| profile.group_name() == group)
            .map(|profile| profile.id)
            .collect();
        if removed_ids.is_empty() {
            return;
        }
        self.profiles
            .retain(|profile| profile.group_name() != group);
        self.bump_profile_revision();
        if let Some(qr) = self.qr_request.as_ref()
            && removed_ids.contains(&qr.profile_id)
        {
            self.qr_request = None;
        }
        for id in &removed_ids {
            self.ping_all.results.remove(id);
            self.ping_all.probing.remove(id);
        }
        // Only the profile the engine is actually serving may stop the tunnel.
        // Deleting the selected row is not enough: the running route can be a
        // different profile, and stopping it there would kill an unrelated
        // VPN session. Conversely, a running profile in this group must be
        // stopped even when another row is selected, or the engine would keep
        // relaying traffic for a profile that no longer exists.
        if self
            .running_profile_id
            .is_some_and(|id| removed_ids.contains(&id))
        {
            if self.status != ConnectionStatus::Disconnected {
                self.stop_connection();
            }
            self.running_profile_id = None;
        }
        if self
            .selected_profile_id
            .is_some_and(|id| removed_ids.contains(&id))
        {
            self.selected_profile_id = self.profiles.first().map(|profile| profile.id);
            self.ping = PingState::default();
        }
        self.sync_selection_setting();
        self.push_log(
            LogLevel::Warn,
            "PROFILES",
            format!("Deleted group {group} ({} profile(s))", removed_ids.len()),
        );
        self.notify(
            ToastKind::Success,
            format!("Deleted {} profile(s)", removed_ids.len()),
        );
    }

    pub fn start_ping(&mut self) {
        let Some(profile) = self.selected_profile_cloned() else {
            self.notify(ToastKind::Warning, "Select a profile to ping");
            return;
        };
        self.start_single_ping(profile);
    }

    /// Ping one row by id without selecting it.
    ///
    /// The result and probing marker are keyed by that id in `ping_all`, so the
    /// badge on exactly that card updates and no other profile is touched.
    pub fn start_ping_profile(&mut self, profile_id: u64) {
        let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
            .cloned()
        else {
            self.notify(ToastKind::Warning, "That profile no longer exists");
            return;
        };
        self.start_single_ping(profile);
    }

    fn start_single_ping(&mut self, profile: Profile) {
        if self.ping.in_progress {
            self.notify(
                ToastKind::Warning,
                "Wait for the current profile ping to finish",
            );
            return;
        }
        if self.ping_all.in_progress {
            self.notify(
                ToastKind::Warning,
                "Cancel the running bulk ping before pinging one profile",
            );
            return;
        }
        let batch = self.allocate_probe_batch();
        self.ping_all.results.remove(&profile.id);
        self.ping_all.probing.insert(profile.id);
        self.ping = PingState {
            in_progress: true,
            result: None,
            profile_id: Some(profile.id),
        };
        self.ping_batch = Some(batch);
        self.pending_probe = Some(ProbeRequest::Profiles {
            batch,
            kind: ProbeKind::Single,
            targets: vec![ProbeTarget {
                profile_id: profile.id,
                profile: profile.clone(),
                via_listener: self.probe_listener_port(profile.id),
            }],
        });
        self.push_log(
            LogLevel::Info,
            "PING",
            format!("Measuring steady-state RTT to {}", profile.endpoint()),
        );
    }

    /// Probe every saved endpoint concurrently. The engine bounds the fan-out
    /// to [`PROBE_CONCURRENCY`] in-flight RTT probes and cancels the previous
    /// batch.
    pub fn start_ping_all(&mut self) {
        let targets = self
            .profiles
            .iter()
            .map(|profile| ProbeTarget {
                profile_id: profile.id,
                profile: profile.clone(),
                via_listener: self.probe_listener_port(profile.id),
            })
            .collect();
        self.start_profile_probes(targets, String::from("saved endpoints"));
    }

    /// Ping every saved profile in `group`, sharing the ping-all result map.
    pub fn start_ping_group(&mut self, group: &str) {
        let targets = self
            .profiles
            .iter()
            .filter(|profile| profile.group_name() == group)
            .map(|profile| ProbeTarget {
                profile_id: profile.id,
                profile: profile.clone(),
                via_listener: self.probe_listener_port(profile.id),
            })
            .collect::<Vec<_>>();
        if targets.is_empty() {
            self.notify(
                ToastKind::Warning,
                format!("Group {group} has no saved profiles"),
            );
            return;
        }
        self.start_profile_probes(targets, format!("profiles in group {group}"));
    }

    fn start_profile_probes(&mut self, targets: Vec<ProbeTarget>, subject: String) {
        if self.ping_all.in_progress {
            return;
        }
        if self.ping.in_progress {
            self.notify(
                ToastKind::Warning,
                "Wait for the selected profile ping to finish",
            );
            return;
        }
        if targets.is_empty() {
            self.notify(ToastKind::Warning, "Add a profile before testing");
            return;
        }
        let batch = self.allocate_probe_batch();
        let count = targets.len();
        // Reset only the ids in this batch. Readings from other groups stay in
        // the map, and the probing markers make only these rows show "... ms".
        let probing: BTreeSet<u64> = targets.iter().map(|target| target.profile_id).collect();
        for profile_id in &probing {
            self.ping_all.results.remove(profile_id);
        }
        self.ping_all.in_progress = true;
        self.ping_all.probing = probing;
        self.ping_all_batch = Some(batch);
        self.pending_probe = Some(ProbeRequest::Profiles {
            batch,
            kind: ProbeKind::All,
            targets,
        });
        self.push_log(
            LogLevel::Info,
            "PING",
            format!(
                "Measuring steady-state RTT for {count} {subject} with up to {PROBE_CONCURRENCY} concurrent probes"
            ),
        );
    }

    pub fn cancel_profile_probes(&mut self) {
        if !self.ping.in_progress && !self.ping_all.in_progress {
            return;
        }
        self.ping.in_progress = false;
        self.ping_batch = None;
        self.ping_all.in_progress = false;
        self.ping_all.probing.clear();
        self.ping_all_batch = None;
        self.pending_probe = Some(ProbeRequest::CancelProfileProbes);
        self.push_log(LogLevel::Info, "PING", "Cancelling latency probes");
    }

    pub fn start_host_check(&mut self) {
        if self.host_check.checking {
            return;
        }
        let target = self.host_check.target.trim().to_string();
        if target.is_empty() {
            self.host_check.error = Some(String::from("Enter a URL or SNI host first"));
            self.notify(ToastKind::Warning, "Enter a URL or SNI host first");
            return;
        }
        let batch = self.allocate_probe_batch();
        self.host_check.target = target.clone();
        self.host_check.error = None;
        self.host_check.result = None;
        self.host_check.checking = true;
        self.host_check_batch = Some(batch);
        self.pending_probe = Some(ProbeRequest::HostCheck {
            batch,
            target,
            mode: self.host_check.mode,
            proxy_port: self.active_listener_port(),
        });
        self.push_log(
            LogLevel::Info,
            "CHECK",
            format!(
                "Running a HEAD host check via {}",
                self.host_check.mode.label()
            ),
        );
    }

    /// Cancel a running host check. The engine aborts the batch and any
    /// in-flight connection; a late completion is ignored by its batch id.
    pub fn cancel_host_check(&mut self) {
        if !self.host_check.checking {
            return;
        }
        self.host_check.checking = false;
        self.host_check_batch = None;
        self.pending_probe = Some(ProbeRequest::CancelHostCheck);
        self.push_log(LogLevel::Info, "CHECK", "Cancelling the host check");
    }

    pub fn take_pending_probe(&mut self) -> Option<ProbeRequest> {
        self.pending_probe.take()
    }

    pub fn fail_probe_request(&mut self, request: &ProbeRequest) {
        match request {
            ProbeRequest::Profiles {
                batch,
                kind: ProbeKind::Single,
                ..
            } if self.ping_batch == Some(*batch) => {
                let outcome =
                    ProbeOutcome::Unreachable(String::from("engine command queue is full"));
                self.ping.in_progress = false;
                self.ping.result = Some(outcome.clone());
                self.probe_window.record(None);
                if let Some(profile_id) = self.ping.profile_id {
                    self.ping_all.results.insert(profile_id, outcome);
                    self.ping_all.probing.remove(&profile_id);
                }
                self.ping_batch = None;
                self.push_log(
                    LogLevel::Error,
                    "PING",
                    "Probe was not dispatched: engine command queue is full",
                );
            }
            ProbeRequest::Profiles {
                batch,
                kind: ProbeKind::All,
                ..
            } if self.ping_all_batch == Some(*batch) => {
                self.ping_all.in_progress = false;
                self.ping_all.probing.clear();
                self.ping_all_batch = None;
                self.push_log(
                    LogLevel::Error,
                    "PING",
                    "Test All was not dispatched: engine command queue is full",
                );
            }
            ProbeRequest::HostCheck { batch, .. } if self.host_check_batch == Some(*batch) => {
                self.host_check.checking = false;
                self.host_check_batch = None;
                self.host_check.error = Some(String::from("engine command queue is full"));
                self.push_log(
                    LogLevel::Error,
                    "CHECK",
                    "Host check was not dispatched: engine command queue is full",
                );
            }
            ProbeRequest::CancelProfileProbes
            | ProbeRequest::CancelHostCheck
            | ProbeRequest::Profiles { .. }
            | ProbeRequest::HostCheck { .. } => {}
        }
    }

    /// Latest single-profile RTT in milliseconds, if a probe succeeded.
    pub fn latest_probe_latency_ms(&self) -> Option<u32> {
        self.ping.result.as_ref().and_then(ProbeOutcome::latency)
    }

    /// Mean absolute difference between consecutive recent probe samples.
    pub fn probe_jitter_ms(&self) -> Option<u32> {
        self.probe_window.jitter_ms()
    }

    /// Failed single-profile probes as a whole percentage, if any ran.
    pub fn probe_loss_pct(&self) -> Option<u8> {
        self.probe_window.loss_pct()
    }

    pub fn apply_probe_result(&mut self, batch: u64, profile_id: u64, outcome: ProbeOutcome) {
        if self.ping_batch == Some(batch) && self.ping.profile_id == Some(profile_id) {
            let level = if outcome.latency().is_some() {
                LogLevel::Success
            } else {
                LogLevel::Warn
            };
            self.probe_window.record(outcome.latency());
            self.ping.result = Some(outcome.clone());
            self.ping.in_progress = false;
            self.ping_batch = None;
            // Single-profile pings feed the same per-id map the list renders,
            // so the card badge updates without waiting for a group probe.
            self.ping_all.results.insert(profile_id, outcome.clone());
            self.ping_all.probing.remove(&profile_id);
            let name = self
                .profiles
                .iter()
                .find(|profile| profile.id == profile_id)
                .map(|profile| profile.display_name())
                .unwrap_or_else(|| format!("profile {profile_id}"));
            self.push_log(level, "PING", format!("{}: {}", name, outcome.summary()));
        }
        if self.ping_all_batch == Some(batch) {
            self.ping_all.results.insert(profile_id, outcome);
            self.ping_all.probing.remove(&profile_id);
        }
    }

    pub fn apply_probe_finished(
        &mut self,
        batch: u64,
        kind: ProbeKind,
        total: usize,
        completed: usize,
        failed: usize,
        cancelled: bool,
    ) {
        match kind {
            ProbeKind::Single if self.ping_batch == Some(batch) => {
                if failed > 0 && self.ping.result.is_none() {
                    self.ping.result =
                        Some(ProbeOutcome::Unreachable(String::from("probe task failed")));
                    self.probe_window.record(None);
                }
                if let Some(profile_id) = self.ping.profile_id {
                    if let Some(outcome) = self.ping.result.clone() {
                        self.ping_all.results.insert(profile_id, outcome);
                    }
                    self.ping_all.probing.remove(&profile_id);
                }
                self.ping.in_progress = false;
                self.ping_batch = None;
            }
            ProbeKind::All if self.ping_all_batch == Some(batch) => {
                self.ping_all.in_progress = false;
                self.ping_all.probing.clear();
                self.ping_all_batch = None;
                let (level, message) = if cancelled {
                    (
                        LogLevel::Warn,
                        format!("Test All cancelled after {completed} of {total} probes"),
                    )
                } else if failed == 0 {
                    (
                        LogLevel::Success,
                        format!("Test All finished: {completed} of {total} endpoints reachable"),
                    )
                } else {
                    (
                        LogLevel::Warn,
                        format!(
                            "Test All finished: {completed} of {total} probed, {failed} unreachable or timed out"
                        ),
                    )
                };
                self.push_log(level, "PING", message);
            }
            ProbeKind::Single | ProbeKind::All => {}
        }
    }

    pub fn apply_host_check(&mut self, batch: u64, result: Result<HostCheckResult, String>) {
        if self.host_check_batch != Some(batch) {
            return;
        }
        self.host_check.checking = false;
        self.host_check_batch = None;
        match result {
            Ok(result) => {
                self.push_log(
                    LogLevel::Success,
                    "CHECK",
                    format!(
                        "Host check via {} returned {} in {} ms",
                        result.mode.label(),
                        result.status_text,
                        result.elapsed_ms
                    ),
                );
                self.host_check.result = Some(result);
            }
            Err(error) => {
                self.push_log(
                    LogLevel::Warn,
                    "CHECK",
                    format!("Host check failed: {error}"),
                );
                self.host_check.error = Some(error);
            }
        }
    }

    fn allocate_probe_batch(&mut self) -> u64 {
        self.next_probe_batch = self.next_probe_batch.wrapping_add(1);
        if self.next_probe_batch == 0 {
            self.next_probe_batch = 1;
        }
        self.next_probe_batch
    }

    pub fn push_log(&mut self, level: LogLevel, target: &'static str, message: impl Into<String>) {
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry {
            time_secs: clock_now_secs(),
            level,
            target,
            message: bounded_log_message(message.into()),
        });
        self.log_revision = self.log_revision.wrapping_add(1);
    }

    /// Clear the ring and invalidate the viewer cache in one step. The desktop
    /// page must not mutate `logs` directly or a same-length refill could be
    /// mistaken for the old buffer.
    pub fn clear_logs(&mut self) {
        self.logs.clear();
        self.log_revision = self.log_revision.wrapping_add(1);
    }

    pub fn notify(&mut self, kind: ToastKind, message: impl Into<String>) {
        self.toast = Some(Toast {
            kind,
            message: message.into(),
            until: Instant::now() + Duration::from_secs(3),
        });
    }

    pub fn session_duration(&self) -> Duration {
        self.session_duration_at(Instant::now())
    }

    /// Elapsed time since the user tunnel session started, measured from the
    /// monotonic anchor rather than accumulated UI ticks. `now` is injectable
    /// so long-uptime tests can cover multiple hours and day rollovers without
    /// sleeping. Soft route rebuilds never replace this anchor.
    pub fn session_duration_at(&self, now: Instant) -> Duration {
        self.connected_since
            .map(|started| now.saturating_duration_since(started))
            .unwrap_or_default()
    }

    /// Whether a spinner or timeout animation is active and needs repaint.
    /// Static states such as "connected" or an open sudo prompt are scheduled
    /// separately by the UI.
    pub fn is_busy(&self) -> bool {
        self.status.is_busy()
            || self.ping.in_progress
            || self.ping_all.in_progress
            || self.host_check.checking
            || self.clipboard_import_pending
    }

    pub fn clipboard_text(&self) -> String {
        let mut text = String::with_capacity(self.logs.len() * 96);
        for entry in &self.logs {
            if !text.is_empty() {
                text.push('\n');
            }
            entry.write_formatted(&mut text);
        }
        text
    }

    pub fn tick(&mut self) {
        let now = Instant::now();

        if self.status == ConnectionStatus::Connected {
            let stale = self
                .last_traffic_at
                .is_none_or(|last| now.saturating_duration_since(last) > Duration::from_secs(2));
            if stale {
                self.upload_kbps = 0.0;
                self.download_kbps = 0.0;
            }
        } else {
            self.upload_kbps = 0.0;
            self.download_kbps = 0.0;
        }

        self.sample_traffic_history(now);

        if self.clipboard_import_pending
            && self.clipboard_requested_at.is_some_and(|requested| {
                now.saturating_duration_since(requested) > Duration::from_secs(2)
            })
        {
            self.clipboard_import_pending = false;
            self.clipboard_requested_at = None;
            self.push_log(LogLevel::Warn, "PROFILES", "Clipboard did not contain text");
            self.notify(ToastKind::Warning, "Clipboard is empty or unavailable");
        }

        if self.toast.as_ref().is_some_and(|toast| now >= toast.until) {
            self.toast = None;
        }
    }

    pub fn take_pending_connection(&mut self) -> Option<ConnectionRequest> {
        self.pending_connect.take()
    }

    /// Queue a live profile swap while connected. The engine keeps the TUN,
    /// VpnService descriptor, and loopback listener alive; existing flows drain
    /// on the old upstream and new flows use the replacement.
    pub fn switch_profile_live(&mut self, id: u64) -> bool {
        if self.status != ConnectionStatus::Connected
            || self.running_profile_id == Some(id)
            || self.pending_hot_switch.is_some()
        {
            return false;
        }
        let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
        else {
            return false;
        };
        self.hot_switch_previous_running = self.running_profile_id;
        self.hot_switch_previous_selected = self.settings.selected_profile_id;
        self.select_profile(id);
        self.switching_profile_id = Some(id);
        let routing_plan = self.compiled_routing();
        let request = ConnectionRequest {
            profile: profile.clone(),
            mode: self.mode,
            network: NetworkOptions::from_settings(&self.settings),
            routing_plan,
            sudo_password: None,
        };
        self.running_profile_id = Some(id);
        self.pending_hot_switch = Some(request);
        self.push_log(
            LogLevel::Info,
            "CORE",
            format!(
                "Switching upstream profile live ({}, {})",
                profile.protocol.label(),
                profile.transport.display()
            ),
        );
        true
    }

    pub fn take_pending_hot_switch(&mut self) -> Option<ConnectionRequest> {
        self.pending_hot_switch.take()
    }

    pub fn finish_hot_switch(&mut self) {
        if let Some(id) = self.switching_profile_id.take() {
            self.running_profile_id = Some(id);
        }
        // Telemetry belongs to the previous upstream; clear stale PING /
        // JITTER / LOSS values so the new profile starts from a clean state.
        self.reset_probe_telemetry();
        self.hot_switch_previous_running = None;
        self.hot_switch_previous_selected = None;
    }

    pub fn fail_hot_switch(&mut self) {
        if self.switching_profile_id.take().is_some() {
            self.running_profile_id = self.hot_switch_previous_running;
            if let Some(previous) = self.hot_switch_previous_selected {
                self.select_profile(previous);
            }
        }
        self.hot_switch_previous_running = None;
        self.hot_switch_previous_selected = None;
        self.pending_hot_switch = None;
    }

    pub fn take_pending_disconnect(&mut self) -> bool {
        let pending = self.pending_disconnect;
        self.pending_disconnect = false;
        pending
    }

    pub fn mark_connected(&mut self) {
        let local_port = self
            .running_local_port
            .unwrap_or_else(|| self.settings.effective_listener_port());
        self.mark_connected_on_port(local_port);
    }

    /// Mark the route connected and record the listener port that actually
    /// bound. The configured port may have been unavailable (WinNAT excluded
    /// range or an address in use), so the system-proxy setter and probes must
    /// consume this value rather than the settings port.
    pub fn mark_connected_on_port(&mut self, local_port: u16) {
        let now = Instant::now();
        // A route rebuild emits Connected again while the user's tunnel
        // session is still alive. The session anchor, totals and chart history
        // belong to that user session, not to one upstream route generation.
        let new_session = self.connected_since.is_none();
        self.status = ConnectionStatus::Connected;
        self.running_local_port = Some(local_port);
        self.stop_resume = None;
        self.stop_resume_connect = None;
        if let Some(id) = self.running_profile_id {
            self.settings.last_connected_profile_id = Some(id);
        }
        if new_session {
            self.connected_since = Some(now);
            self.traffic_history.clear();
            self.traffic_history
                .extend(std::iter::repeat_n((0.0, 0.0), 60));
            self.traffic_history_at = None;
        }
        self.last_traffic_at = Some(now);
        self.upload_kbps = 0.0;
        self.download_kbps = 0.0;
        self.last_auth_request = None;
    }

    pub fn mark_disconnected(&mut self) {
        self.mark_route_disconnected();
        self.connected_since = None;
    }

    /// Tear down the route view while keeping the user's session anchor and
    /// totals for automatic recovery. The anchor is cleared only by an explicit
    /// stop, a new manual connection, or terminal failure.
    pub fn mark_disconnected_preserving_session(&mut self) {
        self.mark_route_disconnected();
    }

    fn mark_route_disconnected(&mut self) {
        self.status = ConnectionStatus::Disconnected;
        self.pending_hot_switch = None;
        self.switching_profile_id = None;
        self.hot_switch_previous_running = None;
        self.hot_switch_previous_selected = None;
        self.stop_resume = None;
        self.stop_resume_connect = None;
        self.running_profile_id = None;
        self.running_local_port = None;
        self.running_allow_lan = false;
        self.last_traffic_at = None;
        self.upload_kbps = 0.0;
        self.download_kbps = 0.0;
        self.last_auth_request = None;
    }

    pub fn mark_failed(&mut self, message: String) {
        self.mark_disconnected();
        self.push_log(LogLevel::Error, "CORE", message.clone());
        self.notify(ToastKind::Error, message);
    }

    /// Surface a route failure that the watchdog is about to recover without
    /// ending the user's session or wiping SESSION TIME.
    pub fn mark_failed_preserving_session(&mut self, message: String) {
        self.mark_disconnected_preserving_session();
        self.push_log(LogLevel::Error, "CORE", message.clone());
        self.notify(ToastKind::Warning, "Tunnel interrupted; recovering session");
    }

    /// Mirror the core/daemon app-lifetime traffic snapshot into the UI.
    ///
    /// The daemon owns the accumulator, so a reopened `--ui` window receives
    /// the exact totals accumulated while the window was closed. This never
    /// resets the values: only a full Quit/process exit starts them from zero.
    pub fn apply_lifetime_traffic(&mut self, snapshot: LifetimeTrafficSnapshot) {
        self.lifetime = snapshot;
    }

    pub fn apply_traffic(
        &mut self,
        uploaded: u64,
        downloaded: u64,
        upload_kbps: f32,
        download_kbps: f32,
    ) {
        if self.status != ConnectionStatus::Connected {
            return;
        }
        self.session_uploaded = self.session_uploaded.saturating_add(uploaded);
        self.session_downloaded = self.session_downloaded.saturating_add(downloaded);

        // Derive the instantaneous rate from the monotonic sample interval
        // instead of trusting a wall-clock cadence. The engine's deltas are
        // cumulative since the last queued sample, so a dropped event widens
        // the interval instead of losing bytes. A light EMA keeps the label
        // readable without lagging a real burst by more than one tick.
        let now = Instant::now();
        let elapsed = self
            .last_traffic_at
            .map(|last| now.saturating_duration_since(last))
            .unwrap_or_default();
        let elapsed_secs = elapsed.as_secs_f64();
        let (instant_up, instant_down) = if elapsed_secs >= 0.05 {
            (
                uploaded as f64 / elapsed_secs,
                downloaded as f64 / elapsed_secs,
            )
        } else {
            (
                f64::from(upload_kbps) * 1024.0,
                f64::from(download_kbps) * 1024.0,
            )
        };
        let previous_up = f64::from(self.upload_kbps) * 1024.0;
        let previous_down = f64::from(self.download_kbps) * 1024.0;
        let smooth = |instant: f64, previous: f64| {
            if previous > 0.0 && elapsed <= Duration::from_secs(2) {
                0.65 * instant + 0.35 * previous
            } else {
                instant
            }
        };
        self.upload_kbps = (smooth(instant_up, previous_up) / 1024.0).max(0.0) as f32;
        self.download_kbps = (smooth(instant_down, previous_down) / 1024.0).max(0.0) as f32;
        self.last_traffic_at = Some(now);
    }

    fn sample_traffic_history(&mut self, now: Instant) {
        let Some(last) = self.traffic_history_at else {
            self.traffic_history_at = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed < Duration::from_secs(1) {
            return;
        }
        let steps = (elapsed.as_secs() as usize).clamp(1, 60);
        let live = (self.status == ConnectionStatus::Connected).then(|| {
            (
                f64::from(self.download_kbps) * 1024.0,
                f64::from(self.upload_kbps) * 1024.0,
            )
        });
        for _ in 0..steps {
            let sample = if let Some(live) = live {
                live
            } else {
                let (last_download, last_upload) =
                    self.traffic_history.back().copied().unwrap_or((0.0, 0.0));
                (decay_bps(last_download), decay_bps(last_upload))
            };
            if self.traffic_history.len() >= 60 {
                self.traffic_history.pop_front();
            }
            self.traffic_history.push_back(sample);
        }
        self.traffic_history_at = Some(now);
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Cap one log line so a hostile peer cannot grow the 1,000-entry ring without
/// bound (for example a proxy returning a 16 KiB status line).
fn bounded_log_message(mut message: String) -> String {
    if let Some((index, _)) = message.char_indices().nth(MAX_LOG_MESSAGE_CHARS) {
        message.truncate(index);
        message.push('…');
    }
    message
}

fn clock_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Drop chart values toward zero after the tunnel stops, without snapping the
/// entire history to an empty graph in one frame.
fn decay_bps(value: f64) -> f64 {
    let next = (value * 0.55).max(0.0);
    if next < 512.0 { 0.0 } else { next }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names_default_and_normalize() {
        let mut profile = Profile::new(3, Protocol::Vless, "A", "example.com", 443);
        assert!(profile.group.is_none());
        assert_eq!(profile.group_name(), DEFAULT_PROFILE_GROUP);

        profile.set_group("  Work  ");
        assert_eq!(profile.group.as_deref(), Some("Work"));
        assert_eq!(profile.group_name(), "Work");

        // The default group name is stored as "ungrouped" so it renders once.
        profile.set_group(" default ");
        assert!(profile.group.is_none());
        profile.set_group("   ");
        assert!(profile.group.is_none());
    }

    #[test]
    fn default_dns_pair_is_cloudflare() {
        let settings = AppSettings::default();
        assert_eq!(settings.primary_dns, "1.1.1.1");
        assert_eq!(settings.secondary_dns, "1.0.0.1");
        assert_eq!(DEFAULT_TUN_DNS, "1.1.1.1");
        assert_eq!(DEFAULT_TUN_DNS_SECONDARY, "1.0.0.1");

        let gcore: IpAddr = "95.85.95.85".parse().expect("Gcore primary");
        let gcore_secondary: IpAddr = "2.56.220.2".parse().expect("Gcore secondary");
        let mut settings = AppSettings {
            primary_dns: String::from("95.85.95.85"),
            secondary_dns: String::from("2.56.220.2"),
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(settings.validated_dns_pair(), (gcore, gcore_secondary));
    }

    #[test]
    fn dns_pair_normalizes_both_families_and_rejects_typos() {
        let mut settings = AppSettings {
            primary_dns: String::from(" 2001:db8::1111 "),
            secondary_dns: String::from(" 8.8.4.4 "),
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(settings.primary_dns, "2001:db8::1111");
        assert_eq!(settings.secondary_dns, "8.8.4.4");

        settings.primary_dns = String::from("not-an-ip");
        settings.secondary_dns = String::new();
        settings.normalize();
        assert_eq!(settings.primary_dns, DEFAULT_TUN_DNS);
        assert_eq!(settings.secondary_dns, DEFAULT_TUN_DNS_SECONDARY);
        assert_eq!(
            settings.validated_dns_pair(),
            (
                DEFAULT_TUN_DNS.parse::<IpAddr>().expect("default primary"),
                DEFAULT_TUN_DNS_SECONDARY
                    .parse::<IpAddr>()
                    .expect("default secondary")
            )
        );
    }

    #[test]
    fn restore_profiles_prefers_selected_then_last_connected_then_first() {
        let profiles = || {
            vec![
                Profile::new(1, Protocol::Vless, "One", "one.example.com", 443),
                Profile::new(7, Protocol::Vless, "Seven", "seven.example.com", 443),
                Profile::new(9, Protocol::Vless, "Nine", "nine.example.com", 443),
            ]
        };

        let mut state = AppState::new();
        state.settings.selected_profile_id = Some(9);
        state.settings.last_connected_profile_id = Some(7);
        state.restore_profiles(profiles());
        assert_eq!(state.selected_profile_id, Some(9));
        assert_eq!(state.settings.selected_profile_id, Some(9));

        let mut state = AppState::new();
        state.settings.selected_profile_id = Some(99);
        state.settings.last_connected_profile_id = Some(7);
        state.restore_profiles(profiles());
        assert_eq!(state.selected_profile_id, Some(7));

        let mut state = AppState::new();
        state.settings.selected_profile_id = Some(99);
        state.settings.last_connected_profile_id = Some(98);
        state.restore_profiles(profiles());
        assert_eq!(state.selected_profile_id, Some(1));
    }

    #[test]
    fn bulk_import_counts_lines_and_applies_the_group() {
        let mut state = AppState::new();
        let summary = state.import_profiles(
            "vless://00000000-0000-4000-8000-000000000002@one.example.com:443#One\nbogus\nss://chacha20-ietf-poly1305:secret@two.example.com:443#Two\n",
            "Work",
        );
        assert_eq!(summary.imported, 2);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.skipped, 0);
        assert_eq!(state.profiles.len(), 2);
        assert_eq!(state.profiles_in_group("Work"), 2);
        assert_eq!(state.profiles_in_group(DEFAULT_PROFILE_GROUP), 0);
        assert!(
            state
                .import
                .summary
                .as_deref()
                .is_some_and(|line| line.contains("Imported 2 server(s)")
                    && line.contains("1 line(s) failed")),
            "{:?}",
            state.import.summary
        );
        assert_eq!(state.import.errors.len(), 1);
        assert!(
            state.import.errors[0].starts_with("line 2:"),
            "{:?}",
            state.import.errors
        );
        // A blank group imports ungrouped.
        let summary = state.import_profiles(
            "vless://00000000-0000-4000-8000-000000000002@three.example.com:443#Three",
            "",
        );
        assert_eq!(summary.imported, 1);
        assert_eq!(state.profiles_in_group(DEFAULT_PROFILE_GROUP), 1);
    }

    #[test]
    fn cancelling_bulk_import_discards_the_stale_draft() {
        let mut state = AppState::new();
        state.open_bulk_import();
        state.import.text = String::from("vless://paste");
        state.import.group = String::from("Work");
        state.import.summary = Some(String::from("Imported 1 server(s)"));
        state.import.errors.push(String::from("line 2: bogus"));

        state.close_bulk_import();

        assert!(!state.import.open);
        assert!(state.import.text.is_empty(), "the paste must not survive");
        assert!(state.import.group.is_empty());
        assert!(state.import.summary.is_none());
        assert!(state.import.errors.is_empty());

        // Reopening therefore starts from a clean modal.
        state.open_bulk_import();
        assert!(state.import.text.is_empty());
        assert!(state.import.summary.is_none());
        assert!(state.import.errors.is_empty());
    }

    #[test]
    fn renaming_and_deleting_a_group_moves_then_removes_its_profiles() {
        let mut state = AppState::new();
        state.import_profiles(
            "vless://00000000-0000-4000-8000-000000000002@one.example.com:443#One",
            "Work",
        );
        state.import_profiles(
            "vless://00000000-0000-4000-8000-000000000002@two.example.com:443#Two",
            "Home",
        );
        state.rename_group("Work", "Office");
        assert_eq!(state.profiles_in_group("Work"), 0);
        assert_eq!(state.profiles_in_group("Office"), 1);
        assert_eq!(state.profiles_in_group("Home"), 1);

        state.delete_group("Office");
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.profiles_in_group("Office"), 0);
        assert_eq!(state.profiles[0].group_name(), "Home");
    }

    #[test]
    fn deleting_a_group_stops_the_running_profile_even_if_another_row_is_selected() {
        let mut state = AppState::new();
        for (id, group) in [(1, "Work"), (2, "Home")] {
            let mut profile =
                Profile::new(id, Protocol::Vless, format!("P{id}"), "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            profile.set_group(group);
            state.profiles.push(profile);
        }
        state.selected_profile_id = Some(1);
        state.start_connection();
        state.mark_connected();
        // The user selects the other group while the tunnel still serves P1.
        state.select_profile(2);

        state.delete_group("Work");
        assert!(
            state.take_pending_disconnect(),
            "deleting the served profile's group must stop the tunnel"
        );
        assert_eq!(state.active_profile_id(), None);
    }

    #[test]
    fn deleting_an_unrelated_group_keeps_the_running_tunnel() {
        let mut state = AppState::new();
        for (id, group) in [(1, "Work"), (2, "Home")] {
            let mut profile =
                Profile::new(id, Protocol::Vless, format!("P{id}"), "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            profile.set_group(group);
            state.profiles.push(profile);
        }
        state.selected_profile_id = Some(2);
        state.start_connection();
        state.mark_connected();
        // Selecting the doomed group's row is not the same as serving it.
        state.select_profile(1);

        state.delete_group("Work");
        assert!(
            !state.take_pending_disconnect(),
            "an unrelated group must never stop the active tunnel"
        );
        assert_eq!(state.active_profile_id(), Some(2));
        assert_eq!(state.selected_profile_id, Some(2));
    }

    #[test]
    fn legacy_profile_json_without_allow_insecure_deserializes() {
        let legacy = Profile::new(7, Protocol::Vless, "Legacy", "legacy.example.com", 443);
        let mut value = serde_json::to_value(&legacy).expect("profile should serialize");
        let object = value
            .as_object_mut()
            .expect("profile JSON must be an object");
        for field in [
            "allow_insecure",
            "ssh_username",
            "ssh_password",
            "ssh_private_key_path",
            "ssh_key_passphrase",
            "country_code",
        ] {
            object.remove(field);
        }

        let parsed: Profile =
            serde_json::from_value(value).expect("legacy profile JSON should deserialize");
        assert!(parsed.allow_insecure);
        assert_eq!(parsed.ssh_username, "");
        assert_eq!(parsed.ssh_password, "");
        assert_eq!(parsed.ssh_private_key_path, "");
        assert_eq!(parsed.ssh_key_passphrase, "");
        assert_eq!(parsed.id, legacy.id);
        assert_eq!(parsed.address, legacy.address);
        assert_eq!(parsed.country_code, None);
    }

    #[test]
    fn legacy_ssh_credentials_migrate_to_ssh_fields() {
        let mut profile = Profile::new(8, Protocol::Ssh, "Legacy SSH", "ssh.example.com", 22);
        profile.username = String::from("deploy");
        profile.credential = String::from("secret");

        profile.migrate_legacy_ssh_auth();

        assert_eq!(profile.ssh_username, "deploy");
        assert_eq!(profile.ssh_password, "secret");
    }

    #[test]
    fn vless_none_flow_normalizes_to_empty() {
        assert_eq!(normalize_vless_flow("none"), "");
        assert_eq!(normalize_vless_flow("NONE"), "");
        assert_eq!(normalize_vless_flow("  NoNe  "), "");
        assert_eq!(normalize_vless_flow(""), "");
        assert_eq!(normalize_vless_flow("xtls-rprx-vision"), "xtls-rprx-vision");
    }

    #[test]
    fn clipboard_import_trims_and_accepts_relaxed_id() {
        let mut state = AppState::new();
        let before = state.profiles.len();
        let uri = "  \n vless://test@edge.example.com:443?alpn=http%2F1.1&host=cdn.example.com&path=%2Fasta&security=tls&sni=cdn.example.com&type=ws#Clipboard  \n";

        assert!(state.complete_clipboard_import(uri));
        assert_eq!(state.profiles.len(), before + 1);
        let imported = &state.profiles[before];
        assert_eq!(imported.credential, "test");
        assert_eq!(imported.path, "/asta");
        assert_eq!(imported.alpn, "http/1.1");
        assert_eq!(imported.name, "Clipboard");
    }

    #[test]
    fn cancelling_a_host_check_requests_engine_cancel_and_ignores_late_results() {
        let mut state = AppState::new();
        state.host_check.target = String::from("https://example.com");
        state.start_host_check();
        assert!(state.host_check.checking);
        assert!(matches!(
            state.take_pending_probe(),
            Some(ProbeRequest::HostCheck { .. })
        ));

        state.cancel_host_check();
        assert!(!state.host_check.checking);
        assert!(matches!(
            state.take_pending_probe(),
            Some(ProbeRequest::CancelHostCheck)
        ));
        // The engine may still deliver the completed (or aborted) batch; it
        // must not repaint a result for a check the user cancelled.
        state.apply_host_check(4242, Err(String::from("stale result")));
        assert!(state.host_check.error.is_none());
        assert!(state.host_check.result.is_none());

        // With nothing running, cancelling is a no-op and queues no command.
        state.cancel_host_check();
        assert!(state.take_pending_probe().is_none());
    }

    #[test]
    fn log_messages_are_capped_to_the_entry_budget() {
        assert_eq!(bounded_log_message(String::from("short")), "short");
        let long = "x".repeat(MAX_LOG_MESSAGE_CHARS + 50);
        let capped = bounded_log_message(long);
        assert_eq!(capped.chars().count(), MAX_LOG_MESSAGE_CHARS + 1);
        assert!(capped.ends_with('…'));

        let mut state = AppState::new();
        state.push_log(
            LogLevel::Info,
            "CORE",
            "y".repeat(MAX_LOG_MESSAGE_CHARS * 4),
        );
        let last = state.logs.back().expect("log entry");
        assert!(last.message.chars().count() <= MAX_LOG_MESSAGE_CHARS + 1);
    }

    #[test]
    fn log_ring_keeps_the_newest_entries_at_the_cap() {
        let mut state = AppState::new();
        for index in 0..MAX_LOG_ENTRIES + 25 {
            state.push_log(LogLevel::Info, "TEST", format!("line {index}"));
        }
        assert_eq!(state.logs.len(), MAX_LOG_ENTRIES);
        assert_eq!(
            state.logs.front().map(|entry| entry.message.as_str()),
            Some("line 25")
        );
        assert_eq!(
            state.logs.back().map(|entry| entry.message.as_str()),
            Some("line 1024")
        );
    }

    #[test]
    fn clipboard_copy_has_no_trailing_newline_and_uses_the_ring_order() {
        let mut state = AppState::new();
        state.push_log(LogLevel::Info, "TEST", "first");
        state.push_log(LogLevel::Info, "TEST", "second");
        let text = state.clipboard_text();
        assert!(text.ends_with("second"));
        assert!(!text.ends_with('\n'));
        assert!(text.contains("first"));
    }

    #[test]
    fn auto_connect_uses_the_restored_tun_mode_without_dialing() {
        let mut state = AppState::new();
        let mut profile = Profile::new(1, Protocol::Vless, "Test", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000002");
        state.profiles.push(profile);
        state.selected_profile_id = Some(1);
        state.settings.connection_mode = ConnectionMode::Tun;
        state.settings.auto_connect_on_startup = true;

        assert!(
            state.auto_connect_on_startup(),
            "the startup preference should queue a connection"
        );
        // TUN mode on a non-root Linux process first needs sudo, so the
        // connection may be represented by the prompt instead of a queued
        // engine command. Either way the restored mode must be preserved.
        let queued_mode = state
            .take_pending_connection()
            .map(|request| request.mode)
            .or_else(|| state.sudo_prompt.as_ref().map(|prompt| prompt.request.mode));
        assert_eq!(
            queued_mode,
            Some(ConnectionMode::Tun),
            "auto-connect must reuse the restored routing mode"
        );

        // With the preference off, nothing is queued.
        let mut idle = AppState::new();
        idle.profiles
            .push(Profile::new(2, Protocol::Vless, "T", "example.com", 443));
        idle.selected_profile_id = Some(2);
        assert!(!idle.auto_connect_on_startup());
        assert!(idle.take_pending_connection().is_none());
    }

    #[test]
    fn switching_mode_persists_in_settings_state() {
        let mut state = AppState::new();
        assert_eq!(state.mode, ConnectionMode::Proxy);
        state.set_mode(ConnectionMode::Tun);
        assert_eq!(state.mode, ConnectionMode::Tun);
        assert_eq!(state.settings.connection_mode, ConnectionMode::Tun);
    }

    #[test]
    fn debug_logs_are_hidden_until_enabled_and_search_filters_lines() {
        let mut state = AppState::new();
        state.clear_logs();
        state.push_log(LogLevel::Info, "CORE", "connected to edge.example.com");
        state.push_log(LogLevel::Debug, "PROXY", "udp associate opened");
        state.push_log(LogLevel::Warn, "TUN", "route already exists");

        assert_eq!(state.visible_log_count(), 2, "debug is off by default");
        state.log_filters.toggle(LogLevel::Debug);
        assert_eq!(state.visible_log_count(), 3);

        state.log_search = String::from("edge.example.com");
        let visible: Vec<&LogEntry> = state
            .logs
            .iter()
            .filter(|entry| state.log_is_visible(entry))
            .collect();
        assert_eq!(visible.len(), 1);
        assert!(visible[0].message.contains("edge.example.com"));

        state.log_search = String::from("tun");
        assert_eq!(
            state.visible_log_count(),
            1,
            "the target column is searchable"
        );
    }

    #[test]
    fn log_search_matches_case_insensitively_without_allocating() {
        assert!(contains_ascii_case_insensitive("Connected to Edge", "edge"));
        assert!(contains_ascii_case_insensitive("Connected to Edge", "EDGE"));
        assert!(contains_ascii_case_insensitive("abc", "abc"));
        assert!(contains_ascii_case_insensitive("anything", ""));
        assert!(!contains_ascii_case_insensitive("short", "a longer needle"));
        assert!(!contains_ascii_case_insensitive("", "x"));
        assert!(!contains_ascii_case_insensitive("abc", "abcd"));
    }

    #[test]
    fn log_clear_and_append_bump_the_viewer_revision() {
        let mut state = AppState::new();
        let before = state.log_revision();
        state.push_log(LogLevel::Info, "TEST", "first line");
        assert_eq!(state.log_revision(), before.wrapping_add(1));
        let after_push = state.log_revision();
        state.clear_logs();
        assert_eq!(state.log_revision(), after_push.wrapping_add(1));
        assert!(state.logs.is_empty());
    }

    #[test]
    fn stop_publishes_stopping_and_restores_after_a_rejected_command() {
        let mut state = AppState::new();
        state
            .profiles
            .push(Profile::new(1, Protocol::Vless, "Edge", "example.com", 443));
        state.selected_profile_id = Some(1);
        state.start_connection();
        state.mark_connected();
        assert_eq!(state.status, ConnectionStatus::Connected);

        state.stop_connection();
        assert_eq!(state.status, ConnectionStatus::Disconnecting);
        assert_eq!(state.status.label(), "Stopping…");
        assert!(state.take_pending_disconnect());

        // The bounded command queue rejected STOP. The optimistic state must
        // roll back to the live route instead of stranding the UI on Stopping.
        state.restore_after_failed_stop();
        assert_eq!(state.status, ConnectionStatus::Connected);
        assert!(state.stop_resume.is_none());

        // A second STOP while already stopping must not queue another command.
        state.stop_connection();
        assert!(state.take_pending_disconnect());
        assert_eq!(state.status, ConnectionStatus::Disconnecting);
        assert!(!state.take_pending_disconnect());
    }

    #[test]
    fn rejected_stop_while_connecting_restores_the_queued_connect() {
        let mut state = AppState::new();
        state
            .profiles
            .push(Profile::new(1, Protocol::Vless, "Edge", "example.com", 443));
        state.selected_profile_id = Some(1);
        state.start_connection();
        assert_eq!(state.status, ConnectionStatus::Connecting);
        assert!(state.pending_connect.is_some());

        state.stop_connection();
        assert_eq!(state.status, ConnectionStatus::Disconnecting);
        assert!(state.take_pending_disconnect());
        assert!(state.pending_connect.is_none());

        state.restore_after_failed_stop();
        assert_eq!(state.status, ConnectionStatus::Connecting);
        assert!(
            state.take_pending_connection().is_some(),
            "the queued connect must be dispatched again after a rejected stop"
        );
    }

    #[test]
    fn active_badge_stays_with_the_running_tunnel_when_selection_moves() {
        let mut state = AppState::new();
        for id in 1..=2 {
            let mut profile =
                Profile::new(id, Protocol::Vless, format!("P{id}"), "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
        }
        state.selected_profile_id = Some(1);
        state.start_connection();
        assert_eq!(state.active_profile_id(), Some(1));

        // Selecting another row used to move ACTIVE and the Disconnect button
        // onto a profile the engine never dialled.
        state.select_profile(2);
        assert_eq!(state.selected_profile_id, Some(2));
        assert_eq!(state.active_profile_id(), Some(1));

        state.mark_disconnected();
        assert_eq!(state.active_profile_id(), None);
    }

    #[test]
    fn deleting_a_profile_or_group_prunes_its_ping_state() {
        let mut state = AppState::new();
        for (id, group) in [(1, "Work"), (2, "Work"), (3, "Home")] {
            let mut profile =
                Profile::new(id, Protocol::Vless, format!("P{id}"), "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            profile.set_group(group);
            state.profiles.push(profile);
            state
                .ping_all
                .results
                .insert(id, ProbeOutcome::Latency(40 + id as u32));
            state.ping_all.probing.insert(id);
        }

        state.delete_profile(2);
        assert!(!state.ping_all.results.contains_key(&2));
        assert!(!state.ping_all.probing.contains(&2));

        state.delete_group("Work");
        assert!(!state.ping_all.results.contains_key(&1));
        assert!(!state.ping_all.probing.contains(&1));
        assert_eq!(
            state
                .ping_all
                .results
                .get(&3)
                .and_then(ProbeOutcome::latency),
            Some(43),
            "an unrelated profile keeps its latency"
        );
        assert!(state.ping_all.probing.contains(&3));
    }

    #[test]
    fn deleting_the_running_profile_stops_its_tunnel() {
        let mut state = AppState::new();
        for id in 1..=2 {
            let mut profile =
                Profile::new(id, Protocol::Vless, format!("P{id}"), "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
        }
        state.selected_profile_id = Some(1);
        state.start_connection();
        state.mark_connected();
        state.select_profile(2);

        // The deleted row is not the selected one, yet the engine is still
        // relaying through it, so the tunnel has to be stopped.
        state.delete_profile(1);
        assert!(
            state.take_pending_disconnect(),
            "deleting the served profile must stop the tunnel"
        );
        assert_eq!(state.active_profile_id(), None);
        assert!(!state.profiles.iter().any(|profile| profile.id == 1));
    }

    #[test]
    fn mux_defaults_are_off_with_eight_streams_and_legacy_json_still_loads() {
        let profile = Profile::new(1, Protocol::Vless, "T", "example.com", 443);
        assert!(!profile.mux_enabled);
        assert_eq!(profile.mux_concurrency, DEFAULT_MUX_CONCURRENCY);

        // A profiles.json written before mux existed must keep loading.
        let legacy = serde_json::json!({
            "id": 7,
            "name": "Legacy",
            "protocol": "Vless",
            "address": "example.com",
            "port": 443,
            "credential": "id",
            "transport": "Tcp",
            "security": "Tls",
            "sni": "",
            "fingerprint": "",
            "reality_public_key": "",
            "reality_short_id": "",
            "custom_payload": ""
        });
        let parsed: Profile =
            serde_json::from_value(legacy).expect("legacy profile JSON must deserialize");
        assert!(!parsed.mux_enabled);
        assert_eq!(parsed.mux_concurrency, DEFAULT_MUX_CONCURRENCY);
    }

    #[test]
    fn profile_revision_tracks_list_mutations() {
        let mut state = AppState::new();
        let before = state.profile_revision();
        assert!(state.complete_clipboard_import(
            "vless://test@example.com:443?security=tls&type=ws#Revision"
        ));
        assert!(state.profile_revision() > before);
    }

    #[test]
    fn sudo_secret_only_survives_settings_load_on_linux() {
        let settings = AppSettings {
            save_sudo_password: true,
            saved_sudo_password: String::from("secret"),
            ..Default::default()
        };
        let mut state = AppState::new();
        state.apply_settings(settings);
        if cfg!(target_os = "linux") {
            assert_eq!(state.saved_sudo_password(), Some("secret"));
            assert_eq!(state.sudo_password_draft, "secret");
        } else {
            // A settings.json copied from Linux must not keep a sudo secret
            // alive on a platform that elevates through UAC instead.
            assert!(state.saved_sudo_password().is_none());
            assert!(state.sudo_password_draft.is_empty());
            assert!(!state.settings.save_sudo_password);
        }
    }

    #[test]
    fn rejected_sudo_password_clears_settings_and_reopens_prompt() {
        if !crate::core::tun_mode::sudo_required() {
            // TUN does not prompt for a helper password when this process is
            // already privileged, such as inside a root build container.
            return;
        }
        let mut state = AppState::new();
        let mut profile = Profile::new(1, Protocol::Vless, "Test", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000002");
        state.profiles.push(profile);
        state.selected_profile_id = Some(1);
        state.set_mode(ConnectionMode::Tun);
        state.start_connection();
        let mut prompt = state
            .sudo_prompt
            .take()
            .expect("TUN mode should prompt without a saved password");
        assert_eq!(prompt.request.mode, ConnectionMode::Tun);
        prompt.password = String::from("wrong-password");
        prompt.remember = true;
        state
            .begin_sudo_connection(prompt)
            .expect("a non-empty password should be accepted");
        assert_eq!(
            state.saved_sudo_password(),
            Some("wrong-password"),
            "remembering the password should update settings"
        );

        state.handle_sudo_auth_failed();
        assert_eq!(state.status, ConnectionStatus::Disconnected);
        assert!(state.saved_sudo_password().is_none());
        assert!(state.sudo_password_draft.is_empty());
        assert_eq!(
            state.toast.as_ref().map(|toast| toast.message.as_str()),
            Some("Incorrect sudo password")
        );
        let prompt = state
            .sudo_prompt
            .as_ref()
            .expect("the authentication prompt should reopen");
        assert_eq!(prompt.request.mode, ConnectionMode::Tun);
        assert!(prompt.password.is_empty());
        assert!(!prompt.remember);
    }

    #[test]
    fn traffic_history_fills_elapsed_seconds_and_decays() {
        let mut state = AppState::new();
        state.status = ConnectionStatus::Connected;
        state.download_kbps = 128.0;
        state.upload_kbps = 64.0;
        let start = Instant::now();
        state.traffic_history_at = Some(start);
        state.sample_traffic_history(start + Duration::from_secs(1));
        assert_eq!(
            state.traffic_history.back().copied(),
            Some((128.0 * 1024.0, 64.0 * 1024.0))
        );

        state.mark_disconnected();
        state.traffic_history_at = Some(start + Duration::from_secs(1));
        state.sample_traffic_history(start + Duration::from_secs(10));
        let (download, upload) = state.traffic_history.back().copied().unwrap_or_default();
        assert!(download < 128.0 * 1024.0);
        assert!(upload < 64.0 * 1024.0);
        assert_eq!(state.traffic_history.len(), 60);
    }

    #[test]
    fn pending_connection_captures_the_selected_mode() {
        let mut state = AppState::new();
        assert!(
            state.selected_profile_cloned().is_none(),
            "a first run must not invent demo profiles"
        );
        let mut profile = Profile::new(1, Protocol::Vless, "Test", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000002");
        state.profiles.push(profile);
        state.selected_profile_id = Some(1);
        state.set_mode(ConnectionMode::Tun);
        state.store_sudo_password(String::from("test-password"));
        state.start_connection();

        let request = state
            .take_pending_connection()
            .expect("a connect request should be pending");
        assert_eq!(request.mode, ConnectionMode::Tun);
        if crate::core::tun_mode::sudo_required() {
            assert_eq!(request.sudo_password.as_deref(), Some("test-password"));
        } else {
            assert_eq!(request.sudo_password, None);
        }
    }

    fn probe_targets(request: ProbeRequest) -> Vec<ProbeTarget> {
        match request {
            ProbeRequest::Profiles { targets, .. } => targets,
            other => panic!("expected a profile probe, got {other:?}"),
        }
    }

    fn single_probe_batch(request: ProbeRequest) -> u64 {
        match request {
            ProbeRequest::Profiles {
                batch,
                kind: ProbeKind::Single,
                ..
            } => batch,
            other => panic!("expected a single-profile probe, got {other:?}"),
        }
    }

    #[test]
    fn group_ping_only_resets_and_marks_its_own_rows() {
        let mut state = AppState::new();
        let mut tested = Profile::new(1, Protocol::Vless, "Tested", "tested.example", 443);
        tested.set_group("Tested");
        let mut default = Profile::new(2, Protocol::Vless, "Default", "default.example", 443);
        default.set_group(DEFAULT_PROFILE_GROUP);
        state.profiles.push(tested);
        state.profiles.push(default);
        state.ping_all.results.insert(1, ProbeOutcome::Latency(50));
        state.ping_all.results.insert(2, ProbeOutcome::Latency(100));

        state.start_ping_group("Tested");

        assert!(state.ping_all.in_progress);
        assert!(!state.ping_all.results.contains_key(&1));
        assert_eq!(
            state
                .ping_all
                .results
                .get(&2)
                .and_then(ProbeOutcome::latency),
            Some(100),
            "another group's latency must survive"
        );
        assert!(state.ping_all.probing.contains(&1));
        assert!(!state.ping_all.probing.contains(&2));
        let targets = probe_targets(state.take_pending_probe().expect("group probe queued"));
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].profile_id, 1);
    }

    #[test]
    fn single_profile_ping_writes_only_that_rows_latency() {
        let mut state = AppState::new();
        state
            .profiles
            .push(Profile::new(1, Protocol::Vless, "One", "one.example", 443));
        state
            .profiles
            .push(Profile::new(2, Protocol::Vless, "Two", "two.example", 443));
        state.ping_all.results.insert(2, ProbeOutcome::Timeout);

        state.start_ping_profile(1);

        assert!(state.ping_all.probing.contains(&1));
        assert!(!state.ping_all.probing.contains(&2));
        assert!(!state.ping_all.results.contains_key(&1));
        assert_eq!(state.ping_all.results.get(&2), Some(&ProbeOutcome::Timeout));
        let batch = match state.take_pending_probe().expect("single probe queued") {
            ProbeRequest::Profiles {
                batch,
                kind: ProbeKind::Single,
                targets,
            } => {
                assert_eq!(targets.len(), 1);
                assert_eq!(targets[0].profile_id, 1);
                batch
            }
            other => panic!("expected a single-profile probe, got {other:?}"),
        };

        state.apply_probe_result(batch, 1, ProbeOutcome::Latency(68));

        assert_eq!(
            state
                .ping_all
                .results
                .get(&1)
                .and_then(ProbeOutcome::latency),
            Some(68)
        );
        assert!(!state.ping_all.probing.contains(&1));
        assert_eq!(state.ping_all.results.get(&2), Some(&ProbeOutcome::Timeout));
        assert!(!state.ping.in_progress);
    }

    #[test]
    fn connected_profiles_are_probed_through_the_live_listener() {
        let mut state = AppState::new();
        let mut active = Profile::new(1, Protocol::Vless, "Active", "example.com", 443);
        active.credential = String::from("00000000-0000-4000-8000-000000000002");
        let mut idle = Profile::new(2, Protocol::Vless, "Idle", "idle.example.com", 443);
        idle.credential = String::from("00000000-0000-4000-8000-000000000002");
        state.profiles.push(active);
        state.profiles.push(idle);
        state.selected_profile_id = Some(1);

        // Disconnected: both probes build their own connector.
        state.start_ping_all();
        let targets = probe_targets(state.take_pending_probe().expect("probe queued"));
        assert!(targets.iter().all(|target| target.via_listener.is_none()));
        state.cancel_profile_probes();
        state.take_pending_probe();

        // A live route owns its listener; every other profile still dials.
        state.status = ConnectionStatus::Connected;
        state.running_profile_id = Some(1);
        state.running_local_port = Some(10808);
        state.start_ping_all();
        let targets = probe_targets(state.take_pending_probe().expect("probe queued"));
        let active = targets
            .iter()
            .find(|target| target.profile_id == 1)
            .expect("active profile target");
        assert_eq!(active.via_listener, Some(10808));
        let idle = targets
            .iter()
            .find(|target| target.profile_id == 2)
            .expect("idle profile target");
        assert_eq!(idle.via_listener, None);

        // The single-profile ping uses the same live-listener shortcut.
        state.cancel_profile_probes();
        state.take_pending_probe();
        assert!(!state.ping_all.in_progress);
        state.ping = PingState::default();
        state.start_ping();
        let targets = probe_targets(state.take_pending_probe().expect("probe queued"));
        assert_eq!(targets[0].via_listener, Some(10808));
    }

    #[test]
    fn a_connecting_route_does_not_expose_a_listener_yet() {
        let mut state = AppState::new();
        let mut profile = Profile::new(1, Protocol::Vless, "Test", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000002");
        state.profiles.push(profile);
        state.selected_profile_id = Some(1);
        state.start_connection();
        state.take_pending_connection();
        assert_eq!(state.status, ConnectionStatus::Connecting);
        state.running_local_port = Some(10808);

        state.start_ping();
        let targets = probe_targets(state.take_pending_probe().expect("probe queued"));
        assert_eq!(
            targets[0].via_listener, None,
            "the listener is not served until the route reports Connected"
        );
    }

    #[test]
    fn selecting_another_profile_cancels_the_single_ping() {
        let mut state = AppState::new();
        for id in [1u64, 2] {
            let mut profile = Profile::new(id, Protocol::Vless, "P", "example.com", 443);
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
        }
        state.selected_profile_id = Some(1);
        state.start_ping();
        assert!(state.ping.in_progress);
        state.take_pending_probe();

        state.select_profile(2);
        assert!(!state.ping.in_progress);
        assert_eq!(state.ping.profile_id, None);
        assert!(matches!(
            state.take_pending_probe(),
            Some(ProbeRequest::CancelProfileProbes)
        ));
    }

    fn rule(pattern: &str, match_type: RuleMatchType, action: RouteAction) -> RoutingRule {
        RoutingRule {
            id: 1,
            enabled: true,
            name: String::new(),
            match_type,
            pattern: String::from(pattern),
            action,
        }
    }

    #[test]
    fn suffix_rule_respects_domain_label_boundaries() {
        let google = rule(
            "google.com",
            RuleMatchType::DomainSuffix,
            RouteAction::ProxyIpv4Only,
        );
        assert!(google.matches("google.com"));
        assert!(google.matches("GEMINI.Google.COM"));
        assert!(google.matches("google.com."));
        assert!(!google.matches("notgoogle.com"));
        assert!(!google.matches("google.com.evil.test"));
        assert!(!google.matches("googleusercontent.com"));

        // The usual wildcard notation is accepted and keeps the same
        // label-boundary semantics.
        let wildcard = rule(
            "*.google.com",
            RuleMatchType::DomainSuffix,
            RouteAction::Direct,
        );
        assert!(wildcard.matches("www.google.com"));
        assert!(wildcard.matches("google.com"));
        assert!(!wildcard.matches("notgoogle.com"));
    }

    #[test]
    fn suffix_rule_handles_non_ascii_hosts_without_panicking() {
        let google = rule(
            "google.com",
            RuleMatchType::DomainSuffix,
            RouteAction::ProxyIpv4Only,
        );
        assert!(!google.matches("ééé"));
        assert!(google.matches("é.google.com"));
        assert!(!google.matches("مثال.شبكة"));
    }

    #[test]
    fn exact_and_keyword_rules_match_only_what_they_name() {
        let exact = rule(
            "gemini.google.com",
            RuleMatchType::DomainExact,
            RouteAction::ProxyIpv4Only,
        );
        assert!(exact.matches("gemini.google.com"));
        assert!(!exact.matches("a.gemini.google.com"));
        assert!(!exact.matches("google.com"));

        let keyword = rule("goog", RuleMatchType::DomainKeyword, RouteAction::Block);
        assert!(keyword.matches("www.google.com"));
        assert!(keyword.matches("GOOGLE.co.uk"));
        assert!(!keyword.matches("example.com"));
    }

    #[test]
    fn rule_normalization_accepts_urls_whitespace_case_and_suffix_wildcards() {
        assert_eq!(
            normalize_rule_pattern(
                RuleMatchType::DomainSuffix,
                "  HTTPS://Music.Example.com/watch?v=1  "
            )
            .expect("URL normalizes to hostname"),
            "music.example.com"
        );
        assert_eq!(
            normalize_rule_pattern(RuleMatchType::DomainExact, "https://Example.COM:8443/path")
                .expect("URL port and path are discarded"),
            "example.com"
        );
        assert_eq!(
            normalize_rule_pattern(RuleMatchType::DomainSuffix, " *.Example.COM. ")
                .expect("wildcard suffix normalizes"),
            "example.com"
        );
        assert_eq!(
            normalize_rule_pattern(RuleMatchType::DomainExact, "Example.COM.")
                .expect("exact domain normalizes"),
            "example.com"
        );
        assert_eq!(
            normalize_rule_pattern(RuleMatchType::DomainKeyword, " EXAM ")
                .expect("keyword normalizes"),
            "exam"
        );
        assert!(normalize_rule_pattern(RuleMatchType::DomainExact, "*.example.com").is_err());
        assert!(normalize_rule_pattern(RuleMatchType::DomainKeyword, "*.example").is_err());
        assert!(normalize_rule_pattern(RuleMatchType::DomainSuffix, "ftp://example.com").is_err());
        assert!(normalize_rule_pattern(RuleMatchType::DomainSuffix, "example.com/path").is_err());
        let port_error = normalize_rule_pattern(RuleMatchType::DomainExact, "example.com:8443")
            .expect_err("bare host:port is rejected");
        assert!(
            port_error.contains("port"),
            "error explains the port: {port_error}"
        );
        assert!(normalize_rule_pattern(RuleMatchType::DomainSuffix, "*.example.com:8443").is_err());

        let suffix = rule(
            " HTTPS://Example.COM./path ",
            RuleMatchType::DomainSuffix,
            RouteAction::Direct,
        );
        assert!(suffix.matches("example.com"));
        assert!(suffix.matches("www.EXAMPLE.com."));
        assert!(!suffix.matches("notexample.com"));

        let compiled = CompiledRoutingPolicy::compile(&RoutingPolicy {
            default_action: RouteAction::ProxyAuto,
            rules: vec![rule(
                " HTTPS://Example.COM. ",
                RuleMatchType::DomainExact,
                RouteAction::Block,
            )],
        });
        assert_eq!(
            compiled.action_for("example.com").0,
            RouteAction::Block,
            "compiled matchers use the same normalization"
        );
        assert!(compiled.needs_domain_sniff());
    }

    #[test]
    fn cidr_rules_match_ipv4_and_ipv6_literals() {
        let v4 = rule("10.0.0.0/8", RuleMatchType::IpCidr, RouteAction::Direct);
        assert!(v4.matches("10.1.2.3"));
        assert!(v4.matches("10.255.255.255"));
        assert!(!v4.matches("11.0.0.1"));
        assert!(!v4.matches("example.com"), "a name is not an IP literal");

        let v6 = rule("fd00::/8", RuleMatchType::IpCidr, RouteAction::Direct);
        assert!(v6.matches("fd12::1"));
        assert!(!v6.matches("fe80::1"));

        let single = rule("192.168.1.5", RuleMatchType::IpCidr, RouteAction::Direct);
        assert!(single.matches("192.168.1.5"));
        assert!(!single.matches("192.168.1.6"));

        let broken = rule("10.0.0.0/33", RuleMatchType::IpCidr, RouteAction::Direct);
        assert!(!broken.matches("10.0.0.1"), "invalid prefixes never match");
    }

    #[test]
    fn policy_takes_the_first_enabled_match_then_the_default() {
        let google = rule(
            "google.com",
            RuleMatchType::DomainSuffix,
            RouteAction::ProxyIpv4Only,
        );
        let mut blocked = rule(
            "gemini.google.com",
            RuleMatchType::DomainSuffix,
            RouteAction::Block,
        );
        blocked.id = 2;

        let policy = RoutingPolicy {
            default_action: RouteAction::ProxyIpv6Only,
            rules: vec![google.clone(), blocked.clone()],
        };
        assert_eq!(
            policy.action_for("gemini.google.com"),
            (RouteAction::ProxyIpv4Only, Some(0)),
            "the first match wins, so order decides between overlapping rules"
        );
        assert_eq!(
            policy.action_for("example.com"),
            (RouteAction::ProxyIpv6Only, None),
            "an unmatched host falls back to the default"
        );

        let reversed = RoutingPolicy {
            default_action: RouteAction::ProxyIpv6Only,
            rules: vec![blocked.clone(), google.clone()],
        };
        assert_eq!(
            reversed.action_for("gemini.google.com"),
            (RouteAction::Block, Some(0))
        );

        let mut disabled = blocked;
        disabled.enabled = false;
        let policy = RoutingPolicy {
            default_action: RouteAction::ProxyAuto,
            rules: vec![disabled, google],
        };
        assert_eq!(
            policy.action_for("gemini.google.com"),
            (RouteAction::ProxyIpv4Only, Some(1)),
            "a disabled rule is skipped"
        );
    }

    #[test]
    fn process_rules_match_case_insensitively_and_combine_with_domain_rules() {
        let process = ProcessIdentity::new(
            "Example-App",
            Some(String::from("C:\\Program Files\\Example\\example-app.exe")),
        );
        let name_rule = rule(
            "example-app",
            RuleMatchType::ProcessName,
            RouteAction::Block,
        );
        assert!(name_rule.matches_process(&process));
        assert!(!name_rule.matches_process(&ProcessIdentity::new("other", None)));
        assert!(name_rule.matches_target("example.com", Some(&process)));
        assert!(!name_rule.matches_target("example.com", None));

        let path_rule = rule(
            "C:\\Program Files\\Example\\example-app.exe",
            RuleMatchType::ProcessPath,
            RouteAction::Direct,
        );
        assert!(path_rule.matches_process(&process));
        let prefix = rule(
            "c:/program files/example/*",
            RuleMatchType::ProcessPath,
            RouteAction::Direct,
        );
        assert!(prefix.matches_process(&process));
        let keyword = rule(
            "example",
            RuleMatchType::ProcessKeyword,
            RouteAction::Direct,
        );
        assert!(keyword.matches_process(&process));

        let policy = RoutingPolicy {
            default_action: RouteAction::ProxyAuto,
            rules: vec![
                rule(
                    "blocked.example",
                    RuleMatchType::DomainExact,
                    RouteAction::Block,
                ),
                rule(
                    "example-app",
                    RuleMatchType::ProcessName,
                    RouteAction::Direct,
                ),
                rule(
                    "example.com",
                    RuleMatchType::DomainSuffix,
                    RouteAction::ProxyIpv4Only,
                ),
            ],
        };
        let compiled = CompiledRoutingPolicy::compile(&policy);
        assert_eq!(
            compiled.action_for_target("www.example.com", Some(&process)),
            (RouteAction::Direct, Some(1)),
            "the first matching app rule wins over later domain rules"
        );
        assert_eq!(
            compiled.action_for_target("blocked.example", Some(&process)),
            (RouteAction::Block, Some(0)),
            "earlier domain Block wins before an app Direct rule"
        );
        assert_eq!(
            compiled.action_for_target("www.example.com", None),
            (RouteAction::ProxyIpv4Only, Some(2)),
            "without process attribution the domain rule still applies"
        );
        assert_eq!(
            compiled.action_for_target("unmatched.example", Some(&process)),
            (RouteAction::Direct, Some(1))
        );
    }

    #[test]
    fn routing_rules_json_is_backwards_compatible_and_accepts_process_variants() {
        let legacy: RoutingPolicy = serde_json::from_str(
            r#"{"default_action":"proxy_auto","rules":[{"id":1,"enabled":true,"name":"Legacy","match_type":"domain_suffix","pattern":"example.com","action":"direct"}]}"#,
        )
        .expect("legacy rule JSON must deserialize");
        assert_eq!(legacy.rules.len(), 1);
        assert_eq!(legacy.rules[0].match_type, RuleMatchType::DomainSuffix);
        assert_eq!(legacy.rules[0].pattern, "example.com");

        let process: RoutingPolicy = serde_json::from_str(
            r#"{"default_action":"proxy_auto","rules":[{"id":2,"enabled":true,"name":"","match_type":"process_name","pattern":"example-app","action":"direct"},{"id":3,"enabled":true,"name":"","match_type":"process_path","pattern":"/usr/bin/example-app","action":"block"},{"id":4,"enabled":true,"name":"","match_type":"process_keyword","pattern":"example","action":"proxy_auto"}]}"#,
        )
        .expect("process rule JSON must deserialize");
        assert_eq!(process.rules[0].match_type, RuleMatchType::ProcessName);
        assert_eq!(process.rules[1].match_type, RuleMatchType::ProcessPath);
        assert_eq!(process.rules[2].match_type, RuleMatchType::ProcessKeyword);
        let json = serde_json::to_string(&process).expect("serialize process rules");
        let round_trip: RoutingPolicy =
            serde_json::from_str(&json).expect("round-trip process rules");
        assert_eq!(round_trip, process);
    }

    #[test]
    fn google_preset_covers_the_required_domains_with_ipv4_only() {
        let rules = RoutingRule::google_gemini_ipv4_rules(10);
        let patterns: Vec<&str> = rules.iter().map(|rule| rule.pattern.as_str()).collect();
        assert_eq!(
            patterns,
            vec![
                "gemini.google.com",
                "aistudio.google.com",
                "generativelanguage.googleapis.com",
                "bard.google.com",
                "accounts.google.com",
                "google.com",
            ]
        );
        assert!(rules.iter().all(|rule| rule.enabled
            && rule.action == RouteAction::ProxyIpv4Only
            && rule.match_type == RuleMatchType::DomainSuffix));
        assert_eq!(rules[0].id, 10);
        assert_eq!(rules[5].id, 15);
        assert!(
            rules
                .iter()
                .any(|rule| rule.matches("generativelanguage.googleapis.com")
                    && rule.name.contains("Google AI"))
        );
    }

    #[test]
    fn private_preset_sends_private_ranges_direct() {
        let rules = RoutingRule::private_direct_rules(1);
        assert!(
            rules.iter().all(|rule| rule.action == RouteAction::Direct
                && rule.match_type == RuleMatchType::IpCidr)
        );
        assert!(rules.iter().any(|rule| rule.matches("192.168.1.20")));
        assert!(rules.iter().any(|rule| rule.matches("172.20.0.1")));
        assert!(rules.iter().any(|rule| rule.matches("fd00::5")));
        assert!(!rules.iter().any(|rule| rule.matches("203.0.113.8")));
    }

    #[test]
    fn presets_merge_once_and_keep_user_rules() {
        let mut state = AppState::new();
        let custom = rule("203.0.113.0/24", RuleMatchType::IpCidr, RouteAction::Block);
        let custom_id = custom.id;
        state.save_routing_rule(custom);
        assert_eq!(state.apply_google_gemini_preset(), 6);
        assert_eq!(state.settings.routing_rules.len(), 7);
        assert_eq!(
            state.apply_google_gemini_preset(),
            6,
            "pressing the preset again must not duplicate its rules"
        );
        assert_eq!(state.settings.routing_rules.len(), 7);
        assert!(
            state
                .settings
                .routing_rules
                .iter()
                .any(|rule| rule.id == custom_id && rule.action == RouteAction::Block),
            "a user rule survives both preset applications"
        );
        assert_eq!(state.apply_private_direct_preset(), 8);
        assert_eq!(state.settings.routing_rules.len(), 15);
        let ids: BTreeSet<u64> = state
            .settings
            .routing_rules
            .iter()
            .map(|rule| rule.id)
            .collect();
        assert_eq!(ids.len(), 15, "every rule keeps a unique id");
    }

    #[test]
    fn routing_page_sits_between_profiles_and_tools() {
        let position = |page: Page| {
            Page::ALL
                .iter()
                .position(|candidate| *candidate == page)
                .expect("every page is listed in the rail")
        };
        assert_eq!(position(Page::FreeNodes), position(Page::Profiles) + 1);
        assert_eq!(position(Page::Routing), position(Page::FreeNodes) + 1);
        assert_eq!(position(Page::Tools), position(Page::Routing) + 1);
        assert_eq!(position(Page::Info), position(Page::Settings) + 1);
        assert_eq!(Page::FreeNodes.label(), "Free Nodes");
        assert_eq!(Page::Routing.label(), "Routing");
        assert_eq!(Page::Info.label(), "Info");
        assert_eq!(Page::ALL.len(), 8);
    }

    #[test]
    fn rules_can_be_reordered_toggled_and_deleted() {
        let mut state = AppState::new();
        state.apply_google_gemini_preset();
        let first = state.settings.routing_rules[0].id;
        state.move_routing_rule(0, 1);
        assert_eq!(state.settings.routing_rules[1].id, first);
        state.move_routing_rule(1, -1);
        assert_eq!(state.settings.routing_rules[0].id, first);
        state.move_routing_rule(0, -1);
        assert_eq!(
            state.settings.routing_rules[0].id, first,
            "top has no way up"
        );

        state.set_routing_rule_enabled(first, false);
        assert!(!state.settings.routing_rules[0].enabled);
        let policy = RoutingPolicy::from_settings(&state.settings);
        assert_eq!(
            policy.action_for("gemini.google.com"),
            (RouteAction::ProxyIpv4Only, Some(5)),
            "the disabled rule is skipped and the google.com suffix rule takes over"
        );

        assert!(state.remove_routing_rule(first).is_some());
        assert_eq!(state.settings.routing_rules.len(), 5);
        assert!(state.remove_routing_rule(first).is_none());
    }

    #[test]
    fn compiled_routing_is_cached_and_refreshes_after_an_edit() {
        let mut state = AppState::new();
        state.apply_google_gemini_preset();
        let policy = RoutingPolicy::from_settings(&state.settings);
        let first = state.compiled_routing();
        for host in ["gemini.google.com", "example.org", "203.0.113.7"] {
            assert_eq!(
                first.action_for(host),
                policy.action_for(host),
                "compiled plan disagrees for {host}"
            );
        }
        let cached = state.compiled_routing();
        assert!(
            std::sync::Arc::ptr_eq(&first, &cached),
            "an unchanged policy must reuse the cached plan"
        );

        state.set_default_route_action(RouteAction::Block);
        let refreshed = state.compiled_routing();
        assert!(
            !std::sync::Arc::ptr_eq(&first, &refreshed),
            "editing the default action must invalidate the plan"
        );
        assert_eq!(refreshed.default_action, RouteAction::Block);
        assert_eq!(
            refreshed.action_for("example.org"),
            (RouteAction::Block, None)
        );
    }

    #[test]
    fn settings_json_without_routing_keys_migrates_to_no_rules() {
        let settings: AppSettings = serde_json::from_value(serde_json::json!({
            "save_sudo_password": false,
            "local_socks_port": 18080,
            "connection_mode": "tun",
        }))
        .expect("a schema 4 file without routing keys must load");
        assert_eq!(settings.local_socks_port, 18080);
        assert_eq!(settings.connection_mode, ConnectionMode::Tun);
        assert!(settings.routing_rules.is_empty());
        assert_eq!(settings.default_route_action, RouteAction::ProxyAuto);
        assert!(RoutingPolicy::from_settings(&settings).is_passthrough());
    }

    #[test]
    fn normalize_drops_unusable_routing_rules() {
        let mut settings = AppSettings {
            routing_rules: vec![
                RoutingRule {
                    pattern: String::from("  google.com  "),
                    name: String::from("   "),
                    match_type: RuleMatchType::DomainSuffix,
                    action: RouteAction::ProxyIpv4Only,
                    ..RoutingRule::default()
                },
                RoutingRule {
                    pattern: String::from("10.0.0.0/99"),
                    match_type: RuleMatchType::IpCidr,
                    ..RoutingRule::default()
                },
                RoutingRule {
                    pattern: String::from("   "),
                    ..RoutingRule::default()
                },
                RoutingRule {
                    pattern: String::from("10.0.0.0/8"),
                    match_type: RuleMatchType::IpCidr,
                    action: RouteAction::Direct,
                    ..RoutingRule::default()
                },
                RoutingRule {
                    pattern: String::from("  HTTPS://Example.COM./path  "),
                    match_type: RuleMatchType::DomainSuffix,
                    ..RoutingRule::default()
                },
                RoutingRule {
                    pattern: String::from("*.example.com"),
                    match_type: RuleMatchType::DomainExact,
                    ..RoutingRule::default()
                },
            ],
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(settings.routing_rules.len(), 3);
        assert_eq!(settings.routing_rules[0].pattern, "google.com");
        assert_eq!(
            settings.routing_rules[0].name, "google.com",
            "a blank name falls back to the pattern"
        );
        assert_eq!(settings.routing_rules[1].pattern, "10.0.0.0/8");
        assert_eq!(settings.routing_rules[2].pattern, "example.com");
    }

    #[test]
    fn rule_editor_validates_patterns_and_keeps_ids() {
        let mut editor = RoutingRuleEditor::adding();
        editor.match_type = RuleMatchType::IpCidr;
        editor.pattern = String::from("10.0.0.0/33");
        assert!(editor.clone().into_rule(7).is_err());

        editor.pattern = String::from("10.0.0.0/8");
        let saved = editor.into_rule(7).expect("a valid CIDR must save");
        assert_eq!(saved.id, 7);
        assert_eq!(saved.name, "10.0.0.0/8");
        assert!(saved.enabled);

        let existing = RoutingRule {
            id: 42,
            enabled: false,
            pattern: String::from("example.com"),
            ..RoutingRule::default()
        };
        let edited = RoutingRuleEditor::editing(&existing)
            .into_rule(7)
            .expect("an edit keeps its own id");
        assert_eq!(edited.id, 42);
        assert!(!edited.enabled);

        let mut blank = RoutingRuleEditor::adding();
        blank.pattern = String::from("   ");
        assert!(blank.into_rule(9).is_err());
    }

    #[test]
    fn legacy_settings_json_defaults_lan_sharing_off() {
        let settings: AppSettings =
            serde_json::from_str("{}").expect("empty settings JSON must deserialize");
        assert!(!settings.allow_lan);
        assert_eq!(settings.lan_port, DEFAULT_LAN_PORT);
        assert_eq!(settings.lan_credentials(), None);

        let mut normalized = settings;
        normalized.lan_port = 80;
        normalized.lan_username = Some(String::from("  lan-user  "));
        normalized.lan_password = Some(String::from("secret"));
        normalized.normalize();
        assert_eq!(normalized.lan_port, DEFAULT_LAN_PORT);
        assert_eq!(
            normalized.lan_username.as_deref(),
            Some("lan-user"),
            "username whitespace is trimmed"
        );
        let credentials = normalized
            .lan_credentials()
            .expect("both fields enable authentication");
        assert_eq!(credentials.username, "lan-user");
        assert_eq!(credentials.password, "secret");
    }

    #[test]
    fn a_partial_lan_credential_pair_disables_authentication() {
        let mut settings = AppSettings {
            lan_username: Some(String::from("user")),
            ..AppSettings::default()
        };
        assert!(settings.lan_credentials().is_none());
        settings.lan_password = Some(String::new());
        assert!(settings.lan_credentials().is_none());
        settings.lan_password = Some(String::from("password"));
        assert!(settings.lan_credentials().is_some());
    }

    #[test]
    fn network_options_use_the_lan_port_only_when_sharing() {
        let mut settings = AppSettings {
            local_socks_port: 18080,
            lan_port: 19090,
            allow_lan: true,
            ..AppSettings::default()
        };
        let options = NetworkOptions::from_settings(&settings);
        assert_eq!(options.local_port, 19090);
        assert!(options.allow_lan);

        settings.allow_lan = false;
        let options = NetworkOptions::from_settings(&settings);
        assert_eq!(options.local_port, 18080);
        assert!(!options.allow_lan);
    }

    #[test]
    fn tun_mtu_presets_and_defaults_are_clamped_to_the_safe_range() {
        assert_eq!(TUN_MTU_PRESETS, [1280, 1350, 1380, 1420, 1500]);
        assert_eq!(DEFAULT_TUN_MTU, 1380);
        for preset in TUN_MTU_PRESETS {
            assert_eq!(normalize_tun_mtu(preset), preset);
        }
        assert_eq!(normalize_tun_mtu(0), MIN_TUN_MTU);
        assert_eq!(normalize_tun_mtu(9000), MAX_TUN_MTU);
        let mut settings = AppSettings {
            tun_mtu: 700,
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(settings.tun_mtu, MIN_TUN_MTU);
        assert!(!AppSettings::default().block_quic_udp);
    }

    #[test]
    fn tun_mtu_validation_accepts_bounds_and_rejects_out_of_range_or_text() {
        for mtu in [1280, 1380, 1420, 1500] {
            assert_eq!(validate_tun_mtu(mtu), Ok(mtu));
            assert_eq!(parse_tun_mtu(&mtu.to_string()), Ok(mtu));
        }
        for mtu in [0, 576, 1279, 1501, 9000] {
            assert_eq!(
                validate_tun_mtu(mtu),
                Err(String::from(TUN_MTU_RANGE_ERROR))
            );
            assert_eq!(
                parse_tun_mtu(&mtu.to_string()),
                Err(String::from(TUN_MTU_RANGE_ERROR))
            );
        }
        for raw in ["", "   ", "abc", "-1", "12x0", "1280.0"] {
            assert_eq!(
                parse_tun_mtu(raw),
                Err(String::from(TUN_MTU_RANGE_ERROR)),
                "raw input {raw:?} must be rejected"
            );
        }
    }

    #[test]
    fn old_settings_without_tun_mtu_load_with_default_and_custom_mtu_is_preserved() {
        let old: AppSettings =
            serde_json::from_str(r#"{"schema_version":9,"block_quic_udp":true}"#)
                .expect("old settings JSON must deserialize");
        assert_eq!(old.tun_mtu, DEFAULT_TUN_MTU);
        assert_eq!(old.tun_mtu, 1380);

        let custom: AppSettings =
            serde_json::from_str(r#"{"tun_mtu":1420}"#).expect("custom MTU JSON must deserialize");
        assert_eq!(custom.tun_mtu, 1420);
        let network = NetworkOptions::from_settings(&AppSettings {
            tun_mtu: 1280,
            ..AppSettings::default()
        });
        assert_eq!(network.tun_mtu, 1280);
        let network = NetworkOptions::from_settings(&custom);
        assert_eq!(network.tun_mtu, 1420);
    }

    #[test]
    fn selected_profile_mux_and_tls_fragment_toggles_persist_in_the_profile() {
        let mut state = AppState::new();
        let mut first = Profile::new(1, Protocol::Vless, "Profile A", "example.com", 443);
        first.transport = Transport::Grpc;
        first.security = Security::None;
        let second = Profile::new(2, Protocol::Vless, "Profile B", "example.net", 443);
        state.profiles.push(first);
        state.profiles.push(second);
        state.selected_profile_id = Some(1);

        assert!(!state.selected_profile().expect("selected").mux_enabled);
        assert!(
            !state
                .selected_profile()
                .expect("selected")
                .tls_fragment_applies()
        );
        assert!(!state.selected_profile().expect("selected").mux_applies());
        assert_eq!(state.toggle_selected_profile_mux(), Some(true));
        assert!(state.selected_profile().expect("selected").mux_enabled);
        assert!(!state.profiles[1].mux_enabled);
        assert_eq!(state.set_selected_profile_mux(false), Some(false));
        assert!(!state.selected_profile().expect("selected").mux_enabled);
        assert_eq!(state.toggle_selected_profile_mux(), Some(true));

        assert_eq!(state.toggle_selected_profile_tls_fragment(), Some(true));
        assert!(
            state
                .selected_profile()
                .expect("selected")
                .tls_client_hello_fragment
        );
        assert!(!state.profiles[1].tls_client_hello_fragment);
        assert_eq!(state.set_selected_profile_tls_fragment(false), Some(false));
        assert!(
            !state
                .selected_profile()
                .expect("selected")
                .tls_client_hello_fragment
        );

        let mut plain = Profile::new(3, Protocol::Vless, "Plain", "example.org", 443);
        plain.security = Security::None;
        assert!(!plain.tls_fragment_applies());
        plain.security = Security::Tls;
        assert!(plain.tls_fragment_applies());
        plain.transport = Transport::Ws;
        assert!(plain.mux_applies());
        plain.transport = Transport::Xhttp;
        assert!(!plain.mux_applies());
        plain.protocol = Protocol::Ssh;
        plain.transport = Transport::Tcp;
        assert!(!plain.mux_applies());

        state.selected_profile_id = None;
        assert_eq!(state.toggle_selected_profile_mux(), None);
        assert_eq!(state.toggle_selected_profile_tls_fragment(), None);
    }

    #[test]
    fn latency_mode_defaults_to_balanced_and_round_trips_low_latency() {
        let settings: AppSettings = serde_json::from_str("{}").expect("legacy settings must load");
        assert_eq!(settings.latency_mode, LatencyMode::Balanced);
        assert!(!settings.auto_failover_enabled);
        let low: LatencyMode = serde_json::from_str("\"low_latency\"").expect("low latency mode");
        assert_eq!(low, LatencyMode::LowLatency);
        assert_eq!(
            NetworkOptions::from_settings(&AppSettings {
                latency_mode: low,
                ..AppSettings::default()
            })
            .latency_mode,
            LatencyMode::LowLatency
        );
    }

    #[test]
    fn split_dns_rules_match_suffixes_and_drop_invalid_entries() {
        let rule = SplitDnsRule {
            enabled: true,
            pattern: String::from("corp.example.com"),
            server: String::from("203.0.113.53"),
        };
        assert!(rule.matches("corp.example.com"));
        assert!(rule.matches("API.CORP.EXAMPLE.COM."));
        assert!(!rule.matches("notcorp.example.com"));
        assert_eq!(
            rule.resolver(),
            Some("203.0.113.53".parse().expect("valid IP"))
        );
        assert!(
            !SplitDnsRule {
                enabled: false,
                ..rule.clone()
            }
            .matches("corp.example.com")
        );

        let mut settings = AppSettings {
            split_dns_rules: vec![
                SplitDnsRule {
                    pattern: String::from("*.Corp.Example.Com."),
                    server: String::from(" 203.0.113.53 "),
                    ..SplitDnsRule::default()
                },
                SplitDnsRule {
                    pattern: String::from("bad.example.com"),
                    server: String::from("not-an-ip"),
                    ..SplitDnsRule::default()
                },
            ],
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(settings.split_dns_rules.len(), 1);
        assert_eq!(settings.split_dns_rules[0].pattern, "corp.example.com");
        assert_eq!(settings.split_dns_rules[0].server, "203.0.113.53");
    }

    #[test]
    fn auto_failover_candidates_are_deduplicated_and_capped() {
        let mut settings = AppSettings {
            auto_failover_enabled: true,
            auto_failover_profile_ids: vec![3, 0, 3, 7, 7, 9],
            ..AppSettings::default()
        };
        settings.normalize();
        assert!(settings.auto_failover_enabled);
        assert_eq!(settings.auto_failover_profile_ids, vec![3, 7, 9]);
    }

    #[test]
    fn soft_route_rebuilds_keep_the_monotonic_user_session_anchor() {
        let mut state = AppState::new();
        state.mark_connected_on_port(1080);
        let started = state
            .connected_since
            .expect("first connect anchors session");
        state.session_uploaded = 4096;
        state.session_downloaded = 8192;
        state.traffic_history_at = Some(started);
        state.traffic_history[0] = (1.5, 2.5);

        // The engine emits Connected again after rebuilding its upstream route.
        // It may also fall back to a different local listener port.
        for port in [1081, 1080, 1081] {
            state.mark_connected_on_port(port);
            assert_eq!(
                state.connected_since,
                Some(started),
                "a redundant Connected event must not restart SESSION TIME"
            );
        }
        assert_eq!(state.running_local_port, Some(1081));
        assert_eq!(state.session_uploaded, 4096);
        assert_eq!(state.session_downloaded, 8192);
        assert_eq!(state.traffic_history_at, Some(started));
        assert_eq!(state.traffic_history[0], (1.5, 2.5));

        // SESSION TIME is elapsed monotonic time, not a sum of repaint ticks.
        // Verify multi-hour and day-rollover durations without sleeping.
        assert_eq!(
            state.session_duration_at(started + Duration::from_secs(2 * 3600 + 32 * 60 + 29)),
            Duration::from_secs(2 * 3600 + 32 * 60 + 29)
        );
        assert_eq!(
            state.session_duration_at(started + Duration::from_secs(26 * 3600)),
            Duration::from_secs(26 * 3600)
        );
    }

    #[test]
    fn automatic_recovery_preserves_session_while_explicit_stop_clears_it() {
        let mut state = AppState::new();
        state.mark_connected_on_port(1080);
        let started = state
            .connected_since
            .expect("first connect anchors session");
        state.session_uploaded = 1234;
        state.session_downloaded = 5678;

        state.mark_disconnected_preserving_session();
        assert_eq!(state.status, ConnectionStatus::Disconnected);
        assert_eq!(state.connected_since, Some(started));
        assert_eq!(state.session_uploaded, 1234);
        assert_eq!(state.session_downloaded, 5678);

        state.mark_connected_on_port(1082);
        assert_eq!(state.connected_since, Some(started));
        assert_eq!(state.session_uploaded, 1234);
        assert_eq!(state.session_downloaded, 5678);

        // Only an explicit stop / terminal failure clears the anchor.
        state.mark_disconnected();
        assert!(state.connected_since.is_none());
        assert_eq!(state.session_duration(), Duration::ZERO);
    }

    #[test]
    fn live_profile_switch_queues_a_swap_without_tearing_down_the_session() {
        let mut state = AppState::new();
        state.profiles.push(Profile::new(
            1,
            Protocol::Vless,
            "First",
            "edge.example.com",
            443,
        ));
        state.profiles.push(Profile::new(
            2,
            Protocol::Trojan,
            "Second",
            "alt.example.com",
            8443,
        ));
        state.selected_profile_id = Some(1);
        state.running_profile_id = Some(1);
        state.mark_connected_on_port(1080);
        let started = state.connected_since.expect("session anchor");
        assert!(state.switch_profile_live(2));
        assert_eq!(state.status, ConnectionStatus::Connected);
        assert_eq!(state.connected_since, Some(started));
        assert_eq!(state.selected_profile_id, Some(2));
        assert_eq!(state.running_profile_id, Some(2));
        let request = state.take_pending_hot_switch().expect("hot-switch request");
        assert_eq!(request.profile.id, 2);
        assert_eq!(request.mode, state.mode);
        assert!(state.take_pending_hot_switch().is_none());
        assert!(!state.switch_profile_live(2));
        state.mark_disconnected();
        assert!(!state.switch_profile_live(1));
    }

    #[test]
    fn clipboard_import_toasts_without_leaking_uri_and_rejects_unrecognized_text() {
        let mut state = AppState::new();
        assert!(state.complete_clipboard_import(
            "vless://11111111-1111-4111-8111-111111111111@edge.example.com:443?security=tls#Example"
        ));
        let toast = state.toast.as_ref().expect("success toast");
        assert!(toast.message.starts_with("Imported 1 profile:"));
        assert!(!toast.message.contains("vless://"));
        state.toast = None;
        assert!(!state.complete_clipboard_import("not a supported profile"));
        assert!(state.toast.as_ref().is_some_and(|toast| {
            toast
                .message
                .contains("did not contain a supported profile")
        }));
    }

    #[test]
    fn clipboard_shortcut_does_not_requeue_while_a_paste_is_pending() {
        let mut state = AppState::new();
        assert!(state.begin_clipboard_import_shortcut());
        assert!(state.clipboard_import_pending);
        assert!(!state.begin_clipboard_import_shortcut());
        state.clipboard_import_pending = false;
        state.clipboard_requested_at = None;
        assert!(state.begin_clipboard_import_shortcut());
    }

    #[test]
    fn hot_switch_guard_blocks_overlap_and_failure_restores_previous_profile() {
        let mut state = AppState::new();
        state.profiles.push(Profile::new(
            1,
            Protocol::Vless,
            "First",
            "edge.example.com",
            443,
        ));
        state.profiles.push(Profile::new(
            2,
            Protocol::Trojan,
            "Second",
            "alt.example.com",
            8443,
        ));
        state.select_profile(1);
        state.running_profile_id = Some(1);
        state.mark_connected_on_port(1080);
        assert!(state.switch_profile_live(2));
        assert_eq!(state.switching_profile_id, Some(2));
        assert!(!state.switch_profile_live(1));
        state.fail_hot_switch();
        assert_eq!(state.selected_profile_id, Some(1));
        assert_eq!(state.running_profile_id, Some(1));
        assert_eq!(state.switching_profile_id, None);
        assert!(state.pending_hot_switch.is_none());
        assert!(state.switch_profile_live(2));
        state.finish_hot_switch();
        assert_eq!(state.running_profile_id, Some(2));
        assert_eq!(state.switching_profile_id, None);
    }

    #[test]
    fn probe_window_matches_home_jitter_and_loss_semantics() {
        let mut window = ProbeWindow::default();
        assert_eq!(window.jitter_ms(), None);
        assert_eq!(window.loss_pct(), None);

        window.record(Some(42));
        assert_eq!(window.jitter_ms(), None);
        assert_eq!(window.loss_pct(), Some(0));

        window.record(Some(52));
        window.record(Some(46));
        // |52-42| = 10, |46-52| = 6, mean = 8 ms.
        assert_eq!(window.jitter_ms(), Some(8));
        assert_eq!(window.loss_pct(), Some(0));

        window.record(None);
        window.record(Some(56));
        window.record(None);
        // |52-42| + |46-52| + |56-46| = 26 over 3 deltas -> 8 ms.
        assert_eq!(window.jitter_ms(), Some(8));
        // 2 failures out of 6 attempts -> 33%.
        assert_eq!(window.loss_pct(), Some(33));

        window.reset();
        assert_eq!(window.jitter_ms(), None);
        assert_eq!(window.loss_pct(), None);
        window.record(None);
        window.record(None);
        assert_eq!(window.jitter_ms(), None);
        assert_eq!(window.loss_pct(), Some(100));
    }

    #[test]
    fn probe_window_keeps_only_the_latest_eight_successful_samples() {
        let mut window = ProbeWindow::default();
        for sample in 0..10 {
            window.record(Some(sample * 10));
        }
        // Latest 8 samples are 20..90, so every consecutive delta is 10 ms.
        assert_eq!(window.jitter_ms(), Some(10));
        assert_eq!(window.loss_pct(), Some(0));
    }

    #[test]
    fn single_probe_timeouts_and_task_failures_count_toward_loss() {
        let mut state = AppState::new();
        state
            .profiles
            .push(Profile::new(1, Protocol::Vless, "One", "example.com", 443));

        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("first probe queued"));
        state.apply_probe_result(batch, 1, ProbeOutcome::Latency(40));
        assert_eq!(state.probe_jitter_ms(), None);
        assert_eq!(state.probe_loss_pct(), Some(0));

        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("second probe queued"));
        state.apply_probe_result(batch, 1, ProbeOutcome::Timeout);
        assert_eq!(state.probe_jitter_ms(), None);
        assert_eq!(state.probe_loss_pct(), Some(50));

        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("third probe queued"));
        state.apply_probe_result(batch, 1, ProbeOutcome::Unreachable(String::from("boom")));
        assert_eq!(state.probe_loss_pct(), Some(67));

        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("fourth probe queued"));
        state.apply_probe_finished(batch, ProbeKind::Single, 1, 0, 1, false);
        assert_eq!(state.probe_loss_pct(), Some(75));
        assert!(matches!(
            state.ping.result,
            Some(ProbeOutcome::Unreachable(_))
        ));
    }

    #[test]
    fn queue_full_and_task_failed_single_probes_count_as_losses() {
        let mut state = AppState::new();
        state
            .profiles
            .push(Profile::new(1, Protocol::Vless, "One", "example.com", 443));

        state.start_ping_profile(1);
        let queued = state.take_pending_probe().expect("probe queued");
        state.fail_probe_request(&queued);
        assert_eq!(state.probe_jitter_ms(), None);
        assert_eq!(state.probe_loss_pct(), Some(100));

        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("second probe queued"));
        state.apply_probe_finished(batch, ProbeKind::Single, 1, 0, 1, false);
        assert_eq!(state.probe_jitter_ms(), None);
        assert_eq!(state.probe_loss_pct(), Some(100));
        assert!(matches!(
            state.ping.result,
            Some(ProbeOutcome::Unreachable(_))
        ));
    }

    #[test]
    fn probe_window_resets_on_profile_change_and_hot_switch() {
        let mut state = AppState::new();
        state
            .profiles
            .push(Profile::new(1, Protocol::Vless, "One", "example.com", 443));
        state.profiles.push(Profile::new(
            2,
            Protocol::Vless,
            "Two",
            "alt.example.com",
            443,
        ));
        state.select_profile(1);

        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("first probe queued"));
        state.apply_probe_result(batch, 1, ProbeOutcome::Latency(40));
        state.start_ping_profile(1);
        let batch = single_probe_batch(state.take_pending_probe().expect("second probe queued"));
        state.apply_probe_result(batch, 1, ProbeOutcome::Latency(50));
        assert_eq!(state.probe_jitter_ms(), Some(10));
        assert_eq!(state.probe_loss_pct(), Some(0));

        state.select_profile(2);
        assert_eq!(state.probe_jitter_ms(), None);
        assert_eq!(state.probe_loss_pct(), None);

        state.start_ping_profile(2);
        let batch = single_probe_batch(state.take_pending_probe().expect("third probe queued"));
        state.apply_probe_result(batch, 2, ProbeOutcome::Latency(30));
        state.start_ping_profile(2);
        let batch = single_probe_batch(state.take_pending_probe().expect("fourth probe queued"));
        state.apply_probe_result(batch, 2, ProbeOutcome::Latency(50));
        assert_eq!(state.probe_jitter_ms(), Some(20));

        state.running_profile_id = Some(2);
        state.status = ConnectionStatus::Connected;
        state.mark_connected_on_port(1080);
        assert!(state.switch_profile_live(1));
        state.finish_hot_switch();
        assert_eq!(state.probe_jitter_ms(), None);
        assert_eq!(state.probe_loss_pct(), None);
    }
}
