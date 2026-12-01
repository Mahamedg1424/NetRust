//! Shared profile types, connection snapshots, and UI state.
//!
//! This is the dependency boundary of the application: `ui`, `parser`, and
//! `core` may depend on `models`; `models` must not depend on any of them.
//! The UI queues connect/disconnect requests here and applies engine events
//! through the small transition methods on [`AppState`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SOCKS5_PORT: u16 = 10808;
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
/// Default TUN DNS server handed to the OS resolver while TUN is active.
pub const DEFAULT_TUN_DNS: &str = "1.1.1.1";
/// Maximum in-flight TCP handshakes for one Test All batch.
pub const PROBE_CONCURRENCY: usize = 8;
pub const MAX_LOG_ENTRIES: usize = 1_000;
/// Relaxed VLESS/VMess id limit. Standard UUIDs are accepted separately.
pub const MAX_CONNECTION_ID_BYTES: usize = 30;

/// Top-level navigation destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Home,
    Profiles,
    Tools,
    Logs,
    Settings,
}

impl Page {
    pub const ALL: [Self; 5] = [
        Self::Home,
        Self::Profiles,
        Self::Tools,
        Self::Logs,
        Self::Settings,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Profiles => "Profiles",
            Self::Tools => "Tools",
            Self::Logs => "Logs",
            Self::Settings => "Settings",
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
    /// DNS server handed to the OS resolver while TUN mode is active.
    pub tun_dns_server: String,
    /// Keep the private-range LAN bypass routes while TUN mode is active.
    pub bypass_lan: bool,
    /// Blackhole IPv6 into the TUN device while TUN mode is active.
    pub block_ipv6_in_tun: bool,
    /// Hide the window to the tray instead of quitting when it is closed.
    pub minimize_to_tray_on_close: bool,
    /// Routing mode restored on startup and persisted on every switch.
    pub connection_mode: ConnectionMode,
    /// Connect to the last selected profile as soon as the app starts.
    pub auto_connect_on_startup: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            save_sudo_password: false,
            saved_sudo_password: String::new(),
            auto_set_system_proxy: false,
            local_socks_port: SOCKS5_PORT,
            tun_dns_server: String::from(DEFAULT_TUN_DNS),
            bypass_lan: true,
            block_ipv6_in_tun: true,
            minimize_to_tray_on_close: true,
            connection_mode: ConnectionMode::Proxy,
            auto_connect_on_startup: false,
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
        let dns = self.tun_dns_server.trim();
        match dns.parse::<std::net::Ipv4Addr>() {
            Ok(address) => self.tun_dns_server = address.to_string(),
            Err(_) => self.tun_dns_server = String::from(DEFAULT_TUN_DNS),
        }
    }

    /// The validated listener port, even if the field was never normalized.
    pub fn listener_port(&self) -> u16 {
        if (MIN_LOCAL_PORT..=u16::MAX).contains(&self.local_socks_port) {
            self.local_socks_port
        } else {
            SOCKS5_PORT
        }
    }

    /// The validated TUN DNS server, even if the field was never normalized.
    pub fn tun_dns(&self) -> std::net::Ipv4Addr {
        self.tun_dns_server
            .trim()
            .parse::<std::net::Ipv4Addr>()
            .unwrap_or_else(|_| {
                DEFAULT_TUN_DNS
                    .parse::<std::net::Ipv4Addr>()
                    .expect("default TUN DNS is a valid IPv4 address")
            })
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
            .field("tun_dns_server", &self.tun_dns_server)
            .field("bypass_lan", &self.bypass_lan)
            .field("block_ipv6_in_tun", &self.block_ipv6_in_tun)
            .field("minimize_to_tray_on_close", &self.minimize_to_tray_on_close)
            .field("connection_mode", &self.connection_mode)
            .field("auto_connect_on_startup", &self.auto_connect_on_startup)
            .finish()
    }
}

/// Network choices snapshotted for one connection attempt. The engine never
/// reads settings itself, so a running route keeps the values it started with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkOptions {
    pub local_port: u16,
    pub tun_dns: std::net::Ipv4Addr,
    pub bypass_lan: bool,
    pub block_ipv6_in_tun: bool,
}

impl NetworkOptions {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            local_port: settings.listener_port(),
            tun_dns: settings.tun_dns(),
            bypass_lan: settings.bypass_lan,
            block_ipv6_in_tun: settings.block_ipv6_in_tun,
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
    pub sudo_password: Option<String>,
}

impl std::fmt::Debug for ConnectionRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectionRequest")
            .field("profile", &self.profile.name)
            .field("mode", &self.mode)
            .field("network", &self.network)
            .field(
                "sudo_password",
                &self.sudo_password.as_ref().map(|_| Redacted),
            )
            .finish()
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
    Slipstream,
    SlipstreamSsh,
}

impl Protocol {
    pub const ALL: [Self; 9] = [
        Self::Vless,
        Self::Vmess,
        Self::Trojan,
        Self::Shadowsocks,
        Self::Ssh,
        Self::Socks5,
        Self::Http,
        Self::Slipstream,
        Self::SlipstreamSsh,
    ];

    /// Whether this is a Slipstream (DNS-over-QUIC) protocol.
    pub const fn is_slipstream(self) -> bool {
        matches!(self, Self::Slipstream | Self::SlipstreamSsh)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMESS",
            Self::Trojan => "TROJAN",
            Self::Shadowsocks => "SHADOWSOCKS",
            Self::Ssh => "SSH",
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
            Self::Slipstream => "SLIPSTREAM",
            Self::SlipstreamSsh => "SLIPSTREAM + SSH",
        }
    }

    pub const fn credential_label(self) -> &'static str {
        match self {
            Self::Vless | Self::Vmess => "ID / UUID",
            Self::Trojan | Self::Shadowsocks | Self::Socks5 | Self::Http => "Password",
            Self::Ssh | Self::SlipstreamSsh => "SSH Password",
            Self::Slipstream => "Auth Token",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Ssh => 22,
            Self::Socks5 => 1080,
            Self::Http => 8080,
            Self::Slipstream | Self::SlipstreamSsh => 53,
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
}

impl Transport {
    pub const ALL: [Self; 4] = [Self::Tcp, Self::Ws, Self::Grpc, Self::Http2];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Grpc => "grpc",
            Self::Http2 => "h2",
        }
    }

    pub const fn display(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Ws => "WS",
            Self::Grpc => "GRPC",
            Self::Http2 => "HTTP2",
        }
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
}

impl ConnectionStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
        }
    }

    pub const fn is_connected(self) -> bool {
        matches!(self, Self::Connected)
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

/// Route used by the Host Checker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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
    /// custom-SNI endpoints. Persisted with the profile.
    #[serde(default)]
    pub allow_insecure: bool,
    pub sni: String,
    pub fingerprint: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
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
    /// Authoritative Slipstream tunnel domain (`t.example.com`).
    #[serde(default)]
    pub slipstream_domain: String,
    /// Resolver `ip:port` endpoints; empty means dial `address:port` directly.
    #[serde(default)]
    pub slipstream_resolvers: Vec<String>,
    /// `bbr` (default) or `cubic`.
    #[serde(default = "default_slipstream_congestion")]
    pub slipstream_congestion: String,
    /// QUIC keep-alive interval in milliseconds (`100..=10000`).
    #[serde(default = "default_slipstream_keep_alive")]
    pub slipstream_keep_alive_ms: u64,
    /// Send DNS-framed packets straight to `address:port` instead of a resolver.
    #[serde(default)]
    pub slipstream_authoritative: bool,
    /// Optional PEM certificate or SPKI pin for the QUIC TLS handshake.
    #[serde(default)]
    pub slipstream_cert_pin: String,
}

/// Default Slipstream congestion controller.
pub const DEFAULT_SLIPSTREAM_CONGESTION: &str = "bbr";
/// Default Slipstream QUIC keep-alive in milliseconds.
pub const DEFAULT_SLIPSTREAM_KEEP_ALIVE_MS: u64 = 400;
/// Lowest accepted Slipstream keep-alive.
pub const MIN_SLIPSTREAM_KEEP_ALIVE_MS: u64 = 100;
/// Highest accepted Slipstream keep-alive.
pub const MAX_SLIPSTREAM_KEEP_ALIVE_MS: u64 = 10_000;

fn default_slipstream_congestion() -> String {
    String::from(DEFAULT_SLIPSTREAM_CONGESTION)
}

fn default_slipstream_keep_alive() -> u64 {
    DEFAULT_SLIPSTREAM_KEEP_ALIVE_MS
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
            .field("path", &self.path)
            .field("host", &self.host)
            .field("flow", &self.flow)
            .field("alpn", &self.alpn)
            .field("custom_payload", &self.custom_payload)
            .field("mux_enabled", &self.mux_enabled)
            .field("mux_concurrency", &self.mux_concurrency)
            .field("slipstream_domain", &self.slipstream_domain)
            .field("slipstream_resolvers", &self.slipstream_resolvers)
            .field("slipstream_congestion", &self.slipstream_congestion)
            .field("slipstream_keep_alive_ms", &self.slipstream_keep_alive_ms)
            .field("slipstream_authoritative", &self.slipstream_authoritative)
            .field("slipstream_cert_pin", &self.slipstream_cert_pin)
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
        Self {
            id,
            name: name.into(),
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
            allow_insecure: false,
            sni: String::new(),
            fingerprint: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            path: String::new(),
            host: String::new(),
            flow: String::new(),
            alpn: String::new(),
            custom_payload: String::new(),
            mux_enabled: false,
            mux_concurrency: DEFAULT_MUX_CONCURRENCY,
            slipstream_domain: String::new(),
            slipstream_resolvers: Vec::new(),
            slipstream_congestion: default_slipstream_congestion(),
            slipstream_keep_alive_ms: DEFAULT_SLIPSTREAM_KEEP_ALIVE_MS,
            slipstream_authoritative: false,
            slipstream_cert_pin: String::new(),
        }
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

    pub fn endpoint(&self) -> String {
        if self.address.contains(':') && !self.address.starts_with('[') {
            format!("[{}]:{}", self.address, self.port)
        } else {
            format!("{}:{}", self.address, self.port)
        }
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
        Self {
            profile,
            is_new: false,
            error: None,
            show_secret: false,
            show_ssh_password: false,
            show_ssh_passphrase: false,
        }
    }
}

/// One profile passed to the engine for an end-to-end delay probe. The profile
/// travels with the request because the probe builds that profile's real
/// outbound connector instead of measuring a bare TCP handshake.
#[derive(Clone, Debug)]
pub struct ProbeTarget {
    pub profile_id: u64,
    pub profile: Profile,
}

/// Which latency action produced a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    Single,
    All,
}

/// Probe work queued from the UI to the engine.
#[derive(Clone, Debug)]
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
}

/// Real latency result returned by the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// Real TCP latency lifecycle for the selected profile.
#[derive(Clone, Debug, Default)]
pub struct PingState {
    pub in_progress: bool,
    pub result: Option<ProbeOutcome>,
    pub profile_id: Option<u64>,
}

/// Concurrent latency probe state for the whole saved profile list.
#[derive(Clone, Debug, Default)]
pub struct PingAllState {
    pub in_progress: bool,
    pub results: BTreeMap<u64, ProbeOutcome>,
}

/// Result rendered by the Host Checker.
#[derive(Clone, Debug)]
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

/// One line in the terminal log.
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub time: String,
    pub level: LogLevel,
    /// Already bracketed for display, e.g. `[CORE]`.
    pub target: String,
    pub message: String,
}

impl LogEntry {
    pub fn write_formatted(&self, out: &mut String) {
        let _ = write!(
            out,
            "{} {:<5} {} {}",
            self.time,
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
    pub profile_search: String,
    pub traffic_history: VecDeque<(f64, f64)>,
    pub host_check: HostCheckForm,
    pub payload: PayloadOptions,
    pub toast: Option<Toast>,
    /// Set by the app shell when a platform tray icon is actually present.
    pub tray_available: bool,
    pub clipboard_import_pending: bool,
    pub clipboard_requested_at: Option<Instant>,
    pub settings: AppSettings,
    pub sudo_password_draft: String,
    pub sudo_prompt: Option<SudoPrompt>,
    profile_revision: u64,
    next_profile_id: u64,
    next_probe_batch: u64,
    pending_probe: Option<ProbeRequest>,
    ping_batch: Option<u64>,
    ping_all_batch: Option<u64>,
    host_check_batch: Option<u64>,
    pending_connect: Option<ConnectionRequest>,
    last_auth_request: Option<ConnectionRequest>,
    pending_disconnect: bool,
    last_traffic_at: Option<Instant>,
    traffic_history_at: Option<Instant>,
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
            profile_search: String::new(),
            traffic_history: std::iter::repeat_n((0.0, 0.0), 60).collect(),
            host_check: HostCheckForm::default(),
            payload: PayloadOptions::default(),
            toast: None,
            tray_available: false,
            clipboard_import_pending: false,
            clipboard_requested_at: None,
            settings: AppSettings::default(),
            sudo_password_draft: String::new(),
            sudo_prompt: None,
            profile_revision: 0,
            next_profile_id: 1,
            next_probe_batch: 0,
            pending_probe: None,
            ping_batch: None,
            ping_all_batch: None,
            host_check_batch: None,
            pending_connect: None,
            last_auth_request: None,
            pending_disconnect: false,
            last_traffic_at: None,
            traffic_history_at: None,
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
        self.selected_profile_id = profiles.first().map(|profile| profile.id);
        self.profiles = profiles;
        self.ping = PingState::default();
        self.ping_all = PingAllState::default();
        self.pending_probe = None;
        self.ping_batch = None;
        self.ping_all_batch = None;
        self.host_check_batch = None;
        self.profile_search.clear();
        self.bump_profile_revision();
    }

    /// Whether a log line passes the level toggles and the text filter. The
    /// search is case-insensitive and matches the message, level, and target
    /// so a domain or module name is enough to narrow the view.
    pub fn log_is_visible(&self, entry: &LogEntry) -> bool {
        if !self.log_filters.allows(entry.level) {
            return false;
        }
        let needle = self.log_search.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return true;
        }
        entry.message.to_ascii_lowercase().contains(&needle)
            || entry.target.to_ascii_lowercase().contains(&needle)
            || entry.level.label().to_ascii_lowercase().contains(&needle)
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

    /// Set the TUN DNS server, accepting only an IPv4 address.
    pub fn set_tun_dns_server(&mut self, value: &str) -> Result<(), String> {
        let address = value
            .trim()
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| String::from("Enter a valid IPv4 DNS server, for example 1.1.1.1"))?;
        self.settings.tun_dns_server = address.to_string();
        Ok(())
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
        let name = profile.name.clone();
        self.bump_profile_revision();
        Ok(name)
    }

    pub fn set_bypass_lan(&mut self, enabled: bool) {
        self.settings.bypass_lan = enabled;
    }

    pub fn set_block_ipv6_in_tun(&mut self, enabled: bool) {
        self.settings.block_ipv6_in_tun = enabled;
    }

    pub fn set_minimize_to_tray(&mut self, enabled: bool) {
        self.settings.minimize_to_tray_on_close = enabled;
    }

    /// The profile that the running connection was started with.
    pub fn active_profile_id(&self) -> Option<u64> {
        if self.status == ConnectionStatus::Disconnected {
            None
        } else {
            self.selected_profile_id
        }
    }

    /// Apply settings loaded from disk, normalizing contradictory state.
    pub fn apply_settings(&mut self, mut settings: AppSettings) {
        settings.normalize();
        if !settings.save_sudo_password {
            settings.saved_sudo_password.clear();
        }
        self.system_proxy = settings.auto_set_system_proxy;
        self.sudo_password_draft = settings.saved_sudo_password.clone();
        // Reopen in the routing mode used during the last session.
        self.mode = settings.connection_mode;
        self.settings = settings;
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
        let profile = request.profile.clone();
        self.status = ConnectionStatus::Connecting;
        self.connected_since = None;
        self.session_uploaded = 0;
        self.session_downloaded = 0;
        self.upload_kbps = 0.0;
        self.download_kbps = 0.0;
        self.pending_disconnect = false;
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
            if self.ping.profile_id != Some(id) {
                self.ping = PingState::default();
            }
        }
    }

    /// Monotonic change counter for the profile list and its searchable
    /// fields. The UI uses it to cache filtered rows without borrowing the
    /// state across the row callbacks.
    pub fn profile_revision(&self) -> u64 {
        self.profile_revision
    }

    fn bump_profile_revision(&mut self) {
        self.profile_revision = self.profile_revision.wrapping_add(1);
    }

    pub fn allocate_profile_id(&mut self) -> u64 {
        let id = self.next_profile_id;
        self.next_profile_id = self.next_profile_id.saturating_add(1);
        id
    }

    pub fn save_profile(&mut self, profile: Profile, is_new: bool) {
        if is_new {
            self.selected_profile_id = Some(profile.id);
            self.push_log(
                LogLevel::Success,
                "PROFILES",
                format!("Added profile {} ({})", profile.name, profile.endpoint()),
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
                format!("Saved profile {} ({})", profile.name, profile.endpoint()),
            );
        }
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
        if self.selected_profile_id == Some(id) && self.status != ConnectionStatus::Disconnected {
            self.stop_connection();
        }
        if self.selected_profile_id == Some(id) {
            self.selected_profile_id = self.profiles.first().map(|profile| profile.id);
            self.ping = PingState::default();
        }
        self.push_log(
            LogLevel::Warn,
            "PROFILES",
            format!("Deleted profile {} ({})", removed.name, removed.endpoint()),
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
        let mut request = ConnectionRequest {
            profile,
            mode: self.mode,
            network: NetworkOptions::from_settings(&self.settings),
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
        if self.status == ConnectionStatus::Disconnected {
            return;
        }
        self.pending_connect = None;
        self.last_auth_request = None;
        self.pending_disconnect = true;
        match self.status {
            ConnectionStatus::Disconnected => {}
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
                    self.settings.listener_port()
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

    pub fn complete_clipboard_import(&mut self, uri: &str) -> bool {
        match crate::parser::parse_uri(uri.trim()) {
            Ok(mut profile) => {
                profile.id = self.allocate_profile_id();
                let name = profile.name.clone();
                let endpoint = profile.endpoint();
                let protocol = profile.protocol.label();
                self.selected_profile_id = Some(profile.id);
                self.profiles.push(profile);
                self.bump_profile_revision();
                self.clipboard_import_pending = false;
                self.clipboard_requested_at = None;
                self.push_log(
                    LogLevel::Success,
                    "PROFILES",
                    format!("Imported {protocol} profile {name} ({endpoint})"),
                );
                self.notify(ToastKind::Success, format!("Imported {name}"));
                true
            }
            Err(error) => {
                self.clipboard_import_pending = false;
                self.clipboard_requested_at = None;
                self.push_log(
                    LogLevel::Error,
                    "PROFILES",
                    format!("Import failed: {error}"),
                );
                self.notify(ToastKind::Error, error);
                false
            }
        }
    }

    pub fn start_ping(&mut self) {
        let Some(profile) = self.selected_profile_cloned() else {
            self.notify(ToastKind::Warning, "Select a profile to ping");
            return;
        };
        if self.ping.in_progress {
            return;
        }
        if self.ping_all.in_progress {
            self.notify(
                ToastKind::Warning,
                "Cancel the running Test All before pinging one profile",
            );
            return;
        }
        let batch = self.allocate_probe_batch();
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
            }],
        });
        self.push_log(
            LogLevel::Info,
            "PING",
            format!("Probing {} over TCP", profile.endpoint()),
        );
    }

    /// Probe every saved endpoint concurrently. The engine limits the fan-out
    /// to eight in-flight handshakes and cancels the previous batch.
    pub fn start_ping_all(&mut self) {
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
        if self.profiles.is_empty() {
            self.notify(ToastKind::Warning, "Add a profile before testing");
            return;
        }
        let batch = self.allocate_probe_batch();
        let targets = self
            .profiles
            .iter()
            .map(|profile| ProbeTarget {
                profile_id: profile.id,
                profile: profile.clone(),
            })
            .collect();
        self.ping_all = PingAllState {
            in_progress: true,
            results: BTreeMap::new(),
        };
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
                "Testing {} saved endpoints with up to {} concurrent TCP probes",
                self.profiles.len(),
                PROBE_CONCURRENCY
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
            proxy_port: self.settings.listener_port(),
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
                self.ping.in_progress = false;
                self.ping.result = Some(ProbeOutcome::Unreachable(String::from(
                    "engine command queue is full",
                )));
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
            | ProbeRequest::Profiles { .. }
            | ProbeRequest::HostCheck { .. } => {}
        }
    }

    pub fn apply_probe_result(&mut self, batch: u64, profile_id: u64, outcome: ProbeOutcome) {
        if self.ping_batch == Some(batch) && self.ping.profile_id == Some(profile_id) {
            let level = if outcome.latency().is_some() {
                LogLevel::Success
            } else {
                LogLevel::Warn
            };
            self.ping.result = Some(outcome.clone());
            self.ping.in_progress = false;
            self.ping_batch = None;
            let name = self
                .profiles
                .iter()
                .find(|profile| profile.id == profile_id)
                .map(|profile| profile.name.clone())
                .unwrap_or_else(|| format!("profile {profile_id}"));
            self.push_log(level, "PING", format!("{}: {}", name, outcome.summary()));
        }
        if self.ping_all_batch == Some(batch) {
            self.ping_all.results.insert(profile_id, outcome);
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
                }
                self.ping.in_progress = false;
                self.ping_batch = None;
            }
            ProbeKind::All if self.ping_all_batch == Some(batch) => {
                self.ping_all.in_progress = false;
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
            time: clock_now(),
            level,
            target: format!("[{target}]"),
            message: message.into(),
        });
    }

    pub fn notify(&mut self, kind: ToastKind, message: impl Into<String>) {
        self.toast = Some(Toast {
            kind,
            message: message.into(),
            until: Instant::now() + Duration::from_secs(3),
        });
    }

    pub fn session_duration(&self) -> Duration {
        self.connected_since
            .map(|started| started.elapsed())
            .unwrap_or_default()
    }

    /// Whether a spinner or timeout animation is active and needs repaint.
    /// Static states such as "connected" or an open sudo prompt are scheduled
    /// separately by the UI.
    pub fn is_busy(&self) -> bool {
        self.ping.in_progress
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

    pub fn take_pending_disconnect(&mut self) -> bool {
        let pending = self.pending_disconnect;
        self.pending_disconnect = false;
        pending
    }

    pub fn mark_connected(&mut self) {
        self.status = ConnectionStatus::Connected;
        self.connected_since = Some(Instant::now());
        self.last_traffic_at = Some(Instant::now());
        self.upload_kbps = 0.0;
        self.download_kbps = 0.0;
        self.last_auth_request = None;
        self.traffic_history.clear();
        self.traffic_history
            .extend(std::iter::repeat_n((0.0, 0.0), 60));
        self.traffic_history_at = None;
    }

    pub fn mark_disconnected(&mut self) {
        self.status = ConnectionStatus::Disconnected;
        self.connected_since = None;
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
        self.upload_kbps = upload_kbps.max(0.0);
        self.download_kbps = download_kbps.max(0.0);
        self.last_traffic_at = Some(Instant::now());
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

fn clock_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let hours = (seconds / 3_600) % 24;
    let minutes = (seconds / 60) % 60;
    let seconds = seconds % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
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
        ] {
            object.remove(field);
        }

        let parsed: Profile =
            serde_json::from_value(value).expect("legacy profile JSON should deserialize");
        assert!(!parsed.allow_insecure);
        assert_eq!(parsed.ssh_username, "");
        assert_eq!(parsed.ssh_password, "");
        assert_eq!(parsed.ssh_private_key_path, "");
        assert_eq!(parsed.ssh_key_passphrase, "");
        assert_eq!(parsed.id, legacy.id);
        assert_eq!(parsed.address, legacy.address);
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
        let uri = "  \n vless://test@www.nagwa.com:443?alpn=http%2F1.1&host=www.nagwa.com.khartoshking.dpdns.org&path=%2Fasta&security=tls&sni=www.nagwa.com.khartoshking.dpdns.org&type=ws#Clipboard  \n";

        assert!(state.complete_clipboard_import(uri));
        assert_eq!(state.profiles.len(), before + 1);
        let imported = &state.profiles[before];
        assert_eq!(imported.credential, "test");
        assert_eq!(imported.path, "/asta");
        assert_eq!(imported.alpn, "http/1.1");
        assert_eq!(imported.name, "Clipboard");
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
        profile.credential = String::from("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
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
        state.logs.clear();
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
    fn rejected_sudo_password_clears_settings_and_reopens_prompt() {
        let mut state = AppState::new();
        let mut profile = Profile::new(1, Protocol::Vless, "Test", "example.com", 443);
        profile.credential = String::from("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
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
        profile.credential = String::from("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
        state.profiles.push(profile);
        state.selected_profile_id = Some(1);
        state.set_mode(ConnectionMode::Tun);
        state.store_sudo_password(String::from("test-password"));
        state.start_connection();

        let request = state
            .take_pending_connection()
            .expect("a connect request should be pending");
        assert_eq!(request.mode, ConnectionMode::Tun);
        assert_eq!(request.sudo_password.as_deref(), Some("test-password"));
    }
}
