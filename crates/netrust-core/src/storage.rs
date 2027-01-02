//! Local JSON profile persistence.
//!
//! Profiles live in `profiles.json` under the platform config directory.
//! Writes go to a temporary file in the same directory, are flushed and
//! synced, then renamed into place. Credentials are saved with their profiles
//! so saved connections survive restart; the file is mode 0600 and its
//! directory mode 0700 on Unix (SPEC.md 4.5).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::models::{
    AppSettings, ConnectionMode, LatencyMode, Profile, RouteAction, RoutingRule, SecondaryAppEntry,
    SplitDnsRule, clean_display_name,
};

const SCHEMA_VERSION: u32 = 2;
const PROFILES_FILE: &str = "profiles.json";
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const SETTINGS_SCHEMA_VERSION: u32 = 9;
const SETTINGS_FILE: &str = "settings.json";
const MAX_SETTINGS_BYTES: u64 = 64 * 1024;

#[derive(Serialize)]
struct ProfilesDocument<'a> {
    schema_version: u32,
    profiles: &'a [Profile],
}

#[derive(Deserialize)]
struct LoadedDocument {
    #[serde(default)]
    schema_version: u32,
    profiles: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LoadedProfiles {
    Document(LoadedDocument),
    Bare(Vec<Profile>),
}

#[derive(Serialize)]
struct SettingsDocument<'a> {
    schema_version: u32,
    save_sudo_password: bool,
    saved_sudo_password: &'a str,
    auto_set_system_proxy: bool,
    local_socks_port: u16,
    allow_lan: bool,
    lan_port: u16,
    lan_username: Option<&'a str>,
    lan_password: Option<&'a str>,
    primary_dns: &'a str,
    secondary_dns: &'a str,
    selected_profile_id: Option<u64>,
    last_connected_profile_id: Option<u64>,
    bypass_lan: bool,
    block_ipv6_in_tun: bool,
    block_quic_udp: bool,
    tun_mtu: u16,
    latency_mode: LatencyMode,
    split_dns_rules: &'a [SplitDnsRule],
    auto_failover_enabled: bool,
    auto_failover_profile_ids: &'a [u64],
    minimize_to_tray_on_close: bool,
    connection_mode: ConnectionMode,
    auto_connect_on_startup: bool,
    launch_on_startup: bool,
    default_route_action: RouteAction,
    routing_rules: &'a [RoutingRule],
    secondary_proxy_enabled: bool,
    secondary_profile_id: Option<&'a str>,
    secondary_proxy_port: u16,
    secondary_apps: &'a [SecondaryAppEntry],
    receive_nightly: Option<bool>,
    skipped_update_version: Option<&'a str>,
    last_update_check_epoch_secs: u64,
}

/// Schema 1 files have no network fields; the `AppSettings` defaults fill them.
#[derive(Deserialize)]
struct LoadedSettings {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    save_sudo_password: bool,
    #[serde(default)]
    saved_sudo_password: String,
    #[serde(default)]
    auto_set_system_proxy: bool,
    #[serde(default)]
    local_socks_port: u16,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default = "default_lan_port")]
    lan_port: u16,
    #[serde(default)]
    lan_username: Option<String>,
    #[serde(default)]
    lan_password: Option<String>,
    /// Legacy single-resolver key from schema 4 and older. Kept only so an old
    /// `settings.json` migrates its primary resolver instead of resetting it.
    #[serde(default)]
    tun_dns_server: String,
    #[serde(default)]
    primary_dns: String,
    #[serde(default)]
    secondary_dns: String,
    #[serde(default)]
    selected_profile_id: Option<u64>,
    #[serde(default)]
    last_connected_profile_id: Option<u64>,
    #[serde(default = "default_bypass_lan")]
    bypass_lan: bool,
    #[serde(default = "default_block_ipv6_in_tun")]
    block_ipv6_in_tun: bool,
    /// Added after schema 4 shipped; a file without this key keeps QUIC
    /// forwarding enabled by default.
    #[serde(default = "default_block_quic_udp")]
    block_quic_udp: bool,
    /// Additive schema 9 field; older files fall back to the existing 1380 MTU.
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    latency_mode: LatencyMode,
    #[serde(default)]
    split_dns_rules: Vec<SplitDnsRule>,
    #[serde(default)]
    auto_failover_enabled: bool,
    #[serde(default)]
    auto_failover_profile_ids: Vec<u64>,
    #[serde(default = "default_minimize_to_tray")]
    minimize_to_tray_on_close: bool,
    #[serde(default)]
    connection_mode: ConnectionMode,
    #[serde(default)]
    auto_connect_on_startup: bool,
    #[serde(default)]
    launch_on_startup: bool,
    /// Added after schema 4 shipped; a file without these keys keeps the
    /// no-rules, dual-stack behaviour.
    #[serde(default)]
    default_route_action: RouteAction,
    #[serde(default)]
    routing_rules: Vec<RoutingRule>,
    #[serde(default)]
    secondary_proxy_enabled: bool,
    #[serde(default)]
    secondary_profile_id: Option<String>,
    #[serde(default)]
    secondary_proxy_port: u16,
    /// Legacy single launch path (schema 7 and older). Migrated into
    /// `secondary_apps` on load; never written again.
    #[serde(default)]
    secondary_app_path: String,
    #[serde(default)]
    secondary_apps: Vec<SecondaryAppEntry>,
    #[serde(default)]
    receive_nightly: Option<bool>,
    #[serde(default)]
    skipped_update_version: Option<String>,
    #[serde(default)]
    last_update_check_epoch_secs: u64,
}

fn default_lan_port() -> u16 {
    crate::models::DEFAULT_LAN_PORT
}

fn default_bypass_lan() -> bool {
    true
}

fn default_block_ipv6_in_tun() -> bool {
    true
}

fn default_block_quic_udp() -> bool {
    false
}

fn default_tun_mtu() -> u16 {
    crate::models::DEFAULT_TUN_MTU
}

fn default_minimize_to_tray() -> bool {
    true
}

/// Platform config directory, or `NETRUST_CONFIG_DIR` when set.
///
/// The override is treated as the netrust directory itself, not as the
/// parent of a `netrust` directory. It exists for tests and portable use.
pub fn config_dir() -> Result<PathBuf, String> {
    if let Some(override_dir) = env::var_os("NETRUST_CONFIG_DIR")
        && !override_dir.is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(app_data) = env::var_os("APPDATA").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(app_data).join("netrust"));
        }
        if let Some(profile) = env::var_os("USERPROFILE").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Roaming")
                .join("netrust"));
        }
        Err(String::from("APPDATA is not set"))
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env::var_os("HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("netrust"));
        }
        Err(String::from("HOME is not set"))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(xdg).join("netrust"));
        }
        if let Some(home) = env::var_os("HOME").filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(home).join(".config").join("netrust"));
        }
        Err(String::from("HOME is not set"))
    }

    #[cfg(not(any(windows, unix)))]
    {
        Err(String::from("Unsupported platform config directory"))
    }
}

/// Full path to the persisted profile list.
pub fn profiles_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join(PROFILES_FILE))
}

/// Load profiles from the platform config directory.
///
/// `Ok(None)` means no file exists yet, which the UI treats as a clean first
/// run with an empty profile list. Invalid or unsupported files return an error and are never
/// overwritten automatically.
pub fn load_profiles() -> Result<Option<Vec<Profile>>, String> {
    load_profiles_from(&profiles_path()?)
}

/// Persist profiles atomically to the platform config directory.
pub fn save_profiles(profiles: &[Profile]) -> Result<(), String> {
    save_profiles_to(&profiles_path()?, profiles)
}

/// Full path to the persisted application settings.
pub fn settings_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join(SETTINGS_FILE))
}

/// Load application settings from the platform config directory.
///
/// `Ok(None)` means the file does not exist. Invalid files are never
/// overwritten automatically.
pub fn load_settings() -> Result<Option<AppSettings>, String> {
    load_settings_from(&settings_path()?)
}

/// Persist settings atomically with user-only permissions on Unix.
pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    save_settings_to(&settings_path()?, settings)
}

fn load_settings_from(path: &Path) -> Result<Option<AppSettings>, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!("Could not inspect {}: {error}", path.display()));
        }
    };
    if metadata.len() > MAX_SETTINGS_BYTES {
        return Err(String::from("settings.json is larger than 64 KiB"));
    }
    // Repair permissions left by an older build or an external editor.
    restrict_file(path);

    let bytes =
        fs::read(path).map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    let loaded: LoadedSettings = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Invalid settings.json: {error}"))?;
    if loaded.schema_version > SETTINGS_SCHEMA_VERSION {
        return Err(format!(
            "settings.json schema {} is newer than supported schema {SETTINGS_SCHEMA_VERSION}",
            loaded.schema_version
        ));
    }
    let defaults = AppSettings::default();
    let mut settings = AppSettings {
        save_sudo_password: loaded.save_sudo_password,
        saved_sudo_password: loaded.saved_sudo_password,
        auto_set_system_proxy: loaded.auto_set_system_proxy,
        local_socks_port: loaded.local_socks_port,
        allow_lan: loaded.allow_lan,
        lan_port: loaded.lan_port,
        lan_username: loaded.lan_username,
        lan_password: loaded.lan_password,
        primary_dns: if !loaded.primary_dns.trim().is_empty() {
            loaded.primary_dns
        } else if !loaded.tun_dns_server.trim().is_empty() {
            loaded.tun_dns_server
        } else {
            defaults.primary_dns
        },
        secondary_dns: if loaded.secondary_dns.trim().is_empty() {
            defaults.secondary_dns
        } else {
            loaded.secondary_dns
        },
        selected_profile_id: loaded.selected_profile_id,
        last_connected_profile_id: loaded.last_connected_profile_id,
        bypass_lan: loaded.bypass_lan,
        block_ipv6_in_tun: loaded.block_ipv6_in_tun,
        block_quic_udp: loaded.block_quic_udp,
        tun_mtu: loaded.tun_mtu,
        latency_mode: loaded.latency_mode,
        split_dns_rules: loaded.split_dns_rules,
        auto_failover_enabled: loaded.auto_failover_enabled,
        auto_failover_profile_ids: loaded.auto_failover_profile_ids,
        minimize_to_tray_on_close: loaded.minimize_to_tray_on_close,
        connection_mode: loaded.connection_mode,
        auto_connect_on_startup: loaded.auto_connect_on_startup,
        launch_on_startup: loaded.launch_on_startup,
        default_route_action: loaded.default_route_action,
        routing_rules: loaded.routing_rules,
        secondary_proxy_enabled: loaded.secondary_proxy_enabled,
        secondary_profile_id: loaded.secondary_profile_id,
        secondary_proxy_port: loaded.secondary_proxy_port,
        // Schema 8 stores the app list and schema 9 adds optional desktop
        // metadata. A schema 7 file with one legacy path migrates to a single
        // entry; only a non-blank path migrates.
        secondary_apps: if !loaded.secondary_apps.is_empty() {
            loaded.secondary_apps
        } else if loaded.secondary_app_path.trim().is_empty() {
            Vec::new()
        } else {
            vec![SecondaryAppEntry::new(loaded.secondary_app_path.trim())]
        },
        receive_nightly: loaded.receive_nightly,
        skipped_update_version: loaded.skipped_update_version,
        last_update_check_epoch_secs: loaded.last_update_check_epoch_secs,
    };
    // A schema 1 file has no port, so `0` means "never set" and must not
    // silently become an invalid listener.
    settings.normalize();
    if !settings.save_sudo_password {
        settings.saved_sudo_password.clear();
    }
    Ok(Some(settings))
}

fn save_settings_to(path: &Path, settings: &AppSettings) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| String::from("settings.json has no parent directory"))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create {}: {error}", parent.display()))?;
    restrict_directory(parent);

    // The toggle records the user's choice on its own, so opting in before a
    // password is stored survives a restart. The secret itself is written only
    // when saving is enabled and a password actually exists.
    let store_password = settings.save_sudo_password && !settings.saved_sudo_password.is_empty();
    let document = SettingsDocument {
        schema_version: SETTINGS_SCHEMA_VERSION,
        save_sudo_password: settings.save_sudo_password,
        saved_sudo_password: if store_password {
            settings.saved_sudo_password.as_str()
        } else {
            ""
        },
        auto_set_system_proxy: settings.auto_set_system_proxy,
        local_socks_port: settings.listener_port(),
        allow_lan: settings.allow_lan,
        lan_port: settings.validated_lan_port(),
        lan_username: settings.lan_username.as_deref(),
        lan_password: settings.lan_password.as_deref(),
        primary_dns: settings.primary_dns.as_str(),
        secondary_dns: settings.secondary_dns.as_str(),
        selected_profile_id: settings.selected_profile_id,
        last_connected_profile_id: settings.last_connected_profile_id,
        bypass_lan: settings.bypass_lan,
        block_ipv6_in_tun: settings.block_ipv6_in_tun,
        block_quic_udp: settings.block_quic_udp,
        tun_mtu: settings.tun_mtu,
        latency_mode: settings.latency_mode,
        split_dns_rules: settings.split_dns_rules.as_slice(),
        auto_failover_enabled: settings.auto_failover_enabled,
        auto_failover_profile_ids: settings.auto_failover_profile_ids.as_slice(),
        minimize_to_tray_on_close: settings.minimize_to_tray_on_close,
        connection_mode: settings.connection_mode,
        auto_connect_on_startup: settings.auto_connect_on_startup,
        launch_on_startup: settings.launch_on_startup,
        default_route_action: settings.default_route_action,
        routing_rules: settings.routing_rules.as_slice(),
        secondary_proxy_enabled: settings.secondary_proxy_enabled,
        secondary_profile_id: settings.secondary_profile_id.as_deref(),
        secondary_proxy_port: settings.secondary_proxy_port,
        secondary_apps: settings.secondary_apps.as_slice(),
        receive_nightly: settings.receive_nightly,
        skipped_update_version: settings.skipped_update_version.as_deref(),
        last_update_check_epoch_secs: settings.last_update_check_epoch_secs,
    };
    let bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| format!("Could not encode settings.json: {error}"))?;
    let tmp = temporary_path(path);

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|error| format!("Could not create {}: {error}", tmp.display()))?;
        file.write_all(&bytes)
            .map_err(|error| format!("Could not write {}: {error}", tmp.display()))?;
        file.sync_all()
            .map_err(|error| format!("Could not sync {}: {error}", tmp.display()))?;
        drop(file);
        replace_file(&tmp, path)?;
        restrict_file(path);
        sync_directory(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn load_profiles_from(path: &Path) -> Result<Option<Vec<Profile>>, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!("Could not inspect {}: {error}", path.display()));
        }
    };
    if metadata.len() > MAX_FILE_BYTES {
        return Err(String::from("profiles.json is larger than 4 MiB"));
    }
    // Repair permissions left by an older build or an external editor. The
    // file holds credentials, so load must not leave it world-readable.
    restrict_file(path);

    let bytes =
        fs::read(path).map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    let mut document: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Invalid profiles.json: {error}"))?;
    let skipped = strip_legacy_slipstream_profiles(&mut document);
    if skipped > 0 {
        eprintln!(
            "netrust: ignored {skipped} legacy Slipstream profile(s) in profiles.json; the protocol has been removed."
        );
    }
    let loaded: LoadedProfiles = serde_json::from_value(document)
        .map_err(|error| format!("Invalid profiles.json: {error}"))?;
    let (schema_version, mut profiles) = match loaded {
        LoadedProfiles::Document(document) => (document.schema_version, document.profiles),
        LoadedProfiles::Bare(profiles) => (SCHEMA_VERSION, profiles),
    };
    for profile in &mut profiles {
        profile.migrate_legacy_ssh_auth();
        // Display names from subscriptions often carry flag emojis and broken
        // bracket remnants egui cannot render. Clean at the load boundary;
        // a name that was only decoration falls back to its endpoint. Country
        // inference for free-node feeds runs before this on the raw remark.
        let cleaned = clean_display_name(&profile.name);
        profile.name = if cleaned.is_empty() {
            profile.endpoint()
        } else {
            cleaned
        };
    }
    if schema_version > SCHEMA_VERSION {
        return Err(format!(
            "profiles.json schema {schema_version} is newer than supported schema {SCHEMA_VERSION}"
        ));
    }
    validate_profiles(&profiles)?;
    Ok(Some(profiles))
}

/// Drop entries whose `protocol` is one of the removed Slipstream variants
/// before serde deserializes the profile enum, so a single legacy row cannot
/// fail the whole profiles file. Returns how many entries were skipped.
fn strip_legacy_slipstream_profiles(document: &mut serde_json::Value) -> usize {
    let profiles = match document {
        serde_json::Value::Array(profiles) => profiles,
        serde_json::Value::Object(object) => {
            match object
                .get_mut("profiles")
                .and_then(serde_json::Value::as_array_mut)
            {
                Some(profiles) => profiles,
                None => return 0,
            }
        }
        _ => return 0,
    };
    let before = profiles.len();
    profiles.retain(|profile| !is_legacy_slipstream_protocol(profile));
    before - profiles.len()
}

fn is_legacy_slipstream_protocol(profile: &serde_json::Value) -> bool {
    let Some(protocol) = profile.get("protocol").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let normalized: String = protocol
        .chars()
        .filter(|character| !character.is_whitespace() && !matches!(character, '_' | '-' | '+'))
        .collect::<String>()
        .to_ascii_lowercase();
    normalized == "slipstream" || normalized == "slipstreamssh"
}

fn validate_profiles(profiles: &[Profile]) -> Result<(), String> {
    let mut ids = std::collections::HashSet::with_capacity(profiles.len());
    for profile in profiles {
        if !ids.insert(profile.id) {
            return Err(format!(
                "profiles.json contains duplicate profile id {}",
                profile.id
            ));
        }
        if profile.address.trim().is_empty() {
            return Err(format!(
                "profile {} is missing a server address",
                profile.id
            ));
        }
        if profile.port == 0 {
            return Err(format!("profile {} has an invalid port", profile.id));
        }
    }
    Ok(())
}

fn save_profiles_to(path: &Path, profiles: &[Profile]) -> Result<(), String> {
    validate_profiles(profiles)?;
    let parent = path
        .parent()
        .ok_or_else(|| String::from("profiles.json has no parent directory"))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create {}: {error}", parent.display()))?;
    restrict_directory(parent);

    let document = ProfilesDocument {
        schema_version: SCHEMA_VERSION,
        profiles,
    };
    let bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| format!("Could not encode profiles.json: {error}"))?;
    let tmp = temporary_path(path);

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|error| format!("Could not create {}: {error}", tmp.display()))?;
        file.write_all(&bytes)
            .map_err(|error| format!("Could not write {}: {error}", tmp.display()))?;
        file.sync_all()
            .map_err(|error| format!("Could not sync {}: {error}", tmp.display()))?;
        drop(file);

        replace_file(&tmp, path)?;
        sync_directory(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Write one JSON document atomically with user-only permissions.
///
/// Feature stores (for example `free_node_sources.json`) share the same
/// temporary-file, sync, and rename discipline as profiles and settings while
/// keeping their own schema.
pub(crate) fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("Could not encode {}: {error}", path.display()))?;
    write_private_json_bytes(path, &bytes)
}

/// Compact variant for replaceable snapshots such as the Free Nodes cache,
/// where indentation would waste disk space and load time.
pub(crate) fn write_private_json_compact<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| format!("Could not encode {}: {error}", path.display()))?;
    write_private_json_bytes(path, &bytes)
}

fn write_private_json_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create {}: {error}", parent.display()))?;
    restrict_directory(parent);

    let tmp = temporary_path(path);
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|error| format!("Could not create {}: {error}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|error| format!("Could not write {}: {error}", tmp.display()))?;
        file.sync_all()
            .map_err(|error| format!("Could not sync {}: {error}", tmp.display()))?;
        drop(file);

        replace_file(&tmp, path)?;
        sync_directory(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn replace_file(tmp: &Path, target: &Path) -> Result<(), String> {
    match fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(first_error) => {
            #[cfg(target_os = "windows")]
            {
                if target.exists() {
                    fs::remove_file(target).map_err(|error| {
                        format!("Could not replace {}: {error}", target.display())
                    })?;
                    return fs::rename(tmp, target).map_err(|error| {
                        format!("Could not replace {}: {error}", target.display())
                    });
                }
            }
            Err(format!(
                "Could not replace {}: {first_error}",
                target.display()
            ))
        }
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(PROFILES_FILE);
    path.with_file_name(format!(".{name}.tmp-{}-{nanos}", std::process::id()))
}

fn restrict_directory(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o700);
            let _ = fs::set_permissions(path, permissions);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn restrict_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            let _ = fs::set_permissions(path, permissions);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn sync_directory(path: &Path) {
    #[cfg(unix)]
    {
        if let Ok(directory) = fs::File::open(path) {
            let _ = directory.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_uri;

    fn temp_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        env::temp_dir()
            .join(format!("netrust-test-{}-{nanos}", std::process::id()))
            .join(PROFILES_FILE)
    }

    #[test]
    fn legacy_slipstream_rows_are_skipped_without_failing_the_load() {
        let path = temp_path().with_file_name(PROFILES_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");

        let mut keep = Profile::new(
            2,
            crate::models::Protocol::Vless,
            "Keep",
            "keep.example.com",
            443,
        );
        keep.credential = String::from("00000000-0000-4000-8000-000000000002");
        let kept = serde_json::to_value(&keep).expect("profile serializes");
        let document = serde_json::json!({
            "schema_version": 2,
            "profiles": [
                {
                    "id": 1,
                    "name": "Legacy Slipstream",
                    "protocol": "Slipstream",
                    "address": "t.example.com",
                    "port": 53
                },
                {
                    "id": 3,
                    "name": "Legacy Slipstream + SSH",
                    "protocol": "Slipstream + SSH",
                    "address": "t.example.com",
                    "port": 53
                },
                kept.clone()
            ]
        });
        fs::write(
            &path,
            serde_json::to_vec(&document).expect("document serializes"),
        )
        .expect("fixture should be written");

        let profiles = load_profiles_from(&path)
            .expect("legacy rows are skipped instead of failing the load")
            .expect("profiles exist");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, 2);
        assert_eq!(profiles[0].name, "Keep");

        // Bare arrays (schema-less files) are filtered the same way.
        let bare = serde_json::json!([
            {
                "id": 9,
                "name": "Old Slipstream SSH",
                "protocol": "slipstream_ssh",
                "address": "t.example.com",
                "port": 53
            },
            kept
        ]);
        fs::write(&path, serde_json::to_vec(&bare).expect("array serializes"))
            .expect("fixture should be written");
        let profiles = load_profiles_from(&path)
            .expect("bare array loads")
            .expect("profiles exist");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, 2);
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn round_trips_profile_groups() {
        let path = temp_path();
        let mut work =
            parse_uri("vless://00000000-0000-4000-8000-000000000002@example.com:443#Work")
                .expect("fixture should parse");
        work.id = 1;
        work.set_group("Work");
        let mut plain =
            parse_uri("vless://00000000-0000-4000-8000-000000000002@example.org:443#Plain")
                .expect("fixture should parse");
        plain.id = 2;
        save_profiles_to(&path, &[work, plain]).expect("profiles should save");
        let loaded = load_profiles_from(&path)
            .expect("profiles load")
            .expect("profiles exist");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].group.as_deref(), Some("Work"));
        assert_eq!(loaded[0].group_name(), "Work");
        assert!(loaded[1].group.is_none());
        assert_eq!(loaded[1].group_name(), crate::models::DEFAULT_PROFILE_GROUP);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_missing_profiles_file_is_a_clean_first_run() {
        let path = temp_path().with_file_name(PROFILES_FILE);
        let parent = path.parent().expect("parent should exist");
        let _ = fs::remove_dir_all(parent);
        assert!(
            load_profiles_from(&path)
                .expect("a missing file is not an error")
                .is_none(),
            "a first run must not invent profiles"
        );
        assert!(
            !path.exists(),
            "loading must never create profiles.json with demo data"
        );
    }

    #[test]
    fn round_trips_profiles_with_credentials() {
        let path = temp_path();
        let mut vless = parse_uri(
            "vless://00000000-0000-4000-8000-000000000002@example.com:443?type=ws&security=reality&sni=example.com&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk%3D&sid=abcd&spx=%2Ffallback&path=%2Fws&host=cdn.example.com&alpn=http%2F1.1&flow=xtls-rprx-vision#Tokyo",
        )
        .expect("fixture should parse");
        vless.id = 7;
        let mut ssh = parse_uri("ssh://root:s3cret@example.com:22#Bastion")
            .expect("SSH fixture should parse");
        ssh.id = 8;

        save_profiles_to(&path, &[vless.clone(), ssh.clone()]).expect("save should work");
        let raw = fs::read_to_string(&path).expect("file should exist");
        assert!(raw.contains("\"schema_version\": 2"));
        assert!(raw.contains("00000000-0000-4000-8000-000000000002"));
        assert!(raw.contains("s3cret"));
        assert!(raw.contains("reality_public_key"));
        assert!(raw.contains("reality_short_id"));

        let loaded = load_profiles_from(&path)
            .expect("load should work")
            .expect("file should exist");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, 7);
        assert_eq!(loaded[0].name, "Tokyo");
        assert_eq!(loaded[0].credential, vless.credential);
        assert_eq!(
            loaded[0].reality_public_key,
            "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
        );
        assert_eq!(loaded[0].reality_spider_x, "/fallback");
        assert_eq!(loaded[0].reality_short_id, "abcd");
        assert_eq!(loaded[0].path, "/ws");
        assert_eq!(loaded[0].host, "cdn.example.com");
        assert_eq!(loaded[0].alpn, "http/1.1");
        assert_eq!(loaded[0].flow, "xtls-rprx-vision");
        assert_eq!(loaded[1].id, 8);
        assert_eq!(loaded[1].credential, "s3cret");

        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[cfg(unix)]
    #[test]
    fn loading_profiles_repairs_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path();
        let profile = crate::models::Profile::new(
            1,
            crate::models::Protocol::Socks5,
            "Local",
            "127.0.0.1",
            1080,
        );
        save_profiles_to(&path, &[profile]).expect("save should work");

        let mut permissions = fs::metadata(&path)
            .expect("profile metadata should exist")
            .permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&path, permissions).expect("widened permissions should apply");
        assert_eq!(
            fs::metadata(&path)
                .expect("profile metadata should exist")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        let loaded = load_profiles_from(&path)
            .expect("load should work")
            .expect("file should exist");
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            fs::metadata(&path)
                .expect("profile metadata should exist")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn round_trips_settings_with_private_permissions() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let settings = AppSettings {
            save_sudo_password: true,
            saved_sudo_password: String::from("test-password"),
            auto_set_system_proxy: true,
            local_socks_port: 18080,
            allow_lan: true,
            lan_port: 18082,
            lan_username: Some(String::from("lan-user")),
            lan_password: Some(String::from("lan-secret")),
            primary_dns: String::from("203.0.113.9"),
            secondary_dns: String::from("149.112.112.112"),
            selected_profile_id: Some(7),
            last_connected_profile_id: Some(7),
            bypass_lan: false,
            block_ipv6_in_tun: false,
            minimize_to_tray_on_close: false,
            connection_mode: ConnectionMode::Tun,
            auto_connect_on_startup: true,
            launch_on_startup: true,
            secondary_proxy_enabled: true,
            secondary_profile_id: Some(String::from("7")),
            secondary_proxy_port: 18089,
            secondary_apps: vec![
                SecondaryAppEntry::new("/usr/bin/capy"),
                SecondaryAppEntry::new("/usr/bin/firefox"),
                SecondaryAppEntry {
                    path: String::from("/usr/bin/flatpak"),
                    name: String::from("Firefox"),
                    desktop_id: Some(String::from("org.mozilla.firefox.desktop")),
                    exec: Some(vec![
                        String::from("/usr/bin/flatpak"),
                        String::from("run"),
                        String::from("org.mozilla.firefox"),
                    ]),
                    icon: Some(String::from("firefox")),
                },
            ],
            ..AppSettings::default()
        };
        save_settings_to(&path, &settings).expect("settings save should work");

        let raw = fs::read_to_string(&path).expect("settings file should exist");
        assert!(raw.contains("\"schema_version\": 9"));
        assert!(raw.contains("\"local_socks_port\": 18080"));
        assert!(raw.contains("\"allow_lan\": true"));
        assert!(raw.contains("\"lan_port\": 18082"));
        assert!(raw.contains("\"lan_username\": \"lan-user\""));
        assert!(raw.contains("\"lan_password\": \"lan-secret\""));
        assert!(raw.contains("\"primary_dns\": \"203.0.113.9\""));
        assert!(raw.contains("\"secondary_dns\": \"149.112.112.112\""));
        assert!(raw.contains("\"selected_profile_id\": 7"));
        assert!(raw.contains("\"minimize_to_tray_on_close\": false"));
        assert!(raw.contains("\"connection_mode\": \"tun\""));
        assert!(raw.contains("\"auto_connect_on_startup\": true"));
        assert!(raw.contains("\"launch_on_startup\": true"));
        assert!(raw.contains("\"secondary_proxy_enabled\": true"));
        assert!(raw.contains("\"secondary_profile_id\": \"7\""));
        assert!(raw.contains("\"secondary_proxy_port\": 18089"));
        assert!(raw.contains("\"secondary_apps\": ["));
        assert!(raw.contains("\"path\": \"/usr/bin/capy\""));
        assert!(raw.contains("\"name\": \"firefox\""));
        assert!(raw.contains("\"desktop_id\": \"org.mozilla.firefox.desktop\""));
        assert!(raw.contains("\"exec\": ["));
        assert!(raw.contains("\"icon\": \"firefox\""));
        assert!(!raw.contains("\"secondary_app_path\""));
        assert!(raw.contains("test-password"));
        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert_eq!(loaded, settings);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path)
                .expect("settings metadata should exist")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let parent_mode = fs::metadata(path.parent().expect("parent should exist"))
                .expect("directory metadata should exist")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700);
        }

        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn schema7_secondary_app_path_migrates_to_secondary_apps() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("test directory should exist");
        }
        fs::write(
            &path,
            r#"{"schema_version":7,"secondary_proxy_port":18089,"secondary_app_path":"/usr/bin/capy"}"#,
        )
        .expect("legacy settings should write");
        let loaded = load_settings_from(&path)
            .expect("legacy settings should load")
            .expect("settings file should exist");
        assert_eq!(
            loaded.secondary_apps,
            vec![SecondaryAppEntry::new("/usr/bin/capy")]
        );

        fs::write(&path, r#"{"schema_version":7,"secondary_app_path":"  "}"#)
            .expect("legacy settings should write");
        let loaded = load_settings_from(&path)
            .expect("legacy settings should load")
            .expect("settings file should exist");
        assert!(loaded.secondary_apps.is_empty());

        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn schema8_secondary_apps_load_without_desktop_metadata_and_resave_as_schema9() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("test directory should exist");
        }
        fs::write(
            &path,
            r#"{"schema_version":8,"secondary_apps":[{"path":"/usr/bin/capy","name":"capy"}]}"#,
        )
        .expect("schema 8 settings should write");
        let loaded = load_settings_from(&path)
            .expect("schema 8 settings should load")
            .expect("settings file should exist");
        assert_eq!(
            loaded.secondary_apps,
            vec![SecondaryAppEntry::new("/usr/bin/capy")]
        );
        assert!(
            !loaded.launch_on_startup,
            "schema 8 files default the additive launch-on-startup field to false"
        );
        assert!(loaded.secondary_apps[0].desktop_id.is_none());
        assert!(loaded.secondary_apps[0].exec.is_none());
        assert!(loaded.secondary_apps[0].icon.is_none());
        save_settings_to(&path, &loaded).expect("resave should work");
        let raw = fs::read_to_string(&path).expect("resaved settings should exist");
        assert!(raw.contains("\"schema_version\": 9"));
        let reloaded = load_settings_from(&path)
            .expect("schema 9 settings should load")
            .expect("settings file should exist");
        assert_eq!(reloaded.secondary_apps, loaded.secondary_apps);

        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn disabled_password_saving_does_not_write_the_secret() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let settings = AppSettings {
            save_sudo_password: false,
            saved_sudo_password: String::from("leftover-secret"),
            ..AppSettings::default()
        };
        save_settings_to(&path, &settings).expect("settings save should work");
        let raw = fs::read_to_string(&path).expect("settings file should exist");
        assert!(!raw.contains("leftover-secret"));
        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert_eq!(loaded, AppSettings::default());

        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn schema_one_settings_load_with_network_defaults() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");
        fs::write(
            &path,
            br#"{"schema_version": 1, "save_sudo_password": false, "saved_sudo_password": "", "auto_set_system_proxy": true}"#,
        )
        .expect("fixture should be written");

        let loaded = load_settings_from(&path)
            .expect("schema 1 settings load should work")
            .expect("settings file should exist");
        assert!(loaded.auto_set_system_proxy);
        assert_eq!(loaded.local_socks_port, crate::models::SOCKS5_PORT);
        assert_eq!(loaded.primary_dns, crate::models::DEFAULT_TUN_DNS);
        assert_eq!(
            loaded.secondary_dns,
            crate::models::DEFAULT_TUN_DNS_SECONDARY
        );
        assert!(loaded.bypass_lan);
        assert!(loaded.block_ipv6_in_tun);
        assert!(loaded.minimize_to_tray_on_close);
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn schema_five_settings_default_lan_sharing_off() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");
        fs::write(
            &path,
            br#"{"schema_version": 5, "local_socks_port": 18081, "bypass_lan": false}"#,
        )
        .expect("fixture should be written");

        let settings = load_settings_from(&path)
            .expect("an older settings file must load")
            .expect("file exists");
        assert_eq!(settings.local_socks_port, 18081);
        assert!(!settings.bypass_lan);
        assert!(!settings.allow_lan);
        assert_eq!(settings.lan_port, crate::models::DEFAULT_LAN_PORT);
        assert!(settings.lan_username.is_none());
        assert!(settings.lan_password.is_none());
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn invalid_network_settings_fall_back_to_defaults() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");
        fs::write(
            &path,
            br#"{"schema_version": 2, "local_socks_port": 80, "tun_dns_server": "not-an-ip"}"#,
        )
        .expect("fixture should be written");

        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert_eq!(loaded.local_socks_port, crate::models::SOCKS5_PORT);
        assert_eq!(loaded.primary_dns, crate::models::DEFAULT_TUN_DNS);
        assert_eq!(
            loaded.secondary_dns,
            crate::models::DEFAULT_TUN_DNS_SECONDARY
        );
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn schema_three_settings_keep_every_value_and_default_the_new_fields() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");
        fs::write(
            &path,
            br#"{"schema_version": 3, "save_sudo_password": false, "saved_sudo_password": "", "auto_set_system_proxy": true, "local_socks_port": 18080, "tun_dns_server": "203.0.113.9", "bypass_lan": false, "block_ipv6_in_tun": false, "minimize_to_tray_on_close": false}"#,
        )
        .expect("fixture should be written");

        let loaded = load_settings_from(&path)
            .expect("schema 3 settings load should work")
            .expect("settings file should exist");
        assert_eq!(loaded.local_socks_port, 18080);
        assert_eq!(
            loaded.primary_dns, "203.0.113.9",
            "the legacy tun_dns_server key migrates to the primary resolver"
        );
        assert_eq!(
            loaded.secondary_dns,
            crate::models::DEFAULT_TUN_DNS_SECONDARY
        );
        assert!(!loaded.bypass_lan && !loaded.block_ipv6_in_tun);
        assert_eq!(
            loaded.connection_mode,
            crate::models::ConnectionMode::Proxy,
            "a schema 3 file has no routing mode and must fall back to Proxy"
        );
        assert!(!loaded.auto_connect_on_startup);
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn tun_mode_round_trips_through_settings_json() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let settings = AppSettings {
            connection_mode: crate::models::ConnectionMode::Tun,
            auto_connect_on_startup: true,
            ..AppSettings::default()
        };
        save_settings_to(&path, &settings).expect("settings save should work");
        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert_eq!(loaded.connection_mode, crate::models::ConnectionMode::Tun);
        assert!(loaded.auto_connect_on_startup);
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn rejects_newer_settings_schema() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");
        fs::write(
            &path,
            br#"{"schema_version": 99, "save_sudo_password": true, "saved_sudo_password": "x"}"#,
        )
        .expect("fixture should be written");
        assert!(load_settings_from(&path).is_err());
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn rejects_duplicate_ids() {
        let profile =
            crate::models::Profile::new(1, crate::models::Protocol::Socks5, "a", "127.0.0.1", 1080);
        assert!(validate_profiles(&[profile.clone(), profile]).is_err());
    }

    #[test]
    fn schema_4_settings_without_routing_keys_keep_the_old_behaviour() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");
        fs::write(
            &path,
            br#"{"schema_version": 4, "local_socks_port": 18081, "connection_mode": "tun"}"#,
        )
        .expect("fixture should be written");

        let settings = load_settings_from(&path)
            .expect("an older settings file must load")
            .expect("file exists");
        assert_eq!(settings.local_socks_port, 18081);
        assert_eq!(settings.connection_mode, ConnectionMode::Tun);
        assert!(
            settings.routing_rules.is_empty(),
            "a file without routing keys has no rules"
        );
        assert_eq!(settings.default_route_action, RouteAction::ProxyAuto);
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn routing_rules_round_trip_through_settings_json() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");

        let mut settings = AppSettings {
            default_route_action: RouteAction::ProxyIpv4Only,
            ..AppSettings::default()
        };
        settings.routing_rules = RoutingRule::google_gemini_ipv4_rules(1);
        save_settings_to(&path, &settings).expect("settings save should work");

        let raw = fs::read_to_string(&path).expect("settings file should exist");
        assert!(raw.contains("\"default_route_action\": \"proxy_ipv4_only\""));
        assert!(raw.contains("generativelanguage.googleapis.com"));

        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("file exists");
        assert_eq!(loaded, settings, "routing rules survive a save/load cycle");
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn missing_quic_and_mtu_keys_use_safe_defaults_and_clamp_mtu() {
        let path = temp_path().with_file_name(SETTINGS_FILE);
        let parent = path.parent().expect("parent should exist");
        fs::create_dir_all(parent).expect("test directory should be created");

        fs::write(
            &path,
            r#"{"schema_version":9,"primary_dns":"203.0.113.53","secondary_dns":"203.0.113.54"}"#,
        )
        .expect("write settings without additive keys");
        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert!(!loaded.block_quic_udp, "QUIC blocking defaults to off");
        assert_eq!(loaded.tun_mtu, crate::models::DEFAULT_TUN_MTU);
        assert_eq!(loaded.tun_mtu, 1380);

        fs::write(
            &path,
            r#"{"schema_version":9,"block_quic_udp":true,"tun_mtu":9999}"#,
        )
        .expect("write high mtu");
        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert!(loaded.block_quic_udp, "saved opt-in must be preserved");
        assert_eq!(loaded.tun_mtu, crate::models::MAX_TUN_MTU);

        fs::write(&path, r#"{"schema_version":9,"tun_mtu":100}"#).expect("write low mtu");
        let loaded = load_settings_from(&path)
            .expect("settings load should work")
            .expect("settings file should exist");
        assert_eq!(loaded.tun_mtu, crate::models::MIN_TUN_MTU);
        let _ = fs::remove_dir_all(parent);
    }
}
