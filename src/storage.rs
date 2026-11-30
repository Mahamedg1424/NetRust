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

use crate::models::{AppSettings, Profile};

const SCHEMA_VERSION: u32 = 2;
const PROFILES_FILE: &str = "profiles.json";
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const SETTINGS_SCHEMA_VERSION: u32 = 1;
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
}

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
/// `Ok(None)` means no file exists yet, which lets the UI keep its starter
/// profiles. Invalid or unsupported files return an error and are never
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
    let mut settings = AppSettings {
        save_sudo_password: loaded.save_sudo_password,
        saved_sudo_password: loaded.saved_sudo_password,
        auto_set_system_proxy: loaded.auto_set_system_proxy,
    };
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

    let save_password = settings.save_sudo_password && !settings.saved_sudo_password.is_empty();
    let document = SettingsDocument {
        schema_version: SETTINGS_SCHEMA_VERSION,
        save_sudo_password: save_password,
        saved_sudo_password: if save_password {
            settings.saved_sudo_password.as_str()
        } else {
            ""
        },
        auto_set_system_proxy: settings.auto_set_system_proxy,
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
    let loaded: LoadedProfiles = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Invalid profiles.json: {error}"))?;
    let (schema_version, mut profiles) = match loaded {
        LoadedProfiles::Document(document) => (document.schema_version, document.profiles),
        LoadedProfiles::Bare(profiles) => (SCHEMA_VERSION, profiles),
    };
    for profile in &mut profiles {
        profile.migrate_legacy_ssh_auth();
    }
    if schema_version > SCHEMA_VERSION {
        return Err(format!(
            "profiles.json schema {schema_version} is newer than supported schema {SCHEMA_VERSION}"
        ));
    }
    validate_profiles(&profiles)?;
    Ok(Some(profiles))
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
    fn round_trips_profiles_with_credentials() {
        let path = temp_path();
        let mut vless = parse_uri(
            "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?type=ws&security=reality&sni=example.com&pbk=key&sid=abcd&path=%2Fws&host=cdn.example.com&alpn=http%2F1.1&flow=xtls-rprx-vision#Tokyo",
        )
        .expect("fixture should parse");
        vless.id = 7;
        let mut ssh = parse_uri("ssh://root:s3cret@example.com:22#Bastion")
            .expect("SSH fixture should parse");
        ssh.id = 8;

        save_profiles_to(&path, &[vless.clone(), ssh.clone()]).expect("save should work");
        let raw = fs::read_to_string(&path).expect("file should exist");
        assert!(raw.contains("\"schema_version\": 2"));
        assert!(raw.contains("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8"));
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
        assert_eq!(loaded[0].reality_public_key, "key");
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
        };
        save_settings_to(&path, &settings).expect("settings save should work");

        let raw = fs::read_to_string(&path).expect("settings file should exist");
        assert!(raw.contains("\"schema_version\": 1"));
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
}
