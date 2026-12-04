use std::env;
use std::path::{Path, PathBuf};

pub(crate) fn locate_repo_root() -> Option<PathBuf> {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").ok()?;
    let crate_dir = Path::new(&manifest_dir);
    Some(crate_dir.parent()?.parent()?.to_path_buf())
}

pub(crate) fn env_flag(key: &str, default: bool) -> bool {
    match env::var(key) {
        Ok(value) => {
            let value = value.trim().to_ascii_lowercase();
            matches!(value.as_str(), "1" | "true" | "yes" | "on")
        }
        Err(_) => default,
    }
}

/// Resolve a setting the way `openssl-sys` does: a target-prefixed variable
/// (`X86_64_PC_WINDOWS_GNU_OPENSSL_DIR`) wins over the plain name, so one
/// Cargo configuration can describe a shared Linux OpenSSL and a MinGW
/// OpenSSL install without the two builds fighting over `OPENSSL_*`.
pub(crate) fn target_env(key: &str) -> Option<std::ffi::OsString> {
    let target = env::var("TARGET")
        .unwrap_or_default()
        .to_uppercase()
        .replace('-', "_");
    env::var_os(format!("{target}_{key}")).or_else(|| env::var_os(key))
}
