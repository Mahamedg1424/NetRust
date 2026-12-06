use crate::openssl::OpenSslPaths;
use crate::util::{locate_repo_root, target_env};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) struct PicoquicLibs {
    pub(crate) search_dirs: Vec<PathBuf>,
    pub(crate) libs: Vec<&'static str>,
}

pub(crate) fn build_picoquic(
    openssl_paths: &OpenSslPaths,
    target: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let root = locate_repo_root().ok_or("Could not locate repository root for picoquic build")?;
    let script = root.join("scripts").join("build_picoquic.sh");
    if !script.exists() {
        return Err("scripts/build_picoquic.sh not found; run git submodule update --init --recursive vendor/picoquic".into());
    }
    let picoquic_dir = env::var_os("PICOQUIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("vendor").join("picoquic"));
    if !picoquic_dir.exists() {
        return Err("picoquic submodule missing; run git submodule update --init --recursive vendor/picoquic".into());
    }
    let build_dir = env::var_os("PICOQUIC_BUILD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| default_build_dir(&root, target));

    let mut command = if cfg!(target_os = "windows") {
        // Use Git Bash, not WSL bash which may have no distro installed.
        let shell = find_git_bash().unwrap_or_else(|| std::ffi::OsString::from("bash"));
        let mut cmd = Command::new(shell);
        cmd.arg(&script);
        cmd
    } else {
        Command::new(&script)
    };
    command
        .env("PICOQUIC_DIR", picoquic_dir)
        .env("PICOQUIC_BUILD_DIR", build_dir)
        .env("PICOQUIC_TARGET", target);
    if target.contains("android") {
        if let Ok(value) = env::var("ANDROID_NDK_HOME") {
            command.env("ANDROID_NDK_HOME", value);
        }
        if let Ok(value) = env::var("ANDROID_ABI") {
            command.env("ANDROID_ABI", value);
        }
        if let Ok(value) = env::var("ANDROID_PLATFORM") {
            command.env("ANDROID_PLATFORM", value);
        }
    }
    if let Some(root) = &openssl_paths.root {
        command.env("OPENSSL_ROOT_DIR", root);
    }
    let prefer_static_openssl = cfg!(feature = "openssl-static");
    let openssl_no_vendor = env::var_os("OPENSSL_NO_VENDOR").is_some();
    let explicit_static = env::var_os("OPENSSL_USE_STATIC_LIBS").is_some();
    if prefer_static_openssl && !openssl_no_vendor && !explicit_static {
        command.env("OPENSSL_USE_STATIC_LIBS", "TRUE");
    }
    if let Some(include) = &openssl_paths.include {
        command.env("OPENSSL_INCLUDE_DIR", include);
    }
    // Pass the explicit import-library paths through to CMake's FindOpenSSL
    // when the caller supplied them (the Windows cross build does).
    for key in ["OPENSSL_SSL_LIBRARY", "OPENSSL_CRYPTO_LIBRARY"] {
        if let Some(value) = target_env(key) {
            command.env(key, value);
        }
    }
    let status = command.status()?;
    if !status.success() {
        return Err(
            "picoquic auto-build failed (run scripts/build_picoquic.sh for details)".into(),
        );
    }
    Ok(())
}

pub(crate) fn locate_picoquic_include_dir() -> Option<PathBuf> {
    if let Ok(dir) = env::var("PICOQUIC_INCLUDE_DIR") {
        let candidate = PathBuf::from(dir);
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_DIR") {
        let candidate = PathBuf::from(&dir);
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
        let candidate = Path::new(&dir).join("picoquic");
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Some(root) = locate_repo_root() {
        let candidate = root.join("vendor").join("picoquic").join("picoquic");
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
    }

    None
}

pub(crate) fn locate_picoquic_lib_dir() -> Option<PathBuf> {
    if let Ok(dir) = env::var("PICOQUIC_LIB_DIR") {
        let candidate = PathBuf::from(dir);
        if has_picoquic_libs(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_BUILD_DIR") {
        let candidate = PathBuf::from(&dir);
        if has_picoquic_libs(&candidate) {
            return Some(candidate);
        }
        let candidate = Path::new(&dir).join("picoquic");
        if has_picoquic_libs(&candidate) {
            return Some(candidate);
        }
    }

    if let Some(root) = locate_repo_root() {
        for dir in default_build_dirs(&root) {
            if has_picoquic_libs(&dir) {
                return Some(dir);
            }
            let candidate = dir.join("picoquic");
            if has_picoquic_libs(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

pub(crate) fn locate_picotls_include_dir() -> Option<PathBuf> {
    if let Ok(dir) = env::var("PICOTLS_INCLUDE_DIR") {
        let candidate = PathBuf::from(dir);
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_BUILD_DIR") {
        let candidate = Path::new(&dir)
            .join("_deps")
            .join("picotls-src")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_LIB_DIR") {
        let candidate = Path::new(&dir)
            .join("_deps")
            .join("picotls-src")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
        if let Some(parent) = Path::new(&dir).parent() {
            let candidate = parent.join("_deps").join("picotls-src").join("include");
            if has_picotls_header(&candidate) {
                return Some(candidate);
            }
        }
    }

    if let Some(root) = locate_repo_root() {
        for dir in default_build_dirs(&root) {
            let candidate = dir.join("_deps").join("picotls-src").join("include");
            if has_picotls_header(&candidate) {
                return Some(candidate);
            }
        }
        let candidate = root
            .join("vendor")
            .join("picoquic")
            .join("picotls")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
    }

    None
}

/// Default build directory for a target. Windows keeps its own tree so a
/// Linux picoquic build (and its ELF archives) is never reused for MinGW.
fn default_build_dir(root: &Path, target: &str) -> PathBuf {
    if target == "x86_64-pc-windows-gnu" {
        root.join(".picoquic-build-win64")
    } else {
        root.join(".picoquic-build")
    }
}

/// Candidate build directories for the current target.
///
/// There is deliberately no cross-target fallback: reusing the Linux
/// `.picoquic-build` from a MinGW build would hand ELF archives and a Linux
/// include layout to a PE link.
fn default_build_dirs(root: &Path) -> Vec<PathBuf> {
    let target = env::var("TARGET").unwrap_or_default();
    vec![default_build_dir(root, &target)]
}

pub(crate) fn resolve_picoquic_libs(dir: &Path) -> Option<PicoquicLibs> {
    // Multi-config generators (Visual Studio) place the libraries under a
    // configuration subdirectory (Release/, Debug/, ...) instead of directly
    // in the build tree, so search both the tree root and its config dirs.
    let picoquic_dirs = library_dirs(dir);
    for candidate in &picoquic_dirs {
        if let Some(libs) = resolve_picoquic_libs_single_dir(candidate) {
            return Some(PicoquicLibs {
                search_dirs: vec![candidate.clone()],
                libs,
            });
        }
    }

    let mut picotls_dirs = vec![dir.join("_deps").join("picotls-build")];
    if let Some(parent) = dir.parent() {
        picotls_dirs.push(parent.join("_deps").join("picotls-build"));
    }
    for picotls_root in picotls_dirs {
        for picotls_dir in library_dirs(&picotls_root) {
            for picoquic_dir in &picoquic_dirs {
                if let Some(libs) = resolve_picoquic_libs_split(picoquic_dir, &picotls_dir) {
                    let mut search_dirs = vec![picoquic_dir.clone()];
                    if *picoquic_dir != picotls_dir && !search_dirs.contains(&picotls_dir) {
                        search_dirs.push(picotls_dir.clone());
                    }
                    return Some(PicoquicLibs { search_dirs, libs });
                }
            }
        }
    }

    if let Some(parent) = dir.parent() {
        let mut ancestors = vec![parent];
        if let Some(grandparent) = parent.parent() {
            ancestors.push(grandparent);
        }
        for picoquic_root in ancestors {
            for picoquic_dir in library_dirs(picoquic_root) {
                for picotls_dir in library_dirs(dir) {
                    if let Some(libs) = resolve_picoquic_libs_split(&picoquic_dir, &picotls_dir) {
                        let mut search_dirs = vec![picoquic_dir.clone()];
                        if picoquic_dir != picotls_dir {
                            search_dirs.push(picotls_dir);
                        }
                        return Some(PicoquicLibs { search_dirs, libs });
                    }
                }
            }
        }
    }

    None
}

/// Candidate directories that may hold the built libraries: the directory
/// itself plus Visual Studio's per-configuration output subdirectories.
fn library_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if dir.is_dir() {
        dirs.push(dir.to_path_buf());
    }
    for config in ["Release", "RelWithDebInfo", "Debug", "MinSizeRel"] {
        let candidate = dir.join(config);
        if candidate.is_dir() {
            dirs.push(candidate);
        }
    }
    dirs
}

fn has_picoquic_internal_header(dir: &Path) -> bool {
    dir.join("picoquic_internal.h").exists()
}

fn has_picotls_header(dir: &Path) -> bool {
    dir.join("picotls.h").exists()
}

fn has_picoquic_libs(dir: &Path) -> bool {
    resolve_picoquic_libs(dir).is_some()
}

fn resolve_picoquic_libs_single_dir(dir: &Path) -> Option<Vec<&'static str>> {
    const REQUIRED: [(&str, &str); 4] = [
        ("picoquic_core", "picoquic-core"),
        ("picotls_core", "picotls-core"),
        ("picotls_openssl", "picotls-openssl"),
        ("picotls_minicrypto", "picotls-minicrypto"),
    ];
    let mut libs = Vec::with_capacity(REQUIRED.len() + 1);
    for (underscored, hyphenated) in REQUIRED {
        libs.push(find_lib_variant(dir, underscored, hyphenated)?);
    }
    if let Some(fusion) = find_lib_variant(dir, "picotls_fusion", "picotls-fusion") {
        libs.insert(3, fusion);
    }
    Some(libs)
}

fn resolve_picoquic_libs_split(
    picoquic_dir: &Path,
    picotls_dir: &Path,
) -> Option<Vec<&'static str>> {
    let picoquic_core = find_lib_variant(picoquic_dir, "picoquic_core", "picoquic-core")?;
    let picotls_core = find_lib_variant(picotls_dir, "picotls_core", "picotls-core")?;
    let picotls_minicrypto =
        find_lib_variant(picotls_dir, "picotls_minicrypto", "picotls-minicrypto")?;
    let picotls_openssl = find_lib_variant(picotls_dir, "picotls_openssl", "picotls-openssl")?;
    let mut libs = vec![picoquic_core, picotls_core, picotls_openssl];
    if let Some(fusion) = find_lib_variant(picotls_dir, "picotls_fusion", "picotls-fusion") {
        libs.push(fusion);
    }
    libs.push(picotls_minicrypto);
    Some(libs)
}

fn find_lib_variant<'a>(dir: &Path, underscored: &'a str, hyphenated: &'a str) -> Option<&'a str> {
    // Unix toolchains emit `lib<name>.a`; MSVC emits `<target>.lib` without
    // the `lib` prefix (e.g. `picoquic-core.lib`).
    let variants = [
        (format!("lib{}.a", underscored), underscored),
        (format!("lib{}.a", hyphenated), hyphenated),
        (format!("{}.lib", underscored), underscored),
        (format!("{}.lib", hyphenated), hyphenated),
    ];
    for (file, name) in variants {
        if dir.join(file).exists() {
            return Some(name);
        }
    }
    None
}

/// Find Git Bash on Windows. Checks well-known paths first, then derives the
/// path from `git.exe` in PATH (works on GitHub Actions runners where Git may
/// be installed in a non-standard location).
#[cfg(target_os = "windows")]
fn find_git_bash() -> Option<std::ffi::OsString> {
    let candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ];
    for path in candidates {
        if Path::new(path).exists() {
            return Some(std::ffi::OsString::from(path));
        }
    }
    // Derive from git.exe in PATH: git.exe is typically at <git>/cmd/git.exe,
    // so bash.exe is at <git>/bin/bash.exe.
    if let Ok(output) = Command::new("where").arg("git").output() {
        if let Ok(stdout) = std::str::from_utf8(&output.stdout) {
            if let Some(git_path) = stdout.lines().next() {
                let git = Path::new(git_path.trim());
                if let Some(cmd_dir) = git.parent() {
                    if let Some(git_root) = cmd_dir.parent() {
                        let bash = git_root.join("bin").join("bash.exe");
                        if bash.exists() {
                            return Some(bash.into_os_string());
                        }
                        let bash = git_root.join("usr").join("bin").join("bash.exe");
                        if bash.exists() {
                            return Some(bash.into_os_string());
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn find_git_bash() -> Option<std::ffi::OsString> {
    None
}
