#[path = "build/android.rs"]
mod android;
#[path = "build/cc.rs"]
mod cc;
#[path = "build/openssl.rs"]
mod openssl;
#[path = "build/picoquic.rs"]
mod picoquic;
#[path = "build/util.rs"]
mod util;

use android::maybe_link_android_builtins;
use cc::{compile_cc, compile_cc_with_includes, create_archive, resolve_ar, resolve_cc};
use openssl::resolve_openssl_paths;
use picoquic::{
    build_picoquic, locate_picoquic_include_dir, locate_picoquic_lib_dir,
    locate_picotls_include_dir, resolve_picoquic_libs,
};
use std::env;
use std::path::{Path, PathBuf};
use util::{env_flag, target_env};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=PICOQUIC_DIR");
    println!("cargo:rerun-if-env-changed=PICOQUIC_BUILD_DIR");
    println!("cargo:rerun-if-env-changed=PICOQUIC_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=PICOQUIC_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PICOQUIC_AUTO_BUILD");
    println!("cargo:rerun-if-env-changed=PICOTLS_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_ROOT_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_CRYPTO_LIBRARY");
    println!("cargo:rerun-if-env-changed=OPENSSL_SSL_LIBRARY");
    println!("cargo:rerun-if-env-changed=OPENSSL_USE_STATIC_LIBS");
    println!("cargo:rerun-if-env-changed=OPENSSL_NO_VENDOR");
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_ROOT");
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_INCLUDE");
    println!("cargo:rerun-if-env-changed=RUST_ANDROID_GRADLE_CC");
    println!("cargo:rerun-if-env-changed=RUST_ANDROID_GRADLE_AR");
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
    println!("cargo:rerun-if-env-changed=ANDROID_ABI");
    println!("cargo:rerun-if-env-changed=ANDROID_PLATFORM");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    let env_prefix = env::var("TARGET")
        .unwrap_or_default()
        .to_uppercase()
        .replace('-', "_");
    for key in [
        "OPENSSL_ROOT_DIR",
        "OPENSSL_INCLUDE_DIR",
        "OPENSSL_SSL_LIBRARY",
        "OPENSSL_CRYPTO_LIBRARY",
    ] {
        println!("cargo:rerun-if-env-changed={env_prefix}_{key}");
    }

    let mut openssl_ssl_lib = None;
    let mut openssl_crypto_lib = None;
    let allow_openssl_env_overrides =
        !cfg!(feature = "openssl-vendored") || env::var_os("OPENSSL_NO_VENDOR").is_some();
    if allow_openssl_env_overrides {
        let openssl_root = target_env("OPENSSL_ROOT_DIR");
        let openssl_include = target_env("OPENSSL_INCLUDE_DIR");
        let openssl_ssl_lib_env = target_env("OPENSSL_SSL_LIBRARY");
        let openssl_crypto_lib_env = target_env("OPENSSL_CRYPTO_LIBRARY");

        let has_root = openssl_root.is_some();
        let has_include = openssl_include.is_some();
        let has_ssl = openssl_ssl_lib_env.is_some();
        let has_crypto = openssl_crypto_lib_env.is_some();

        if has_ssl ^ has_crypto {
            return Err(
                "OPENSSL_SSL_LIBRARY and OPENSSL_CRYPTO_LIBRARY must be set together.".into(),
            );
        }

        let has_explicit_libs = has_ssl && has_crypto;
        if has_include && !has_root && !has_explicit_libs {
            return Err(
                "OPENSSL_INCLUDE_DIR without OPENSSL_ROOT_DIR is unsupported; set OPENSSL_ROOT_DIR or both OPENSSL_SSL_LIBRARY and OPENSSL_CRYPTO_LIBRARY (with OPENSSL_INCLUDE_DIR)."
                    .into(),
            );
        }

        if has_explicit_libs && !has_root && !has_include {
            return Err(
                "OPENSSL_SSL_LIBRARY/OPENSSL_CRYPTO_LIBRARY require OPENSSL_INCLUDE_DIR when OPENSSL_ROOT_DIR is not set."
                    .into(),
            );
        }

        openssl_ssl_lib = openssl_ssl_lib_env.map(PathBuf::from);
        openssl_crypto_lib = openssl_crypto_lib_env.map(PathBuf::from);
    }

    let openssl_paths = resolve_openssl_paths();
    let target = env::var("TARGET").unwrap_or_default();
    let auto_build = env_flag("PICOQUIC_AUTO_BUILD", true);
    let explicit_picoquic_include = env::var_os("PICOQUIC_INCLUDE_DIR").is_some();
    let explicit_picoquic_lib = env::var_os("PICOQUIC_LIB_DIR").is_some();
    let explicit_picoquic_include_lib = explicit_picoquic_include || explicit_picoquic_lib;
    let mut picoquic_include_dir = locate_picoquic_include_dir();
    let mut picoquic_lib_dir = locate_picoquic_lib_dir();
    let mut picotls_include_dir = locate_picotls_include_dir();

    if auto_build
        && !explicit_picoquic_include_lib
        && (picoquic_include_dir.is_none() || picoquic_lib_dir.is_none())
    {
        build_picoquic(&openssl_paths, &target)?;
        picoquic_include_dir = locate_picoquic_include_dir();
        picoquic_lib_dir = locate_picoquic_lib_dir();
        picotls_include_dir = locate_picotls_include_dir();
    }

    if explicit_picoquic_include_lib {
        if picoquic_include_dir.is_none() {
            return Err(
                "Explicit PICOQUIC_INCLUDE_DIR/PICOQUIC_LIB_DIR set; missing headers. Set PICOQUIC_INCLUDE_DIR to match your libs."
                .into(),
            );
        }
        if picoquic_lib_dir.is_none() {
            return Err(
                "Explicit PICOQUIC_INCLUDE_DIR/PICOQUIC_LIB_DIR set; missing libs. Set PICOQUIC_LIB_DIR to match your headers."
                .into(),
            );
        }
    }

    let picoquic_include_dir = picoquic_include_dir.ok_or(
        "Missing picoquic headers; set PICOQUIC_DIR or PICOQUIC_INCLUDE_DIR (default: vendor/picoquic).",
    )?;
    let picoquic_lib_dir = picoquic_lib_dir.ok_or(
        "Missing picoquic build artifacts; run ./scripts/build_picoquic.sh or set PICOQUIC_BUILD_DIR/PICOQUIC_LIB_DIR.",
    )?;
    let picotls_include_dir = picotls_include_dir.ok_or(
        "Missing picotls headers; set PICOTLS_INCLUDE_DIR or build picoquic with PICOQUIC_FETCH_PTLS=ON.",
    )?;

    let cc = resolve_cc(&target);
    let ar = resolve_ar(&target, &cc);
    let mut cc_extra_args: Vec<String> = Vec::new();
    if target.contains("windows") {
        // MinGW cross builds need the Windows code paths enabled and the
        // capitalized SDK header names resolved on a case-sensitive host.
        cc_extra_args.extend(
            [
                "-D_WINDOWS",
                "-DPICOQUIC_WITHOUT_SSLKEYLOG",
                "-Wno-error=incompatible-pointer-types",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let shim_dir = picoquic_lib_dir.join("case-include");
        if shim_dir.exists() {
            cc_extra_args.push(format!("-I{}", shim_dir.display()));
        }
        // The vendored wincompat.h strips `__attribute__`, which breaks the
        // MinGW inttypes/intrinsic headers. Use the MinGW-safe shim instead.
        let mingw_compat_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?)
            .join("..")
            .join("..")
            .join("scripts")
            .join("mingw-include");
        cc_extra_args.push(format!("-I{}", mingw_compat_dir.display()));
        cc_extra_args.push(String::from("-include"));
        cc_extra_args.push(mingw_compat_dir.join("wincompat.h").display().to_string());
    }
    let mut object_paths = Vec::with_capacity(1);

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let cc_dir = manifest_dir.join("cc");
    let cc_src = cc_dir.join("slipstream_server_cc.c");
    let mixed_cc_src = cc_dir.join("slipstream_mixed_cc.c");
    let poll_src = cc_dir.join("slipstream_poll.c");
    let stateless_packet_src = cc_dir.join("slipstream_stateless_packet.c");
    let test_helpers_src = cc_dir.join("slipstream_test_helpers.c");
    let picotls_layout_src = cc_dir.join("picotls_layout.c");
    println!("cargo:rerun-if-changed={}", cc_src.display());
    println!("cargo:rerun-if-changed={}", mixed_cc_src.display());
    println!("cargo:rerun-if-changed={}", poll_src.display());
    println!("cargo:rerun-if-changed={}", stateless_packet_src.display());
    println!("cargo:rerun-if-changed={}", test_helpers_src.display());
    println!("cargo:rerun-if-changed={}", picotls_layout_src.display());
    let picoquic_internal = picoquic_include_dir.join("picoquic_internal.h");
    if picoquic_internal.exists() {
        println!("cargo:rerun-if-changed={}", picoquic_internal.display());
    }
    let cc_obj = out_dir.join("slipstream_server_cc.c.o");
    compile_cc(&cc, &cc_src, &cc_obj, &picoquic_include_dir, &cc_extra_args)?;
    object_paths.push(cc_obj);

    let mixed_cc_obj = out_dir.join("slipstream_mixed_cc.c.o");
    compile_cc(
        &cc,
        &mixed_cc_src,
        &mixed_cc_obj,
        &picoquic_include_dir,
        &cc_extra_args,
    )?;
    object_paths.push(mixed_cc_obj);

    let poll_obj = out_dir.join("slipstream_poll.c.o");
    compile_cc(
        &cc,
        &poll_src,
        &poll_obj,
        &picoquic_include_dir,
        &cc_extra_args,
    )?;
    object_paths.push(poll_obj);

    let stateless_packet_obj = out_dir.join("slipstream_stateless_packet.c.o");
    compile_cc(
        &cc,
        &stateless_packet_src,
        &stateless_packet_obj,
        &picoquic_include_dir,
        &cc_extra_args,
    )?;
    object_paths.push(stateless_packet_obj);

    let test_helpers_obj = out_dir.join("slipstream_test_helpers.c.o");
    compile_cc(
        &cc,
        &test_helpers_src,
        &test_helpers_obj,
        &picoquic_include_dir,
        &cc_extra_args,
    )?;
    object_paths.push(test_helpers_obj);

    let picotls_layout_obj = out_dir.join("picotls_layout.c.o");
    compile_cc_with_includes(
        &cc,
        &picotls_layout_src,
        &picotls_layout_obj,
        &[&picoquic_include_dir, &picotls_include_dir],
        &cc_extra_args,
    )?;
    object_paths.push(picotls_layout_obj);

    if target.contains("windows") {
        // picotls' CMake build omits the MSVC-only gettimeofday shim; the
        // picotls headers map gettimeofday onto wintimeofday on Windows.
        let wincompat_dir = picotls_include_dir
            .parent()
            .map(|dir| dir.join("picotlsvs").join("picotls"));
        if let Some(dir) = wincompat_dir {
            let source = dir.join("wintimeofday.c");
            if source.exists() {
                let object = out_dir.join("wintimeofday.c.o");
                compile_cc(&cc, &source, &object, &picoquic_include_dir, &cc_extra_args)?;
                object_paths.push(object);
            }
        }
    }

    let archive = out_dir.join("libslipstream_client_objs.a");
    create_archive(&ar, &archive, &object_paths)?;
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=slipstream_client_objs");

    let picoquic_libs = resolve_picoquic_libs(&picoquic_lib_dir).ok_or(
        "Missing picoquic build artifacts; run ./scripts/build_picoquic.sh or set PICOQUIC_BUILD_DIR/PICOQUIC_LIB_DIR.",
    )?;
    for dir in picoquic_libs.search_dirs {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    for lib in picoquic_libs.libs {
        println!("cargo:rustc-link-lib=static={}", lib);
    }

    if !cfg!(feature = "openssl-vendored") {
        let mut openssl_search_dirs = Vec::new();
        if let Some(lib) = &openssl_ssl_lib {
            add_parent_dir(&mut openssl_search_dirs, lib);
        }
        if let Some(lib) = &openssl_crypto_lib {
            add_parent_dir(&mut openssl_search_dirs, lib);
        }
        if openssl_search_dirs.is_empty() {
            if let Some(root) = &openssl_paths.root {
                let link_dir = root.join("link");
                if target.contains("windows") && link_dir.exists() {
                    // The Win64 prefix keeps static .a archives next to the
                    // DLL import libraries. Only link/ may enter the link
                    // line, or boring-sys' static libssl.a would be picked up
                    // instead of the import library.
                    push_unique_dir(&mut openssl_search_dirs, link_dir);
                } else {
                    push_unique_dir(&mut openssl_search_dirs, root.join("lib"));
                    push_unique_dir(&mut openssl_search_dirs, root.join("lib64"));
                }
            }
        }
        for dir in &openssl_search_dirs {
            println!("cargo:rustc-link-search=native={}", dir.display());
        }
        let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        let (ssl_lib, crypto_lib) = openssl_link_lib_names(
            &target_env,
            openssl_ssl_lib.as_deref(),
            openssl_crypto_lib.as_deref(),
            &openssl_search_dirs,
        );
        if cfg!(feature = "openssl-static") {
            println!("cargo:rustc-link-lib=static={ssl_lib}");
            println!("cargo:rustc-link-lib=static={crypto_lib}");
        } else {
            println!("cargo:rustc-link-lib=dylib={ssl_lib}");
            println!("cargo:rustc-link-lib=dylib={crypto_lib}");
        }
    }

    if target.contains("android") {
        maybe_link_android_builtins(&target, &cc);
    } else if target.contains("windows") {
        // Winsock/IP helper for picoquic, BCrypt for picotls' RNG, and crypt32
        // for certificate handling through the shared OpenSSL DLLs.
        for lib in ["ws2_32", "iphlpapi", "bcrypt", "crypt32"] {
            println!("cargo:rustc-link-lib=dylib={lib}");
        }
    } else {
        println!("cargo:rustc-link-lib=dylib=pthread");
    }

    Ok(())
}

/// Resolve the library names rustc should link for OpenSSL.
///
/// Unix keeps the plain `ssl`/`crypto` names. MSVC toolchains need the actual
/// file stem: vcpkg and OpenSSL 1.1+ ship `libssl.lib`/`libcrypto.lib`, while a
/// bare `ssl` makes the linker look for a non-existent `ssl.lib` (LNK1181).
fn openssl_link_lib_names(
    target_env: &str,
    explicit_ssl: Option<&Path>,
    explicit_crypto: Option<&Path>,
    search_dirs: &[PathBuf],
) -> (String, String) {
    if !target_env.eq_ignore_ascii_case("msvc") {
        return (String::from("ssl"), String::from("crypto"));
    }
    // OPENSSL_SSL_LIBRARY/OPENSSL_CRYPTO_LIBRARY may point straight at the files;
    // rustc wants the stem rather than the file name.
    if let (Some(ssl), Some(crypto)) = (explicit_ssl, explicit_crypto) {
        if let (Some(ssl), Some(crypto)) = (ssl.file_stem(), crypto.file_stem()) {
            return (
                ssl.to_string_lossy().into_owned(),
                crypto.to_string_lossy().into_owned(),
            );
        }
    }
    // Resolve each library independently: a vcpkg tree may ship `ssl.lib` next
    // to `libcrypto.lib`, and picking a single prefix for both would turn the
    // remaining file into another LNK1181.
    let ssl = if search_dirs.iter().any(|dir| dir.join("ssl.lib").is_file()) {
        "ssl"
    } else {
        "libssl"
    };
    let crypto = if search_dirs
        .iter()
        .any(|dir| dir.join("crypto.lib").is_file())
    {
        "crypto"
    } else {
        "libcrypto"
    };
    (String::from(ssl), String::from(crypto))
}

fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.iter().any(|existing| existing == &dir) {
        dirs.push(dir);
    }
}

fn add_parent_dir(dirs: &mut Vec<PathBuf>, path: &Path) {
    if let Some(parent) = path.parent() {
        push_unique_dir(dirs, parent.to_path_buf());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "netrust-slipstream-build-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn touch(path: &Path) {
        fs::write(path, b"test").expect("touch");
    }

    #[test]
    fn non_msvc_keeps_plain_openssl_names() {
        assert_eq!(
            openssl_link_lib_names("gnu", None, None, &[]),
            (String::from("ssl"), String::from("crypto"))
        );
    }

    #[test]
    fn msvc_uses_prefixed_names_without_ssl_lib() {
        let dir = scratch_dir("prefixed");
        touch(&dir.join("libssl.lib"));
        touch(&dir.join("libcrypto.lib"));
        assert_eq!(
            openssl_link_lib_names("msvc", None, None, &[dir.clone()]),
            (String::from("libssl"), String::from("libcrypto"))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn msvc_keeps_each_plain_name_only_when_its_lib_exists() {
        let dir = scratch_dir("plain");
        touch(&dir.join("ssl.lib"));
        touch(&dir.join("libcrypto.lib"));
        assert_eq!(
            openssl_link_lib_names("MSVC", None, None, &[dir.clone()]),
            (String::from("ssl"), String::from("libcrypto")),
            "each OpenSSL library must resolve independently"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn msvc_uses_explicit_library_file_stems() {
        assert_eq!(
            openssl_link_lib_names(
                "msvc",
                Some(Path::new("C:/openssl/lib/ssl.lib")),
                Some(Path::new("C:/openssl/lib/libcrypto.lib")),
                &[]
            ),
            (String::from("ssl"), String::from("libcrypto"))
        );
    }
}
