//! Build-time asset pipeline.
//!
//! The official `icon.png` is embedded into the executable in three ways:
//! `include_bytes!` in `src/ui/icon.rs` for the window, tray, and in-app
//! graphics; and a generated multi-size `netrust.ico` linked as the Win32
//! `IDI_ICON1` resource so Explorer, shortcuts, and the taskbar show the icon
//! before a window exists. No external image tool is required: the ICO frames
//! are decoded/resized and PNG-encoded by the `image` build-dependency, then
//! packaged by the MinGW resource compiler. The same resource object embeds a
//! UAC manifest that requests `requireAdministrator`, so Windows elevates TUN
//! setup at launch instead of failing on route edits.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Icon sizes embedded in the Windows resource. PNG frames are valid for every
/// size; Windows Vista and later accept 256 px PNG frames.
const ICO_SIZES: [u32; 4] = [16, 32, 48, 256];

/// Application manifest embedded as `RT_MANIFEST` (resource type 24).
///
/// TUN mode changes machine-wide routes and the WinTun adapter, so the process
/// must start elevated. `requireAdministrator` makes Windows show the UAC prompt
/// before any code runs; keeping the manifest inside the executable (instead of
/// a sidecar file) means shortcuts and Explorer launches elevate identically.
const UAC_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="NetRust.Desktop" type="win32"/>
  <description>NetRust desktop client</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;

fn main() {
    println!("cargo:rerun-if-changed=icon.png");
    println!("cargo:rerun-if-env-changed=WINDRES");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let source = manifest_dir.join("icon.png");
    let ico_path = out_dir.join("netrust.ico");
    generate_ico(&source, &ico_path)
        .unwrap_or_else(|error| panic!("cannot generate netrust.ico from icon.png: {error}"));

    // The ICO is generated on every target so tests and tooling can inspect
    // it; only Windows links it into the executable.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let target = env::var("TARGET").unwrap_or_default();
    let rc_path = out_dir.join("netrust.rc");
    let res_path = out_dir.join("netrust_resource.o");
    // Resource paths must be escaped for the RC preprocessor. Forward slashes
    // are accepted by windres on both the Linux cross toolchain and Windows.
    let ico_literal = ico_path.display().to_string().replace('\\', "\\\\");
    let manifest_path = out_dir.join("netrust.manifest");
    let manifest_literal = manifest_path.display().to_string().replace('\\', "\\\\");
    fs::write(&manifest_path, UAC_MANIFEST)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", manifest_path.display()));
    // `1 24` is `RT_MANIFEST` with the conventional ID 1. `windres` already
    // links the icon in the same object, so both resources ship together.
    fs::write(
        &rc_path,
        format!("1 ICON \"{ico_literal}\"\n1 24 \"{manifest_literal}\"\n"),
    )
    .unwrap_or_else(|error| panic!("cannot write {}: {error}", rc_path.display()));

    let windres = windres_path(&target);
    let output = match Command::new(&windres)
        .arg("-O")
        .arg("coff")
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&res_path)
        .output()
    {
        Ok(output) => output,
        // The guaranteed target is `x86_64-pc-windows-gnu`, where a missing
        // resource compiler is a hard error. Other Windows targets (MSVC) may
        // not ship `windres`; skip the icon instead of breaking their build.
        Err(error) if !target.ends_with("-gnu") => {
            println!(
                "cargo:warning=skipping the executable icon: cannot run {} ({error}); set WINDRES to enable it",
                windres.display()
            );
            return;
        }
        Err(error) => panic!(
            "cannot run {}: {error}. Install the MinGW binutils resource compiler or set WINDRES",
            windres.display()
        ),
    };
    if !output.status.success() {
        panic!(
            "{} failed with {}:\n{}",
            windres.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    if !res_path.is_file() {
        panic!(
            "{} did not produce {}",
            windres.display(),
            res_path.display()
        );
    }

    // `link-arg-bins` keeps the resource object out of unit-test binaries while
    // still linking it into every application binary.
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

/// Pick the resource compiler for the target triple.
///
/// The Rust triple and the MinGW toolchain prefix differ, so the two GNU
/// triples are mapped explicitly. `WINDRES` always wins.
fn windres_path(target: &str) -> PathBuf {
    if let Some(explicit) = env::var_os("WINDRES") {
        return PathBuf::from(explicit);
    }
    let program = match target {
        "x86_64-pc-windows-gnu" => "x86_64-w64-mingw32-windres",
        "i686-pc-windows-gnu" => "i686-w64-mingw32-windres",
        _ => "windres",
    };
    PathBuf::from(program)
}

/// Write a multi-size ICO containing PNG frames built from `icon.png`.
fn generate_ico(source: &Path, destination: &Path) -> Result<(), String> {
    let icon =
        image::open(source).map_err(|error| format!("decode {}: {error}", source.display()))?;
    let source = icon.to_rgba8();
    let mut frames: Vec<(u32, Vec<u8>)> = Vec::with_capacity(ICO_SIZES.len());
    for size in ICO_SIZES {
        let resized = resize_rgba(&source, size);
        let mut png = Vec::new();
        resized
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .map_err(|error| format!("encode {size}x{size} frame: {error}"))?;
        frames.push((size, png));
    }

    let directory_size = 6 + 16 * frames.len();
    let mut ico =
        Vec::with_capacity(directory_size + frames.iter().map(|(_, png)| png.len()).sum::<usize>());
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    ico.extend_from_slice(&(frames.len() as u16).to_le_bytes());

    let mut offset = directory_size;
    for (size, png) in &frames {
        // 256 px is encoded as 0 in the one-byte directory fields.
        let dimension = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dimension); // width
        ico.push(dimension); // height
        ico.push(0); // palette colors
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // color planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        ico.extend_from_slice(&(png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += png.len();
    }
    for (_, png) in &frames {
        ico.extend_from_slice(png);
    }

    fs::write(destination, ico).map_err(|error| format!("write {}: {error}", destination.display()))
}

/// Resize RGBA pixels with premultiplied alpha so the icon's transparent
/// rounded corners do not bleed black into its antialiased edge.
fn resize_rgba(source: &image::RgbaImage, size: u32) -> image::RgbaImage {
    let mut premultiplied = source.clone();
    for pixel in premultiplied.pixels_mut() {
        let alpha = u16::from(pixel[3]);
        for channel in &mut pixel.0[..3] {
            *channel = ((u16::from(*channel) * alpha + 127) / 255) as u8;
        }
    }
    let mut resized = image::imageops::resize(
        &premultiplied,
        size,
        size,
        image::imageops::FilterType::Lanczos3,
    );
    for pixel in resized.pixels_mut() {
        let alpha = u16::from(pixel[3]);
        for channel in &mut pixel.0[..3] {
            let numerator = u16::from(*channel) * 255 + alpha / 2;
            *channel = numerator.checked_div(alpha).unwrap_or(0).min(255) as u8;
        }
    }
    resized
}
