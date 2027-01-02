// Release Windows builds are pure GUI binaries: without this attribute the
// linker emits a console subsystem executable and launching netrust.exe from
// Explorer opens a black `cmd.exe` window next to the UI.
#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

//! netrust application entry point.
//!
//! The UI runs on the main thread with eframe/egui and the OpenGL (`glow`)
//! backend, as required by `SPEC.md`. The UI owns [`models::AppState`] and a
//! command handle; the dedicated `netrust-engine` Tokio thread owns all
//! sockets, handshakes, and byte counters.
//!
//! A narrow privileged mode is selected before eframe starts. The GUI launches
//! itself through sudo with `--tun-worker`; that process creates the TUN
//! bridge, reports readiness on stdout, and waits for a STOP line on stdin.

mod autostart;
mod crash;
#[cfg(target_os = "linux")]
mod daemon;
mod ipc;
mod lifecycle_diag;
mod memory;
mod ui;
mod updater;

// The desktop shell consumes the engine library; these re-exports keep the
// UI's `crate::models` / `crate::core` paths unchanged after the workspace
// split.
pub use netrust_core::core;
pub use netrust_core::free_nodes;
pub use netrust_core::models;
pub use netrust_core::parser;
pub use netrust_core::storage;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

const SANS_CANDIDATES: &[&str] = &[
    // Linux
    "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
    "/usr/share/fonts/opentype/inter/Inter-Regular.otf",
    "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/opentype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
    // Windows
    "C:\\Windows\\Fonts\\segoeui.ttf",
    "C:\\Windows\\Fonts\\SegoeUI.ttf",
    "C:\\Windows\\Fonts\\arial.ttf",
];

const MONO_CANDIDATES: &[&str] = &[
    // Linux
    "/usr/share/fonts/truetype/jetbrains/JetBrainsMono-Regular.ttf",
    "/usr/share/fonts/google-noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/opentype/noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
    // Windows
    "C:\\Windows\\Fonts\\consola.ttf",
    "C:\\Windows\\Fonts\\CascadiaMono.ttf",
    "C:\\Windows\\Fonts\\lucon.ttf",
];

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    if let Some(bytes) = load_first(SANS_CANDIDATES) {
        fonts
            .font_data
            .insert("system-sans".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "system-sans".to_owned());
    }
    if let Some(bytes) = load_first(MONO_CANDIDATES) {
        fonts
            .font_data
            .insert("system-mono".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "system-mono".to_owned());
    }

    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    // Ensure Phosphor glyphs are also a fallback in the proportional family:
    // nav-rail icons and quick-control buttons paint with proportional text.
    let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
    if !proportional
        .iter()
        .any(|family| family.as_str() == "phosphor")
    {
        proportional.push("phosphor".to_owned());
    }
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(1, "phosphor".to_owned());

    ctx.set_fonts(fonts);
}

fn load_first(candidates: &[&str]) -> Option<Vec<u8>> {
    candidates.iter().find_map(|path| std::fs::read(path).ok())
}

fn main() -> eframe::Result<()> {
    // Configure bounded glibc arenas before any runtime or worker thread is
    // created. This covers the daemon, the --ui window, and the TUN worker.
    crate::core::memory::tune_process_allocator();
    crash::install_panic_hook();
    match crate::core::tun_mode::worker_options_from_env() {
        Ok(Some(options)) => return run_tun_worker(options),
        Ok(None) => {}
        Err(error) => {
            crash::record_fatal("worker options", &error);
            std::process::exit(2);
        }
    }
    #[cfg(target_os = "linux")]
    if std::env::args()
        .skip(1)
        .any(|argument| argument == "--quit-daemon")
    {
        return match ipc::quit_daemon_as_ui() {
            Ok(()) => Ok(()),
            Err(error) => {
                eprintln!("netrust: {error}");
                std::process::exit(1);
            }
        };
    }

    // A previous self-update can leave the old image behind while the new
    // process starts. Remove it before the window opens.
    let _ = updater::cleanup_previous_update();

    // On Linux the long-lived daemon owns the engine, tray, and system proxy;
    // the window is an attachable `--ui` process. Windows and macOS keep the
    // single-process model below.
    #[cfg(target_os = "linux")]
    let remote = {
        enum Launch {
            Daemon,
            Hidden,
            Ui,
        }
        let args: Vec<String> = std::env::args().skip(1).collect();
        if daemon::post_update_restart_requested(&args)
            && let Err(error) = daemon::wait_for_previous_daemon_exit()
        {
            eprintln!("netrust: {error}");
            std::process::exit(1);
        }
        let launch = if args.iter().any(|argument| argument == "--daemon") {
            Launch::Daemon
        } else if args
            .iter()
            .any(|argument| argument == "--start-hidden" || argument == "--minimized")
            && !args.iter().any(|argument| argument == "--ui")
        {
            Launch::Hidden
        } else {
            Launch::Ui
        };
        match launch {
            Launch::Daemon => {
                if let Err(error) = daemon::run_daemon() {
                    eprintln!("netrust: {error}");
                    std::process::exit(1);
                }
                return Ok(());
            }
            Launch::Hidden => {
                if let Err(error) = daemon::ensure_daemon_running() {
                    eprintln!("netrust: {error}");
                    std::process::exit(1);
                }
                return Ok(());
            }
            Launch::Ui => {
                if let Err(error) = daemon::ensure_daemon_running() {
                    eprintln!("netrust: {error}");
                    std::process::exit(1);
                }
                if ipc::request_show_ui() {
                    println!("netrust: already running; asked the existing window to show");
                    return Ok(());
                }
                true
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let remote = false;

    // `.nr` archives and QR PNGs supplied as arguments are forwarded to the
    // live window instead of spawning a second engine.
    let open_file = std::env::args_os().skip(1).find_map(|argument| {
        let path = std::path::PathBuf::from(argument);
        let supported = path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                extension.eq_ignore_ascii_case("nr") || extension.eq_ignore_ascii_case("png")
            });
        (supported && path.is_file()).then(|| std::fs::canonicalize(&path).unwrap_or(path))
    });
    // Claim the single-instance endpoint before any engine or listener exists
    // for the in-process desktop builds. The Linux daemon socket already
    // provides single-instance arbitration for `--ui` attachments.
    let instance = if remote {
        None
    } else {
        match crate::storage::config_dir() {
            Ok(dir) => {
                match crate::core::instance::claim_in_with_file(&dir, open_file.as_deref()) {
                    crate::core::instance::Claim::Primary(guard) => Some(guard),
                    crate::core::instance::Claim::Secondary => {
                        println!("netrust: already running; asked the existing window to show");
                        return Ok(());
                    }
                    crate::core::instance::Claim::Unavailable(error) => {
                        eprintln!("netrust: single-instance guard unavailable: {error}");
                        None
                    }
                }
            }
            Err(error) => {
                eprintln!("netrust: {error}");
                None
            }
        }
    };

    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title("NetRust")
            .with_app_id("netrust")
            // Titlebar, Alt-Tab, and taskbar icon from the embedded PNG.
            .with_icon(ui::icon::window_icon())
            .with_inner_size([1060.0, 740.0])
            .with_min_inner_size([760.0, 640.0]),
        ..Default::default()
    };

    let result = eframe::run_native(
        "netrust",
        options,
        Box::new(move |cc| {
            install_fonts(&cc.egui_ctx);
            Ok(Box::new(ui::NetrustApp::new(
                cc, instance, open_file, remote,
            )))
        }),
    );
    if let Err(error) = &result {
        crash::record_fatal("eframe run_native", error);
    }
    result
}

fn run_tun_worker(options: crate::core::tun_mode::WorkerOptions) -> eframe::Result<()> {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            crash::record_fatal("TUN worker runtime", &error);
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(crate::core::tun_mode::run_worker(options));
    // A signal-driven worker exit leaves the blocking stdin reader idle in
    // Tokio's blocking pool; bound its wait so Runtime drop cannot hang exit.
    runtime.shutdown_timeout(std::time::Duration::from_millis(200));
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            crash::record_fatal("TUN worker", &error);
            std::process::exit(1);
        }
    }
}
