//! eframe/egui application shell, shared styling, and navigation.
//!
//! The UI thread owns all widget state and performs no network I/O. Clipboard
//! access is delegated to eframe, which reads it after
//! [`egui::ViewportCommand::RequestPaste`]. Small atomic profile saves run on
//! explicit user actions only. System-proxy changes are short, serialized
//! subprocess/registry calls on connection transitions and explicit toggles.
//!
//! Layout rules (see SPEC.md): never use `horizontal_centered` or an
//! unconstrained `Align::Center` layout inside the central panel - both
//! stretch widgets to fill the available height and push content off
//! screen. Rows are built with plain `ui.horizontal(...)` inside explicit
//! height allocations. Phosphor glyphs supply interface icons, while the
//! brand mark and the traffic chart are drawn directly with `ui.painter()`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Id, Layout, Margin,
    Order, Rect, Response, RichText, Sense, Stroke, StrokeKind, TextStyle, Ui, vec2,
};

pub use egui_phosphor::regular::{
    ARROW_CLOCKWISE, ARROW_DOWN, ARROW_UP, CARET_DOWN, CARET_RIGHT, CHART_LINE, CHECK,
    CLIPBOARD_TEXT, COPY, FOLDER, GEAR, GLOBE, HOUSE, INFO, LIGHTNING, MAGNIFYING_GLASS, PLUS,
    POWER, QR_CODE, SHIELD_CHECK, SIGNPOST, TERMINAL_WINDOW, TRASH, WARNING, WRENCH, X,
};
pub use flags::{FLAG_HEIGHT, FLAG_WIDTH, paint_country_flag};
#[cfg(windows)]
use raw_window_handle::HasWindowHandle as _;

use crate::core::lifecycle::LifecycleReason;
use crate::core::system_proxy::{SystemProxyAction, SystemProxyController, SystemProxyEvent};
use crate::core::xray_engine::{EngineEvent, EngineHandle};
use crate::ipc::EngineClient;
use crate::models::{AppState, ConnectionStatus, LogLevel, Page, Protocol, ToastKind};

pub mod app_picker;
pub mod dashboard;
pub mod files;
pub mod flags;
pub mod free_nodes;
pub mod icon;
pub mod info;
pub mod logs;
pub mod native_dialog;
pub mod profiles;
pub mod routing;
pub mod settings;
pub mod theme;
pub mod tools;
pub mod tray;
pub mod watchdog;

/// Obsidian app background: high-contrast neutral dark, no navy cast.
pub const BG: Color32 = Color32::from_rgb(9, 9, 11);
/// Top navigation bar surface.
pub const NAV: Color32 = Color32::from_rgb(6, 6, 8);
/// Elevated card surface.
pub const CARD: Color32 = Color32::from_rgb(20, 20, 23);
/// Raised surface for hovered / selected rows.
pub const CARD_ALT: Color32 = Color32::from_rgb(31, 31, 36);
/// Text field and chart well surface.
pub const INPUT: Color32 = Color32::from_rgb(13, 13, 16);
/// 1px card border.
pub const BORDER: Color32 = Color32::from_rgb(45, 45, 52);
/// Soft border for the top bar.
pub const BORDER_SOFT: Color32 = Color32::from_rgb(32, 32, 38);
/// Primary text.
pub const TEXT: Color32 = Color32::from_rgb(246, 246, 248);
/// Muted text.
pub const MUTED: Color32 = Color32::from_rgb(164, 164, 174);
pub const FAINT: Color32 = Color32::from_rgb(112, 112, 124);
/// Primary electric teal accent.
pub const ACCENT: Color32 = Color32::from_rgb(13, 148, 136);
/// Bright teal for text on dark surfaces.
pub const ACCENT_BRIGHT: Color32 = Color32::from_rgb(45, 212, 191);
/// Upload cyan (#38BDF8).
pub const CYAN: Color32 = Color32::from_rgb(56, 189, 248);
/// Connected / download emerald.
pub const GREEN: Color32 = Color32::from_rgb(34, 197, 94);
/// Restrained emerald used for active controls and positive metadata.
pub const EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
pub const AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const RED: Color32 = Color32::from_rgb(248, 113, 113);
pub const PURPLE: Color32 = Color32::from_rgb(167, 139, 250);
/// Terminal surface.
pub const TERMINAL: Color32 = Color32::from_rgb(8, 8, 10);

/// Consistent card geometry.
pub const CARD_RADIUS: u8 = 14;
pub const CARD_PADDING: i8 = 14;

/// Fixed width of the left navigation rail.
pub const NAV_RAIL_WIDTH: f32 = 200.0;
/// Height of one navigation rail entry.
const RAIL_ITEM_HEIGHT: f32 = 34.0;
/// Height of the pinned bottom status card, border box included.
const RAIL_STATUS_CARD_HEIGHT: f32 = 58.0;
/// Vertical gap between two rail entries.
const RAIL_ITEM_GAP: f32 = 3.0;

/// Delay before retrying a failed desktop-proxy restore.
const SYSTEM_PROXY_RESTORE_RETRY: Duration = Duration::from_secs(5);
/// How many frames re-send the restore sequence after a `SHOW_WINDOW` request.
const RESTORE_NUDGE_FRAMES: u8 = 4;
/// Wait after a successful connection before trimming temporary setup pages.
const CONNECT_TRIM_DELAY: Duration = Duration::from_secs(3);
/// Working-set trim cadence while the window sits in the system tray.
const HIDDEN_TRIM_INTERVAL: Duration = Duration::from_secs(30);
/// Delay before the first hidden trim. A quick restore stays on warm pages.
const HIDDEN_FIRST_TRIM_DELAY: Duration = Duration::from_secs(5);
/// Grace period before the login-time auto-connect so the session network and
/// DNS configuration can settle before the first dial.
const STARTUP_CONNECT_GRACE: Duration = Duration::from_millis(1_500);

/// Bounded startup auto-connect retry state.
struct StartupAutoConnect {
    attempts: usize,
    next_at: Instant,
    connect_queued: bool,
    retry_scheduled: bool,
}

/// The eframe application. All durable widget state lives in [`AppState`].
pub struct NetrustApp {
    state: AppState,
    engine: EngineClient,
    system_proxy: Option<SystemProxyController>,
    remote_system_proxy_key: Option<(bool, u16)>,
    system_proxy_applied: bool,
    system_proxy_pending: Option<(u64, SystemProxyAction)>,
    system_proxy_retry_at: Option<Instant>,
    /// Set by a second launch (`SHOW_WINDOW`) or by the tray icon.
    instance: Option<crate::core::instance::InstanceGuard>,
    tray: tray::TrayService,
    /// Last state/mode/port pushed to the tray. Repaints compare this tuple
    /// before allocating a new snapshot, so an idle frame does no tray work.
    /// Starts unset so the first frame always publishes the initial icon and
    /// menu labels, even though its values match the constructor state.
    tray_key: Option<(ConnectionStatus, crate::models::ConnectionMode, u16)>,
    /// Set when the tray asked for a real quit; allows the close request.
    quit_requested: bool,
    /// Set when the daemon requested shutdown or its control socket closed.
    /// This close path must never be converted into hide-to-tray.
    daemon_shutdown: bool,
    /// True while the window is hidden (Windows) or minimized (Linux) by the
    /// close-to-tray behaviour. Frames stop scheduling repaints in this state;
    /// only the periodic working-set trim wakes the UI.
    hidden_in_tray: bool,
    /// When the next hidden-window working-set trim is due.
    hidden_trim_at: Option<Instant>,
    /// One-shot trim scheduled a few seconds after a connection establishes.
    connected_trim_at: Option<Instant>,
    /// Remaining frames that re-send the restore sequence. Some Wayland
    /// compositors drop an un-minimize request while they are still
    /// re-configuring the surface, so the sequence is repeated briefly.
    restore_nudge_frames: u8,
    /// Page rendered by the previous frame, used to cancel work that only
    /// belongs to the page being left.
    last_page: Page,
    /// Bulk server tester input, results, and background workers.
    bulk_tools: tools::BulkToolsUi,
    /// Free Nodes directory cache, filters, and background workers.
    free_nodes: free_nodes::FreeNodesUi,
    /// Independent secondary proxy controls and status worker.
    secondary: routing::SecondaryProxyUi,
    /// `.nr` export/import, QR image scanning, and drop/command-line opens.
    profile_files: files::ProfileFilesUi,
    /// Cached log filter output and wrapped-row geometry.
    log_view: logs::LogViewCache,
    /// Background update check, download progress, and verified installer.
    update: crate::updater::UpdateUi,
    /// Active segment on the Info page.
    info_tab: info::InfoTab,
    /// Verified executable waiting for the VPN/system proxy to stop.
    pending_install: Option<PathBuf>,
    /// 15-second liveness supervision for multi-hour sessions.
    watchdog: watchdog::SessionWatchdog,
    /// Bounded lifecycle diagnostics written off the render thread.
    lifecycle_diag: crate::lifecycle_diag::LifecycleDiag,
    /// Edge detector for desktop-watchdog recovery diagnostics.
    diag_watchdog_recovering: bool,
    /// Selection pair last written to `settings.json`. A row change or a new
    /// successful connection updates `AppSettings`; this field makes the app
    /// persist that change once instead of on every frame.
    persisted_selection: (Option<u64>, Option<u64>),
    /// Last routing revision sent to the live engine route. `None` forces a
    /// fresh policy update after connect/reconnect.
    routing_revision_sent: Option<u64>,
    /// Bounded fallback clipboard reader for Wayland/COSMIC when the window
    /// system delivers Ctrl+V without an `Event::Paste`.
    clipboard_fallback: Option<std::sync::mpsc::Receiver<String>>,
    /// Bounded retry state for the login-time auto-connect.
    startup_auto_connect: Option<StartupAutoConnect>,
    /// Native main-window handle, resolved on the first Windows frame. The
    /// tray click handler restores the window with Win32 directly so Windows
    /// wakes the message loop before the queued viewport commands run.
    #[cfg(windows)]
    main_hwnd: Option<isize>,
}

/// Whether a global Ctrl/Cmd+V shortcut may start a Profiles clipboard
/// import. Kept pure so focus/modal/tab guards are unit-tested without an
/// egui context.
pub(crate) fn clipboard_shortcut_eligible(
    page: Page,
    text_input_focused: bool,
    editor_open: bool,
    import_open: bool,
    sudo_prompt_open: bool,
    routing_editor_open: bool,
) -> bool {
    page == Page::Profiles
        && !text_input_focused
        && !editor_open
        && !import_open
        && !sudo_prompt_open
        && !routing_editor_open
}

/// Read the system clipboard without touching the UI thread. Some Wayland
/// compositors (including COSMIC) do not answer eframe's RequestPaste with an
/// `Event::Paste`, so this bounded fallback uses the platform clipboard tool
/// when present. The receiver is drained on the UI thread.
fn spawn_clipboard_fallback() -> std::sync::mpsc::Receiver<String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(String::from("netrust-clipboard"))
        .spawn(move || {
            let mut commands: Vec<(&str, Vec<&str>)> = Vec::new();
            #[cfg(target_os = "linux")]
            {
                commands.push(("wl-paste", vec!["--no-newline"]));
                commands.push(("xclip", vec!["-selection", "clipboard", "-o"]));
                commands.push(("xsel", vec!["--clipboard", "--output"]));
            }
            #[cfg(target_os = "windows")]
            {
                commands.push((
                    "powershell",
                    vec!["-NoProfile", "-Command", "Get-Clipboard -Raw"],
                ));
            }
            for (program, args) in commands {
                let Ok(mut child) = std::process::Command::new(program)
                    .args(&args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                else {
                    continue;
                };
                let deadline = Instant::now() + Duration::from_millis(900);
                let finished = loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break true,
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(15));
                        }
                        _ => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break false;
                        }
                    }
                };
                if !finished {
                    continue;
                }
                let mut bytes = Vec::new();
                if let Some(mut stdout) = child.stdout.take() {
                    use std::io::Read as _;
                    let _ = stdout.read_to_end(&mut bytes);
                }
                let text = String::from_utf8_lossy(&bytes).to_string();
                if !text.trim().is_empty() {
                    let _ = sender.send(text);
                    return;
                }
            }
        })
        .ok();
    receiver
}

impl NetrustApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        instance: Option<crate::core::instance::InstanceGuard>,
        initial_open: Option<PathBuf>,
        remote: bool,
    ) -> Self {
        configure_style(&cc.egui_ctx);
        let mut state = AppState::new();
        // Settings must load before the profile list: `restore_profiles` uses
        // the persisted selection pair to pick the row shown on Home.
        match crate::storage::load_settings() {
            Ok(Some(settings)) => {
                // The saved sudo password belongs to the Linux privileged
                // worker only. Windows elevates the whole process through UAC
                // and never replays a password, so its startup log must not
                // claim anything about sudo.
                let saved = cfg!(target_os = "linux")
                    && settings.save_sudo_password
                    && !settings.saved_sudo_password.is_empty();
                state.apply_settings(settings);
                let message = if !cfg!(target_os = "linux") {
                    "Loaded settings.json"
                } else if saved {
                    "Loaded settings; a saved sudo password is available"
                } else {
                    "Loaded settings; no sudo password is saved"
                };
                state.push_log(LogLevel::Info, "SETTINGS", message);
            }
            Ok(None) => state.push_log(
                LogLevel::Debug,
                "SETTINGS",
                if cfg!(target_os = "linux") {
                    "No settings.json yet; sudo password is not saved"
                } else {
                    "No settings.json yet; using default settings"
                },
            ),
            Err(error) => state.push_log(
                LogLevel::Error,
                "SETTINGS",
                format!("Could not load settings: {error}"),
            ),
        }
        match crate::storage::load_profiles() {
            Ok(Some(profiles)) => {
                let count = profiles.len();
                state.restore_profiles(profiles);
                state.push_log(
                    LogLevel::Info,
                    "PROFILES",
                    format!("Loaded {count} saved profile(s)"),
                );
            }
            Ok(None) => state.push_log(
                LogLevel::Debug,
                "PROFILES",
                "No profiles.json yet; starting with an empty profile list",
            ),
            Err(error) => state.push_log(
                LogLevel::Error,
                "PROFILES",
                format!("Could not load profiles: {error}"),
            ),
        }
        // Reconcile the persisted launch-on-startup preference with the OS
        // registration so a stale settings file never reports an entry that
        // does not exist (or hides one that does).
        match crate::autostart::is_registered() {
            Ok(registered) => {
                if state.settings.launch_on_startup != registered {
                    state.settings.launch_on_startup = registered;
                    persist_settings_quiet(&mut state);
                }
            }
            Err(error) => state.push_log(
                LogLevel::Warn,
                "SETTINGS",
                format!("Could not read launch-on-startup state: {error}"),
            ),
        }
        // Auto-connect after login can race the desktop session's network/DNS
        // setup. Give the network a short grace period and retry a failed
        // startup dial with bounded delays instead of burning an immediate
        // doomed preflight.
        let startup_auto_connect = if state.settings.auto_connect_on_startup && !remote {
            Some(StartupAutoConnect {
                attempts: 0,
                next_at: Instant::now() + STARTUP_CONNECT_GRACE,
                connect_queued: false,
                retry_scheduled: false,
            })
        } else {
            None
        };
        let mut engine = if remote {
            match crate::ipc::connect_remote() {
                Ok(remote_engine) => {
                    state.push_log(
                        LogLevel::Info,
                        "DAEMON",
                        "Attached to the NetRust background daemon",
                    );
                    remote_engine
                }
                Err(error) => {
                    state.push_log(
                        LogLevel::Error,
                        "DAEMON",
                        format!(
                            "Could not attach to the NetRust daemon ({error}); starting an in-process engine"
                        ),
                    );
                    EngineClient::local(EngineHandle::spawn())
                }
            }
        } else {
            state.push_log(
                LogLevel::Debug,
                "CORE",
                "Background engine thread initializing",
            );
            EngineClient::local(EngineHandle::spawn())
        };
        if remote {
            // The IPC reader runs independently of the render loop. On native
            // Wayland an idle/minimized surface may not receive another frame
            // until the user clicks it, so shutdown must wake eframe directly
            // and close the viewport from this callback.
            let wake_ctx = cc.egui_ctx.clone();
            let fallback_armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            engine.set_wake_callback(move || {
                wake_ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                wake_ctx.request_repaint();
                if !fallback_armed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    // Bounded last-resort exit if winit is wedged on an idle
                    // compositor surface and never dispatches the close.
                    #[cfg(not(test))]
                    let _ = std::thread::Builder::new()
                        .name(String::from("netrust-ui-exit-fallback"))
                        .spawn(|| {
                            std::thread::sleep(Duration::from_millis(400));
                            std::process::exit(0);
                        });
                }
            });
        }
        let system_proxy = if remote {
            None
        } else {
            match SystemProxyController::new() {
                Ok(controller) => Some(controller),
                Err(error) => {
                    state.push_log(
                        LogLevel::Error,
                        "SYSTEM",
                        format!("Could not start system proxy worker: {error}"),
                    );
                    None
                }
            }
        };
        let mut tray = if remote {
            tray::TrayService::disabled()
        } else {
            tray::TrayService::start()
        };
        state.tray_available = tray.available();
        if remote {
            state.push_log(
                LogLevel::Debug,
                "TRAY",
                "Tray icon is owned by the NetRust background daemon",
            );
        } else {
            state.push_log(
                if tray.available() {
                    LogLevel::Info
                } else {
                    LogLevel::Debug
                },
                "TRAY",
                if tray.available() {
                    "System tray icon is available"
                } else {
                    "No system tray host detected; the window keeps its normal close behaviour"
                },
            );
        }
        tray.update(
            tray::TraySnapshot {
                state: state.status.label().to_owned(),
                mode: state.mode.short_label().to_owned(),
                port: state.active_listener_port(),
                connected: state.status.is_connected(),
                profiles: state
                    .profiles
                    .iter()
                    .map(|profile| (profile.id, profile.name.clone()))
                    .collect(),
            },
            &cc.egui_ctx,
        );
        let initial_page = state.page;
        let persisted_selection = (
            state.settings.selected_profile_id,
            state.settings.last_connected_profile_id,
        );
        Self {
            state,
            engine,
            system_proxy,
            remote_system_proxy_key: None,
            system_proxy_applied: false,
            system_proxy_pending: None,
            system_proxy_retry_at: None,
            instance,
            tray,
            tray_key: None,
            quit_requested: false,
            daemon_shutdown: false,
            hidden_in_tray: false,
            hidden_trim_at: None,
            connected_trim_at: None,
            restore_nudge_frames: 0,
            last_page: initial_page,
            bulk_tools: tools::BulkToolsUi::default(),
            free_nodes: free_nodes::FreeNodesUi::default(),
            secondary: routing::SecondaryProxyUi::default(),
            profile_files: {
                let mut profile_files = files::ProfileFilesUi::default();
                if let Some(path) = initial_open {
                    profile_files.submit_path(path, &cc.egui_ctx);
                }
                profile_files
            },
            log_view: logs::LogViewCache::default(),
            update: crate::updater::UpdateUi::default(),
            info_tab: info::InfoTab::default(),
            pending_install: None,
            watchdog: watchdog::SessionWatchdog::new(),
            lifecycle_diag: crate::lifecycle_diag::LifecycleDiag::new(),
            diag_watchdog_recovering: false,
            persisted_selection,
            routing_revision_sent: None,
            clipboard_fallback: None,
            startup_auto_connect,
            #[cfg(windows)]
            main_hwnd: None,
        }
    }

    /// Persist a selection or last-connected change once it settles.
    fn persist_selection_change(&mut self) {
        let current = (
            self.state.settings.selected_profile_id,
            self.state.settings.last_connected_profile_id,
        );
        if current != self.persisted_selection {
            persist_settings_quiet(&mut self.state);
            self.persisted_selection = current;
        }
    }

    /// Replace the executable after the tunnel has fully stopped.
    fn finish_update_install(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.engine.is_remote() && self.update.appimage_installed {
            match crate::updater::launch_restart_appimage(&path) {
                Ok(()) => {
                    // The replacement process waits for this daemon to exit.
                    // Deliver Quit before closing this UI so the daemon shuts
                    // down cleanly and the new process starts a fresh one.
                    let _ = self.engine.quit_daemon_and_flush();
                    self.update.appimage_installed = false;
                    self.pending_install = None;
                    self.quit_requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(error) => {
                    self.pending_install = None;
                    self.update.fail_install(error.clone());
                    self.state.push_log(LogLevel::Error, "UPDATE", error);
                    self.state.notify(ToastKind::Error, "Update install failed");
                }
            }
            return;
        }
        // Release the single-instance endpoint before the replacement starts:
        // otherwise the new process sees the old port file, signals this
        // window, and exits as a secondary instance.
        self.instance.take();
        if self.engine.is_remote() {
            // The daemon runs the old image too; stop it and wait for the
            // owner-only socket to disappear so the updated launch starts a
            // fresh daemon from the replacement binary.
            self.engine.quit_daemon();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && crate::ipc::ping_daemon() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let sha256 = self.update.ready_sha256.clone();
        match crate::updater::install_update(&path, sha256.as_deref()) {
            Ok(()) => {
                self.quit_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(error) => {
                // The old process is still running after a failed rename;
                // reclaim the wake-up endpoint so it stays usable.
                if let Ok(directory) = crate::storage::config_dir()
                    && let crate::core::instance::Claim::Primary(guard) =
                        crate::core::instance::claim_in(&directory)
                {
                    self.instance = Some(guard);
                }
                self.pending_install = None;
                self.update.fail_install(error.clone());
                self.state.push_log(LogLevel::Error, "UPDATE", error);
                self.state.notify(ToastKind::Error, "Update install failed");
            }
        }
    }

    /// Apply one tray menu action on the UI thread.
    fn apply_tray_action(&mut self, action: tray::TrayAction, ctx: &egui::Context) {
        match action {
            tray::TrayAction::ShowWindow => self.show_window(ctx),
            tray::TrayAction::ToggleConnection => {
                self.state.toggle_connection();
                ctx.request_repaint();
                if self.hidden_in_tray {
                    // Wake once after the handshake so the post-connect trim
                    // can run without resuming the foreground repaint loop.
                    self.hidden_trim_at = Some(Instant::now() + CONNECT_TRIM_DELAY);
                }
            }
            tray::TrayAction::SetProxyMode => {
                self.state.set_mode(crate::models::ConnectionMode::Proxy);
                persist_settings(&mut self.state);
            }
            tray::TrayAction::SetTunMode => {
                self.state.set_mode(crate::models::ConnectionMode::Tun);
                persist_settings(&mut self.state);
            }
            tray::TrayAction::SwitchProfile(id) => {
                if self.state.switch_profile_live(id) {
                    self.state.notify(
                        crate::models::ToastKind::Success,
                        "Switching profile live; existing connections drain",
                    );
                } else {
                    self.state.notify(
                        crate::models::ToastKind::Warning,
                        "Could not switch profile live",
                    );
                }
            }
            tray::TrayAction::Quit => {
                // Stop an active route before the window closes so no tunnel,
                // route, or desktop proxy outlives the process.
                self.state.stop_connection();
                self.quit_requested = true;
                self.hidden_in_tray = false;
                self.hidden_trim_at = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn sync_tray(&mut self, ctx: &egui::Context) {
        let key = (
            self.state.status,
            self.state.mode,
            self.state.active_listener_port(),
        );
        if self.tray_key == Some(key) {
            return;
        }
        self.tray_key = Some(key);
        self.tray.update(
            tray::TraySnapshot {
                state: self.state.status.label().to_owned(),
                mode: self.state.mode.short_label().to_owned(),
                port: self.state.active_listener_port(),
                connected: self.state.status.is_connected(),
                profiles: self
                    .state
                    .profiles
                    .iter()
                    .map(|profile| (profile.id, profile.name.clone()))
                    .collect(),
            },
            ctx,
        );
    }

    /// Hide instead of quitting when the tray owns the app lifecycle.
    fn handle_close_request(&mut self, ctx: &egui::Context) {
        let close_requested = ctx.input(|input| input.viewport().close_requested());
        if self.daemon_shutdown && close_requested {
            // A daemon Quit or lost control socket is never hide-to-tray:
            // the UI process must exit completely so no ghost surface remains.
            self.quit_requested = true;
            return;
        }
        if self.engine.is_remote() && close_requested {
            // The daemon and tray own the long-lived session. Closing the
            // window exits this UI process completely (no ghost Wayland
            // surface, no dock entry); the tunnel keeps running in the daemon.
            self.quit_requested = true;
            return;
        }
        let action = close_decision(
            self.quit_requested,
            close_requested,
            self.state.settings.minimize_to_tray_on_close,
            self.tray.available(),
            self.daemon_shutdown,
        );
        if action == CloseAction::HideToTray {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_tray(ctx);
        }
    }

    /// Raise the window after a `SHOW_WINDOW` signal (second launch, tray icon,
    /// or tray menu).
    ///
    /// Every hide path is undone here: `Visible(true)` restores a window that
    /// was hidden on Windows, `Minimized(false)` restores one that was
    /// minimized on Linux/Wayland, and `Focus` brings it to the front. The
    /// sequence is repeated for a few frames because Wayland compositors can
    /// drop the first request while re-configuring the surface.
    fn show_window(&mut self, ctx: &egui::Context) {
        // Publish the visible state first: a frame that arrives while the
        // window is waking must render the page instead of taking the
        // hidden-in-tray early return.
        apply_restore_from_tray_state(
            &mut self.hidden_in_tray,
            &mut self.hidden_trim_at,
            &mut self.restore_nudge_frames,
        );
        Self::send_restore_commands(ctx);
        ctx.request_repaint();
        // Windows restores the native window synchronously from the tray
        // handler. The viewport commands alone can sit in the event queue
        // until the compositor schedules another frame, which is what made a
        // double-click on the tray icon take seconds to raise the window.
        #[cfg(windows)]
        tray::restore_native_window(self.main_hwnd);
        // One immediate follow-up frame after the native restore: the first
        // repaint may have been queued before ShowWindow/SetForegroundWindow
        // ran, and eframe can coalesce viewport commands into that frame.
        ctx.request_repaint();
    }

    fn send_restore_commands(ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        #[cfg(target_os = "linux")]
        {
            // Some compositors ignore `Minimized(false)`. A non-visual nudge
            // (attention request plus a same-size resize that forces a fresh
            // surface configure) un-minimizes them without flickering
            // decorations. XWayland users get plain minimisation semantics.
            if on_wayland() {
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Informational,
                ));
                let size = ctx.content_rect().size();
                if size.x > 320.0 && size.y > 240.0 {
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
                }
            }
        }
    }

    /// Re-issue the restore sequence while [`Self::restore_nudge_frames`] lasts.
    fn pump_restore_nudges(&mut self, ctx: &egui::Context) {
        if self.restore_nudge_frames == 0 {
            return;
        }
        self.restore_nudge_frames -= 1;
        Self::send_restore_commands(ctx);
        ctx.request_repaint_after(Duration::from_millis(16));
    }

    /// Remove the window from view while the tray keeps the app alive.
    ///
    /// Wayland compositors ignore `Visible(false)` for a mapped surface, so the
    /// window would stay on screen after clicking `X`; minimizing is the
    /// supported primitive there. Windows hides it from the taskbar instead.
    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        match current_tray_hide_strategy() {
            TrayHideStrategy::Unmap => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            TrayHideStrategy::MinimizeWayland => {
                // xdg_toplevel cannot be unmapped through winit's
                // `set_visible(false)`. Minimize is the supported primitive;
                // the suspended frame below still paints an opaque surface in
                // case the compositor keeps showing a mapped thumbnail.
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
        }
        apply_close_to_tray_state(
            &mut self.hidden_in_tray,
            &mut self.hidden_trim_at,
            &mut self.restore_nudge_frames,
        );
        self.connected_trim_at = None;
        // Keep the GPU-side textures resident. Re-decoding the embedded icon
        // and uploading the brand texture was the visible stall on restore.
        // Release capacities in the log ring, search boxes, bulk tester, and
        // chart so a long session does not keep its peak UI heap while hidden.
        self.state.shrink_ui_buffers();
        self.bulk_tools.shrink_buffers();
    }

    /// Schedule the only wake-up a hidden window is allowed: a working-set
    /// trim every HIDDEN_TRIM_INTERVAL, or the pending post-connect trim.
    fn schedule_hidden_wake(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let mut wake = self.hidden_trim_at.unwrap_or(now + HIDDEN_TRIM_INTERVAL);
        if wake <= now {
            crate::memory::trim_process_working_set();
            wake = now + HIDDEN_TRIM_INTERVAL;
            self.hidden_trim_at = Some(wake);
        }
        if let Some(at) = self.connected_trim_at {
            if at <= now {
                crate::memory::trim_process_working_set();
                self.connected_trim_at = None;
            } else {
                wake = wake.min(at);
            }
        }
        ctx.request_repaint_after(wake.saturating_duration_since(now));
    }

    /// Trim temporary allocations a few seconds after a route comes up.
    fn schedule_connected_trim(&mut self, ctx: &egui::Context) {
        let Some(at) = self.connected_trim_at else {
            return;
        };
        let now = Instant::now();
        if at <= now {
            crate::memory::trim_process_working_set();
            self.connected_trim_at = None;
        } else {
            ctx.request_repaint_after(at.saturating_duration_since(now));
        }
    }

    fn consume_clipboard_paste(&mut self, ctx: &egui::Context) {
        let eligible = clipboard_shortcut_eligible(
            self.state.page,
            self.state.profile_search_focused,
            self.state.editor.is_some(),
            self.state.import.open,
            self.state.sudo_prompt.is_some(),
            self.state.routing_editor.is_some(),
        );
        if !eligible {
            self.clipboard_fallback = None;
            return;
        }
        // Wayland compositors may deliver a native paste event directly on
        // Ctrl+V even when egui did not expose the shortcut key. Accept it on
        // the Profiles page before requiring our pending-shortcut marker.
        let pasted = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Paste(text) if !text.trim().is_empty() => Some(text.clone()),
                _ => None,
            })
        });
        if let Some(text) = pasted {
            self.clipboard_fallback = None;
            if self.state.complete_clipboard_import(&text) {
                persist_profiles(&mut self.state);
            }
            return;
        }
        let shortcut = eligible
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::V));
        if shortcut && self.state.begin_clipboard_import_shortcut() {
            self.clipboard_fallback = Some(spawn_clipboard_fallback());
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
        if !self.state.clipboard_import_pending {
            self.clipboard_fallback = None;
            return;
        }
        if let Some(receiver) = self.clipboard_fallback.as_ref()
            && let Ok(text) = receiver.try_recv()
        {
            self.clipboard_fallback = None;
            if self.state.complete_clipboard_import(&text) {
                persist_profiles(&mut self.state);
            }
            return;
        }
    }

    fn drain_engine_events(&mut self, ctx: &egui::Context) {
        // A bounded queue can still hold thousands of events after a log
        // burst. Apply a per-frame budget so one frame cannot stall on
        // formatting work; the immediate repaint drains the remainder.
        const EVENT_DRAIN_BUDGET: usize = 512;
        let mut drained = 0;
        while drained < EVENT_DRAIN_BUDGET {
            let Some(event) = self.engine.try_event() else {
                return;
            };
            drained += 1;
            match event {
                EngineEvent::Connecting => {}
                EngineEvent::Connected { local_port } => {
                    self.state.mark_connected_on_port(local_port);
                    self.startup_auto_connect = None;
                    self.watchdog.on_connected();
                    self.lifecycle_diag.connected(&self.state);
                    crate::core::power::set_system_required(true);
                    self.state.notify(ToastKind::Success, "Tunnel connected");
                    self.connected_trim_at = Some(Instant::now() + CONNECT_TRIM_DELAY);
                }
                EngineEvent::Reconnecting { reason, detail } => {
                    // The engine supervisor detected a stalled upstream and is
                    // rebuilding it without touching the user's connect intent.
                    // Keep status/power active until the replacement Connected
                    // event lands.
                    crate::core::power::set_system_required(true);
                    self.watchdog.on_route_rebuilding();
                    self.lifecycle_diag
                        .event("reconnecting", reason.label(), &detail);
                    self.state.push_log(
                        LogLevel::Warn,
                        "WATCHDOG",
                        "Upstream connection stalled; rebuilding the tunnel transport",
                    );
                }
                EngineEvent::Disconnected => {
                    if self
                        .startup_auto_connect
                        .as_ref()
                        .is_some_and(|startup| !startup.retry_scheduled)
                    {
                        self.startup_auto_connect = None;
                    }
                    self.lifecycle_diag
                        .event("disconnected", "EngineDisconnected", "");
                    crate::core::power::set_system_required(false);
                    if self.watchdog.is_recovering()
                        && self.state.status == ConnectionStatus::Connecting
                    {
                        // The engine emits Disconnected before it starts the
                        // replacement route. A retry already moved the UI to
                        // Connecting, so a late event from the old teardown
                        // must not cancel that attempt.
                        self.state.push_log(
                            LogLevel::Debug,
                            "WATCHDOG",
                            "Ignoring a late Disconnected from the replaced route",
                        );
                    } else {
                        // Automatic recovery is a transport-level event in the
                        // same user session. Preserve the monotonic SESSION
                        // TIME anchor while the watchdog rebuilds the route;
                        // an explicit stop or terminal failure clears it.
                        let preserve_session = self.watchdog.is_recovering()
                            || self.watchdog.would_recover_disconnect(&self.state);
                        if preserve_session {
                            self.state.mark_disconnected_preserving_session();
                        } else {
                            self.state.mark_disconnected();
                        }
                        self.state.shrink_log_buffers();
                        self.watchdog
                            .on_disconnected(&mut self.state, &mut self.engine);
                        // Trim after this frame paints Disconnected, not before it.
                        // `schedule_connected_trim` runs after the UI pass, so the
                        // freed TUN/session pages are returned in the same frame
                        // without delaying the visible status transition.
                        self.connected_trim_at = Some(Instant::now());
                    }
                }
                EngineEvent::Lifecycle { reason, detail } => {
                    self.lifecycle_diag
                        .event("lifecycle", reason.label(), &detail);
                    match reason {
                        LifecycleReason::ProfileSwitched => self.state.finish_hot_switch(),
                        LifecycleReason::ProfileSwitchFailed => {
                            self.state.fail_hot_switch();
                            self.state.notify(
                                crate::models::ToastKind::Warning,
                                "Profile switch failed; previous upstream kept live",
                            );
                        }
                        _ => {}
                    }
                }
                EngineEvent::SudoAuthFailed => {
                    self.lifecycle_diag.event("failed", "SudoAuthFailed", "");
                    crate::core::power::set_system_required(false);
                    self.state.handle_sudo_auth_failed();
                    persist_settings_quiet(&mut self.state);
                }
                EngineEvent::Failed(message) => {
                    self.lifecycle_diag
                        .event("failed", "EngineFailed", &message);
                    crate::core::power::set_system_required(false);
                    if self.watchdog.would_recover_failure(&self.state) {
                        self.state.mark_failed_preserving_session(message);
                    } else {
                        self.state.mark_failed(message);
                    }
                    self.watchdog
                        .on_route_failed(&mut self.state, &mut self.engine);
                    self.schedule_startup_retry();
                }
                EngineEvent::Traffic {
                    uploaded,
                    downloaded,
                    upload_kbps,
                    download_kbps,
                } => self
                    .state
                    .apply_traffic(uploaded, downloaded, upload_kbps, download_kbps),
                EngineEvent::Log {
                    level,
                    target,
                    message,
                } => self.state.push_log(level, target, message),
                EngineEvent::ProbeResult {
                    batch,
                    profile_id,
                    outcome,
                    ..
                } => self.state.apply_probe_result(batch, profile_id, outcome),
                EngineEvent::ProbeFinished {
                    batch,
                    kind,
                    total,
                    completed,
                    failed,
                    cancelled,
                } => self
                    .state
                    .apply_probe_finished(batch, kind, total, completed, failed, cancelled),
                EngineEvent::HostCheckFinished { batch, result } => {
                    self.state.apply_host_check(batch, result);
                }
            }
        }
        if !self.hidden_in_tray {
            ctx.request_repaint();
        }
    }

    fn dispatch_pending(&mut self) {
        if self.state.take_pending_disconnect() {
            if !self.state.session_recovery_allowed() {
                self.watchdog.cancel();
            }
            if !self.engine.disconnect() {
                self.state.push_log(
                    LogLevel::Warn,
                    "CORE",
                    "Engine command queue is full; press STOP again",
                );
                self.state
                    .notify(ToastKind::Warning, "Engine is busy; try again");
                self.state.restore_after_failed_stop();
            } else {
                self.routing_revision_sent = None;
            }
        }
        if let Some(request) = self.state.take_pending_connection() {
            let recorded = request.clone();
            let failover_profiles = if self.state.settings.auto_failover_enabled {
                self.state
                    .settings
                    .auto_failover_profile_ids
                    .iter()
                    .filter(|id| **id != request.profile.id)
                    .filter_map(|id| {
                        self.state
                            .profiles
                            .iter()
                            .find(|profile| profile.id == *id)
                            .cloned()
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if self.engine.connect_with_failover(
                request.profile,
                failover_profiles,
                request.mode,
                request.network,
                request.routing_plan,
                request.sudo_password,
                0,
                LifecycleReason::UserStart,
            ) {
                self.watchdog.record_request(recorded);
                self.routing_revision_sent = None;
            } else {
                self.state
                    .mark_failed(String::from("Engine command queue is full"));
            }
        }
        if let Some(request) = self.state.take_pending_hot_switch() {
            let recorded = request.clone();
            let failover_profiles = if self.state.settings.auto_failover_enabled {
                self.state
                    .settings
                    .auto_failover_profile_ids
                    .iter()
                    .filter(|id| **id != request.profile.id)
                    .filter_map(|id| {
                        self.state
                            .profiles
                            .iter()
                            .find(|profile| profile.id == *id)
                            .cloned()
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if self.engine.hot_switch_profile(
                request.profile,
                failover_profiles,
                request.routing_plan,
            ) {
                self.watchdog.update_request(recorded);
                self.routing_revision_sent = None;
            } else {
                self.state.fail_hot_switch();
                self.state.notify(
                    crate::models::ToastKind::Warning,
                    "Could not queue profile switch; previous upstream kept live",
                );
                self.state.push_log(
                    LogLevel::Warn,
                    "CORE",
                    "Engine command queue is full; profile switch skipped",
                );
                self.state
                    .notify(ToastKind::Warning, "Engine is busy; profile switch skipped");
            }
        }
        if self.state.status == ConnectionStatus::Connected {
            let revision = self.state.routing_revision();
            if self.routing_revision_sent != Some(revision) {
                let plan = self.state.compiled_routing();
                if self.engine.update_routing(plan) {
                    self.routing_revision_sent = Some(revision);
                }
            }
        }
        if let Some(request) = self.state.take_pending_probe() {
            let retry = request.clone();
            if !self.engine.probe(request) {
                self.state.fail_probe_request(&retry);
            }
        }
    }

    fn sync_system_proxy(&mut self) {
        if self.engine.is_remote() {
            let should_enable = self.state.mode == crate::models::ConnectionMode::Proxy
                && self.state.status == ConnectionStatus::Connected
                && self.state.system_proxy;
            let port = self.state.active_listener_port();
            let key = (should_enable, port);
            if self.remote_system_proxy_key != Some(key) {
                self.remote_system_proxy_key = Some(key);
                self.engine.set_system_proxy(should_enable, port);
            }
            return;
        }
        self.drain_system_proxy_events();

        if self.system_proxy.is_none() {
            if self.state.system_proxy {
                self.state.push_log(
                    LogLevel::Error,
                    "SYSTEM",
                    "System proxy worker is unavailable; disabling the preference",
                );
                self.state.set_system_proxy(false);
                persist_settings(&mut self.state);
            }
            return;
        }

        let should_enable = self.state.mode == crate::models::ConnectionMode::Proxy
            && self.state.status == ConnectionStatus::Connected
            && self.state.system_proxy;
        let pending_action = self.system_proxy_pending.map(|(_, action)| action);
        let Some(controller) = self.system_proxy.as_mut() else {
            return;
        };

        if should_enable {
            self.system_proxy_retry_at = None;
            if !self.system_proxy_applied && pending_action != Some(SystemProxyAction::Enable) {
                match controller.enable(
                    self.state.active_listener_port(),
                    self.state.active_listener_port(),
                ) {
                    Some(id) => {
                        self.system_proxy_pending = Some((id, SystemProxyAction::Enable));
                    }
                    None => {
                        self.state.push_log(
                            LogLevel::Error,
                            "SYSTEM",
                            "System proxy worker stopped; disabling the preference",
                        );
                        self.state.set_system_proxy(false);
                        persist_settings(&mut self.state);
                    }
                }
            }
            return;
        }

        if !self.system_proxy_applied && pending_action != Some(SystemProxyAction::Enable) {
            return;
        }
        if pending_action == Some(SystemProxyAction::Restore) {
            return;
        }
        let now = Instant::now();
        if self.system_proxy_retry_at.is_some_and(|retry| now < retry) {
            return;
        }
        match controller.restore() {
            Some(id) => {
                self.system_proxy_pending = Some((id, SystemProxyAction::Restore));
            }
            None => {
                self.state.push_log(
                    LogLevel::Error,
                    "SYSTEM",
                    "System proxy worker stopped; restore will be retried",
                );
                self.system_proxy_retry_at = Some(now + SYSTEM_PROXY_RESTORE_RETRY);
            }
        }
    }

    fn drain_system_proxy_events(&mut self) {
        loop {
            let Some(event) = self
                .system_proxy
                .as_ref()
                .and_then(SystemProxyController::try_event)
            else {
                return;
            };
            match event {
                SystemProxyEvent::Enabled { id, backend } => {
                    self.system_proxy_applied = true;
                    self.system_proxy_retry_at = None;
                    if self
                        .system_proxy_pending
                        .is_some_and(|(pending, _)| pending == id)
                    {
                        self.system_proxy_pending = None;
                    }
                    self.state.push_log(
                        LogLevel::Info,
                        "SYSTEM",
                        format!("System proxy enabled via {backend}"),
                    );
                }
                SystemProxyEvent::Restored { id } => {
                    self.system_proxy_applied = false;
                    self.system_proxy_retry_at = None;
                    if self
                        .system_proxy_pending
                        .is_some_and(|(pending, _)| pending == id)
                    {
                        self.system_proxy_pending = None;
                    }
                    self.state
                        .push_log(LogLevel::Info, "SYSTEM", "System proxy restored");
                }
                SystemProxyEvent::Failed {
                    id,
                    action,
                    message,
                } => {
                    if self
                        .system_proxy_pending
                        .is_some_and(|(pending, _)| pending == id)
                    {
                        self.system_proxy_pending = None;
                    }
                    match action {
                        SystemProxyAction::Enable => {
                            // A failed apply already attempts rollback, but that
                            // rollback can fail too. Treat the guard as possibly
                            // active so the next sync queues a restoring no-op.
                            self.system_proxy_applied = true;
                            self.state.push_log(
                                LogLevel::Error,
                                "SYSTEM",
                                format!("Could not enable the system proxy: {message}"),
                            );
                            self.state
                                .notify(ToastKind::Error, "Could not enable system proxy");
                            self.state.set_system_proxy(false);
                            persist_settings(&mut self.state);
                        }
                        SystemProxyAction::Restore => {
                            self.system_proxy_applied = true;
                            self.system_proxy_retry_at =
                                Some(Instant::now() + SYSTEM_PROXY_RESTORE_RETRY);
                            self.state.push_log(
                                LogLevel::Error,
                                "SYSTEM",
                                format!("Could not restore the system proxy: {message}"),
                            );
                        }
                    }
                }
            }
        }
    }

    /// Queue the login-time auto-connect once its grace period or retry delay
    /// elapses. No network I/O happens on the UI thread.
    fn poll_startup_auto_connect(&mut self, ctx: &egui::Context) {
        let Some(startup) = self.startup_auto_connect.as_ref() else {
            return;
        };
        let now = Instant::now();
        if now < startup.next_at {
            ctx.request_repaint_after(startup.next_at.saturating_duration_since(now));
            return;
        }
        if self.state.auto_connect_on_startup() {
            if let Some(startup) = self.startup_auto_connect.as_mut() {
                startup.connect_queued = true;
                startup.retry_scheduled = false;
            }
            self.state.push_log(
                LogLevel::Info,
                "CORE",
                format!(
                    "Auto-connect on startup queued for the selected profile in {}.",
                    self.state.mode.label()
                ),
            );
        } else if !self
            .startup_auto_connect
            .as_ref()
            .is_some_and(|startup| startup.connect_queued)
        {
            self.startup_auto_connect = None;
        }
    }

    /// Schedule the next bounded startup retry after an engine failure.
    fn schedule_startup_retry(&mut self) {
        let Some(startup) = self.startup_auto_connect.as_ref() else {
            return;
        };
        let Some(delay) = crate::autostart::startup_retry_delay(startup.attempts) else {
            self.startup_auto_connect = None;
            return;
        };
        let Some(startup) = self.startup_auto_connect.as_mut() else {
            return;
        };
        startup.attempts += 1;
        startup.retry_scheduled = true;
        startup.connect_queued = false;
        startup.next_at = Instant::now() + delay;
        let attempt = startup.attempts;
        let total = crate::autostart::startup_retry_attempts();
        self.state.push_log(
            LogLevel::Warn,
            "CORE",
            format!(
                "Auto-connect failed at startup; retrying in {}s (attempt {attempt}/{total}).",
                delay.as_secs()
            ),
        );
    }
}

/// Cached LAN/hotspot IPv4 discovery for UI cards.
///
/// `GetAdaptersAddresses`/`getifaddrs` are cheap but not free; the Home page
/// repaints every 50 ms while connected, so the list is reused for five
/// seconds and refreshed on the next frame after that.
pub(crate) fn detected_lan_addresses(ui: &Ui) -> Vec<crate::models::LanInterfaceInfo> {
    let id = Id::unique("netrust_lan_addresses");
    let now = Instant::now();
    if let Some((Some(checked), addresses)) =
        ui.data(|data| data.get_temp::<(Option<Instant>, Vec<crate::models::LanInterfaceInfo>)>(id))
        && now.saturating_duration_since(checked) < Duration::from_secs(5)
    {
        return addresses;
    }
    let addresses = crate::core::lan::detect_lan_addresses();
    ui.data_mut(|data| data.insert_temp(id, (Some(now), addresses.clone())));
    addresses
}

/// Save settings after an explicit user action.
pub(crate) fn persist_settings(state: &mut AppState) -> bool {
    #[cfg(test)]
    if test_disk_persistence_disabled() {
        return true;
    }
    match crate::storage::save_settings(&state.settings) {
        Ok(()) => {
            state.push_log(LogLevel::Debug, "SETTINGS", "Saved settings.json");
            true
        }
        Err(error) => {
            state.push_log(
                LogLevel::Error,
                "SETTINGS",
                format!("Could not save settings: {error}"),
            );
            state.notify(ToastKind::Error, "Could not save settings.json");
            false
        }
    }
}

/// Save settings without replacing the current toast. Used for background
/// corrections (a rejected sudo password, a selection change).
pub(crate) fn persist_settings_quiet(state: &mut AppState) {
    #[cfg(test)]
    if test_disk_persistence_disabled() {
        return;
    }
    if let Err(error) = crate::storage::save_settings(&state.settings) {
        state.push_log(
            LogLevel::Error,
            "SETTINGS",
            format!("Could not save settings: {error}"),
        );
    }
}

/// Save the profile list after an explicit add, edit, delete, or import.
pub(crate) fn persist_profiles(state: &mut AppState) {
    #[cfg(test)]
    if test_disk_persistence_disabled() {
        return;
    }
    match crate::storage::save_profiles(&state.profiles) {
        Ok(()) => state.push_log(
            LogLevel::Debug,
            "PROFILES",
            format!("Saved {} profile(s) to profiles.json", state.profiles.len()),
        ),
        Err(error) => {
            state.push_log(
                LogLevel::Error,
                "PROFILES",
                format!("Could not save profiles: {error}"),
            );
            state.notify(ToastKind::Error, "Could not save profiles.json");
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_DISK_PERSISTENCE_DISABLED: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn test_disk_persistence_disabled() -> bool {
    TEST_DISK_PERSISTENCE_DISABLED.with(|flag| flag.get())
}

/// Headless UI tests exercise the exact click handlers without touching the
/// user's real config directory. Production saves remain unchanged.
#[cfg(test)]
pub(crate) fn with_test_persistence_disabled<R>(f: impl FnOnce() -> R) -> R {
    TEST_DISK_PERSISTENCE_DISABLED.with(|flag| {
        let previous = flag.replace(true);
        let result = f();
        flag.set(previous);
        result
    })
}

impl eframe::App for NetrustApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.engine.take_already_running() {
            // Another UI is already attached to the daemon; it was asked to
            // show itself, so this process exits without creating a second
            // window or dock entry.
            self.quit_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.engine.take_show_request() {
            self.show_window(&ctx);
        }
        if self.engine.take_shutdown_request() {
            self.daemon_shutdown = true;
            self.quit_requested = true;
            self.hidden_in_tray = false;
            self.hidden_trim_at = None;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            ctx.request_repaint();
        }
        // The daemon/core owns the app-lifetime accumulator; mirror its latest
        // snapshot so closing to tray and reopening `--ui` preserves TOTAL.
        self.state
            .apply_lifetime_traffic(self.engine.lifetime_traffic_snapshot());
        self.watchdog.tick(&mut self.state, &mut self.engine);
        let recovering = self.watchdog.is_recovering();
        if recovering && !self.diag_watchdog_recovering {
            self.lifecycle_diag
                .event("watchdog_recovery", "DesktopWatchdogRecovery", "");
        }
        self.diag_watchdog_recovering = recovering;
        self.lifecycle_diag
            .periodic_health(&self.state, &self.engine);
        if let Some(deadline) = self.watchdog.next_wake() {
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(250));
            ctx.request_repaint_after(wait);
        }
        // Resolve the native handle once, on the first rendered frame. The
        // tray thread cannot obtain it, so the UI thread stores it for the
        // synchronous Win32 restore path.
        #[cfg(windows)]
        if self.main_hwnd.is_none()
            && let Ok(handle) = _frame.window_handle()
            && let raw_window_handle::RawWindowHandle::Win32(handle) = handle.as_raw()
        {
            self.main_hwnd = Some(handle.hwnd.get());
        }
        if self.last_page != self.state.page {
            // A host check belongs to the Tools page; leaving it cancels the
            // in-flight request instead of letting it finish invisibly.
            if self.last_page == Page::Tools {
                self.state.cancel_host_check();
            }
            // Latency probes belong to the page that started them: Home owns
            // the selected-profile ping and Profiles owns Test All, so leaving
            // either page aborts the in-flight batch instead of burning a
            // handshake in the background.
            if matches!(self.last_page, Page::Home | Page::Profiles) {
                self.state.cancel_profile_probes();
            }
            if self.last_page == Page::FreeNodes {
                self.free_nodes.unload_nodes();
            }
            self.last_page = self.state.page;
        }
        self.poll_startup_auto_connect(&ctx);
        self.drain_engine_events(&ctx);
        self.update.poll(&mut self.state);
        ctx.request_repaint_after(self.update.next_wake_in());
        if let Some(path) = self.update.take_install_request() {
            if self.state.status == ConnectionStatus::Disconnected
                && !self.system_proxy_applied
                && self.system_proxy_pending.is_none()
            {
                self.finish_update_install(&ctx, path);
            } else {
                // Stop the engine before the running image is replaced. The
                // pending path is installed once the disconnect event lands
                // and the desktop proxy has been restored.
                self.state.stop_connection();
                self.pending_install = Some(path);
            }
        }
        if self.state.status == ConnectionStatus::Disconnected
            && !self.system_proxy_applied
            && self.system_proxy_pending.is_none()
            && let Some(path) = self.pending_install.take()
        {
            self.finish_update_install(&ctx, path);
        }
        self.bulk_tools.poll();
        self.secondary.poll(&mut self.state, &ctx);
        self.profile_files.poll(&mut self.state);
        self.state.tick();
        self.dispatch_pending();

        let (show_requested, opened_files) = self
            .instance
            .as_ref()
            .map(|guard| (guard.take_show_window(), guard.take_open_paths()))
            .unwrap_or_default();
        if show_requested {
            self.show_window(&ctx);
        }
        for path in opened_files {
            self.profile_files.submit_path(path, &ctx);
            ctx.request_repaint();
        }
        let dropped: Vec<PathBuf> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect()
        });
        for path in dropped {
            self.profile_files.submit_path(path, &ctx);
        }
        self.pump_restore_nudges(&ctx);
        self.handle_close_request(&ctx);
        for action in self.tray.drain() {
            self.apply_tray_action(action, &ctx);
        }
        let minimized = ctx.input(|input| input.viewport().minimized.unwrap_or(false));
        if should_suspend_ui_rendering(self.hidden_in_tray, minimized) {
            // A minimized window is just as invisible as a tray-hidden one.
            // Keep applying lifecycle/tray state, but do not lay out or animate
            // an off-screen UI. Tray actions can queue a connect/disconnect or
            // change the proxy mode; flush them before returning to the timer.
            self.dispatch_pending();
            // Apply lifecycle events even while hidden, otherwise a tray
            // Connect/Disconnect leaves the icon and tooltip on Starting or
            // Stopping until the window is restored. The queue is bounded and
            // the busy wake below limits this to 4 Hz during a transition.
            self.poll_startup_auto_connect(&ctx);
            self.drain_engine_events(&ctx);
            self.sync_system_proxy();
            self.sync_tray(&ctx);
            // The window is off-screen: do not build any UI, animate, or poll.
            // One timer drives the periodic working-set trim. A drained log
            // burst must not keep its peak capacity until the next restore.
            self.state.shrink_log_buffers();
            self.schedule_hidden_wake(&ctx);
            if self.state.is_busy() {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
            // Never return before committing a frame: on native Wayland a
            // mapped window that skips painting can leave COSMIC showing an
            // unpainted/transparent grey checkerboard surface. One opaque
            // background frame keeps the surface valid while the periodic
            // hidden wake remains the only repaint source.
            paint_suspended_frame(ui);
            return;
        }
        self.sync_tray(&ctx);

        let rail_status = nav_rail(ui, &mut self.state, self.update.has_available_update());
        debug_assert!(
            rail_status.card.height() > 0.0
                && !rail_status.state_text.intersects(rail_status.mode_pill),
            "the rail status card must be laid out without overlapping labels"
        );

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG))
            .show(ui, |ui| {
                // Every page owns its scrolling: the dashboard fills the
                // remaining height exactly, the log viewer virtualizes its own
                // rows, and the form pages wrap their content in a scroll area.
                Frame::new()
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        crate::updater::show_banner(ui, &mut self.update);
                        match self.state.page {
                            Page::Home => {
                                let health = self.engine.stability_snapshot();
                                dashboard::show_with_health(
                                    ui,
                                    &mut self.state,
                                    &mut self.secondary,
                                    Some(&health),
                                );
                            }
                            Page::Profiles => profiles::show(
                                ui,
                                &mut self.state,
                                &mut self.secondary,
                                &mut self.profile_files,
                            ),
                            Page::FreeNodes => {
                                free_nodes::show(ui, &mut self.state, &mut self.free_nodes)
                            }
                            Page::Routing => {
                                routing::show(ui, &mut self.state, &mut self.secondary)
                            }
                            Page::Tools => tools::show(ui, &mut self.state, &mut self.bulk_tools),
                            Page::Logs => {
                                let diag =
                                    self.lifecycle_diag.copy_summary(&self.state, &self.engine);
                                logs::show(ui, &mut self.state, &mut self.log_view, &diag)
                            }
                            Page::Settings => settings::show(ui, &mut self.state, &mut self.update),
                            Page::Info => {
                                let diag =
                                    self.lifecycle_diag.copy_summary(&self.state, &self.engine);
                                info::show(
                                    ui,
                                    &mut self.state,
                                    &mut self.update,
                                    &mut self.info_tab,
                                    &mut self.log_view,
                                    &diag,
                                )
                            }
                        }
                    });
            });

        free_nodes::show_sources_modal(&ctx, &mut self.state, &mut self.free_nodes);
        profiles::show_editor_modal(&ctx, &mut self.state);
        profiles::show_import_modal(&ctx, &mut self.state);
        profiles::show_qr_modal(&ctx, &mut self.state);
        self.profile_files.show_modals(&ctx, &mut self.state);
        profiles::show_delete_modal(&ctx, &mut self.state);
        profiles::show_group_delete_modal(&ctx, &mut self.state);
        profiles::show_group_rename_modal(&ctx, &mut self.state);
        routing::show_editor_modal(&ctx, &mut self.state);
        routing::show_delete_modal(&ctx, &mut self.state);
        settings::show_sudo_modal(&ctx, &mut self.state);
        crate::updater::show_dialog(&ctx, &mut self.update);
        toast(&ctx, &self.state);
        self.consume_clipboard_paste(&ctx);

        self.dispatch_pending();
        self.drain_engine_events(&ctx);
        self.sync_system_proxy();
        self.persist_selection_change();

        if self.state.status == ConnectionStatus::Connected {
            let interval = if self.state.page == Page::Home {
                // Smooth breathing halo and chart hover while the user watches Home.
                Duration::from_millis(50)
            } else {
                // Traffic samples arrive every 250 ms; background pages do not
                // need a faster cadence.
                Duration::from_millis(250)
            };
            ctx.request_repaint_after(interval);
        } else if self.state.status == ConnectionStatus::Connecting {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else if self
            .state
            .traffic_history
            .iter()
            .any(|(download, upload)| *download > 0.0 || *upload > 0.0)
        {
            // Let the chart decay back to the baseline after a tunnel stops.
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        if self.state.is_busy() || self.bulk_tools.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(toast) = &self.state.toast {
            // Wake exactly when the toast expires instead of polling at 10 Hz.
            ctx.request_repaint_after(toast.until.saturating_duration_since(Instant::now()));
        }
        if let Some(retry_at) = self.system_proxy_retry_at {
            // A failed desktop-proxy restore is retried on a timer. Without a
            // scheduled wake the retry would only run on the next incidental
            // frame while the tunnel is idle.
            ctx.request_repaint_after(retry_at.saturating_duration_since(Instant::now()));
        }
        if let Some(startup) = &self.startup_auto_connect {
            ctx.request_repaint_after(startup.next_at.saturating_duration_since(Instant::now()));
        }
        self.schedule_connected_trim(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.update.appimage_installed && self.engine.is_remote() && !self.daemon_shutdown {
            // The target AppImage is already the new build. Stop the old
            // daemon cleanly on Quit/window close so the next launch starts
            // the replacement daemon instead of attaching to the old image.
            let _ = self.engine.quit_daemon_and_flush();
            self.update.appimage_installed = false;
        }
        // Dropping the controller sends a shutdown request, joins its worker,
        // and lets the guard restore the desktop snapshot before exit.
        crate::core::power::set_system_required(false);
        self.system_proxy = None;
        self.tray.shutdown();
        self.engine.shutdown();
    }
}

/// How close-to-tray removes the window on the current platform/session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayHideStrategy {
    /// Unmap the window from the taskbar (Windows, macOS, Linux X11/XWayland).
    Unmap,
    /// Native Wayland cannot unmap a mapped xdg_toplevel through winit's
    /// `set_visible(false)`; minimize instead and keep committing a valid
    /// opaque frame.
    MinimizeWayland,
}

/// Whether the session is native Wayland (and the backend was not forced to
/// X11). Kept pure so the detection rules are testable without a compositor.
pub(crate) fn is_wayland_session(wayland_display: Option<&str>, backend: Option<&str>) -> bool {
    let has_display = wayland_display.is_some_and(|value| !value.trim().is_empty());
    let backend_is_wayland = backend.is_none_or(|value| !value.eq_ignore_ascii_case("x11"));
    has_display && backend_is_wayland
}

/// Choose the close-to-tray primitive from the compiled OS and session
/// environment. XWayland (`WINIT_UNIX_BACKEND=x11`) keeps the real unmap path.
pub(crate) fn tray_hide_strategy(
    os: &str,
    wayland_display: Option<&str>,
    backend: Option<&str>,
) -> TrayHideStrategy {
    if os.eq_ignore_ascii_case("linux") && is_wayland_session(wayland_display, backend) {
        TrayHideStrategy::MinimizeWayland
    } else {
        TrayHideStrategy::Unmap
    }
}

fn current_tray_hide_strategy() -> TrayHideStrategy {
    tray_hide_strategy(
        std::env::consts::OS,
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("WINIT_UNIX_BACKEND").ok().as_deref(),
    )
}

/// Apply the logical close-to-tray state transition. Any pending restore nudge
/// is cancelled so a fast close after show cannot re-unminimize the window.
pub(crate) fn apply_close_to_tray_state(
    hidden_in_tray: &mut bool,
    hidden_trim_at: &mut Option<Instant>,
    restore_nudge_frames: &mut u8,
) {
    *hidden_in_tray = true;
    *hidden_trim_at = Some(Instant::now() + HIDDEN_FIRST_TRIM_DELAY);
    *restore_nudge_frames = 0;
}

/// Apply the logical restore transition before any viewport command is sent.
/// Clearing the hidden flag first guarantees the next frame paints the full UI
/// instead of taking the suspended-frame branch.
pub(crate) fn apply_restore_from_tray_state(
    hidden_in_tray: &mut bool,
    hidden_trim_at: &mut Option<Instant>,
    restore_nudge_frames: &mut u8,
) {
    *hidden_in_tray = false;
    *hidden_trim_at = None;
    *restore_nudge_frames = RESTORE_NUDGE_FRAMES;
}

/// Fill the root view with the app's opaque background while rendering is
/// suspended, so a mapped or thumbnail surface never shows an unpainted
/// transparent compositor checkerboard.
fn paint_suspended_frame(ui: &mut egui::Ui) {
    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(BG))
        .show(ui, |_ui| {});
}

#[cfg(target_os = "linux")]
fn on_wayland() -> bool {
    is_wayland_session(
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("WINIT_UNIX_BACKEND").ok().as_deref(),
    )
}

/// What a window close request should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CloseAction {
    /// Keep the process and any live tunnel, remove the window from view.
    HideToTray,
    /// Let eframe close the window; `on_exit` stops the engine and tray.
    Quit,
}

/// Close-request policy, separated from the egui plumbing so it is testable
/// without a compositor. Hiding only happens when a tray exists, so the app can
/// never become unreachable, and an explicit Quit always wins.
pub(crate) fn close_decision(
    quit_requested: bool,
    close_requested: bool,
    minimize_to_tray: bool,
    tray_available: bool,
    daemon_shutdown: bool,
) -> CloseAction {
    if daemon_shutdown || !close_requested || quit_requested || !minimize_to_tray || !tray_available
    {
        CloseAction::Quit
    } else {
        CloseAction::HideToTray
    }
}

/// True when the window cannot be seen, whether hidden in the tray or
/// minimized. Off-screen frames must not schedule animation/traffic repaints.
pub(crate) fn should_suspend_ui_rendering(hidden_in_tray: bool, minimized: bool) -> bool {
    hidden_in_tray || minimized
}

/// Install the dark desktop palette once, before the first frame.
pub fn configure_style(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|style| {
        style.visuals = egui::Visuals::dark();
        style.visuals.dark_mode = true;
        style.visuals.panel_fill = BG;
        style.visuals.window_fill = CARD;
        style.visuals.extreme_bg_color = INPUT;
        style.visuals.text_edit_bg_color = Some(INPUT);
        style.visuals.faint_bg_color = CARD_ALT;
        style.visuals.code_bg_color = TERMINAL;
        style.visuals.override_text_color = Some(TEXT);
        style.visuals.window_stroke = Stroke::new(1.0, BORDER);
        style.visuals.window_corner_radius = CornerRadius::same(14);
        style.visuals.hyperlink_color = ACCENT_BRIGHT;
        style.visuals.warn_fg_color = AMBER;
        style.visuals.error_fg_color = RED;
        style.visuals.selection.bg_fill = ACCENT.gamma_multiply(0.38);
        style.visuals.selection.stroke = Stroke::new(1.0, ACCENT_BRIGHT);
        style.visuals.widgets.noninteractive.bg_fill = CARD;
        style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
        style.visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);
        style.visuals.widgets.inactive.bg_fill = CARD_ALT;
        style.visuals.widgets.inactive.weak_bg_fill = CARD_ALT;
        style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
        style.visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
        style.visuals.widgets.hovered.bg_fill = CARD_ALT;
        style.visuals.widgets.hovered.weak_bg_fill = CARD_ALT;
        style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT.gamma_multiply(0.8));
        style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
        style.visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
        style.visuals.widgets.active.bg_fill = ACCENT;
        style.visuals.widgets.active.weak_bg_fill = ACCENT;
        style.visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_BRIGHT);
        style.visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        style.visuals.widgets.active.corner_radius = CornerRadius::same(8);
        style.spacing.item_spacing = vec2(9.0, 9.0);
        style.spacing.button_padding = vec2(13.0, 8.0);
        style.spacing.interact_size.y = 32.0;
        style.spacing.text_edit_width = 300.0;
        style.animation_time = 0.18;
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(13.5));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(13.0));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(11.5));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(24.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(12.5));
    });
}

/// Geometry of the rail's bottom status card, returned so layout tests can
/// prove the card fits a short window and that no two labels overlap.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RailStatusLayout {
    pub card: Rect,
    pub state_text: Rect,
    pub mode_pill: Rect,
}

impl Default for RailStatusLayout {
    fn default() -> Self {
        Self {
            card: Rect::NOTHING,
            state_text: Rect::NOTHING,
            mode_pill: Rect::NOTHING,
        }
    }
}

/// Paint the left navigation rail and return the bottom status card geometry.
pub(crate) fn nav_rail(
    ui: &mut Ui,
    state: &mut AppState,
    update_available: bool,
) -> RailStatusLayout {
    let mut status = RailStatusLayout::default();
    egui::Panel::left("nav_rail")
        .exact_size(NAV_RAIL_WIDTH)
        .resizable(false)
        .frame(
            Frame::new()
                .fill(NAV)
                .stroke(Stroke::new(1.0, BORDER_SOFT))
                .inner_margin(Margin::symmetric(14, 12)),
        )
        .show(ui, |ui| {
            // Compact entries: 34 px rows with 3 px gaps leave room for the
            // status card and its bottom margin even at 640 px height.
            ui.spacing_mut().item_spacing.y = RAIL_ITEM_GAP;
            brand(ui);
            ui.add_space(14.0);
            field_label(ui, "WORKSPACE");
            ui.add_space(4.0);
            for page in Page::ALL {
                if rail_item(ui, page, state.page, update_available).clicked() {
                    state.page = page;
                }
                ui.add_space(RAIL_ITEM_GAP);
            }

            // Pin the live status card to the bottom of the rail. The card has
            // a fixed height, so reserving exactly that space keeps its last
            // row above the window edge.
            let spacer =
                (ui.available_height() - RAIL_STATUS_CARD_HEIGHT - RAIL_ITEM_GAP - 6.0).max(2.0);
            ui.add_space(spacer);
            status = rail_status_card(ui, state);
            ui.add_space(6.0);
        });
    status
}

fn brand(ui: &mut Ui) {
    ui.horizontal(|ui| {
        // The official icon is embedded in the binary and uploaded once; the
        // sidebar never draws a procedural stand-in.
        let texture = icon::brand_texture(ui.ctx());
        let (badge, response) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
        ui.painter().image(
            texture.id(),
            badge,
            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );

        ui.add_space(2.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new("NetRust").size(18.0).strong().color(TEXT));
            ui.label(
                RichText::new("PRIVATE NETWORK")
                    .size(8.5)
                    .strong()
                    .color(FAINT),
            );
        });
        response.on_hover_text("NetRust native tunnel client");
    });
}

/// One left-rail navigation entry: evenly sized, left aligned, with an accent
/// bar for the active page.
fn rail_item(ui: &mut Ui, page: Page, current: Page, update_available: bool) -> Response {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), RAIL_ITEM_HEIGHT), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    let selected = page == current;
    let hovered = response.hovered();
    let fill = if selected {
        ACCENT.gamma_multiply(0.16)
    } else if hovered {
        CARD_ALT
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), fill);
    if selected {
        painter.rect_filled(
            Rect::from_min_size(
                rect.min + vec2(0.0, 8.0),
                vec2(3.0, RAIL_ITEM_HEIGHT - 16.0),
            ),
            CornerRadius::same(2),
            ACCENT_BRIGHT,
        );
    }
    let icon_color = if selected { ACCENT_BRIGHT } else { MUTED };
    let text_color = if selected || hovered { TEXT } else { MUTED };
    painter.text(
        rect.left_center() + vec2(14.0, 0.0),
        Align2::LEFT_CENTER,
        nav_icon(page),
        FontId::proportional(15.0),
        icon_color,
    );
    painter.text(
        rect.left_center() + vec2(40.0, 0.0),
        Align2::LEFT_CENTER,
        page.label(),
        FontId::proportional(12.5),
        text_color,
    );
    if page == Page::Info && update_available {
        painter.circle_filled(rect.right_center() - vec2(12.0, 0.0), 4.0, AMBER);
    }
    response
}

/// Compact live status card pinned to the bottom of the rail: connection
/// state, routing mode, and the loopback listener.
fn rail_status_card(ui: &mut Ui, state: &AppState) -> RailStatusLayout {
    let color = status_color(state.status);
    let inner_height = RAIL_STATUS_CARD_HEIGHT - 2.0 * 8.0;
    let mut state_text = Rect::NOTHING;
    let mut mode_pill = Rect::NOTHING;
    let card = Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(inner_height);
            ui.set_max_height(inner_height);
            ui.spacing_mut().item_spacing.y = 3.0;
            // Row 1: dot + connection state. Nothing shares this row, so the
            // state label can never be overlapped by the mode badge.
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(vec2(7.0, 7.0), Sense::hover());
                ui.painter().circle_filled(dot.center(), 3.5, color);
                state_text = ui
                    .label(
                        RichText::new(state.status.label())
                            .size(11.5)
                            .strong()
                            .color(color),
                    )
                    .rect;
            });
            // Row 2: the listener on the left, the compact mode pill on the
            // right. "Proxy"/"TUN" is short enough for the 200 px rail.
            ui.horizontal(|ui| {
                let host = if state.listener_uses_lan() {
                    "0.0.0.0"
                } else {
                    "127.0.0.1"
                };
                ui.label(
                    RichText::new(format!("{host}:{}", state.active_listener_port()))
                        .monospace()
                        .size(9.5)
                        .color(EMERALD),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    mode_pill = mode_pill_chip(ui, state.mode).rect;
                });
            });
        })
        .response
        .rect;
    RailStatusLayout {
        card,
        state_text,
        mode_pill,
    }
}

/// Compact `Proxy` / `TUN` pill sized for the narrow rail card.
fn mode_pill_chip(ui: &mut Ui, mode: crate::models::ConnectionMode) -> Response {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = vec2(6.0, 1.0);
        ui.spacing_mut().interact_size.y = 16.0;
        ui.add(
            egui::Button::new(
                RichText::new(mode.short_label())
                    .size(9.0)
                    .strong()
                    .color(ACCENT_BRIGHT),
            )
            .fill(ACCENT_BRIGHT.gamma_multiply(0.14))
            .stroke(Stroke::new(1.0, ACCENT_BRIGHT.gamma_multiply(0.32)))
            .corner_radius(CornerRadius::same(5))
            .min_size(vec2(0.0, 16.0)),
        )
    })
    .inner
}

fn nav_icon(page: Page) -> &'static str {
    match page {
        Page::Home => HOUSE,
        Page::Profiles => GLOBE,
        Page::FreeNodes => CHART_LINE,
        Page::Routing => SIGNPOST,
        Page::Tools => WRENCH,
        Page::Logs => TERMINAL_WINDOW,
        Page::Settings => GEAR,
        Page::Info => INFO,
    }
}

pub fn status_color(status: ConnectionStatus) -> Color32 {
    match status {
        ConnectionStatus::Disconnected => FAINT,
        ConnectionStatus::Connecting | ConnectionStatus::Disconnecting => AMBER,
        ConnectionStatus::Connected => GREEN,
    }
}

/// Short, platform-correct description of the privilege TUN mode needs.
///
/// The two platforms use different models: Linux launches a password
/// authenticated sudo worker (`tun0`), while Windows elevates the whole
/// process through UAC and creates a Wintun adapter (`netrust0`). Every label
/// that used to say "sudo" unconditionally goes through here so the Windows
/// build never mentions a Linux-only mechanism.
pub fn tun_privilege_label() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "sudo · CAP_NET_ADMIN"
    }
    #[cfg(target_os = "windows")]
    {
        "Administrator (UAC)"
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        "unsupported platform"
    }
}

/// Platform-correct description of the virtual adapter behind TUN mode.
pub fn tun_driver_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Wintun L3"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "L3 full tunnel"
    }
}

/// One-line hint shown under the routing summary while TUN mode is selected.
///
/// Deliberately UI-facing rather than a developer-facing command: the engine's
/// `privilege_guidance()` names a `target/debug` path, which is wrong for an
/// installed release on either platform.
pub fn tun_privilege_hint() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "Linux asks for your sudo password when START needs to create tun0, unless one is saved in Settings."
    }
    #[cfg(target_os = "windows")]
    {
        "Windows needs an elevated process (Run as administrator) and wintun.dll next to netrust.exe."
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        "TUN mode is not supported on this operating system; use Proxy mode."
    }
}

/// A standard rounded surface used by every page.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_with_fill(ui, CARD, add)
}

pub fn card_with_fill<R>(ui: &mut Ui, fill: Color32, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn page_heading_with_icon(ui: &mut Ui, icon: &str, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        let (badge, _) = ui.allocate_exact_size(vec2(38.0, 38.0), Sense::hover());
        ui.painter().rect_filled(
            badge,
            CornerRadius::same(CARD_RADIUS),
            ACCENT.gamma_multiply(0.10),
        );
        ui.painter().rect_stroke(
            badge,
            CornerRadius::same(CARD_RADIUS),
            Stroke::new(1.0, ACCENT.gamma_multiply(0.24)),
            StrokeKind::Inside,
        );
        ui.painter().text(
            badge.center(),
            Align2::CENTER_CENTER,
            icon,
            FontId::proportional(18.0),
            ACCENT_BRIGHT,
        );
        ui.add_space(2.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(23.0).strong().color(TEXT));
            ui.label(RichText::new(subtitle).size(12.0).color(MUTED));
        });
    });
}

/// Compose an icon and label for a regular egui button.
pub fn icon_text(icon: &str, text: impl AsRef<str>) -> String {
    format!("{icon}  {}", text.as_ref())
}

pub fn field_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(11.0).strong().color(MUTED));
}

pub fn primary_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.add(
        egui::Button::new(
            RichText::new(text.into())
                .size(13.0)
                .strong()
                .color(Color32::WHITE),
        )
        .fill(ACCENT)
        .stroke(Stroke::new(1.0, ACCENT_BRIGHT.gamma_multiply(0.55)))
        .corner_radius(CornerRadius::same(8))
        .min_size(vec2(0.0, 34.0)),
    )
}

pub fn secondary_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text.into()).size(12.5).color(TEXT))
            .fill(CARD_ALT)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(0.0, 34.0)),
    )
}

pub fn danger_button(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text.into()).size(12.5).strong().color(RED))
            .fill(RED.gamma_multiply(0.12))
            .stroke(Stroke::new(1.0, RED.gamma_multiply(0.4)))
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(0.0, 34.0)),
    )
}

pub fn text_input(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8))
            .font(TextStyle::Body),
    )
}

pub fn search_input(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    Frame::new()
        .fill(INPUT)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            // Fill the width the caller reserved. The 20 px content height and
            // 6 px vertical margins make the whole control 32 px tall.
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(MAGNIFYING_GLASS).size(13.0).color(FAINT));
                let clear_width = if value.is_empty() { 0.0 } else { 30.0 };
                let field_width = (ui.available_width() - clear_width - 2.0).max(60.0);
                let mut response = ui.add_sized(
                    [field_width, 20.0],
                    egui::TextEdit::singleline(value)
                        .hint_text(hint)
                        .desired_width(f32::INFINITY)
                        .frame(egui::Frame::NONE)
                        .margin(Margin::ZERO)
                        .font(TextStyle::Body),
                );
                if !value.is_empty()
                    && ui
                        .add(
                            egui::Button::new(RichText::new("×").size(15.0).color(MUTED))
                                .frame(false)
                                .min_size(vec2(20.0, 20.0)),
                        )
                        .on_hover_text("Clear search")
                        .clicked()
                {
                    value.clear();
                    response.mark_changed();
                    ui.ctx().request_repaint();
                }
                response
            })
            .inner
        })
        .inner
}

pub fn secret_input(ui: &mut Ui, value: &mut String, hint: &str, visible: bool) -> Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .password(!visible)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8))
            .font(TextStyle::Monospace),
    )
}

pub fn multiline_input(ui: &mut Ui, value: &mut String, hint: &str, rows: usize) -> Response {
    ui.add(
        egui::TextEdit::multiline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .desired_rows(rows)
            .margin(Margin::same(10))
            .font(TextStyle::Monospace),
    )
}

pub fn protocol_badge(ui: &mut Ui, protocol: Protocol) {
    let color = protocol_color(protocol);
    // Fixed-height Button (see compact_badge in dashboard): a Frame badge
    // can stretch to fill its row height.
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = vec2(8.0, 2.0);
        ui.spacing_mut().interact_size.y = 20.0;
        ui.add(
            egui::Button::new(
                RichText::new(protocol.label())
                    .size(10.0)
                    .strong()
                    .color(color),
            )
            .fill(color.gamma_multiply(0.16))
            .stroke(Stroke::new(1.0, color.gamma_multiply(0.42)))
            .corner_radius(CornerRadius::same(6))
            .min_size(vec2(0.0, 22.0)),
        );
    });
}

pub fn protocol_color(protocol: Protocol) -> Color32 {
    match protocol {
        Protocol::Vless => ACCENT_BRIGHT,
        Protocol::Vmess => PURPLE,
        Protocol::Trojan => RED,
        Protocol::Shadowsocks => GREEN,
        Protocol::Ssh => AMBER,
        Protocol::Socks5 | Protocol::Http => CYAN,
    }
}

/// Format a download sample in KiB/s for the compact node/table chips.
pub(crate) fn speed_label(kbps: Option<u32>) -> String {
    match kbps {
        Some(value) if value >= 1024 => format!("{:.1} MB/s", value as f32 / 1024.0),
        Some(value) => format!("{value} KB/s"),
        None => String::from("-- KB/s"),
    }
}

pub fn chip(ui: &mut Ui, text: &str, color: Color32) {
    let _ = chip_response(ui, text, color);
}

/// Compact status badge with its painted frame rect exposed for layout tests.
pub fn chip_response(ui: &mut Ui, text: &str, color: Color32) -> Response {
    Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.25)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.0).color(color));
        })
        .response
}

pub fn empty_state(ui: &mut Ui, title: &str, body: &str) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(width, 48.0), Sense::hover());
    let painter = ui.painter();
    painter.text(
        rect.center() + vec2(0.0, -11.0),
        Align2::CENTER_CENTER,
        title,
        FontId::proportional(15.0),
        TEXT,
    );
    painter.text(
        rect.center() + vec2(0.0, 12.0),
        Align2::CENTER_CENTER,
        body,
        FontId::proportional(11.5),
        MUTED,
    );
}

pub fn log_color(level: LogLevel) -> Color32 {
    match level {
        LogLevel::Info => CYAN,
        LogLevel::Success => GREEN,
        LogLevel::Warn => AMBER,
        LogLevel::Error => RED,
        LogLevel::Debug => PURPLE,
    }
}

fn toast(ctx: &egui::Context, state: &AppState) {
    let Some(toast) = &state.toast else {
        return;
    };
    let (color, icon) = match toast.kind {
        ToastKind::Info => (ACCENT_BRIGHT, LIGHTNING),
        ToastKind::Success => (GREEN, CHECK),
        ToastKind::Warning => (AMBER, WARNING),
        ToastKind::Error => (RED, WARNING),
    };
    let max_width = (ctx.content_rect().width() - 48.0).clamp(260.0, 470.0);
    egui::Area::new(Id::unique("toast"))
        .order(Order::Foreground)
        .anchor(Align2::RIGHT_BOTTOM, vec2(-24.0, -24.0))
        .show(ctx, |ui| {
            Frame::new()
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.55)))
                .corner_radius(CornerRadius::same(CARD_RADIUS))
                .inner_margin(Margin::symmetric(14, 11))
                .show(ui, |ui| {
                    ui.set_max_width(max_width);
                    ui.horizontal_top(|ui| {
                        ui.label(RichText::new(icon).size(15.0).color(color));
                        ui.add(
                            egui::Label::new(
                                RichText::new(toast.message.as_str()).size(12.0).color(TEXT),
                            )
                            .wrap(),
                        );
                    });
                });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_request_hides_only_when_a_tray_can_restore_the_window() {
        // X with the setting on and a live tray: keep the tunnel, hide the window.
        assert_eq!(
            close_decision(false, true, true, true, false),
            CloseAction::HideToTray
        );
        // Tray Quit, no tray, setting off, or no close request: real exit.
        assert_eq!(
            close_decision(true, true, true, true, false),
            CloseAction::Quit
        );
        assert_eq!(
            close_decision(false, true, true, false, false),
            CloseAction::Quit
        );
        assert_eq!(
            close_decision(false, true, false, true, false),
            CloseAction::Quit
        );
        assert_eq!(
            close_decision(false, false, true, true, false),
            CloseAction::Quit
        );
        // A daemon-initiated shutdown must bypass hide-to-tray even when the
        // window is configured to minimize on close.
        assert_eq!(
            close_decision(false, true, true, true, true),
            CloseAction::Quit
        );
    }

    #[test]
    fn off_screen_windows_suspend_ui_repaints_even_when_connected() {
        assert!(should_suspend_ui_rendering(true, false));
        assert!(should_suspend_ui_rendering(false, true));
        assert!(should_suspend_ui_rendering(true, true));
        assert!(!should_suspend_ui_rendering(false, false));
    }

    #[test]
    fn wayland_detection_prefers_wayland_unless_x11_is_forced() {
        assert!(is_wayland_session(Some("wayland-0"), None));
        assert!(is_wayland_session(Some("wayland-0"), Some("wayland")));
        assert!(is_wayland_session(Some("wayland-1"), Some("Wayland")));
        assert!(!is_wayland_session(Some("wayland-0"), Some("x11")));
        assert!(!is_wayland_session(None, None));
        assert!(!is_wayland_session(Some("   "), None));
    }

    #[test]
    fn tray_hide_strategy_keeps_unmap_for_windows_macos_x11_and_xwayland() {
        assert_eq!(
            tray_hide_strategy("windows", None, None),
            TrayHideStrategy::Unmap
        );
        assert_eq!(
            tray_hide_strategy("macos", None, None),
            TrayHideStrategy::Unmap
        );
        assert_eq!(
            tray_hide_strategy("linux", None, None),
            TrayHideStrategy::Unmap
        );
        assert_eq!(
            tray_hide_strategy("linux", Some("wayland-0"), Some("x11")),
            TrayHideStrategy::Unmap
        );
        assert_eq!(
            tray_hide_strategy("linux", Some("wayland-0"), None),
            TrayHideStrategy::MinimizeWayland
        );
        assert_eq!(
            tray_hide_strategy("linux", Some("wayland-0"), Some("wayland")),
            TrayHideStrategy::MinimizeWayland
        );
    }

    #[test]
    fn close_to_tray_then_restore_clears_hidden_state_and_pending_nudges() {
        let mut hidden = false;
        let mut trim_at = None;
        let mut nudge_frames = 2;

        apply_close_to_tray_state(&mut hidden, &mut trim_at, &mut nudge_frames);
        assert!(hidden);
        assert!(trim_at.is_some());
        assert_eq!(nudge_frames, 0);
        assert!(should_suspend_ui_rendering(hidden, false));

        apply_restore_from_tray_state(&mut hidden, &mut trim_at, &mut nudge_frames);
        assert!(!hidden);
        assert!(trim_at.is_none());
        assert_eq!(nudge_frames, RESTORE_NUDGE_FRAMES);
        assert!(!should_suspend_ui_rendering(hidden, false));
    }

    #[test]
    fn platform_labels_only_describe_the_compiled_target() {
        let privilege = tun_privilege_label();
        let hint = tun_privilege_hint();
        if cfg!(target_os = "linux") {
            assert!(privilege.contains("sudo"), "{privilege}");
            assert!(
                !privilege.contains("Administrator"),
                "a Linux build must not advertise UAC: {privilege}"
            );
            assert!(hint.contains("sudo"), "{hint}");
        }
        if cfg!(windows) {
            assert!(privilege.contains("Administrator"), "{privilege}");
            assert!(
                !privilege.to_ascii_lowercase().contains("sudo"),
                "a Windows build must not advertise sudo: {privilege}"
            );
            assert!(hint.contains("wintun.dll"), "{hint}");
        }
        assert!(!tun_driver_label().is_empty());
    }

    #[test]
    fn clipboard_shortcut_requires_profiles_tab_without_focus_or_modals() {
        assert!(clipboard_shortcut_eligible(
            Page::Profiles,
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!clipboard_shortcut_eligible(
            Page::Home,
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!clipboard_shortcut_eligible(
            Page::Profiles,
            true,
            false,
            false,
            false,
            false
        ));
        assert!(!clipboard_shortcut_eligible(
            Page::Profiles,
            false,
            true,
            false,
            false,
            false
        ));
        assert!(!clipboard_shortcut_eligible(
            Page::Profiles,
            false,
            false,
            true,
            false,
            false
        ));
        assert!(!clipboard_shortcut_eligible(
            Page::Profiles,
            false,
            false,
            false,
            true,
            false
        ));
        assert!(!clipboard_shortcut_eligible(
            Page::Profiles,
            false,
            false,
            false,
            false,
            true
        ));
    }

    #[test]
    fn production_ui_strings_do_not_use_unsupported_arrow_or_symbol_glyphs() {
        // Keep every UI source literal inside glyphs that are present in both
        // the proportional and monospace fallback stacks on Linux/Windows.
        // The old SPEED tile used U+2191 and rendered as a tofu box in the
        // system monospace/proportional fallback; vector/Phosphor icons now
        // replace those literals.
        const SOURCES: &[(&str, &str)] = &[
            ("app_picker.rs", include_str!("app_picker.rs")),
            ("dashboard.rs", include_str!("dashboard.rs")),
            ("files.rs", include_str!("files.rs")),
            ("flags.rs", include_str!("flags.rs")),
            ("free_nodes.rs", include_str!("free_nodes.rs")),
            ("icon.rs", include_str!("icon.rs")),
            ("info.rs", include_str!("info.rs")),
            ("logs.rs", include_str!("logs.rs")),
            ("mod.rs", include_str!("mod.rs")),
            ("native_dialog.rs", include_str!("native_dialog.rs")),
            ("profiles.rs", include_str!("profiles.rs")),
            ("routing.rs", include_str!("routing.rs")),
            ("settings.rs", include_str!("settings.rs")),
            ("theme.rs", include_str!("theme.rs")),
            ("tools.rs", include_str!("tools.rs")),
            ("tray.rs", include_str!("tray.rs")),
            ("watchdog.rs", include_str!("watchdog.rs")),
        ];
        const FORBIDDEN: &[char] = &[
            '↑', '↓', '→', '←', '↔', '↕', '⇅', '⇵', '□', '▶', '◀', '✓', '✔', '✗', '✘', '●', '◆',
            '▲', '▼', '■',
        ];
        for (name, source) in SOURCES {
            let production = source.split("#[cfg(test)]").next().unwrap_or(source);
            for ch in production.chars() {
                assert!(
                    !FORBIDDEN.contains(&ch),
                    "{name} uses unsupported UI glyph U+{:04X}; use ASCII, a vector painter, or a Phosphor icon",
                    ch as u32
                );
            }
        }
    }
}
