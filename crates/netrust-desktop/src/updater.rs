//! Desktop update checks, verified downloads, and self-replacement.
//!
//! Network work runs on a dedicated worker so an update check can never block
//! the egui frame. The UI only drains bounded events; the only blocking step
//! on the UI thread is the final executable rename after the tunnel and system
//! proxy have already stopped.

use std::path::{Path, PathBuf};
#[cfg(any(windows, target_os = "linux"))]
use std::process::Command as ProcessCommand;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui,
};

use crate::models::{AppState, LogLevel, ToastKind};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, BORDER, CARD, CARD_PADDING, CARD_RADIUS, GLOBE, MUTED, TEXT, chip,
    field_label, primary_button, secondary_button,
};
use netrust_core::updater::{self, UpdateCheck};

/// Automatic check once the first frame has settled.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(1);
/// Periodic re-check while the app stays open.
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
/// Folder under the user temp directory that holds a downloaded archive.
const UPDATE_FOLDER: &str = "netrust_update";

enum Command {
    Check,
    Download { url: String, sha256: String },
}

enum Event {
    Checking,
    Checked(Result<UpdateCheck, String>),
    Progress(u64, Option<u64>),
    Ready(PathBuf),
    Failed(String),
}

/// UI-visible update state and the worker channel behind it.
pub struct UpdateUi {
    commands: Sender<Command>,
    events: Receiver<Event>,
    checking: bool,
    /// Newest release when it is newer than this build.
    available: Option<UpdateCheck>,
    /// True after a successful check that found no newer release.
    up_to_date: bool,
    error: Option<String>,
    progress: Option<(u64, Option<u64>)>,
    ready: Option<PathBuf>,
    /// Set by a manual check, an automatic result, or the banner.
    dialog_open: bool,
    banner_dismissed: bool,
    install_requested: bool,
    /// True for the launch/12-hour check so failures stay out of the UI.
    automatic_check: bool,
    next_check: Instant,
}

impl Default for UpdateUi {
    fn default() -> Self {
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let _ = thread::Builder::new()
            .name(String::from("netrust-updater"))
            .spawn(move || worker(command_rx, event_tx));
        Self {
            commands: command_tx,
            events: event_rx,
            checking: false,
            available: None,
            up_to_date: false,
            error: None,
            progress: None,
            ready: None,
            dialog_open: false,
            banner_dismissed: false,
            install_requested: false,
            automatic_check: false,
            next_check: Instant::now() + FIRST_CHECK_DELAY,
        }
    }
}

impl UpdateUi {
    /// Drain worker events and schedule the periodic check.
    pub fn poll(&mut self, state: &mut AppState) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Checking => {
                    self.checking = true;
                    self.error = None;
                }
                Event::Checked(Ok(check)) => {
                    self.checking = false;
                    self.next_check = Instant::now() + CHECK_INTERVAL;
                    if check.update_available {
                        state.push_log(
                            LogLevel::Info,
                            "UPDATE",
                            format!(
                                "Version {} is available (running {})",
                                check.latest_version, check.current_version
                            ),
                        );
                        self.available = Some(check);
                        self.up_to_date = false;
                        self.error = None;
                        self.dialog_open = true;
                        self.banner_dismissed = false;
                    } else {
                        state.push_log(
                            LogLevel::Debug,
                            "UPDATE",
                            format!("NetRust {} is up to date", check.current_version),
                        );
                        self.available = None;
                        self.up_to_date = true;
                        self.error = None;
                        self.ready = None;
                        self.progress = None;
                    }
                }
                Event::Checked(Err(message)) => {
                    self.checking = false;
                    self.next_check = Instant::now() + CHECK_INTERVAL;
                    if !self.automatic_check {
                        self.error = Some(message.clone());
                    }
                    state.push_log(
                        LogLevel::Debug,
                        "UPDATE",
                        format!("Update check failed: {message}"),
                    );
                }
                Event::Progress(downloaded, total) => {
                    self.progress = Some((downloaded, total));
                }
                Event::Ready(path) => {
                    self.checking = false;
                    self.progress = None;
                    self.ready = Some(path);
                    state.push_log(
                        LogLevel::Info,
                        "UPDATE",
                        "Update downloaded and verified; restart to install",
                    );
                }
                Event::Failed(message) => {
                    self.checking = false;
                    self.progress = None;
                    self.error = Some(message.clone());
                    state.push_log(LogLevel::Error, "UPDATE", message.clone());
                    state.notify(ToastKind::Error, message);
                }
            }
        }
        if Instant::now() >= self.next_check && !self.checking {
            self.start_check(true);
        }
    }

    pub fn check_now(&mut self) {
        self.start_check(false);
    }

    fn start_check(&mut self, automatic: bool) {
        if self.checking {
            return;
        }
        self.automatic_check = automatic;
        self.checking = true;
        self.error = None;
        self.up_to_date = false;
        self.ready = None;
        self.progress = None;
        self.available = None;
        self.next_check = Instant::now() + CHECK_INTERVAL;
        let _ = self.commands.send(Command::Check);
    }

    pub fn start_download(&mut self) {
        let Some(check) = self.available.as_ref() else {
            return;
        };
        if self.ready.is_some() || self.progress.is_some() {
            return;
        }
        self.error = None;
        self.progress = Some((0, None));
        let _ = self.commands.send(Command::Download {
            url: check.download_url.clone(),
            sha256: check.sha256.clone(),
        });
    }

    pub fn take_install_request(&mut self) -> Option<PathBuf> {
        if !self.install_requested {
            return None;
        }
        self.install_requested = false;
        self.ready.clone()
    }

    pub fn fail_install(&mut self, message: String) {
        self.error = Some(message);
    }

    pub fn is_busy(&self) -> bool {
        self.checking || self.progress.is_some()
    }

    /// True while a newer release is known and not yet installed.
    pub fn has_available_update(&self) -> bool {
        self.available.is_some()
    }

    pub fn progress_fraction(&self) -> Option<f32> {
        let (downloaded, total) = self.progress?;
        let total = total?;
        if total == 0 {
            return None;
        }
        Some((downloaded as f32 / total as f32).clamp(0.0, 1.0))
    }

    pub fn downloaded_bytes(&self) -> Option<(u64, Option<u64>)> {
        self.progress
    }

    /// Repaint deadline for the worker channel and the periodic check.
    pub fn next_wake_in(&self) -> Duration {
        if self.checking || self.progress.is_some() {
            return Duration::from_millis(100);
        }
        self.next_check.saturating_duration_since(Instant::now())
    }
}

fn worker(commands: Receiver<Command>, events: Sender<Event>) {
    for command in commands {
        match command {
            Command::Check => {
                if events.send(Event::Checking).is_err() {
                    return;
                }
                let result = updater::check_for_update(env!("CARGO_PKG_VERSION"));
                if events.send(Event::Checked(result)).is_err() {
                    return;
                }
            }
            Command::Download { url, sha256 } => {
                let directory = std::env::temp_dir().join(UPDATE_FOLDER);
                // Follow the manifest filename so the staging path matches the
                // versioned release asset instead of a fixed legacy name.
                let archive = directory.join(update_archive_name(&url));
                let progress_events = events.clone();
                let result = updater::download_verified_update_with_progress(
                    &url,
                    &sha256,
                    &archive,
                    |downloaded, total| {
                        let _ = progress_events.send(Event::Progress(downloaded, total));
                    },
                );
                match result.and_then(|_| extract_desktop_executable(&archive, &directory)) {
                    Ok(path) => {
                        let _ = events.send(Event::Ready(path));
                    }
                    Err(message) => {
                        let _ = events.send(Event::Failed(message));
                    }
                }
            }
        }
    }
}

/// Turn a release URL's final path segment into a safe local file name.
///
/// The manifest is the only source of update URLs, but the file is written
/// under the user temp directory, so reject separators, queries, and other
/// characters that a path segment must not contain. A malformed name falls
/// back to a neutral archive name.
fn update_archive_name(url: &str) -> String {
    let name = url.rsplit('/').next().unwrap_or_default();
    let safe = !name.is_empty()
        && name.len() <= 160
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'));
    if safe {
        name.to_owned()
    } else {
        String::from("netrust-update.zip")
    }
}

/// Remove the old/new images left behind by a previous self-update.
pub fn cleanup_previous_update() -> Result<(), String> {
    updater::cleanup_previous_update()
}

#[cfg(windows)]
fn extract_desktop_executable(archive: &Path, directory: &Path) -> Result<PathBuf, String> {
    use std::os::windows::process::CommandExt;

    let extract_dir = directory.join("extracted");
    let _ = std::fs::remove_dir_all(&extract_dir);
    std::fs::create_dir_all(&extract_dir)
        .map_err(|error| format!("Could not create the update folder: {error}"))?;
    // Single-quoted PowerShell literals only need the quote doubled. Both
    // paths are generated locally under the user temp directory.
    let script = format!(
        "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
        archive.display().to_string().replace('\'', "''"),
        extract_dir.display().to_string().replace('\'', "''")
    );
    let status = ProcessCommand::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script.as_str(),
        ])
        .creation_flags(0x0800_0000)
        .status()
        .map_err(|error| format!("Could not extract the update archive: {error}"))?;
    if !status.success() {
        return Err(String::from("Could not extract the update archive"));
    }
    find_executable(&extract_dir)
        .ok_or_else(|| String::from("The update archive does not contain netrust.exe"))
}

#[cfg(target_os = "linux")]
fn extract_desktop_executable(archive: &Path, directory: &Path) -> Result<PathBuf, String> {
    let extract_dir = directory.join("extracted");
    let _ = std::fs::remove_dir_all(&extract_dir);
    std::fs::create_dir_all(&extract_dir)
        .map_err(|error| format!("Could not create the update folder: {error}"))?;
    // Linux releases are zip archives, matching the other desktop packages.
    // unzip is part of the base system on common distributions; a missing
    // executable reports a clear installation error instead of a bad image.
    let status = ProcessCommand::new("unzip")
        .args(["-q", "-o"])
        .arg(archive)
        .arg("-d")
        .arg(&extract_dir)
        .status()
        .map_err(|error| format!("Could not run unzip to extract the update archive: {error}"))?;
    if !status.success() {
        return Err(String::from("Could not extract the update archive"));
    }
    find_linux_executable(&extract_dir)
        .ok_or_else(|| String::from("The update archive does not contain netrust"))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn extract_desktop_executable(_archive: &Path, _directory: &Path) -> Result<PathBuf, String> {
    Err(String::from(
        "Automatic updates are supported on Windows and Linux only",
    ))
}

#[cfg(windows)]
fn find_executable(root: &Path) -> Option<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("netrust.exe"))
            {
                return Some(path);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_linux_executable(root: &Path) -> Option<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == "netrust")
            {
                return Some(path);
            }
        }
    }
    None
}

/// Replace the running executable and launch the new build.
///
/// The old image is renamed first, the extracted image is copied into place,
/// and the new process is spawned before the caller closes the window. A
/// failed rename restores the previous executable so the app remains runnable.
#[cfg(any(windows, target_os = "linux"))]
pub fn install_update(new_executable: &Path) -> Result<(), String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("Could not locate the running executable: {error}"))?;
    let name = current
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| String::from("The running executable has no file name"))?;
    let old = current.with_file_name(format!("{name}.old"));
    let staged = current.with_file_name(format!("{name}.new"));
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&staged);

    std::fs::copy(new_executable, &staged)
        .map_err(|error| format!("Could not stage the new executable: {error}"))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("Could not make the new executable runnable: {error}"))?;
    }
    std::fs::rename(&current, &old)
        .map_err(|error| format!("Could not move the running executable aside: {error}"))?;
    if let Err(error) = std::fs::rename(&staged, &current) {
        let _ = std::fs::rename(&old, &current);
        return Err(format!("Could not install the new executable: {error}"));
    }
    ProcessCommand::new(&current)
        .spawn()
        .map_err(|error| format!("Could not start the updated NetRust: {error}"))?;
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn install_update(_new_executable: &Path) -> Result<(), String> {
    Err(String::from(
        "Automatic updates are supported on Windows and Linux only",
    ))
}

fn accent_frame() -> Frame {
    Frame::new()
        .fill(Color32::from_rgb(20, 32, 52))
        .stroke(Stroke::new(1.0, ACCENT_BRIGHT.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::symmetric(14, 10))
}

/// Global update banner above the active page.
pub fn show_banner(ui: &mut Ui, update: &mut UpdateUi) {
    let Some(version) = update
        .available
        .as_ref()
        .map(|check| check.latest_version.clone())
    else {
        return;
    };
    if update.banner_dismissed || update.ready.is_some() {
        return;
    }
    accent_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(GLOBE).size(12.0).color(ACCENT_BRIGHT));
            ui.label(
                RichText::new(format!("New update available: NetRust v{version}"))
                    .size(12.0)
                    .strong()
                    .color(TEXT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if secondary_button(ui, "×").on_hover_text("Dismiss").clicked() {
                    update.banner_dismissed = true;
                }
                if primary_button(ui, "Update Now").clicked() {
                    update.dialog_open = true;
                    update.start_download();
                }
            });
        });
    });
    ui.add_space(10.0);
}

/// Update status banner colors, shared with the Android card's palette.
const UPDATE_GREEN_BG: Color32 = Color32::from_rgb(0x16, 0x38, 0x28);
const UPDATE_GREEN_FG: Color32 = Color32::from_rgb(0x4A, 0xDE, 0x80);
const UPDATE_AMBER_BG: Color32 = Color32::from_rgb(0x3A, 0x2E, 0x12);
const UPDATE_AMBER_FG: Color32 = Color32::from_rgb(0xFA, 0xCC, 0x15);
const UPDATE_RED_BG: Color32 = Color32::from_rgb(0x3A, 0x14, 0x14);
const UPDATE_RED_FG: Color32 = Color32::from_rgb(0xFC, 0xA5, 0xA5);

/// One colored status card with a bold title and optional body content.
fn status_banner(
    ui: &mut Ui,
    background: Color32,
    accent: Color32,
    title: &str,
    body: impl FnOnce(&mut Ui),
) {
    Frame::new()
        .fill(background)
        .stroke(Stroke::new(1.0, accent))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::symmetric(CARD_PADDING, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).size(12.0).strong().color(accent));
            body(ui);
        });
}

/// Update card content shared by Settings, Info, and the modal.
pub fn show_update_status(ui: &mut Ui, update: &mut UpdateUi) {
    if let Some(check) = update.available.as_ref() {
        status_banner(
            ui,
            UPDATE_AMBER_BG,
            UPDATE_AMBER_FG,
            &format!(
                "Update available: v{} — Please update to the latest release",
                check.latest_version
            ),
            |ui| {
                if !check.changelog.is_empty() {
                    ui.label(
                        RichText::new(check.changelog.as_str())
                            .size(11.0)
                            .color(MUTED),
                    );
                }
                if check.mandatory {
                    chip(ui, "REQUIRED", AMBER);
                }
            },
        );
    } else if update.up_to_date {
        status_banner(
            ui,
            UPDATE_GREEN_BG,
            UPDATE_GREEN_FG,
            &format!(
                "You are on the latest version (v{})",
                env!("CARGO_PKG_VERSION")
            ),
            |_| {},
        );
    } else if update.checking {
        ui.label(
            RichText::new("Checking for updates...")
                .size(11.0)
                .color(MUTED),
        );
    }

    if let Some(fraction) = update.progress_fraction() {
        let (downloaded, total) = update.downloaded_bytes().unwrap_or((0, None));
        let text = match total {
            Some(total) if total > 0 => format!(
                "Downloading update  {:>3}%  ({:.1} / {:.1} MB)",
                (fraction * 100.0).round() as u32,
                downloaded as f64 / 1_048_576.0,
                total as f64 / 1_048_576.0
            ),
            _ => format!(
                "Downloading update  {:.1} MB",
                downloaded as f64 / 1_048_576.0
            ),
        };
        ui.add(
            egui::ProgressBar::new(fraction)
                .text(text)
                .desired_width(ui.available_width()),
        );
    } else if update.progress.is_some() {
        ui.add(
            egui::ProgressBar::new(0.0)
                .text("Starting download...")
                .desired_width(ui.available_width()),
        );
    }

    ui.horizontal(|ui| {
        let check_label = if update.checking {
            "Checking..."
        } else {
            "Check for Updates"
        };
        if ui
            .add_enabled_ui(!update.is_busy(), |ui| secondary_button(ui, check_label))
            .inner
            .clicked()
        {
            update.check_now();
        }
        if update.available.is_some()
            && update.ready.is_none()
            && update.progress.is_none()
            && primary_button(ui, "Update Now").clicked()
        {
            update.start_download();
        }
        if update.ready.is_some() && primary_button(ui, "Restart & Install").clicked() {
            update.install_requested = true;
        }
    });

    if let Some(error) = update.error.as_ref() {
        status_banner(
            ui,
            UPDATE_RED_BG,
            UPDATE_RED_FG,
            "Update check failed",
            |ui| {
                ui.label(
                    RichText::new(error.as_str())
                        .size(11.0)
                        .color(UPDATE_RED_FG),
                );
            },
        );
    }
}

/// Centered update dialog with release notes and a single install action.
pub fn show_dialog(ctx: &egui::Context, update: &mut UpdateUi) {
    if !update.dialog_open {
        return;
    }
    if update.available.is_none() {
        update.dialog_open = false;
        return;
    }
    let mut open = true;
    egui::Window::new("About & Updates")
        .id(egui::Id::unique("netrust_update_dialog"))
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .show(ctx, |ui| {
            ui.set_min_width(430.0);
            ui.label(RichText::new("NetRust").size(20.0).strong().color(TEXT));
            ui.label(
                RichText::new(format!("Installed version  v{}", env!("CARGO_PKG_VERSION")))
                    .size(11.0)
                    .color(MUTED),
            );
            ui.add_space(10.0);
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(CARD_RADIUS))
                .inner_margin(Margin::symmetric(CARD_PADDING, 10))
                .show(ui, |ui| {
                    ui.set_min_width(400.0);
                    show_update_status(ui, update);
                });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, "Close").clicked() {
                    update.dialog_open = false;
                }
            });
        });
    if !open {
        update.dialog_open = false;
    }
}

/// About card for the Settings page. No repository URLs are shown here.
pub fn about_card(ui: &mut Ui, update: &mut UpdateUi) {
    crate::ui::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(GLOBE).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "ABOUT & UPDATES");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, "NETRUST", ACCENT_BRIGHT);
            });
        });
        ui.add_space(5.0);
        ui.label(RichText::new("NetRust").size(18.0).strong().color(TEXT));
        ui.label(
            RichText::new(format!("Version  v{}", env!("CARGO_PKG_VERSION")))
                .size(12.0)
                .color(MUTED),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            field_label(ui, "TELEGRAM CHANNEL");
            ui.add_space(6.0);
            let _ = ui
                .hyperlink_to(updater::TELEGRAM_CHANNEL_URL, updater::TELEGRAM_CHANNEL_URL)
                .on_hover_text("Open the official NetRust Telegram channel");
        });
        ui.add_space(10.0);
        show_update_status(ui, update);
    });
}

#[cfg(test)]
mod tests {
    use super::update_archive_name;

    #[test]
    fn archive_name_follows_the_versioned_manifest_asset() {
        assert_eq!(
            update_archive_name(
                "https://github.com/Mahamedg1424/NetRust/releases/download/v0.32.0/netrust-0.32.0-desktop-windows-x86_64.zip"
            ),
            "netrust-0.32.0-desktop-windows-x86_64.zip"
        );
        assert_eq!(
            update_archive_name(
                "https://github.com/Mahamedg1424/NetRust/releases/download/v0.32.0/netrust-0.32.0-desktop-linux-x86_64.zip"
            ),
            "netrust-0.32.0-desktop-linux-x86_64.zip"
        );
        assert_eq!(
            update_archive_name("https://example.test/"),
            "netrust-update.zip"
        );
        assert_eq!(
            update_archive_name("https://example.test/a.zip?token=secret"),
            "netrust-update.zip"
        );
    }
}
