//! Desktop update checks, verified downloads, and platform installers.
//!
//! Network work runs on a dedicated worker so an update check or streamed
//! download can never block the egui frame. The UI drains bounded events and
//! cancellation is a shared atomic polled between download chunks. An active
//! tunnel is never touched until the user confirms installation.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea,
    Stroke, Ui,
};

use crate::models::{AppState, LogLevel, ToastKind};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, BORDER, CARD, CARD_PADDING, CARD_RADIUS, COPY, GLOBE, GREEN, MUTED, TEXT,
    chip, field_label, icon_text, primary_button, secondary_button,
};
use netrust_core::updater::{self, UpdateCheck};
pub use netrust_core::updater::{
    GITHUB_RELEASES_URL, GITHUB_REPO_URL, TELEGRAM_CHANNEL_URL, is_nightly_build,
};

/// Background checks run at most once per six hours.
const CHECK_INTERVAL: Duration = Duration::from_secs(updater::UPDATE_CHECK_INTERVAL_SECS);
/// Folder under the user's temp directory for verified downloads.
const UPDATE_FOLDER: &str = "netrust-updates";
/// Hidden sibling filename used while an AppImage update is staged.
const APPIMAGE_STAGING_PREFIX: &str = ".netrust-appimage-update-";
const APPIMAGE_STAGING_SUFFIX: &str = ".AppImage";
const APPIMAGE_MOUNT_PREFIX: &str = "/tmp/.mount_";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallKind {
    WindowsSetup,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    WindowsPortable,
    LinuxAppImage,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    LinuxPortable,
}

impl InstallKind {
    fn target(self) -> &'static str {
        match self {
            Self::WindowsSetup => "windows-setup",
            Self::WindowsPortable => "windows",
            Self::LinuxAppImage => "linux-appimage",
            Self::LinuxPortable => "linux",
        }
    }
}

/// Pure target selection so the installer/portable branch is unit-testable on
/// every host without touching the real filesystem.
pub(crate) fn install_kind_for(windows_uninstaller: bool, appimage: Option<&str>) -> InstallKind {
    if appimage.is_some_and(|path| !path.trim().is_empty()) {
        InstallKind::LinuxAppImage
    } else if windows_uninstaller {
        InstallKind::WindowsSetup
    } else {
        #[cfg(target_os = "linux")]
        {
            InstallKind::LinuxPortable
        }
        #[cfg(not(target_os = "linux"))]
        {
            InstallKind::WindowsPortable
        }
    }
}

fn detect_install_kind() -> InstallKind {
    #[cfg(windows)]
    let windows_uninstaller = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|parent| parent.join("unins000.exe")))
        .is_some_and(|path| path.is_file());
    #[cfg(not(windows))]
    let windows_uninstaller = false;
    #[cfg(target_os = "linux")]
    let appimage = std::env::var("APPIMAGE").ok();
    #[cfg(not(target_os = "linux"))]
    let appimage: Option<String> = None;
    install_kind_for(windows_uninstaller, appimage.as_deref())
}

fn appimage_path() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let current = std::env::current_exe().ok();
        let appimage = std::env::var_os("APPIMAGE");
        resolve_appimage_target(appimage.as_deref(), current.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn is_appimage_mount_path(path: &Path) -> bool {
    path.starts_with(APPIMAGE_MOUNT_PREFIX)
}

/// Resolve the outer AppImage path instead of the ephemeral `/tmp/.mount_*`
/// directory that the AppImage runtime reports as `current_exe()`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn resolve_appimage_target(
    appimage: Option<&OsStr>,
    current_exe: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(value) = appimage.filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        if !is_appimage_mount_path(&path) {
            return Some(path);
        }
    }
    current_exe
        .filter(|path| !is_appimage_mount_path(path))
        .filter(|path| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("AppImage"))
        })
        .map(Path::to_path_buf)
}

#[cfg(target_os = "linux")]
fn directory_writable(directory: &Path) -> bool {
    let probe = directory.join(format!(".netrust-write-test-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn directory_writable(_directory: &Path) -> bool {
    false
}

fn validate_appimage_header(path: &Path) -> Result<(), String> {
    let mut file = std::fs::File::open(path)
        .map_err(|error| format!("Could not open the staged AppImage: {error}"))?;
    let mut header = [0u8; 12];
    file.read_exact(&mut header).map_err(|_| {
        String::from("The update file is not a valid AppImage (truncated ELF header)")
    })?;
    if &header[..4] != &b"\x7fELF"[..] {
        return Err(String::from("The update file is not a valid ELF AppImage"));
    }
    let magic = &header[8..11];
    if magic != &b"AI\x01"[..] && magic != &b"AI\x02"[..] {
        return Err(String::from(
            "The update file is missing the AppImage type header",
        ));
    }
    Ok(())
}

fn chmod_appimage_0755(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("Could not mark the new AppImage as executable: {error}"))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn backup_appimage_path(target: &Path) -> Result<PathBuf, String> {
    let mut backup_name = target
        .file_name()
        .ok_or_else(|| String::from("The AppImage has no file name"))?
        .to_os_string();
    backup_name.push(".old");
    Ok(target.with_file_name(backup_name))
}

/// Remove hidden AppImage staging leftovers from a directory. Only files with
/// the updater's exact prefix/suffix are touched; unrelated user files and
/// directories are left alone.
pub(crate) fn cleanup_stale_appimage_staging(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let is_staging = name.starts_with(APPIMAGE_STAGING_PREFIX)
            && (name.ends_with(APPIMAGE_STAGING_SUFFIX) || name.ends_with(".AppImage.part"));
        if !is_staging {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.is_file() {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Atomically replace the target AppImage with an already verified sibling.
/// The old inode is kept at `<target>.old` as a rollback point until the
/// replacement process has been spawned successfully.
fn atomic_replace_appimage(staged: &Path, target: &Path) -> Result<PathBuf, String> {
    let staged_parent = staged
        .parent()
        .ok_or_else(|| String::from("The update file has no parent directory"))?;
    let target_parent = target
        .parent()
        .ok_or_else(|| String::from("The AppImage has no parent directory"))?;
    if staged_parent != target_parent {
        return Err(String::from(
            "The AppImage must be replaced from its own folder",
        ));
    }
    let backup = backup_appimage_path(target)?;
    if target.exists() {
        let _ = std::fs::remove_file(&backup);
        if std::fs::hard_link(target, &backup).is_err() {
            std::fs::copy(target, &backup)
                .map_err(|error| format!("Could not back up the AppImage: {error}"))?;
        }
    }
    if let Err(error) = std::fs::rename(staged, target) {
        let _ = std::fs::remove_file(&backup);
        return Err(format!("Could not replace the AppImage: {error}"));
    }
    Ok(backup)
}

fn rollback_appimage(target: &Path, backup: &Path) {
    if backup.exists() {
        let _ = std::fs::remove_file(target);
        let _ = std::fs::rename(backup, target);
    }
}

/// Verify, chmod, and atomically install a downloaded AppImage into `target`.
///
/// The target is never modified unless the staged file is non-empty, within
/// the accepted size bound, matches the manifest SHA-256, and carries an ELF
/// AppImage header. On failure the bad staging file is removed so it cannot
/// be mistaken for a ready update on the next launch.
pub(crate) fn install_verified_appimage(
    staged: &Path,
    target: &Path,
    expected_sha256: &str,
) -> Result<PathBuf, String> {
    let parent = target.parent().map(Path::to_path_buf);
    let result = (|| -> Result<PathBuf, String> {
        updater::verify_update_file(staged, expected_sha256)?;
        validate_appimage_header(staged)?;
        chmod_appimage_0755(staged)?;
        atomic_replace_appimage(staged, target)?;
        Ok(target.to_path_buf())
    })();
    match result {
        Ok(installed) => {
            if let Some(parent) = parent.as_deref() {
                cleanup_stale_appimage_staging(parent);
            }
            Ok(installed)
        }
        Err(error) => {
            let _ = std::fs::remove_file(staged);
            if let Some(parent) = parent.as_deref() {
                cleanup_stale_appimage_staging(parent);
            }
            Err(format!("Could not install the AppImage update: {error}"))
        }
    }
}

fn launch_updated_appimage(target: &Path, post_update_restart: bool) -> Result<(), String> {
    let backup = backup_appimage_path(target)?;
    let mut command = ProcessCommand::new(target);
    // Launching the outer AppImage gives the child its own runtime and FUSE
    // mount instead of running from the parent's mount, which is unmounted as
    // soon as this process exits.
    command
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .env_remove("LD_LIBRARY_PATH");
    if post_update_restart {
        command.arg("--post-update-restart");
    }
    if let Err(error) = command.spawn() {
        rollback_appimage(target, &backup);
        return Err(format!("Could not start the updated NetRust: {error}"));
    }
    let _ = std::fs::remove_file(&backup);
    Ok(())
}

/// Launch the already-installed AppImage after asking the old daemon to stop.
/// The new process waits for the old daemon socket to disappear before it
/// starts a fresh daemon and UI.
pub(crate) fn launch_restart_appimage(target: &Path) -> Result<(), String> {
    launch_updated_appimage(target, true)
}

enum Command {
    Check {
        manual: bool,
        receive_nightly: bool,
    },
    Download {
        url: String,
        sha256: String,
        version: String,
    },
}

enum Event {
    Checking,
    Checked {
        manual: bool,
        result: Result<UpdateCheck, String>,
    },
    Progress(u64, Option<u64>),
    Ready {
        path: PathBuf,
        manual: bool,
        installed: bool,
        sha256: String,
        size: u64,
    },
    Failed(String),
    InstallFailed(String),
}

struct WorkerState {
    cancel: Arc<AtomicBool>,
}

/// Shared UI state for the update card, banner, and modal.
pub struct UpdateUi {
    worker: Option<WorkerState>,
    sender: Option<Sender<Command>>,
    receiver: Option<Receiver<Event>>,
    pub checking: bool,
    pub up_to_date: bool,
    pub available: Option<UpdateCheck>,
    pub status_message: String,
    pub release_url: String,
    pub progress: Option<(u64, Option<u64>)>,
    pub ready: Option<PathBuf>,
    pub ready_sha256: Option<String>,
    pub ready_size: Option<u64>,
    pub ready_name: Option<String>,
    /// True once the Linux AppImage in place has already been replaced.
    pub appimage_installed: bool,
    pub manual_install: Option<PathBuf>,
    pub error: Option<String>,
    pub dialog_open: bool,
    pub banner_dismissed: bool,
    pub skipped_version: Option<String>,
    pub receive_nightly: bool,
    install_requested: bool,
    auto_check_done: bool,
    worker_unavailable: bool,
    next_check: Instant,
    last_checked_epoch: u64,
}

impl Default for UpdateUi {
    fn default() -> Self {
        Self {
            worker: None,
            sender: None,
            receiver: None,
            checking: false,
            up_to_date: false,
            available: None,
            status_message: String::new(),
            release_url: updater::GITHUB_RELEASES_URL.to_owned(),
            progress: None,
            ready: None,
            ready_sha256: None,
            ready_size: None,
            ready_name: None,
            appimage_installed: false,
            manual_install: None,
            error: None,
            dialog_open: false,
            banner_dismissed: false,
            skipped_version: None,
            receive_nightly: updater::default_receive_nightly(env!("CARGO_PKG_VERSION")),
            install_requested: false,
            auto_check_done: false,
            worker_unavailable: false,
            next_check: Instant::now() + CHECK_INTERVAL,
            last_checked_epoch: 0,
        }
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

impl UpdateUi {
    fn ensure_worker(&mut self, state: &AppState) {
        if self.worker.is_some() || self.worker_unavailable {
            return;
        }
        let receive_nightly = updater::effective_receive_nightly(
            env!("CARGO_PKG_VERSION"),
            state.settings.receive_nightly,
        );
        let skipped = state.settings.skipped_update_version.clone();
        let last_checked = state.settings.last_update_check_epoch_secs;
        self.receive_nightly = receive_nightly;
        self.skipped_version = skipped;
        self.last_checked_epoch = last_checked;
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        if let Err(error) = thread::Builder::new()
            .name(String::from("netrust-updater"))
            .spawn(move || worker(command_rx, event_tx, worker_cancel))
        {
            self.worker_unavailable = true;
            self.error = Some(format!("Could not start the update worker: {error}"));
            self.status_message = String::from("Update check failed");
            return;
        }
        self.worker = Some(WorkerState { cancel });
        self.sender = Some(command_tx);
        self.receiver = Some(event_rx);
    }

    /// Drain worker events and schedule background checks.
    pub fn poll(&mut self, state: &mut AppState) {
        self.ensure_worker(state);
        let mut finished_events = Vec::new();
        if let Some(receiver) = self.receiver.as_ref() {
            while let Ok(event) = receiver.try_recv() {
                finished_events.push(event);
            }
        }
        for event in finished_events {
            match event {
                Event::Checking => {}
                Event::Checked { manual, result } => {
                    self.checking = false;
                    match result {
                        Ok(check) => {
                            self.error = None;
                            self.release_url = check.release_url.clone();
                            self.status_message = check.status_message.clone();
                            let skipped = !manual
                                && self.skipped_version.as_deref()
                                    == Some(check.latest_version.as_str());
                            if check.update_available && !skipped {
                                state.push_log(
                                    LogLevel::Info,
                                    "UPDATE",
                                    format!(
                                        "Update available: v{} ({})",
                                        check.latest_version, check.channel
                                    ),
                                );
                                self.available = Some(check);
                                self.up_to_date = false;
                                self.banner_dismissed = false;
                            } else if check.update_available && skipped {
                                self.available = None;
                                self.up_to_date = false;
                                self.status_message = format!("Skipped v{}", check.latest_version);
                            } else {
                                self.available = None;
                                self.up_to_date = true;
                            }
                            self.last_checked_epoch = now_epoch_secs();
                            state.settings.last_update_check_epoch_secs = self.last_checked_epoch;
                            crate::ui::persist_settings_quiet(state);
                        }
                        Err(message) => {
                            self.available = None;
                            self.up_to_date = false;
                            if manual {
                                self.error = Some(message.clone());
                                self.status_message = String::from("Update check failed");
                                state.push_log(LogLevel::Error, "UPDATE", message.clone());
                                state.notify(ToastKind::Error, "Update check failed");
                            } else {
                                self.error = None;
                                self.status_message.clear();
                                state.push_log(
                                    LogLevel::Debug,
                                    "UPDATE",
                                    format!("Automatic update check failed: {message}"),
                                );
                            }
                        }
                    }
                }
                Event::Progress(downloaded, total) => {
                    self.progress = Some((downloaded, total));
                }
                Event::Ready {
                    path,
                    manual,
                    installed,
                    sha256,
                    size,
                } => {
                    self.progress = None;
                    self.error = None;
                    self.ready_sha256 = Some(sha256);
                    self.ready_size = Some(size);
                    self.ready_name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned());
                    if manual {
                        self.manual_install = Some(path.clone());
                        self.ready = Some(path);
                        self.appimage_installed = false;
                        self.status_message = String::from(
                            "Update verified. The app folder is read-only; open it to install manually.",
                        );
                    } else {
                        self.manual_install = None;
                        self.ready = Some(path);
                        if installed {
                            self.appimage_installed = true;
                            self.status_message = String::from(
                                "Update installed and verified. Restart to finish.",
                            );
                        } else {
                            self.appimage_installed = false;
                            self.status_message =
                                String::from("Update downloaded and verified. Restart to install.");
                        }
                    }
                    self.dialog_open = true;
                    let message = if self.appimage_installed {
                        format!(
                            "Update installed and verified ({}); restart to finish",
                            human_size(size)
                        )
                    } else {
                        String::from("Update downloaded and verified; restart to install")
                    };
                    state.push_log(
                        LogLevel::Info,
                        "UPDATE",
                        message,
                    );
                }
                Event::InstallFailed(message) => {
                    self.progress = None;
                    self.ready = None;
                    self.manual_install = None;
                    self.ready_sha256 = None;
                    self.ready_size = None;
                    self.ready_name = None;
                    self.appimage_installed = false;
                    self.error = Some(message.clone());
                    self.status_message = String::from("Update install failed");
                    state.push_log(LogLevel::Error, "UPDATE", message);
                    state.notify(ToastKind::Error, "Update install failed");
                    self.dialog_open = true;
                }
                Event::Failed(message) => {
                    self.progress = None;
                    self.error = None;
                    if message == updater::UPDATE_CANCELLED {
                        self.status_message = String::from("Download cancelled");
                    } else {
                        self.error = Some(message.clone());
                        self.status_message = String::from("Update failed");
                        state.push_log(LogLevel::Error, "UPDATE", message.clone());
                        state.notify(ToastKind::Error, "Update download failed");
                        if self.manual_install.is_some() {
                            self.manual_install = None;
                            self.ready = None;
                        }
                    }
                }
            }
        }
        if !self.auto_check_done {
            self.auto_check_done = true;
            let elapsed = now_epoch_secs().saturating_sub(self.last_checked_epoch);
            if self.last_checked_epoch == 0 || elapsed >= CHECK_INTERVAL.as_secs() {
                self.start_check(state, false);
            }
        } else if !self.is_busy()
            && self.available.is_none()
            && self.ready.is_none()
            && Instant::now() >= self.next_check
        {
            self.start_check(state, false);
        }
    }

    fn send(&self, command: Command) {
        if let Some(sender) = self.sender.as_ref() {
            let _ = sender.send(command);
        }
    }

    fn start_check(&mut self, state: &mut AppState, manual: bool) {
        if self.is_busy() {
            return;
        }
        let worker = self.worker.as_mut();
        let Some(worker) = worker else {
            return;
        };
        self.receive_nightly = updater::effective_receive_nightly(
            env!("CARGO_PKG_VERSION"),
            state.settings.receive_nightly,
        );
        self.skipped_version = state.settings.skipped_update_version.clone();
        self.checking = true;
        self.error = None;
        self.up_to_date = false;
        self.ready = None;
        self.ready_sha256 = None;
        self.ready_size = None;
        self.ready_name = None;
        self.appimage_installed = false;
        self.manual_install = None;
        self.progress = None;
        self.available = None;
        worker.cancel.store(false, Ordering::SeqCst);
        self.next_check = Instant::now() + CHECK_INTERVAL;
        self.send(Command::Check {
            manual,
            receive_nightly: self.receive_nightly,
        });
    }

    /// Manual check: ignores the six-hour throttle and any skipped version.
    pub fn check_now(&mut self, state: &mut AppState) {
        self.start_check(state, true);
    }

    /// Persist an explicit nightly toggle and re-check immediately.
    pub fn set_receive_nightly(&mut self, state: &mut AppState, enabled: bool) {
        state.settings.receive_nightly = Some(enabled);
        self.receive_nightly = enabled;
        crate::ui::persist_settings_quiet(state);
        if self.is_busy() {
            self.cancel_download();
            return;
        }
        self.start_check(state, true);
    }

    /// Suppress background prompts for this exact version across restarts.
    pub fn skip_version(&mut self, state: &mut AppState) {
        let Some(check) = self.available.as_ref() else {
            return;
        };
        let version = check.latest_version.clone();
        state.settings.skipped_update_version = Some(version.clone());
        self.skipped_version = Some(version.clone());
        crate::ui::persist_settings_quiet(state);
        self.available = None;
        self.up_to_date = false;
        self.banner_dismissed = true;
        self.status_message = format!("Skipped v{version}");
    }

    pub fn start_download(&mut self) {
        let Some(check) = self.available.as_ref() else {
            return;
        };
        if self.ready.is_some() || self.progress.is_some() || check.download_url.is_empty() {
            return;
        }
        if let Some(worker) = self.worker.as_ref() {
            worker.cancel.store(false, Ordering::SeqCst);
        }
        self.error = None;
        self.progress = Some((0, None));
        self.ready = None;
        self.ready_sha256 = None;
        self.ready_size = None;
        self.ready_name = None;
        self.appimage_installed = false;
        self.manual_install = None;
        self.send(Command::Download {
            url: check.download_url.clone(),
            sha256: check.sha256.clone(),
            version: check.latest_version.clone(),
        });
    }

    /// Abort an in-flight streamed download; the worker and core delete parts.
    pub fn cancel_download(&mut self) {
        if let Some(worker) = self.worker.as_ref() {
            worker.cancel.store(true, Ordering::SeqCst);
        }
    }

    pub fn take_install_request(&mut self) -> Option<PathBuf> {
        if !self.install_requested {
            return None;
        }
        self.install_requested = false;
        self.ready.clone()
    }

    pub fn request_install(&mut self) {
        if self.ready.is_some() && self.manual_install.is_none() {
            self.install_requested = true;
        }
    }

    pub fn fail_install(&mut self, message: String) {
        self.error = Some(message);
        self.ready = None;
        self.ready_sha256 = None;
        self.ready_size = None;
        self.ready_name = None;
        self.appimage_installed = false;
        self.pending_install_cleared();
    }

    fn pending_install_cleared(&mut self) {
        self.status_message = String::from("Update install failed");
    }

    pub fn is_busy(&self) -> bool {
        self.checking || self.progress.is_some()
    }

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
        if self.is_busy() {
            return Duration::from_millis(100);
        }
        self.next_check.saturating_duration_since(Instant::now())
    }
}

fn worker(commands: Receiver<Command>, events: Sender<Event>, cancel: Arc<AtomicBool>) {
    let mut cache = updater::UpdateCache::default();
    for command in commands {
        match command {
            Command::Check {
                manual,
                receive_nightly,
            } => {
                if events.send(Event::Checking).is_err() {
                    return;
                }
                let target = detect_install_kind().target();
                let result = updater::check_for_update_with_cache(
                    env!("CARGO_PKG_VERSION"),
                    None,
                    receive_nightly,
                    Some(target),
                    &mut cache,
                );
                if events.send(Event::Checked { manual, result }).is_err() {
                    return;
                }
            }
            Command::Download {
                url,
                sha256,
                version,
            } => {
                let kind = detect_install_kind();
                let plan = match download_destination(kind, &version) {
                    Ok(plan) => plan,
                    Err(message) => {
                        let _ = events.send(Event::Failed(message));
                        continue;
                    }
                };
                let progress_events = events.clone();
                let cancel_flag = Arc::clone(&cancel);
                let result = updater::download_verified_update_cancellable(
                    &url,
                    &sha256,
                    &plan.path,
                    |downloaded, total| {
                        let _ = progress_events.send(Event::Progress(downloaded, total));
                    },
                    || cancel_flag.load(Ordering::SeqCst),
                );
                if let Err(message) = result {
                    if kind == InstallKind::LinuxAppImage
                        && !plan.manual
                        && let Some(parent) = plan.path.parent()
                    {
                        cleanup_stale_appimage_staging(parent);
                    }
                    let _ = events.send(Event::Failed(message));
                    continue;
                }
                let mut ready_path = plan.path.clone();
                let mut installed = false;
                if kind == InstallKind::LinuxAppImage {
                    if plan.manual {
                        let prepared = updater::verify_update_file(&plan.path, &sha256)
                            .and_then(|_| validate_appimage_header(&plan.path))
                            .and_then(|_| chmod_appimage_0755(&plan.path));
                        if let Err(message) = prepared {
                            let _ = std::fs::remove_file(&plan.path);
                            let _ = events.send(Event::InstallFailed(format!(
                                "Could not prepare the manual AppImage update: {message}"
                            )));
                            continue;
                        }
                    } else {
                        let Some(target) = appimage_path() else {
                            let _ = std::fs::remove_file(&plan.path);
                            if let Some(parent) = plan.path.parent() {
                                cleanup_stale_appimage_staging(parent);
                            }
                            let _ = events.send(Event::InstallFailed(String::from(
                                "Could not install the AppImage update: the AppImage path is no longer available",
                            )));
                            continue;
                        };
                        match install_verified_appimage(&plan.path, &target, &sha256) {
                            Ok(path) => {
                                ready_path = path;
                                installed = true;
                            }
                            Err(message) => {
                                let _ = events.send(Event::InstallFailed(message));
                                continue;
                            }
                        }
                    }
                }
                let size = std::fs::metadata(&ready_path)
                    .map(|metadata| metadata.len())
                    .unwrap_or(0);
                let _ = events.send(Event::Ready {
                    path: ready_path,
                    manual: plan.manual,
                    installed,
                    sha256,
                    size,
                });
            }
        }
    }
}

struct DownloadPlan {
    path: PathBuf,
    manual: bool,
}

fn sanitize_version(version: &str) -> String {
    // Collapse runs of dots and strip leading/trailing dots so no filename
    // component can contain `..` or a hidden dotfile prefix.
    let mut safe = String::new();
    for ch in version.chars() {
        if safe.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            safe.push(ch);
        } else if ch == '.' && !safe.ends_with('.') {
            safe.push('.');
        }
    }
    let trimmed = safe.trim_matches('.');
    if trimmed.is_empty() {
        String::from("update")
    } else {
        trimmed.to_owned()
    }
}

fn update_temp_directory() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let user = std::env::var("UID")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| String::from("user"));
    let safe_user: String = user
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(32)
        .collect();
    let safe_user = if safe_user.is_empty() {
        String::from("user")
    } else {
        safe_user
    };
    let directory = base.join(format!("{UPDATE_FOLDER}-{safe_user}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("Could not create the update folder: {error}")),
        }
        let metadata = std::fs::symlink_metadata(&directory)
            .map_err(|error| format!("Could not inspect the update folder: {error}"))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(String::from("The update folder is not a private directory"));
        }
        if let Ok(process) = std::fs::metadata("/proc/self")
            && metadata.uid() != process.uid()
        {
            return Err(String::from("The update folder is owned by another user"));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| format!("Could not secure the update folder: {error}"))?;
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("Could not create the update folder: {error}"))?;
    }
    Ok(directory)
}

fn download_destination(kind: InstallKind, version: &str) -> Result<DownloadPlan, String> {
    let safe_version = sanitize_version(version);
    if kind == InstallKind::LinuxAppImage {
        if let Some(appimage) = appimage_path()
            && let Some(directory) = appimage.parent()
            && directory_writable(directory)
        {
            let path = directory.join(format!(".netrust-appimage-update-{safe_version}.AppImage"));
            return Ok(DownloadPlan {
                path,
                manual: false,
            });
        }
        let temp_directory = update_temp_directory()?;
        return Ok(DownloadPlan {
            path: temp_directory.join(format!("netrust-{safe_version}-linux.AppImage")),
            manual: true,
        });
    }
    let suffix = match kind {
        InstallKind::WindowsSetup => "-setup.exe",
        InstallKind::WindowsPortable | InstallKind::LinuxPortable => ".zip",
        InstallKind::LinuxAppImage => ".AppImage",
    };
    let temp_directory = update_temp_directory()?;
    Ok(DownloadPlan {
        path: temp_directory.join(format!("netrust-update-{safe_version}{suffix}")),
        manual: false,
    })
}

/// Turn a release URL's final path segment into a safe local file name.
#[cfg(test)]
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
    let result = updater::cleanup_previous_update();
    if let Some(appimage) = appimage_path()
        && let Some(parent) = appimage.parent()
    {
        cleanup_stale_appimage_staging(parent);
        if let Ok(backup) = backup_appimage_path(&appimage) {
            let _ = std::fs::remove_file(backup);
        }
    }
    result
}

/// Reject zip-slip entries, absolute paths, drive prefixes, and symlinks
/// before handing the archive to Expand-Archive or unzip.
pub(crate) fn validate_zip_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 22 {
        return Err(String::from("Update archive is not a valid zip file"));
    }
    let eocd = bytes
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .ok_or_else(|| String::from("Update archive has no end-of-central-directory"))?;
    if eocd.checked_add(22).is_none_or(|end| end > bytes.len()) {
        return Err(String::from("Update archive directory is truncated"));
    }
    let entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let directory_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let directory_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    if entries == 0xFFFF || directory_size == usize::from(u16::MAX) {
        return Err(String::from(
            "Update archive uses unsupported zip64 metadata",
        ));
    }
    let directory_end = directory_offset
        .checked_add(directory_size)
        .ok_or_else(|| String::from("Update archive directory overflows"))?;
    if directory_end > bytes.len() {
        return Err(String::from("Update archive directory is out of range"));
    }
    let mut cursor = directory_offset;
    for _ in 0..entries {
        let header_end = cursor
            .checked_add(46)
            .ok_or_else(|| String::from("Update archive directory entry overflows"))?;
        if header_end > directory_end || &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err(String::from(
                "Update archive has a malformed directory entry",
            ));
        }
        let unix_mode = u32::from_le_bytes([
            bytes[cursor + 38],
            bytes[cursor + 39],
            bytes[cursor + 40],
            bytes[cursor + 41],
        ]) >> 16;
        let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| String::from("Update archive entry name overflows"))?;
        if name_end > directory_end {
            return Err(String::from("Update archive entry name is truncated"));
        }
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|_| String::from("Update archive entry name is not UTF-8"))?;
        validate_archive_entry_name(name)?;
        if unix_mode & 0xF000 == 0xA000 {
            return Err(String::from("Update archive contains a symbolic link"));
        }
        cursor = name_end
            .checked_add(extra_len)
            .and_then(|value| value.checked_add(comment_len))
            .ok_or_else(|| String::from("Update archive directory entry overflows"))?;
        if cursor > directory_end {
            return Err(String::from("Update archive directory entry is truncated"));
        }
    }
    Ok(())
}

fn validate_archive_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains('\0') {
        return Err(String::from(
            "Update archive contains an invalid entry name",
        ));
    }
    if name.starts_with('/') || name.starts_with('\\') || name.contains(':') {
        return Err(String::from(
            "Update archive contains an absolute or drive-qualified path",
        ));
    }
    for component in name.split(['/', '\\']) {
        if component == ".." {
            return Err(String::from(
                "Update archive entry escapes the extraction directory",
            ));
        }
    }
    let normalized = name.replace('\\', "/");
    if normalized
        .split('/')
        .any(|component| component == ".." || component.is_empty())
        && !normalized.ends_with('/')
    {
        return Err(String::from("Update archive contains an unsafe path"));
    }
    Ok(())
}

fn validate_zip_archive(archive: &Path) -> Result<(), String> {
    let bytes = std::fs::read(archive)
        .map_err(|error| format!("Could not read the update archive: {error}"))?;
    validate_zip_bytes(&bytes)
}

fn extract_desktop_executable(archive: &Path, directory: &Path) -> Result<PathBuf, String> {
    validate_zip_archive(archive)?;
    let extract_dir = directory.join("extracted");
    let _ = std::fs::remove_dir_all(&extract_dir);
    std::fs::create_dir_all(&extract_dir)
        .map_err(|error| format!("Could not create the update folder: {error}"))?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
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
        find_executable(&extract_dir, "netrust.exe")
            .ok_or_else(|| String::from("The update archive does not contain netrust.exe"))
    }
    #[cfg(target_os = "linux")]
    {
        let status = ProcessCommand::new("unzip")
            .args(["-q", "-o"])
            .arg(archive)
            .arg("-d")
            .arg(&extract_dir)
            .status()
            .map_err(|error| {
                format!("Could not run unzip to extract the update archive: {error}")
            })?;
        if !status.success() {
            return Err(String::from("Could not extract the update archive"));
        }
        find_executable(&extract_dir, "netrust")
            .ok_or_else(|| String::from("The update archive does not contain netrust"))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (archive, extract_dir);
        Err(String::from(
            "Automatic updates are supported on Windows and Linux only",
        ))
    }
}

fn find_executable(root: &Path, file_name: &str) -> Option<PathBuf> {
    let canonical_root = root.canonicalize().ok()?;
    let mut pending = vec![canonical_root.clone()];
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(canonical) = path.canonicalize() else {
                continue;
            };
            if !canonical.starts_with(&canonical_root) {
                return None;
            }
            if canonical.is_dir() {
                pending.push(canonical);
            } else if canonical
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case(file_name))
            {
                return Some(canonical);
            }
        }
    }
    None
}

/// Replace the running executable and launch the new build.
#[cfg(any(windows, target_os = "linux"))]
fn replace_executable(new_executable: &Path) -> Result<(), String> {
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
    if let Err(error) = ProcessCommand::new(&current).spawn() {
        let _ = std::fs::remove_file(&current);
        let _ = std::fs::rename(&old, &current);
        return Err(format!("Could not start the updated NetRust: {error}"));
    }
    Ok(())
}

/// Format a byte count as a short human-readable download size.
pub(crate) fn human_size(bytes: u64) -> String {
    const MIB: f64 = 1_048_576.0;
    const KIB: f64 = 1024.0;
    let bytes_f = bytes as f64;
    if bytes_f >= MIB {
        format!("{:.1} MB", bytes_f / MIB)
    } else if bytes_f >= KIB {
        format!("{:.1} KB", bytes_f / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Install a verified update artifact. The caller has already stopped the
/// tunnel and desktop proxy, and the user confirmed the restart dialog.
#[cfg(any(windows, target_os = "linux"))]
pub fn install_update(downloaded: &Path, expected_sha256: Option<&str>) -> Result<(), String> {
    let kind = detect_install_kind();
    match kind {
        InstallKind::WindowsSetup => {
            // Inno Setup `/SILENT` shows progress without prompting again;
            // `/CLOSEAPPLICATIONS` closes a lingering tray instance.
            ProcessCommand::new(downloaded)
                .args(["/SILENT", "/CLOSEAPPLICATIONS", "/NORESTART"])
                .spawn()
                .map_err(|error| format!("Could not start the update installer: {error}"))?;
            Ok(())
        }
        InstallKind::LinuxAppImage => {
            let target = appimage_path()
                .ok_or_else(|| String::from("The AppImage path is no longer available"))?;
            if downloaded == target {
                return launch_updated_appimage(&target, false);
            }
            let expected = expected_sha256.ok_or_else(|| {
                String::from("The update checksum is unavailable; download the update again")
            })?;
            install_verified_appimage(downloaded, &target, expected)?;
            launch_updated_appimage(&target, false)
        }
        InstallKind::WindowsPortable | InstallKind::LinuxPortable => {
            let directory = update_temp_directory()?;
            let executable = extract_desktop_executable(downloaded, &directory)?;
            replace_executable(&executable)
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn install_update(_downloaded: &Path, _expected_sha256: Option<&str>) -> Result<(), String> {
    Err(String::from(
        "Automatic updates are supported on Windows and Linux only",
    ))
}

/// Open a validated HTTPS link in the system browser.
pub fn open_external_url(url: &str) -> Result<(), String> {
    if !updater::is_safe_external_url(url) {
        return Err(String::from("Refusing to open a non-HTTPS link"));
    }
    #[cfg(windows)]
    {
        ProcessCommand::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map_err(|error| format!("Could not open the link: {error}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        ProcessCommand::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|error| format!("Could not open the link: {error}"))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = url;
        Err(String::from(
            "Opening links is not supported on this platform",
        ))
    }
}

/// Reveal a verified file in the system file manager.
pub fn open_folder(path: &Path) -> Result<(), String> {
    let directory = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    #[cfg(windows)]
    {
        ProcessCommand::new("explorer.exe")
            .arg(directory)
            .spawn()
            .map_err(|error| format!("Could not open the update folder: {error}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        ProcessCommand::new("xdg-open")
            .arg(directory)
            .spawn()
            .map_err(|error| format!("Could not open the update folder: {error}"))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = directory;
        Err(String::from(
            "Opening folders is not supported on this platform",
        ))
    }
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

const UPDATE_GREEN_BG: Color32 = Color32::from_rgb(0x16, 0x38, 0x28);
const UPDATE_GREEN_FG: Color32 = Color32::from_rgb(0x4A, 0xDE, 0x80);
const UPDATE_AMBER_BG: Color32 = Color32::from_rgb(0x3A, 0x2E, 0x12);
const UPDATE_AMBER_FG: Color32 = Color32::from_rgb(0xFA, 0xCC, 0x15);
const UPDATE_RED_BG: Color32 = Color32::from_rgb(0x3A, 0x14, 0x14);
const UPDATE_RED_FG: Color32 = Color32::from_rgb(0xFC, 0xA5, 0xA5);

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
pub fn show_update_status(ui: &mut Ui, state: &mut AppState, update: &mut UpdateUi) {
    if let Some(check) = update.available.as_ref() {
        let channel = if check.channel == "nightly" {
            "nightly"
        } else {
            "stable"
        };
        status_banner(
            ui,
            UPDATE_AMBER_BG,
            UPDATE_AMBER_FG,
            &format!(
                "Update available: v{} ({channel}) — Please update to the latest release",
                check.latest_version
            ),
            |ui| {
                if !check.changelog.is_empty() {
                    ScrollArea::vertical()
                        .id_salt("update_release_notes")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(check.changelog.as_str())
                                    .size(11.0)
                                    .color(MUTED),
                            );
                        });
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
                "{} (v{})",
                if update.status_message.is_empty() {
                    "Up to date"
                } else {
                    update.status_message.as_str()
                },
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
    } else if !update.status_message.is_empty() && update.error.is_none() {
        ui.label(
            RichText::new(update.status_message.as_str())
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
    if update.ready.is_some()
        && let Some(name) = update.ready_name.as_deref()
    {
        let size = update
            .ready_size
            .map(human_size)
            .unwrap_or_else(|| String::from("0 B"));
        ui.label(
            RichText::new(format!("{name}  ({size})"))
                .size(11.0)
                .color(MUTED),
        );
    }

    ui.horizontal_wrapped(|ui| {
        let check_label = if update.checking {
            "Checking..."
        } else {
            "Check for updates"
        };
        if ui
            .add_enabled_ui(!update.is_busy(), |ui| secondary_button(ui, check_label))
            .inner
            .clicked()
        {
            update.check_now(state);
        }
        if update.progress.is_some() && secondary_button(ui, "Cancel").clicked() {
            update.cancel_download();
        }
        if update.available.is_some()
            && update.ready.is_none()
            && update.progress.is_none()
            && !update.checking
            && primary_button(ui, "Download & Install").clicked()
        {
            update.dialog_open = true;
            update.start_download();
        }
        if update.ready.is_some()
            && update.manual_install.is_none()
            && primary_button(ui, "Restart & Install").clicked()
        {
            update.dialog_open = true;
        }
        if let Some(path) = update.manual_install.as_ref()
            && secondary_button(ui, icon_text(COPY, "Open folder")).clicked()
        {
            let _ = open_folder(path);
        }
        if update.available.is_some()
            && update.ready.is_none()
            && secondary_button(ui, "Skip this version").clicked()
        {
            update.skip_version(state);
        }
        if update.error.is_some()
            && secondary_button(ui, icon_text(GLOBE, "Open Releases")).clicked()
        {
            let _ = open_external_url(&update.release_url);
        }
    });

    if let Some(error) = update.error.as_ref() {
        status_banner(ui, UPDATE_RED_BG, UPDATE_RED_FG, "Update failed", |ui| {
            ui.label(
                RichText::new(error.as_str())
                    .size(11.0)
                    .color(UPDATE_RED_FG),
            );
        });
    }
}

/// Centered update dialog with release notes and a single install action.
pub fn show_dialog(ctx: &egui::Context, update: &mut UpdateUi) {
    if !update.dialog_open {
        return;
    }
    let mut open = update.dialog_open;
    egui::Window::new("NetRust Update")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(420.0)
        .show(ctx, |ui| {
            if let Some(check) = update.available.as_ref() {
                ui.label(
                    RichText::new(format!(
                        "NetRust v{} is available (you have v{}).",
                        check.latest_version,
                        env!("CARGO_PKG_VERSION")
                    ))
                    .size(13.0)
                    .strong()
                    .color(TEXT),
                );
                ui.add_space(6.0);
                if !check.changelog.is_empty() {
                    ScrollArea::vertical()
                        .id_salt("update_dialog_notes")
                        .max_height(220.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(check.changelog.as_str())
                                    .size(11.5)
                                    .color(MUTED),
                            );
                        });
                }
            }
            if let Some(fraction) = update.progress_fraction() {
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .text(format!("Downloading… {:.0}%", fraction * 100.0))
                        .desired_width(ui.available_width()),
                );
            } else if update.progress.is_some() {
                ui.add(
                    egui::ProgressBar::new(0.0)
                        .text("Starting download...")
                        .desired_width(ui.available_width()),
                );
            }
            if let Some(error) = update.error.as_ref() {
                ui.label(RichText::new(error.as_str()).size(11.0).color(UPDATE_RED_FG));
            }
            if let Some(path) = update.manual_install.as_ref() {
                ui.label(
                    RichText::new(format!(
                        "The verified update is saved at:\n{}",
                        path.display()
                    ))
                    .size(11.0)
                    .color(MUTED),
                );
            } else if update.ready.is_some() {
                let note = if update.appimage_installed {
                    "The updated AppImage is already in place. Restarting stops any active tunnel or system proxy and launches the new version."
                } else {
                    "Installing closes NetRust and stops any active tunnel or system proxy first. The update was verified with SHA-256."
                };
                ui.label(RichText::new(note).size(11.0).color(MUTED));
                if let Some(name) = update.ready_name.as_deref() {
                    let size = update
                        .ready_size
                        .map(human_size)
                        .unwrap_or_else(|| String::from("0 B"));
                    ui.label(
                        RichText::new(format!("{name}  ({size})"))
                            .size(11.0)
                            .color(MUTED),
                    );
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if update.progress.is_some() && secondary_button(ui, "Cancel").clicked() {
                    update.cancel_download();
                }
                if update.ready.is_some()
                    && update.manual_install.is_none()
                    && !update.install_requested
                    && primary_button(ui, "Restart & Install").clicked()
                {
                    update.request_install();
                }
                if update.available.is_some()
                    && update.ready.is_none()
                    && update.progress.is_none()
                    && primary_button(ui, "Download & Install").clicked()
                {
                    update.start_download();
                }
                if secondary_button(ui, "Close").clicked() {
                    update.dialog_open = false;
                }
            });
        });
    if !open {
        update.dialog_open = false;
    }
}

/// Compact identity + update card retained for the Settings page.
pub fn about_card(ui: &mut Ui, state: &mut AppState, update: &mut UpdateUi) {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            field_label(ui, "ABOUT");
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("NetRust v{}", env!("CARGO_PKG_VERSION")))
                        .size(13.0)
                        .strong()
                        .color(TEXT),
                );
                let (label, color) = if updater::is_nightly_build(env!("CARGO_PKG_VERSION")) {
                    ("NIGHTLY", AMBER)
                } else {
                    ("STABLE", GREEN)
                };
                chip(ui, label, color);
            });
            ui.add_space(8.0);
            show_update_status(ui, state, update);
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_zip(name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        // Local file header (empty entry) for realism.
        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(&[0u8; 26]);
        let name_bytes = name.as_bytes();
        bytes.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(name_bytes);
        let directory_offset = bytes.len() as u32;
        // Central directory entry.
        let mut entry = Vec::new();
        entry.extend_from_slice(b"PK\x01\x02");
        entry.extend_from_slice(&20u16.to_le_bytes()); // made by
        entry.extend_from_slice(&20u16.to_le_bytes()); // needed
        entry.extend_from_slice(&0u16.to_le_bytes()); // flags
        entry.extend_from_slice(&0u16.to_le_bytes()); // method
        entry.extend_from_slice(&[0u8; 4]); // time/date
        entry.extend_from_slice(&[0u8; 4]); // crc
        entry.extend_from_slice(&[0u8; 4]); // compressed
        entry.extend_from_slice(&[0u8; 4]); // uncompressed
        entry.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        entry.extend_from_slice(&0u16.to_le_bytes()); // extra
        entry.extend_from_slice(&0u16.to_le_bytes()); // comment
        entry.extend_from_slice(&0u16.to_le_bytes()); // disk
        entry.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        entry.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        entry.extend_from_slice(&0u32.to_le_bytes()); // offset
        entry.extend_from_slice(name_bytes);
        let directory_size = entry.len() as u32;
        bytes.extend_from_slice(&entry);
        // End of central directory.
        bytes.extend_from_slice(b"PK\x05\x06");
        bytes.extend_from_slice(&[0u8; 4]);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&directory_size.to_le_bytes());
        bytes.extend_from_slice(&directory_offset.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes
    }

    #[test]
    fn zip_validation_accepts_normal_entries_and_rejects_zip_slip() {
        assert!(validate_zip_bytes(&minimal_zip("NetRust/netrust.exe")).is_ok());
        assert!(validate_zip_bytes(&minimal_zip("../evil.exe")).is_err());
        assert!(validate_zip_bytes(&minimal_zip("NetRust/../../evil.exe")).is_err());
        assert!(validate_zip_bytes(&minimal_zip("/abs/netrust.exe")).is_err());
        assert!(validate_zip_bytes(&minimal_zip("C:/Windows/netrust.exe")).is_err());
        assert!(validate_zip_bytes(&minimal_zip("NetRust\\..\\evil.exe")).is_err());
        assert!(validate_zip_bytes(b"not a zip").is_err());
    }

    #[test]
    fn install_kind_selects_platform_flow() {
        assert_eq!(install_kind_for(true, None), InstallKind::WindowsSetup);
        assert_eq!(
            install_kind_for(false, None),
            if cfg!(target_os = "linux") {
                InstallKind::LinuxPortable
            } else {
                InstallKind::WindowsPortable
            }
        );
        assert_eq!(
            install_kind_for(false, Some("/home/user/NetRust.AppImage")),
            InstallKind::LinuxAppImage
        );
        assert_eq!(InstallKind::WindowsSetup.target(), "windows-setup");
        assert_eq!(InstallKind::WindowsPortable.target(), "windows");
        assert_eq!(InstallKind::LinuxAppImage.target(), "linux-appimage");
        assert_eq!(InstallKind::LinuxPortable.target(), "linux");
    }

    #[test]
    fn version_is_sanitized_for_update_paths() {
        assert_eq!(sanitize_version("0.45.0-nightly.11"), "0.45.0-nightly.11");
        assert_eq!(sanitize_version("../../etc/passwd"), "etcpasswd");
        assert_eq!(sanitize_version("1.2..3...4"), "1.2.3.4");
        assert_eq!(sanitize_version(".."), "update");
        assert_eq!(sanitize_version("."), "update");
        assert_eq!(sanitize_version(""), "update");
        assert_eq!(sanitize_version("///"), "update");
        let hostile = sanitize_version("v0.45.0.../../../etc/passwd.../../");
        assert!(
            !hostile.contains(".."),
            "{hostile} contains consecutive dots"
        );
        assert!(!hostile.starts_with('.') && !hostile.ends_with('.'));
        let long = sanitize_version(&"a.".repeat(100));
        assert!(long.len() <= 64);
        assert!(!long.contains(".."));
    }

    #[test]
    fn archive_name_is_sanitized() {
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

    #[test]
    fn smart_default_tracks_build_channel() {
        let update = UpdateUi::default();
        assert_eq!(
            update.receive_nightly,
            updater::is_nightly_build(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn external_links_reject_non_https() {
        assert!(open_external_url("http://github.com/Mahamedg1424/NetRust").is_err());
        assert!(open_external_url("file:///etc/passwd").is_err());
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "netrust-updater-test-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("temp dir");
        base
    }

    fn mock_appimage(tag: &str) -> Vec<u8> {
        let mut bytes = vec![0u8; 16];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[8..11].copy_from_slice(b"AI\x02");
        bytes.extend_from_slice(tag.as_bytes());
        bytes
    }

    #[test]
    fn appimage_target_resolution_prefers_appimage_env_over_mount_path() {
        let outer = OsStr::new("/home/user/Applications/NetRust.AppImage");
        let mount = Path::new("/tmp/.mount_NetRustAbC/usr/bin/netrust");
        assert_eq!(
            resolve_appimage_target(Some(outer), Some(mount)),
            Some(PathBuf::from(outer))
        );
        assert_eq!(
            resolve_appimage_target(Some(OsStr::new("")), Some(mount)),
            None
        );
        assert_eq!(
            resolve_appimage_target(None, Some(Path::new("/usr/bin/netrust"))),
            None
        );
        assert_eq!(
            resolve_appimage_target(None, Some(Path::new("/home/user/NetRust.AppImage"))),
            Some(PathBuf::from("/home/user/NetRust.AppImage"))
        );
    }

    #[test]
    fn human_size_formats_download_sizes() {
        assert_eq!(human_size(11_114_906), "10.6 MB");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(512), "512 B");
    }

    #[test]
    fn install_failure_is_surfaced_and_not_ready() {
        let mut update = UpdateUi::default();
        update.ready = Some(PathBuf::from("/tmp/staged.AppImage"));
        update.ready_name = Some(String::from("staged.AppImage"));
        update.ready_size = Some(42);
        update.appimage_installed = true;
        update.fail_install(String::from("disk full"));
        assert_eq!(update.error.as_deref(), Some("disk full"));
        assert!(update.ready.is_none());
        assert!(!update.appimage_installed);
        assert_eq!(update.status_message, "Update install failed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn appimage_update_replaces_atomically_with_0755_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let directory = temp_test_dir("atomic");
        let target = directory.join("netrust-0.45.3-desktop-linux-x86_64.AppImage");
        let staged = directory.join(".netrust-appimage-update-0.50.0-nightly.9.AppImage");
        let stale = directory.join(".netrust-appimage-update-0.50.0-nightly.8.AppImage");
        let stale_part = directory.join(".netrust-appimage-update-0.50.0-nightly.7.AppImage.part");
        std::fs::write(&target, b"old-nightly-7").expect("old target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
            .expect("old mode");
        let new_bytes = mock_appimage("nightly-9");
        std::fs::write(&staged, &new_bytes).expect("staged");
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))
            .expect("staged mode");
        std::fs::write(&stale, b"stale").expect("stale");
        std::fs::write(&stale_part, b"partial").expect("stale part");

        let sha = updater::sha256_hex(&new_bytes);
        let installed = install_verified_appimage(&staged, &target, &sha).expect("install");
        assert_eq!(installed, target);
        assert_eq!(std::fs::read(&target).expect("target bytes"), new_bytes);
        assert_eq!(
            std::fs::metadata(&target)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!staged.exists());
        assert!(!stale.exists());
        assert!(!stale_part.exists());
        let backup = backup_appimage_path(&target).expect("backup path");
        assert_eq!(std::fs::read(&backup).expect("backup"), &b"old-nightly-7"[..]);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn appimage_update_rejects_bad_checksum_and_corrupt_staged_file() {
        let directory = temp_test_dir("reject");
        let target = directory.join("NetRust.AppImage");
        let staged = directory.join(".netrust-appimage-update-0.50.0-nightly.9.AppImage");
        let original = b"old-nightly-7".to_vec();
        std::fs::write(&target, &original).expect("old target");

        let new_bytes = mock_appimage("nightly-9");
        std::fs::write(&staged, &new_bytes).expect("staged");
        let wrong_sha = "0".repeat(64);
        let error = install_verified_appimage(&staged, &target, &wrong_sha).expect_err("mismatch");
        assert!(error.contains("SHA-256"), "{error}");
        assert_eq!(std::fs::read(&target).expect("target bytes"), original);
        assert!(!staged.exists());

        let corrupt = b"\x7fELF-not-an-appimage".to_vec();
        std::fs::write(&staged, &corrupt).expect("corrupt staged");
        let corrupt_sha = updater::sha256_hex(&corrupt);
        let error =
            install_verified_appimage(&staged, &target, &corrupt_sha).expect_err("corrupt header");
        assert!(error.contains("AppImage"), "{error}");
        assert_eq!(std::fs::read(&target).expect("target bytes"), original);
        assert!(!staged.exists());

        std::fs::write(&staged, b"").expect("empty staged");
        let empty_sha = updater::sha256_hex(b"");
        let error = install_verified_appimage(&staged, &target, &empty_sha).expect_err("empty");
        assert!(error.contains("empty"), "{error}");
        assert_eq!(std::fs::read(&target).expect("target bytes"), original);
        let _ = std::fs::remove_dir_all(&directory);
    }
}
