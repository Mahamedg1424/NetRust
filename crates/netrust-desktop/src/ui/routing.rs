//! Routing page: the ordered outbound rule list, the default strategy, and the
//! two one-click presets.
//!
//! This page only edits the saved policy. A running route keeps the policy it
//! started with, so every change here applies on the next connection.

use std::path::{Path as FsPath, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, ComboBox, CornerRadius, Frame, Id, Layout, Margin, RichText, ScrollArea,
    Stroke, Ui, vec2,
};

use crate::core::secondary_proxy::{self, SecondaryProxyStatus};
use crate::models::{
    AppState, LogLevel, MAX_ROUTING_RULES, RouteAction, RoutingRule, RoutingRuleEditor,
    RuleMatchType, ToastKind,
};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_DOWN, ARROW_UP, BORDER, CARD, CARD_ALT, CYAN, FAINT, GREEN,
    LIGHTNING, MUTED, PLUS, PURPLE, RED, SHIELD_CHECK, SIGNPOST, TEXT, TRASH, WRENCH, X, card,
    chip, danger_button, empty_state, field_label, icon_text, page_heading_with_icon,
    persist_settings, primary_button, secondary_button, text_input,
};

/// Desktop-local state for the independent secondary proxy controls.
pub struct SecondaryProxyUi {
    status: SecondaryProxyStatus,
    busy: bool,
    error: Option<String>,
    result_rx: Option<Receiver<Result<String, String>>>,
    /// In-flight native file-picker probe; kept off the UI thread because
    /// the dialog blocks until the user answers.
    app_pick_rx: Option<Receiver<Result<Option<PathBuf>, String>>>,
    picking_app: bool,
    next_poll: Instant,
    persisted_enabled: Option<bool>,
}

impl Default for SecondaryProxyUi {
    fn default() -> Self {
        Self {
            status: SecondaryProxyStatus::default(),
            busy: false,
            error: None,
            result_rx: None,
            app_pick_rx: None,
            picking_app: false,
            next_poll: Instant::now(),
            persisted_enabled: None,
        }
    }
}

impl SecondaryProxyUi {
    /// Poll the listener and mirror its compact status into `AppState`.
    pub fn poll(&mut self, state: &mut AppState, ctx: &egui::Context) {
        if let Some(rx) = self.app_pick_rx.take() {
            match rx.try_recv() {
                Ok(Ok(Some(path))) => {
                    self.picking_app = false;
                    let path_string = path.to_string_lossy().into_owned();
                    if state
                        .settings
                        .secondary_apps
                        .iter()
                        .any(|entry| same_app_path(&entry.path, &path_string))
                    {
                        state.notify(
                            ToastKind::Warning,
                            "That application is already in the list",
                        );
                    } else {
                        let entry = crate::models::SecondaryAppEntry::new(path_string);
                        let name = entry.name.clone();
                        state.settings.secondary_apps.push(entry);
                        state.settings.normalize();
                        persist_settings(state);
                        state.notify(ToastKind::Success, format!("Added {name}"));
                    }
                }
                // Cancelling the dialog is not an error.
                Ok(Ok(None)) => self.picking_app = false,
                Ok(Err(error)) => {
                    self.picking_app = false;
                    state.notify(ToastKind::Warning, error);
                }
                Err(TryRecvError::Empty) => self.app_pick_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.picking_app = false;
                    state.notify(
                        ToastKind::Error,
                        "The application picker stopped unexpectedly",
                    );
                }
            }
            self.next_poll = Instant::now();
        }
        if let Some(rx) = self.result_rx.take() {
            match rx.try_recv() {
                Ok(Ok(message)) => {
                    self.busy = false;
                    self.error = None;
                    state.notify(ToastKind::Success, message);
                }
                Ok(Err(error)) => {
                    self.busy = false;
                    self.error = Some(error);
                }
                Err(TryRecvError::Empty) => self.result_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.busy = false;
                    self.error = Some(String::from(
                        "the secondary proxy worker stopped unexpectedly",
                    ));
                }
            }
            self.next_poll = Instant::now();
        }
        if Instant::now() >= self.next_poll {
            self.status = secondary_proxy::get_secondary_proxy_status();
            self.next_poll = Instant::now() + Duration::from_millis(750);
            state.secondary_proxy_active = self.status.active;
            state.secondary_proxy_name = self.status.profile_name.clone();
            state.secondary_proxy_port = self.status.port;
            state.secondary_proxy_error = self.status.error.clone();
            if !self.busy
                && let Some(enabled) = self.persisted_enabled
                && enabled != self.status.active
            {
                state.settings.secondary_proxy_enabled = self.status.active;
                persist_settings(state);
                self.persisted_enabled = Some(self.status.active);
            } else if self.persisted_enabled.is_none() && !self.busy {
                self.persisted_enabled = Some(self.status.active);
            }
        }
        if self.busy || self.status.active || self.picking_app {
            ctx.request_repaint_after(Duration::from_millis(750));
        }
    }

    /// True while a start/stop/launch worker is in flight.
    pub(crate) fn is_busy(&self) -> bool {
        self.busy
    }

    /// Latest listener status mirrored from the core.
    pub(crate) fn status(&self) -> &SecondaryProxyStatus {
        &self.status
    }

    /// Open the native application picker on a worker thread. The dialog
    /// blocks that thread until answered; `poll` collects the result.
    fn spawn_app_pick(&mut self) {
        if self.picking_app {
            return;
        }
        self.picking_app = true;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(pick_app_path());
        });
        self.app_pick_rx = Some(rx);
    }

    pub(crate) fn spawn_start(&mut self, profile_id: String, port: u16) {
        self.start_action(move || {
            secondary_proxy::start_secondary_proxy(&profile_id, port)?;
            Ok(format!("Secondary proxy listening on 127.0.0.1:{port}"))
        });
    }

    pub(crate) fn spawn_stop(&mut self) {
        self.start_action(|| {
            secondary_proxy::stop_secondary_proxy();
            Ok(String::from("Secondary proxy stopped"))
        });
    }

    fn spawn_launch(&mut self, path: PathBuf, profile_id: String, port: u16) {
        self.start_action(move || launch_through_secondary(path, profile_id, port));
    }

    fn start_action<F>(&mut self, action: F)
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        if self.busy {
            return;
        }
        self.busy = true;
        self.error = None;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(action());
        });
        self.result_rx = Some(rx);
    }

    pub(crate) fn effective_profile_id(&self, state: &AppState) -> Option<String> {
        state
            .settings
            .secondary_profile_id
            .clone()
            .or_else(|| state.selected_profile_id.map(|id| id.to_string()))
            .or_else(|| state.profiles.first().map(|profile| profile.id.to_string()))
    }
}

fn secondary_card(ui: &mut Ui, state: &mut AppState, this: &mut SecondaryProxyUi) -> bool {
    let mut changed = false;
    let active = this.status.active;
    let endpoint = format!(
        "127.0.0.1:{}",
        if active {
            this.status.port
        } else {
            state.settings.secondary_proxy_port
        }
    );
    let mut start = false;
    let mut stop = false;
    let mut launch_app: Option<PathBuf> = None;
    let mut remove_app: Option<usize> = None;
    let mut add_app = false;
    let mut restart_for_profile = false;
    let mut restart_for_port = false;
    card(ui, |ui| {
        card_header(
            ui,
            SHIELD_CHECK,
            "SECONDARY PROXY OUTBOUND (PARALLEL EXIT)",
            Some((
                if active {
                    format!("ACTIVE · {endpoint}")
                } else {
                    String::from("STANDBY")
                },
                if active { GREEN } else { FAINT },
            )),
        );
        ui.label(
            RichText::new(
                "An independent SOCKS5 / HTTP listener with its own exit. Apps pointed at this port can leave through a different country while TUN keeps the primary route.",
            )
            .size(10.5)
            .color(MUTED),
        );
        ui.add_space(7.0);

        ui.horizontal(|ui| {
            let selected = this.effective_profile_id(state);
            let label = selected
                .as_deref()
                .and_then(|id| {
                    state
                        .profiles
                        .iter()
                        .find(|profile| profile.id.to_string() == id)
                })
                .map(|profile| profile.display_name())
                .unwrap_or_else(|| String::from("Select a profile"));
            let mut next = selected.clone();
            ComboBox::from_id_salt("secondary_profile")
                .width(260.0)
                .selected_text(label)
                .truncate()
                .show_ui(ui, |ui| {
                    for profile in &state.profiles {
                        let id = profile.id.to_string();
                        if ui
                            .selectable_label(
                                next.as_deref() == Some(id.as_str()),
                                profile.display_name(),
                            )
                            .clicked()
                        {
                            next = Some(id);
                        }
                    }
                });
            if next != selected && next.is_some() {
                state.settings.secondary_profile_id = next;
                changed = true;
                restart_for_profile = active;
            }
            ui.add_space(10.0);
            ui.label(RichText::new("PORT").size(10.0).strong().color(MUTED));
            let mut port = state.settings.secondary_proxy_port;
            if ui
                .add(
                    egui::DragValue::new(&mut port)
                        .range(crate::models::MIN_LOCAL_PORT..=u16::MAX)
                        .speed(1.0),
                )
                .changed()
            {
                state.settings.secondary_proxy_port = port;
                changed = true;
                restart_for_port = active;
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            Frame::new()
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("{endpoint}  ·  SOCKS5 / HTTP"))
                            .monospace()
                            .size(11.0)
                            .color(if active { GREEN } else { MUTED }),
                    );
                });
            if secondary_button(ui, "Copy").clicked() {
                ui.ctx().copy_text(endpoint.clone());
                state.notify(ToastKind::Success, "Secondary proxy address copied");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if active {
                    if danger_button(ui, icon_text(X, "Stop Secondary")).clicked() {
                        stop = true;
                    }
                } else if primary_button(ui, icon_text(LIGHTNING, "Start Secondary")).clicked() {
                    start = true;
                }
                if this.busy {
                    ui.spinner();
                }
            });
        });
        if let Some(error) = this.error.as_ref().or(state.secondary_proxy_error.as_ref()) {
            ui.add_space(4.0);
            ui.label(RichText::new(error.as_str()).size(10.5).color(RED));
        }

        ui.add_space(9.0);
        ui.separator();
        ui.add_space(7.0);
        ui.horizontal(|ui| {
            field_label(ui, "APPS VIA SECONDARY PROXY");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mut add_clicked = false;
                ui.add_enabled_ui(!this.picking_app && !this.busy, |ui| {
                    let add = secondary_button(ui, icon_text(PLUS, "Add App...")).on_hover_text(
                        "Choose an executable to launch through the secondary proxy",
                    );
                    if add.clicked() {
                        add_clicked = true;
                    }
                });
                if add_clicked {
                    add_app = true;
                }
                if this.picking_app {
                    ui.spinner();
                }
            });
        });
        ui.add_space(4.0);
        if state.settings.secondary_apps.is_empty() {
            ui.label(
                RichText::new("No apps yet — add an executable above, then launch it here.")
                    .size(10.5)
                    .color(FAINT),
            );
        } else {
            for (index, entry) in state.settings.secondary_apps.iter().enumerate() {
                app_row(
                    ui,
                    index,
                    entry,
                    this.busy,
                    &mut launch_app,
                    &mut remove_app,
                );
                ui.add_space(6.0);
            }
        }
        ui.label(
            RichText::new(
                "Launching sets ALL_PROXY, HTTP(S)_PROXY, and NO_PROXY. Chromium/Electron apps also get a SOCKS5 proxy-server flag and remote DNS host-resolver rules.",
            )
            .size(9.5)
            .color(FAINT),
        );
    });

    let profile_id = this.effective_profile_id(state);
    if add_app {
        this.spawn_app_pick();
    }
    if let Some(index) = remove_app
        && index < state.settings.secondary_apps.len()
    {
        let removed = state.settings.secondary_apps.remove(index);
        changed = true;
        state.notify(ToastKind::Success, format!("Removed {}", removed.name));
    }
    if restart_for_profile || restart_for_port {
        if let Some(profile_id) = profile_id {
            let port = state.settings.secondary_proxy_port;
            state.settings.secondary_profile_id = Some(profile_id.clone());
            this.spawn_start(profile_id, port);
        }
    } else if start {
        if let Some(profile_id) = profile_id {
            let port = state.settings.secondary_proxy_port;
            state.settings.secondary_profile_id = Some(profile_id.clone());
            this.spawn_start(profile_id, port);
        } else {
            this.error = Some(String::from("Create or import a profile first"));
        }
    } else if stop {
        this.spawn_stop();
    } else if let Some(path) = launch_app {
        if let Some(profile_id) = profile_id {
            let port = state.settings.secondary_proxy_port;
            state.settings.secondary_profile_id = Some(profile_id.clone());
            this.spawn_launch(path, profile_id, port);
        } else {
            this.error = Some(String::from("Create or import a profile first"));
        }
    }
    changed
}

/// One secondary-app row: derived name over the full path, with Launch and
/// Remove actions on the right. Actions are reported through the out-params
/// so the caller can mutate the list after the immutable render pass.
fn app_row(
    ui: &mut Ui,
    index: usize,
    entry: &crate::models::SecondaryAppEntry,
    busy: bool,
    launch_out: &mut Option<PathBuf>,
    remove_out: &mut Option<usize>,
) {
    Frame::new()
        .fill(CARD_ALT)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let text_width = (ui.available_width() - 172.0).max(140.0);
                ui.allocate_ui_with_layout(
                    vec2(text_width, 36.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(entry.name.as_str())
                                    .size(12.0)
                                    .strong()
                                    .color(TEXT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(entry.path.as_str());
                        ui.add(
                            egui::Label::new(
                                RichText::new(entry.path.as_str())
                                    .size(10.0)
                                    .monospace()
                                    .color(MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(entry.path.as_str());
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary_button(ui, icon_text(TRASH, "Remove")).clicked() {
                        *remove_out = Some(index);
                    }
                    let mut launch_clicked = false;
                    ui.add_enabled_ui(!busy, |ui| {
                        let launch = primary_button(ui, icon_text(LIGHTNING, "Launch"))
                            .on_hover_text(
                                "Start the secondary proxy if needed and launch this app through it",
                            );
                        if launch.clicked() {
                            launch_clicked = true;
                        }
                    });
                    if launch_clicked {
                        *launch_out = Some(PathBuf::from(entry.path.as_str()));
                    }
                });
            });
        });
}

/// Path equality for dedupe: Windows paths compare case-insensitively.
fn same_app_path(left: &str, right: &str) -> bool {
    #[cfg(windows)]
    {
        left.trim().eq_ignore_ascii_case(right.trim())
    }
    #[cfg(not(windows))]
    {
        left.trim() == right.trim()
    }
}

/// Ask the OS for one executable path. Uses only platform tools already on
/// the machine — PowerShell's WinForms dialog on Windows, `zenity` on
/// Linux, `osascript` on macOS — so no picker crate is needed. Runs on a
/// worker thread; `Ok(None)` means the user cancelled.
fn pick_app_path() -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        let script = "Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.OpenFileDialog; \
            $d.Title = 'Select an application'; \
            $d.Filter = 'Applications (*.exe)|*.exe|All files (*.*)|*.*'; \
            $d.Multiselect = $false; \
            if ($d.ShowDialog() -eq 'OK') { $d.FileName }";
        let mut command = std::process::Command::new("powershell.exe");
        command.args(["-NoProfile", "-STA", "-Command", script]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW (0x0800_0000): keep the console hidden; the
            // WinForms dialog is a GUI window and still shows.
            command.creation_flags(0x0800_0000);
        }
        let output = command
            .output()
            .map_err(|error| format!("could not start the file picker: {error}"))?;
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| PathBuf::from(chosen)))
    }
    #[cfg(target_os = "linux")]
    {
        let output = std::process::Command::new("zenity")
            .args(["--file-selection", "--title=Select an application"])
            .output()
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    String::from("zenity is not installed; install it to pick an application")
                } else {
                    format!("could not start the file picker: {error}")
                }
            })?;
        if !output.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| PathBuf::from(chosen)))
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("osascript")
            .args([
                "-e",
                "POSIX path of (choose file with prompt \"Select an application\")",
            ])
            .output()
            .map_err(|error| format!("could not start the file picker: {error}"))?;
        if !output.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| PathBuf::from(chosen)))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Err(String::from(
            "no native file picker is available on this platform",
        ))
    }
}

fn launch_through_secondary(
    path: PathBuf,
    profile_id: String,
    port: u16,
) -> Result<String, String> {
    if !path.is_file() {
        return Err(String::from("the selected app path does not exist"));
    }
    let status = secondary_proxy::get_secondary_proxy_status();
    if !status.active || status.profile_id.as_deref() != Some(profile_id.as_str()) {
        secondary_proxy::start_secondary_proxy(&profile_id, port)?;
    }
    let status = secondary_proxy::get_secondary_proxy_status();
    let port = if status.active { status.port } else { port };
    let proxy = format!("127.0.0.1:{port}");
    let mut command = std::process::Command::new(&path);
    command
        .env("ALL_PROXY", format!("socks5h://{proxy}"))
        .env("HTTP_PROXY", format!("http://{proxy}"))
        .env("HTTPS_PROXY", format!("http://{proxy}"))
        .env("NO_PROXY", "127.0.0.1,localhost");
    if is_chromium_like(&path) {
        command
            .arg(format!("--proxy-server=socks5://{proxy}"))
            .arg("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1");
    }
    command
        .spawn()
        .map_err(|error| format!("could not launch {}: {error}", path.display()))?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    Ok(format!("Launched {name} through the secondary proxy"))
}

fn is_chromium_like(path: &FsPath) -> bool {
    let name = path
        .file_stem()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    [
        "capy", "chrome", "chromium", "msedge", "brave", "electron", "code", "cursor", "discord",
        "slack", "notion",
    ]
    .iter()
    .any(|candidate| name == *candidate)
}

/// One interaction collected while the rule list is borrowed immutably.
enum RowAction {
    Toggle(u64, bool),
    MoveUp(usize),
    MoveDown(usize),
    Edit(usize),
    Delete(u64),
}

pub fn show(ui: &mut Ui, state: &mut AppState, secondary: &mut SecondaryProxyUi) {
    ScrollArea::vertical()
        .id_salt("routing_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            page_heading_with_icon(
                ui,
                SIGNPOST,
                "Routing",
                "Ordered domain and IP rules for the outbound path.",
            );
            ui.add_space(12.0);

            let mut changed = secondary_card(ui, state, secondary);
            ui.add_space(12.0);
            changed |= default_card(ui, state);
            ui.add_space(12.0);
            changed |= preset_card(ui, state);
            ui.add_space(12.0);
            changed |= rules_card(ui, state);
            ui.add_space(12.0);
            if changed {
                persist_settings(state);
            }
        });
}

/// Small section header shared by the three cards.
fn card_header(ui: &mut Ui, icon: &str, title: &str, badge: Option<(String, Color32)>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(icon).size(11.0).color(ACCENT_BRIGHT));
        field_label(ui, title);
        if let Some((text, color)) = badge {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, text.as_str(), color);
            });
        }
    });
    ui.add_space(5.0);
}

/// Fallback strategy for destinations no rule matched.
fn default_card(ui: &mut Ui, state: &mut AppState) -> bool {
    let mut changed = false;
    let rule_count = state.settings.routing_rules.len();
    card(ui, |ui| {
        card_header(
            ui,
            SIGNPOST,
            "DEFAULT OUTBOUND STRATEGY",
            Some((format!("{rule_count} RULES"), FAINT)),
        );
        ui.horizontal(|ui| {
            for action in RouteAction::ALL {
                let selected = state.settings.default_route_action == action;
                let response = strategy_button(ui, action, selected);
                if response.clicked() && !selected {
                    state.set_default_route_action(action);
                    changed = true;
                }
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(state.settings.default_route_action.detail())
                .size(10.5)
                .color(FAINT),
        );
    });
    changed
}

fn strategy_button(ui: &mut Ui, action: RouteAction, selected: bool) -> egui::Response {
    let color = if selected { TEXT } else { MUTED };
    let fill = if selected {
        ACCENT.gamma_multiply(0.20)
    } else {
        CARD_ALT
    };
    let stroke = if selected {
        Stroke::new(1.0, ACCENT_BRIGHT)
    } else {
        Stroke::new(1.0, BORDER)
    };
    ui.add(
        egui::Button::new(RichText::new(action.label()).size(11.0).color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(0.0, 26.0)),
    )
    .on_hover_text(action.detail())
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// One-click Google/Gemini IPv4 fix and the private-range bypass.
fn preset_card(ui: &mut Ui, state: &mut AppState) -> bool {
    let mut changed = false;
    card(ui, |ui| {
        card_header(ui, LIGHTNING, "QUICK PRESETS", None);
        ui.horizontal_wrapped(|ui| {
            let google = secondary_button(ui, icon_text(LIGHTNING, "Fix Gemini / Google (Force IPv4)"))
                .on_hover_text(
                    "Adds IPv4-only rules for gemini.google.com, aistudio.google.com, generativelanguage.googleapis.com, bard.google.com, accounts.google.com, and google.com.",
                );
            if google.clicked() {
                state.apply_google_gemini_preset();
                changed = true;
            }
            let private = secondary_button(
                ui,
                icon_text(SHIELD_CHECK, "Bypass Local/Private IPs (Direct)"),
            )
            .on_hover_text(
                "Adds Direct rules for private, link-local, and unique-local ranges. Loopback and other local-only destinations stay blocked by the listener.",
            );
            if private.clicked() {
                state.apply_private_direct_preset();
                changed = true;
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Presets merge into the list; pressing again replaces only their own rules.",
            )
            .size(10.5)
            .color(FAINT),
        );
    });
    changed
}

/// The ordered rule list with its row controls and the Add entry point.
fn rules_card(ui: &mut Ui, state: &mut AppState) -> bool {
    let mut changed = false;
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(SIGNPOST).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "RULES · FIRST MATCH WINS");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let add = primary_button(ui, icon_text(PLUS, "Add rule"))
                    .on_hover_text("Create a routing rule");
                if add.clicked() {
                    if state.settings.routing_rules.len() >= MAX_ROUTING_RULES {
                        state.notify(
                            ToastKind::Warning,
                            format!("At most {MAX_ROUTING_RULES} routing rules are supported"),
                        );
                    } else {
                        state.routing_editor = Some(RoutingRuleEditor::adding());
                    }
                }
            });
        });
        ui.add_space(6.0);

        if state.settings.routing_rules.is_empty() {
            empty_state(
                ui,
                "No routing rules",
                "Every destination uses the default strategy above.",
            );
            return;
        }

        let mut actions = Vec::new();
        let total = state.settings.routing_rules.len();
        // The list fills whatever height the two cards above left over, so a
        // long list scrolls inside the card instead of clipping the window.
        let list_height = ui.available_height().max(120.0);
        ScrollArea::vertical()
            .id_salt("routing_rules_scroll")
            .max_height(list_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for (index, rule) in state.settings.routing_rules.iter().enumerate() {
                    if let Some(action) = rule_row(ui, index, total, rule) {
                        actions.push(action);
                    }
                    ui.add_space(6.0);
                }
            });

        for action in actions {
            match action {
                RowAction::Toggle(id, enabled) => {
                    state.set_routing_rule_enabled(id, enabled);
                    changed = true;
                }
                RowAction::MoveUp(index) => {
                    state.move_routing_rule(index, -1);
                    changed = true;
                }
                RowAction::MoveDown(index) => {
                    state.move_routing_rule(index, 1);
                    changed = true;
                }
                RowAction::Edit(index) => {
                    let rule = state.settings.routing_rules[index].clone();
                    state.routing_editor = Some(RoutingRuleEditor::editing(&rule));
                }
                RowAction::Delete(id) => state.routing_delete_confirm = Some(id),
            }
        }
    });
    changed
}

fn rule_row(ui: &mut Ui, index: usize, total: usize, rule: &RoutingRule) -> Option<RowAction> {
    let mut action = None;
    let enabled = rule.enabled;
    Frame::new()
        .fill(CARD_ALT)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                // Reserve the control cluster's width first so a long pattern
                // truncates instead of pushing the buttons out of the card.
                let text_width = (ui.available_width() - 198.0).max(110.0);
                let mut checked = enabled;
                if ui
                    .add(egui::Checkbox::without_text(&mut checked))
                    .on_hover_text(if enabled {
                        "Disable this rule"
                    } else {
                        "Enable this rule"
                    })
                    .changed()
                {
                    action = Some(RowAction::Toggle(rule.id, checked));
                }
                ui.allocate_ui_with_layout(
                    vec2(text_width, 32.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let name_color = if enabled { TEXT } else { FAINT };
                        ui.add(
                            egui::Label::new(
                                RichText::new(rule.name.as_str())
                                    .size(12.0)
                                    .strong()
                                    .color(name_color),
                            )
                            .truncate(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} · {}",
                                    rule.match_type.label(),
                                    rule.pattern
                                ))
                                .size(10.0)
                                .monospace()
                                .color(if enabled {
                                    MUTED
                                } else {
                                    FAINT
                                }),
                            )
                            .truncate(),
                        );
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(row_icon_button(TRASH))
                        .on_hover_text("Delete this rule")
                        .clicked()
                    {
                        action = Some(RowAction::Delete(rule.id));
                    }
                    if ui
                        .add(row_icon_button(WRENCH))
                        .on_hover_text("Edit this rule")
                        .clicked()
                    {
                        action = Some(RowAction::Edit(index));
                    }
                    let down = ui.add_enabled(index + 1 < total, row_icon_button(ARROW_DOWN));
                    if down.on_hover_text("Move down").clicked() {
                        action = Some(RowAction::MoveDown(index));
                    }
                    let up = ui.add_enabled(index > 0, row_icon_button(ARROW_UP));
                    if up.on_hover_text("Move up").clicked() {
                        action = Some(RowAction::MoveUp(index));
                    }
                    chip(ui, rule.action.badge(), action_color(rule.action));
                });
            });
        });
    action
}

fn row_icon_button(icon: &'static str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(icon).size(12.0).color(MUTED))
        .frame(false)
        .min_size(vec2(22.0, 22.0))
}

fn action_color(action: RouteAction) -> Color32 {
    match action {
        RouteAction::ProxyAuto => CYAN,
        RouteAction::ProxyIpv4Only => AMBER,
        RouteAction::ProxyIpv6Only => PURPLE,
        RouteAction::Direct => GREEN,
        RouteAction::Block => RED,
    }
}

/// Add/edit dialog. Enter saves and Escape cancels from anywhere in the form.
pub fn show_editor_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(mut editor) = state.routing_editor.take() else {
        return;
    };
    let mut save = false;
    let mut cancel = false;
    let response = egui::Modal::new(Id::unique("routing_rule_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(460.0);
            let enter_pressed =
                ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            let escape_pressed =
                ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));

            ui.label(
                RichText::new(if editor.is_new() {
                    icon_text(PLUS, "New routing rule")
                } else {
                    icon_text(WRENCH, "Edit routing rule")
                })
                .size(19.0)
                .strong()
                .color(TEXT),
            );
            ui.label(
                RichText::new("Rules are evaluated top to bottom; the first enabled match wins.")
                    .size(11.0)
                    .color(MUTED),
            );
            ui.add_space(12.0);

            field_label(ui, "NAME");
            text_input(
                ui,
                &mut editor.name,
                "Optional label, for example Google AI",
            );
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    field_label(ui, "MATCH TYPE");
                    egui::ComboBox::from_id_salt("routing_match_type")
                        .selected_text(editor.match_type.label())
                        .width(212.0)
                        .truncate()
                        .show_ui(ui, |ui| {
                            for option in RuleMatchType::ALL {
                                if ui
                                    .selectable_label(editor.match_type == option, option.label())
                                    .clicked()
                                {
                                    editor.match_type = option;
                                    editor.error = None;
                                }
                            }
                        });
                });
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    field_label(ui, "ACTION");
                    egui::ComboBox::from_id_salt("routing_action")
                        .selected_text(editor.action.label())
                        .width(212.0)
                        .truncate()
                        .show_ui(ui, |ui| {
                            for option in RouteAction::ALL {
                                if ui
                                    .selectable_label(editor.action == option, option.label())
                                    .on_hover_text(option.detail())
                                    .clicked()
                                {
                                    editor.action = option;
                                }
                            }
                        });
                });
            });
            ui.add_space(8.0);

            field_label(ui, "PATTERN");
            let pattern = text_input(ui, &mut editor.pattern, editor.match_type.placeholder());
            if !editor.focus_requested {
                pattern.request_focus();
                editor.focus_requested = true;
            }
            ui.add_space(5.0);
            ui.label(
                RichText::new(editor.action.detail())
                    .size(10.5)
                    .color(FAINT),
            );
            if let Some(error) = &editor.error {
                ui.add_space(6.0);
                ui.label(RichText::new(error.as_str()).size(11.0).color(RED));
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel"))
                    .on_hover_text("Close without saving (Esc)")
                    .clicked()
                {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(
                        ui,
                        icon_text(
                            if editor.is_new() { PLUS } else { WRENCH },
                            if editor.is_new() {
                                "Add Rule"
                            } else {
                                "Save Rule"
                            },
                        ),
                    )
                    .on_hover_text("Save this rule (Enter)")
                    .clicked()
                    {
                        save = true;
                    }
                });
            });
            if enter_pressed {
                save = true;
            }
            if escape_pressed {
                cancel = true;
            }
        });
    if response.should_close() {
        cancel = true;
    }

    if save {
        let fallback_id = state.next_routing_rule_id();
        match editor.clone().into_rule(fallback_id) {
            Ok(rule) => {
                let name = rule.name.clone();
                let action = rule.action;
                state.save_routing_rule(rule);
                state.notify(ToastKind::Success, format!("Saved rule \"{name}\""));
                state.push_log(
                    LogLevel::Info,
                    "ROUTING",
                    format!("Saved rule \"{name}\" ({}).", action.label()),
                );
                persist_settings(state);
            }
            Err(message) => {
                editor.error = Some(message);
                state.routing_editor = Some(editor);
            }
        }
    } else if !cancel {
        state.routing_editor = Some(editor);
    }
}

/// Delete confirmation, matching the profile delete dialog.
pub fn show_delete_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(id) = state.routing_delete_confirm else {
        return;
    };
    let Some(name) = state
        .settings
        .routing_rules
        .iter()
        .find(|rule| rule.id == id)
        .map(|rule| rule.name.clone())
    else {
        state.routing_delete_confirm = None;
        return;
    };
    let mut delete = false;
    let mut cancel = false;
    let response = egui::Modal::new(Id::unique("routing_delete_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(420.0);
            ui.label(
                RichText::new(format!("{TRASH}  Delete routing rule?"))
                    .size(19.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "\"{name}\" will stop applying on the next connection."
                ))
                .size(12.0)
                .color(MUTED),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if danger_button(ui, icon_text(TRASH, "Delete Rule")).clicked() {
                        delete = true;
                    }
                });
            });
        });
    if response.should_close() {
        cancel = true;
    }
    if delete {
        if let Some(rule) = state.remove_routing_rule(id) {
            state.notify(
                ToastKind::Success,
                format!("Deleted rule \"{}\"", rule.name),
            );
            persist_settings(state);
        }
    } else if !cancel {
        state.routing_delete_confirm = Some(id);
        return;
    }
    state.routing_delete_confirm = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AppSettings;
    use eframe::egui::{Pos2, Rect};

    /// Render the page inside a central panel the size the app shell leaves for
    /// a `1000x640` window minus the `200` px rail.
    fn render_page(state: &mut AppState, size: (f32, f32)) -> Rect {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(size.0, size.1))),
            ..Default::default()
        };
        let mut content = Rect::NOTHING;
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(crate::ui::BG)
                        .inner_margin(Margin::symmetric(16, 12)),
                )
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    show(ui, state, &mut secondary);
                    content = ui.min_rect();
                });
        });
        let mut textures = output.textures_delta;
        textures.clear();
        content
    }

    #[test]
    fn routing_page_fits_the_minimum_window_with_presets() {
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.apply_google_gemini_preset();
        state.apply_private_direct_preset();
        assert!(state.settings.routing_rules.len() >= 12);

        // 1000x640 window minus the 200 px rail and the shell's panel margins.
        let content = render_page(&mut state, (800.0, 616.0));
        assert!(
            content.bottom() <= 616.0 + 0.5,
            "routing page overflows the minimum window: {:?}",
            content
        );
        assert!(
            content.width() <= 800.0 + 0.5,
            "routing page overflows horizontally: {:?}",
            content
        );
    }

    #[test]
    fn routing_page_renders_an_empty_list() {
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        let content = render_page(&mut state, (800.0, 616.0));
        assert!(content.height() > 0.0);
    }

    #[test]
    fn rule_editor_modal_opens_without_touching_the_list() {
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.routing_editor = Some(RoutingRuleEditor::adding());
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 640.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            show_editor_modal(ctx, &mut state);
        });
        let mut textures = output.textures_delta;
        textures.clear();
        assert!(state.routing_editor.is_some(), "an open modal stays open");
        assert!(state.settings.routing_rules.is_empty());
    }

    #[test]
    fn strategy_buttons_use_the_engine_labels() {
        // Every selector option must come from the shared enum, so the page and
        // the engine can never drift apart.
        for action in RouteAction::ALL {
            assert!(!action.label().is_empty());
            assert!(!action.badge().is_empty());
        }
        assert_eq!(RouteAction::ALL.len(), 5);
    }
}
