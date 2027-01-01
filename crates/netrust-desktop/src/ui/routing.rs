//! Routing page: the ordered outbound rule list, the default strategy, and the
//! two one-click presets.
//!
//! This page edits the saved policy. The desktop shell sends live policy
//! updates to a running route, so changes apply without reconnecting.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, ComboBox, CornerRadius, Frame, Id, Layout, Margin, Rect, RichText,
    ScrollArea, Sense, Stroke, Ui, pos2, vec2,
};

use crate::core::secondary_proxy::{self, SecondaryProxyStatus};
use crate::models::{
    AppState, LogLevel, MAX_ROUTING_RULES, RouteAction, RoutingRule, RoutingRuleEditor,
    RuleMatchType, SecondaryAppEntry, ToastKind,
};
use crate::ui::app_picker::{self, DesktopApp};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_DOWN, ARROW_UP, BORDER, CARD, CARD_ALT, CYAN, FAINT, GREEN,
    LIGHTNING, MUTED, PLUS, PURPLE, RED, SHIELD_CHECK, SIGNPOST, TEXT, TRASH, WRENCH, X, card,
    chip, chip_response, danger_button, field_label, icon_text, persist_settings, primary_button,
    secondary_button, text_input,
};

/// In-app installed-application picker state for Linux/XDG desktops.
struct AppPickerState {
    apps: Vec<DesktopApp>,
    loading: bool,
    discovery_rx: Option<Receiver<Vec<DesktopApp>>>,
    search: String,
    manual_path: String,
    error: Option<String>,
}

enum PickerAction {
    None,
    AddDesktop(usize),
    BrowseExecutable,
    AddManual(String),
}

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
    app_picker: Option<AppPickerState>,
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
            app_picker: None,
            next_poll: Instant::now(),
            persisted_enabled: None,
        }
    }
}

impl SecondaryProxyUi {
    /// Poll the listener and mirror its compact status into `AppState`.
    pub fn poll(&mut self, state: &mut AppState, ctx: &egui::Context) {
        if let Some(picker) = self.app_picker.as_mut()
            && let Some(rx) = picker.discovery_rx.take()
        {
            match rx.try_recv() {
                Ok(apps) => {
                    picker.apps = apps;
                    picker.loading = false;
                }
                Err(TryRecvError::Empty) => picker.discovery_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    picker.loading = false;
                    picker.error = Some(String::from("The application list could not be loaded"));
                }
            }
        }
        if let Some(rx) = self.app_pick_rx.take() {
            match rx.try_recv() {
                Ok(Ok(Some(path))) => {
                    self.picking_app = false;
                    self.app_picker = None;
                    let path_string = path.to_string_lossy().into_owned();
                    let entry = SecondaryAppEntry::new(path_string);
                    if state
                        .settings
                        .secondary_apps
                        .iter()
                        .any(|existing| same_app_entry(existing, &entry))
                    {
                        state.notify(
                            ToastKind::Warning,
                            "That application is already in the list",
                        );
                    } else {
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
        if self.picking_app
            || self
                .app_picker
                .as_ref()
                .is_some_and(|picker| picker.loading)
        {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.busy || self.status.active {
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

    /// Open the in-app XDG application picker and scan desktop entries on a
    /// worker thread so the UI never blocks on filesystem I/O.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn open_app_picker(&mut self) {
        if self.app_picker.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let apps = app_picker::discover_desktop_apps();
            let _ = tx.send(apps);
        });
        self.app_picker = Some(AppPickerState {
            apps: Vec::new(),
            loading: true,
            discovery_rx: Some(rx),
            search: String::new(),
            manual_path: String::new(),
            error: None,
        });
    }

    fn finish_add_app(&mut self, state: &mut AppState, entry: SecondaryAppEntry) -> bool {
        self.app_picker = None;
        if state
            .settings
            .secondary_apps
            .iter()
            .any(|existing| same_app_entry(existing, &entry))
        {
            state.notify(
                ToastKind::Warning,
                "That application is already in the list",
            );
            return false;
        }
        let name = entry.name.clone();
        state.settings.secondary_apps.push(entry);
        state.settings.normalize();
        state.notify(ToastKind::Success, format!("Added {name}"));
        true
    }

    fn add_desktop_app(&mut self, state: &mut AppState, app: DesktopApp) -> bool {
        let entry = SecondaryAppEntry {
            path: app.executable.clone(),
            name: app.name.clone(),
            desktop_id: Some(app.desktop_id.clone()),
            exec: Some(app.exec.clone()),
            icon: app.icon.clone(),
        };
        self.finish_add_app(state, entry)
    }

    fn add_manual_app(&mut self, state: &mut AppState, path: &str) -> bool {
        let path = path.trim();
        if path.is_empty() {
            return false;
        }
        let entry = SecondaryAppEntry::new(path);
        self.finish_add_app(state, entry)
    }

    /// Render the in-app picker modal when open. Returns true when settings
    /// changed (an app was added).
    fn show_app_picker(&mut self, ctx: &egui::Context, state: &mut AppState) -> bool {
        let Some(picker) = self.app_picker.as_mut() else {
            return false;
        };
        let mut open = true;
        let mut action = PickerAction::None;
        egui::Window::new("Add App")
            .id(Id::unique("secondary_app_picker"))
            .collapsible(false)
            .resizable(true)
            .default_width(560.0)
            .max_height(520.0)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Choose an installed application or add an executable path.")
                        .size(11.0)
                        .color(MUTED),
                );
                ui.add_space(6.0);
                if picker.loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("Scanning installed applications…")
                                .size(11.0)
                                .color(MUTED),
                        );
                    });
                } else {
                    let _ = ui.add(
                        egui::TextEdit::singleline(&mut picker.search)
                            .hint_text("Search installed applications…")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    let query = picker.search.trim().to_lowercase();
                    let filtered: Vec<usize> = picker
                        .apps
                        .iter()
                        .enumerate()
                        .filter(|(_, app)| {
                            query.is_empty()
                                || app.name.to_lowercase().contains(&query)
                                || app.desktop_id.to_lowercase().contains(&query)
                                || app.executable.to_lowercase().contains(&query)
                        })
                        .map(|(index, _)| index)
                        .collect();
                    if picker.apps.is_empty() {
                        ui.label(
                            RichText::new(
                                "No installed applications found in the XDG application directories.",
                            )
                            .size(11.0)
                            .color(FAINT),
                        );
                    } else if filtered.is_empty() {
                        ui.label(
                            RichText::new("No applications match your search.")
                                .size(11.0)
                                .color(FAINT),
                        );
                    } else {
                        ScrollArea::vertical()
                            .id_salt("secondary_app_picker_list")
                            .max_height(300.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for index in filtered {
                                    let app = &picker.apps[index];
                                    Frame::new()
                                        .fill(CARD_ALT.gamma_multiply(0.45))
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(Margin::symmetric(8, 4))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 8.0;
                                                paint_app_icon(ui, ctx, app);
                                                ui.vertical(|ui| {
                                                    ui.spacing_mut().item_spacing.y = 0.0;
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                RichText::new(app.name.as_str())
                                                                    .size(12.0)
                                                                    .strong()
                                                                    .color(TEXT),
                                                            )
                                                            .frame(false),
                                                        )
                                                        .on_hover_text(app.executable.as_str())
                                                        .clicked()
                                                    {
                                                        action =
                                                            PickerAction::AddDesktop(index);
                                                    }
                                                    ui.label(
                                                        RichText::new(app.desktop_id.as_str())
                                                            .size(9.5)
                                                            .color(FAINT),
                                                    );
                                                });
                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        if tonal_button(
                                                            ui,
                                                            RichText::new("Add")
                                                                .size(11.0)
                                                                .color(ACCENT_BRIGHT),
                                                            ACCENT.gamma_multiply(0.10),
                                                            ACCENT.gamma_multiply(0.35),
                                                            24.0,
                                                        )
                                                        .clicked()
                                                        {
                                                            action = PickerAction::AddDesktop(
                                                                index,
                                                            );
                                                        }
                                                    },
                                                );
                                            });
                                        });
                                    ui.add_space(4.0);
                                }
                            });
                    }
                }
                if let Some(error) = picker.error.as_deref() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(error).size(10.5).color(RED));
                }
                ui.add_space(6.0);
                ui.separator();
                ui.label(
                    RichText::new("Or add an executable directly").size(11.0).color(MUTED),
                );
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if tonal_button(
                        ui,
                        RichText::new("Browse for executable…").size(11.0).color(TEXT),
                        CARD_ALT,
                        BORDER,
                        28.0,
                    )
                    .clicked()
                    {
                        action = PickerAction::BrowseExecutable;
                    }
                    let _ = ui.add(
                        egui::TextEdit::singleline(&mut picker.manual_path)
                            .hint_text("/usr/bin/firefox or full path")
                            .desired_width(220.0),
                    );
                    let can_add = !picker.manual_path.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_add,
                            egui::Button::new(
                                RichText::new("Add path").size(11.0).color(ACCENT_BRIGHT),
                            )
                            .fill(ACCENT.gamma_multiply(0.12)),
                        )
                        .clicked()
                    {
                        action = PickerAction::AddManual(picker.manual_path.trim().to_owned());
                    }
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Scans ~/.local/share/applications, $XDG_DATA_DIRS/applications, Flatpak and Snap exports.",
                    )
                    .size(9.5)
                    .color(FAINT),
                );
            });

        let mut changed = false;
        match action {
            PickerAction::None => {}
            PickerAction::AddDesktop(index) => {
                if let Some(app) = self
                    .app_picker
                    .as_ref()
                    .and_then(|picker| picker.apps.get(index).cloned())
                {
                    changed |= self.add_desktop_app(state, app);
                }
            }
            PickerAction::BrowseExecutable => self.spawn_app_pick(),
            PickerAction::AddManual(path) => {
                if path.trim().is_empty() {
                    if let Some(picker) = self.app_picker.as_mut() {
                        picker.error = Some(String::from("Enter an application path first"));
                    }
                } else {
                    changed |= self.add_manual_app(state, &path);
                }
            }
        }
        if !open {
            self.app_picker = None;
        }
        changed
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

    fn spawn_launch(&mut self, entry: SecondaryAppEntry, profile_id: String, port: u16) {
        self.start_action(move || launch_through_secondary(entry, profile_id, port));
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

/// Tonal button helper for non-primary actions; keeps every button compact and
/// avoids competing with the page's single bright-blue primary CTA.
fn tonal_button(
    ui: &mut Ui,
    label: RichText,
    fill: Color32,
    border: Color32,
    height: f32,
) -> egui::Response {
    ui.add(
        egui::Button::new(label)
            .fill(fill)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(0.0, height)),
    )
}

fn compact_primary_button(ui: &mut Ui, label: RichText) -> egui::Response {
    ui.add(
        egui::Button::new(label)
            .fill(ACCENT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(0.0, 30.0)),
    )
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
    let mut launch_app: Option<SecondaryAppEntry> = None;
    let mut remove_app: Option<usize> = None;
    let mut add_app = false;
    let mut restart_for_profile = false;
    let mut restart_for_port = false;

    card(ui, |ui| {
        card_header(
            ui,
            SHIELD_CHECK,
            "SECONDARY PROXY & PER-APP LAUNCH",
            Some((
                String::from(if active { "ACTIVE" } else { "STANDBY" }),
                if active { GREEN } else { FAINT },
            )),
        );
        ui.label(
            RichText::new(
                "Independent SOCKS5 / HTTP exit on its own node while TUN keeps the primary route.",
            )
            .size(10.5)
            .color(MUTED),
        );
        ui.add_space(6.0);

        let row_width = ui.available_width();
        let dropdown_width = (row_width * 0.30).clamp(150.0, 230.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            let selected = this.effective_profile_id(state);
            let label = selected
                .as_deref()
                .and_then(|id| {
                    state
                        .profiles
                        .iter()
                        .find(|profile| profile.id.to_string() == id)
                })
                .map(|profile| clean_inline(&profile.display_name()))
                .unwrap_or_else(|| String::from("Select a profile"));
            let mut next = selected.clone();
            ComboBox::from_id_salt("secondary_profile")
                .width(dropdown_width)
                .selected_text(label)
                .truncate()
                .show_ui(ui, |ui| {
                    for profile in &state.profiles {
                        let id = profile.id.to_string();
                        let name = clean_inline(&profile.display_name());
                        if ui
                            .selectable_label(next.as_deref() == Some(id.as_str()), name)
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

            ui.label(RichText::new("Port").size(10.5).color(MUTED));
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

            Frame::new()
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("{endpoint}  ·  SOCKS5 / HTTP"))
                            .monospace()
                            .size(10.5)
                            .color(if active { GREEN } else { MUTED }),
                    );
                })
                .response
                .on_hover_text("Listener address bound on loopback (127.0.0.1 only)");
            if tonal_button(
                ui,
                RichText::new("Copy").size(11.0).color(MUTED),
                CARD_ALT,
                BORDER,
                28.0,
            )
            .on_hover_text("Copy the secondary proxy endpoint")
            .clicked()
            {
                ui.ctx().copy_text(endpoint.clone());
                state.notify(ToastKind::Success, "Secondary proxy address copied");
            }

            if active {
                if tonal_button(
                    ui,
                    RichText::new("Stop").size(11.5).strong().color(RED),
                    RED.gamma_multiply(0.14),
                    RED.gamma_multiply(0.40),
                    28.0,
                )
                .on_hover_text("Stop the secondary proxy listener")
                .clicked()
                {
                    stop = true;
                }
            } else if tonal_button(
                ui,
                RichText::new("Start Secondary")
                    .size(11.5)
                    .strong()
                    .color(ACCENT_BRIGHT),
                ACCENT.gamma_multiply(0.12),
                ACCENT.gamma_multiply(0.40),
                28.0,
            )
            .on_hover_text("Start an independent SOCKS5 / HTTP listener on 127.0.0.1")
            .clicked()
            {
                start = true;
            }
            if this.busy {
                ui.spinner();
            }
        });

        if let Some(error) = this.error.as_ref().or(state.secondary_proxy_error.as_ref()) {
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(RichText::new(error.as_str()).size(10.5).color(RED)).truncate(),
            )
            .on_hover_text(error.as_str());
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            field_label(ui, "APPS VIA SECONDARY PROXY");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if this.picking_app {
                    ui.spinner();
                }
                ui.add_enabled_ui(!this.picking_app && !this.busy, |ui| {
                    let add = tonal_button(
                        ui,
                        RichText::new(icon_text(PLUS, "Add App..."))
                            .size(11.0)
                            .color(TEXT),
                        CARD_ALT,
                        BORDER,
                        28.0,
                    )
                    .on_hover_text(
                        "Choose an installed application or executable to launch through the secondary proxy",
                    );
                    if add.clicked() {
                        add_app = true;
                    }
                });
            });
        });
        ui.add_space(3.0);
        if state.settings.secondary_apps.is_empty() {
            ui.label(
                RichText::new(
                    "No apps yet — click Add App to choose an installed application or executable.",
                )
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
                if index + 1 < state.settings.secondary_apps.len() {
                    ui.add_space(4.0);
                }
            }
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Sets ALL_PROXY, HTTP(S)_PROXY, NO_PROXY; Chromium/Electron apps also get SOCKS5 flags.",
            )
            .size(9.5)
            .color(FAINT),
        );
    });

    let profile_id = this.effective_profile_id(state);
    if add_app {
        #[cfg(target_os = "linux")]
        this.open_app_picker();
        #[cfg(not(target_os = "linux"))]
        this.spawn_app_pick();
    }
    let ctx = ui.ctx().clone();
    changed |= this.show_app_picker(&ctx, state);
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
    } else if let Some(entry) = launch_app {
        if let Some(profile_id) = profile_id {
            let port = state.settings.secondary_proxy_port;
            state.settings.secondary_profile_id = Some(profile_id.clone());
            this.spawn_launch(entry, profile_id, port);
        } else {
            this.error = Some(String::from("Create or import a profile first"));
        }
    }
    changed
}

/// One compact secondary-app row: name and truncated path on one line with
/// tonal Launch and icon Remove actions grouped on the right.
fn app_row(
    ui: &mut Ui,
    index: usize,
    entry: &SecondaryAppEntry,
    busy: bool,
    launch_out: &mut Option<SecondaryAppEntry>,
    remove_out: &mut Option<usize>,
) {
    Frame::new()
        .fill(CARD_ALT.gamma_multiply(0.6))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let gap = ui.spacing().item_spacing.x;
                let right_w = 108.0;
                let left_w = (ui.available_width() - right_w - 2.0 * gap).max(100.0);
                let name_w = (left_w * 0.34).clamp(60.0, 170.0).min(left_w - 40.0).max(30.0);
                let path_w = (left_w - name_w - 2.0 * gap).max(40.0);

                ui.allocate_ui_with_layout(
                    vec2(name_w, 28.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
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
                    },
                );
                ui.allocate_ui_with_layout(
                    vec2(path_w, 28.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        let subtitle = entry
                            .desktop_id
                            .as_deref()
                            .filter(|value| !value.trim().is_empty())
                            .unwrap_or(entry.path.as_str());
                        ui.add(
                            egui::Label::new(
                                RichText::new(subtitle)
                                    .size(10.5)
                                    .monospace()
                                    .color(MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(entry.path.as_str());
                    },
                );
                ui.allocate_ui_with_layout(
                    vec2(right_w, 28.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui
                            .add(row_icon_button(TRASH, RED))
                            .on_hover_text("Remove app from this list")
                            .clicked()
                        {
                            *remove_out = Some(index);
                        }
                        ui.add_enabled_ui(!busy, |ui| {
                            if tonal_button(
                                ui,
                                RichText::new("Launch").size(11.0).strong().color(ACCENT_BRIGHT),
                                ACCENT.gamma_multiply(0.10),
                                ACCENT.gamma_multiply(0.35),
                                28.0,
                            )
                            .on_hover_text(
                                "Start the secondary proxy if needed and launch this app through it",
                            )
                            .clicked()
                            {
                                *launch_out = Some(entry.clone());
                            }
                        });
                    },
                );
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

/// Dedupe key: desktop IDs when both entries came from the XDG picker,
/// otherwise the executable path.
fn same_app_entry(left: &SecondaryAppEntry, right: &SecondaryAppEntry) -> bool {
    match (left.desktop_id.as_deref(), right.desktop_id.as_deref()) {
        (Some(left_id), Some(right_id))
            if !left_id.trim().is_empty() && !right_id.trim().is_empty() =>
        {
            left_id.trim().eq_ignore_ascii_case(right_id.trim())
        }
        _ => same_app_path(&left.path, &right.path),
    }
}

fn paint_app_icon(ui: &mut Ui, ctx: &egui::Context, app: &DesktopApp) {
    if let Some(icon) = app.icon.as_deref()
        && let Some(texture) = app_picker::app_icon_texture(ctx, icon)
    {
        let (rect, _) = ui.allocate_exact_size(vec2(22.0, 22.0), egui::Sense::hover());
        let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        ui.painter().image(texture.id(), rect, uv, Color32::WHITE);
        return;
    }
    let (rect, _response) = ui.allocate_exact_size(vec2(22.0, 22.0), egui::Sense::hover());
    let color = monogram_color(&app.desktop_id);
    ui.painter().rect_filled(rect, CornerRadius::same(6), color);
    let letter = app
        .name
        .chars()
        .find(|character| character.is_alphanumeric())
        .map(|character| character.to_uppercase().collect::<String>())
        .unwrap_or_else(|| String::from("?"));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        letter,
        egui::FontId::proportional(11.0),
        Color32::WHITE,
    );
}

fn monogram_color(seed: &str) -> Color32 {
    let hash = seed.bytes().fold(2_166_136_261u32, |accumulator, byte| {
        (accumulator ^ u32::from(byte)).wrapping_mul(16_777_619)
    });
    let palette = [ACCENT, PURPLE, CYAN, GREEN, AMBER, RED];
    palette[(hash as usize) % palette.len()]
}

/// Ask the OS for one executable path. Uses only platform tools already on
/// the machine — PowerShell's WinForms dialog on Windows, `kdialog`/`zenity`
/// on Linux, `osascript` on macOS — so no picker crate is needed. Runs on a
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
        crate::ui::native_dialog::open_file_dialog("Select an application", None)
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
    entry: SecondaryAppEntry,
    profile_id: String,
    port: u16,
) -> Result<String, String> {
    let program = entry
        .exec
        .as_ref()
        .and_then(|argv| argv.first())
        .cloned()
        .unwrap_or_else(|| entry.path.clone());
    if program.trim().is_empty() {
        return Err(String::from("the selected app path is empty"));
    }
    let looks_like_path = program.contains('/') || program.contains('\\');
    if looks_like_path && !PathBuf::from(&program).is_file() {
        return Err(String::from("the selected app path does not exist"));
    }
    let status = secondary_proxy::get_secondary_proxy_status();
    if !status.active || status.profile_id.as_deref() != Some(profile_id.as_str()) {
        secondary_proxy::start_secondary_proxy(&profile_id, port)?;
    }
    let status = secondary_proxy::get_secondary_proxy_status();
    let port = if status.active { status.port } else { port };
    let proxy = format!("127.0.0.1:{port}");
    let mut argv = app_picker::launch_argv_for_entry(&entry, &proxy);
    let program = argv.remove(0);
    let socks = format!("socks5h://{proxy}");
    let http = format!("http://{proxy}");
    let mut command = std::process::Command::new(&program);
    command.args(&argv);
    command
        .env("ALL_PROXY", &socks)
        .env("all_proxy", &socks)
        .env("HTTP_PROXY", &http)
        .env("http_proxy", &http)
        .env("HTTPS_PROXY", &http)
        .env("https_proxy", &http)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
    command
        .spawn()
        .map_err(|error| format!("could not launch {program}: {error}"))?;
    let name = if entry.name.trim().is_empty() {
        program
    } else {
        entry.name.clone()
    };
    Ok(format!("Launched {name} through the secondary proxy"))
}

/// One interaction collected while the rule list is borrowed immutably.
enum RowAction {
    Toggle(u64, bool),
    MoveUp(usize),
    MoveDown(usize),
    Edit(usize),
    Delete(u64),
}

/// Minimum available content width for the side-by-side top control cards.
const TOP_GRID_TWO_COLUMN_MIN_WIDTH: f32 = 920.0;

fn use_two_column_top_grid(available_width: f32) -> bool {
    available_width >= TOP_GRID_TWO_COLUMN_MIN_WIDTH
}

fn strategy_short_label(action: RouteAction) -> &'static str {
    match action {
        RouteAction::ProxyAuto => "Proxy (auto)",
        RouteAction::ProxyIpv4Only => "IPv4 only",
        RouteAction::ProxyIpv6Only => "IPv6 only",
        RouteAction::Direct => "Direct",
        RouteAction::Block => "Block",
    }
}

fn rule_action_badge(action: RouteAction) -> &'static str {
    match action {
        RouteAction::ProxyAuto => "Proxy",
        RouteAction::ProxyIpv4Only => "IPv4",
        RouteAction::ProxyIpv6Only => "IPv6",
        RouteAction::Direct => "Direct",
        RouteAction::Block => "Block",
    }
}

fn match_type_chip_label(match_type: RuleMatchType) -> &'static str {
    match match_type {
        RuleMatchType::DomainSuffix => "Domain suffix",
        RuleMatchType::DomainExact => "Domain",
        RuleMatchType::DomainKeyword => "Keyword",
        RuleMatchType::IpCidr => "IP/CIDR",
        RuleMatchType::ProcessName => "App",
        RuleMatchType::ProcessPath => "Path",
        RuleMatchType::ProcessKeyword => "Keyword",
    }
}

fn rules_count_badge(total: usize, enabled: usize) -> String {
    if total == 0 {
        String::from("0 rules")
    } else if total == 1 {
        if enabled == 0 {
            String::from("1 rule · 0 active")
        } else {
            String::from("1 rule")
        }
    } else if enabled < total {
        format!("{total} rules · {enabled} active")
    } else {
        format!("{total} rules")
    }
}

fn page_status_text(action: RouteAction, enabled_rules: usize) -> String {
    format!("{enabled_rules} active · {}", strategy_short_label(action))
}

/// Collapse newlines, control characters, and repeated whitespace so a pasted
/// or imported label can never break single-line row alignment.
fn clean_inline(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Remove a `"<label> · <pattern>"` or `"<pattern> · <label>"` separator segment
/// that merely repeats the rule's matcher pattern (preset names look like
/// `"Google AI · example.com"`).
fn strip_pattern_from_label(label: &str, pattern: &str) -> String {
    let label = label.trim();
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return label.to_owned();
    }
    let segments: Vec<&str> = label
        .split('·')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if segments.len() > 1 {
        let kept: Vec<&str> = segments
            .iter()
            .copied()
            .filter(|part| !part.eq_ignore_ascii_case(pattern))
            .collect();
        if kept.len() != segments.len() {
            return if kept.is_empty() {
                pattern.to_owned()
            } else {
                kept.join(" · ")
            };
        }
    }
    label.to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuleDisplayText {
    title: String,
    pattern: String,
    show_pattern: bool,
    matcher_chip: &'static str,
    action_badge: &'static str,
    tooltip: String,
}

fn rule_display_label(rule: &RoutingRule) -> RuleDisplayText {
    let pattern = clean_inline(&rule.pattern);
    let raw_name = clean_inline(&rule.name);
    let stripped = strip_pattern_from_label(&raw_name, &pattern);
    let title = if stripped.is_empty() || stripped.eq_ignore_ascii_case(&pattern) {
        if pattern.is_empty() {
            String::from("Unnamed rule")
        } else {
            pattern.clone()
        }
    } else {
        stripped
    };
    let show_pattern = !pattern.is_empty() && !title.eq_ignore_ascii_case(&pattern);
    let matcher_chip = match_type_chip_label(rule.match_type);
    let action_badge = rule_action_badge(rule.action);
    let mut tooltip_lines = Vec::new();
    if !raw_name.is_empty() && raw_name != title && !raw_name.eq_ignore_ascii_case(&title) {
        tooltip_lines.push(format!("Label: {raw_name}"));
    }
    tooltip_lines.push(format!("Match: {} · {}", rule.match_type.label(), pattern));
    tooltip_lines.push(format!("Action: {}", rule.action.label()));
    tooltip_lines.push(String::from(if rule.enabled {
        "Enabled — click checkbox to disable"
    } else {
        "Disabled — click checkbox to enable"
    }));
    RuleDisplayText {
        title,
        pattern,
        show_pattern,
        matcher_chip,
        action_badge,
        tooltip: tooltip_lines.join("\n"),
    }
}

pub fn show(ui: &mut Ui, state: &mut AppState, secondary: &mut SecondaryProxyUi) {
    // egui 0.37 defaults to `ScrollStyle::floating()`, whose thumb is 0px wide
    // and 0-opacity until hovered. Use a solid, always-visible bar here.
    let mut scroll_style = egui::style::ScrollStyle::solid();
    scroll_style.bar_width = 8.0;
    ui.spacing_mut().scroll = scroll_style;

    ScrollArea::vertical()
        .id_salt("routing_scroll")
        .auto_shrink([false, false])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            routing_page_header(ui, state);
            ui.add_space(10.0);

            let mut changed = false;
            if use_two_column_top_grid(ui.available_width()) {
                let avail = ui.available_width();
                let col_w = ((avail - 12.0) * 0.5).max(0.0);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.allocate_ui_with_layout(
                        vec2(col_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(col_w);
                            changed |= default_card(ui, state);
                        },
                    );
                    ui.add_space(12.0);
                    ui.allocate_ui_with_layout(
                        vec2(col_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(col_w);
                            changed |= preset_card(ui, state);
                        },
                    );
                });
            } else {
                changed |= default_card(ui, state);
                ui.add_space(10.0);
                changed |= preset_card(ui, state);
            }
            ui.add_space(10.0);
            changed |= rules_card(ui, state);
            ui.add_space(10.0);
            changed |= secondary_card(ui, state, secondary);
            ui.add_space(4.0);
            if changed {
                persist_settings(state);
            }
        });
}

fn routing_page_header(ui: &mut Ui, state: &AppState) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let enabled = state
            .settings
            .routing_rules
            .iter()
            .filter(|rule| rule.enabled)
            .count();
        let status_text = page_status_text(state.settings.default_route_action, enabled);
        ui.label(RichText::new(SIGNPOST).size(20.0).color(ACCENT_BRIGHT));
        let text_w = (ui.available_width() - 210.0).max(160.0);
        ui.allocate_ui_with_layout(vec2(text_w, 40.0), Layout::top_down(Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new("Routing").size(20.0).strong().color(TEXT));
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "First-match outbound policy · applies live to the active connection",
                    )
                    .size(11.0)
                    .color(MUTED),
                )
                .truncate(),
            );
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            chip(ui, status_text.as_str(), ACCENT_BRIGHT);
        });
    });
}

/// Small section header shared by the control cards.
fn card_header(ui: &mut Ui, icon: &str, title: &str, badge: Option<(String, Color32)>) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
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
    card(ui, |ui| {
        card_header(ui, SIGNPOST, "DEFAULT OUTBOUND STRATEGY", None);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
            for action in RouteAction::ALL {
                let selected = state.settings.default_route_action == action;
                let response = strategy_button(ui, action, selected);
                if response.clicked() && !selected {
                    state.set_default_route_action(action);
                    changed = true;
                }
            }
        });
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(state.settings.default_route_action.detail())
                    .size(10.5)
                    .color(MUTED),
            )
            .truncate(),
        )
        .on_hover_text(state.settings.default_route_action.detail());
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
        egui::Button::new(
            RichText::new(strategy_short_label(action))
                .size(11.0)
                .color(color),
        )
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(0.0, 28.0)),
    )
    .on_hover_text(format!("{} — {}", action.label(), action.detail()))
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// One-click Google/Gemini IPv4 fix and the private-range bypass.
fn preset_card(ui: &mut Ui, state: &mut AppState) -> bool {
    let mut changed = false;
    card(ui, |ui| {
        card_header(ui, LIGHTNING, "QUICK PRESETS", None);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            let google = tonal_button(
                ui,
                RichText::new(icon_text(LIGHTNING, "Fix Gemini / Google (Force IPv4)"))
                    .size(11.0)
                    .color(TEXT),
                CARD_ALT,
                BORDER,
                28.0,
            )
            .on_hover_text(
                "Adds IPv4-only rules for gemini.google.com, aistudio.google.com, generativelanguage.googleapis.com, bard.google.com, accounts.google.com, and google.com.",
            );
            if google.clicked() {
                state.apply_google_gemini_preset();
                changed = true;
            }
            let private = tonal_button(
                ui,
                RichText::new(icon_text(SHIELD_CHECK, "Bypass Local/Private IPs (Direct)"))
                    .size(11.0)
                    .color(TEXT),
                CARD_ALT,
                BORDER,
                28.0,
            )
            .on_hover_text(
                "Adds Direct rules for private, link-local, and unique-local ranges. Loopback and other local-only destinations stay blocked by the listener.",
            );
            if private.clicked() {
                state.apply_private_direct_preset();
                changed = true;
            }
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Presets merge into the list; pressing again replaces only their own rules.",
            )
            .size(10.0)
            .color(FAINT),
        );
    });
    changed
}

/// The ordered rule list with its row controls and the single page primary CTA.
/// Rows render directly inside the page's single outer ScrollArea: there is no
/// nested ScrollArea to shrink to `available_height()` or capture wheel input.
fn rules_card(ui: &mut Ui, state: &mut AppState) -> bool {
    let mut changed = false;
    card(ui, |ui| {
        let total = state.settings.routing_rules.len();
        let enabled = state
            .settings
            .routing_rules
            .iter()
            .filter(|rule| rule.enabled)
            .count();
        let count_text = rules_count_badge(total, enabled);

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(RichText::new(SIGNPOST).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "RULES · FIRST MATCH WINS");
            chip(ui, count_text.as_str(), ACCENT_BRIGHT);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let add = compact_primary_button(
                    ui,
                    RichText::new(icon_text(PLUS, "Add rule"))
                        .size(11.5)
                        .strong()
                        .color(Color32::WHITE),
                )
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
        ui.add_space(5.0);

        if state.settings.routing_rules.is_empty() {
            Frame::new()
                .fill(CARD_ALT.gamma_multiply(0.45))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("No routing rules configured")
                            .size(12.0)
                            .strong()
                            .color(MUTED),
                    );
                    ui.label(
                        RichText::new(
                            "Every destination uses the default outbound strategy above. Use + Add rule or a quick preset to get started.",
                        )
                        .size(10.5)
                        .color(FAINT),
                    );
                });
            return;
        }

        let mut actions = Vec::new();
        ui.spacing_mut().item_spacing.y = 2.0;
        for (index, rule) in state.settings.routing_rules.iter().enumerate() {
            if let Some(action) = rule_row(ui, index, total, rule) {
                actions.push(action);
            }
        }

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

/// Horizontal gutter between the identity column, the matcher column, the
/// action badge, and the trailing row controls.
const RULE_ROW_GAP: f32 = 12.0;
const RULE_ROW_LEFT_WIDTH: f32 = 56.0;
const RULE_ROW_ICON_SIZE: f32 = 28.0;
const RULE_ROW_ICON_GAP: f32 = 5.0;
const RULE_ROW_ACTIONS_WIDTH: f32 = 4.0 * RULE_ROW_ICON_SIZE + 3.0 * RULE_ROW_ICON_GAP;
const RULE_ROW_BADGE_HEIGHT: f32 = 22.0;
const RULE_ROW_INNER_GAP: f32 = 6.0;
/// Chip frame inner padding (8 px each side) plus the 1 px stroke.
const RULE_ROW_CHIP_CHROME: f32 = 18.0;
/// Small safety margin so the painted chip always sits strictly inside its
/// clip rect instead of touching an edge at fractional pixel scales.
const RULE_ROW_BADGE_SLACK: f32 = 4.0;
const RULE_ROW_COMPACT_WIDTH: f32 = 270.0;

#[derive(Clone, Copy, Debug)]
struct RuleRowZones {
    left: Rect,
    mid: Rect,
    badge: Rect,
    badge_clip: Rect,
    actions: Rect,
}

fn rule_text_width(ui: &Ui, text: &str, size: f32, monospace: bool) -> f32 {
    let font = if monospace {
        egui::FontId::monospace(size)
    } else {
        egui::FontId::proportional(size)
    };
    ui.painter()
        .layout_no_wrap(text.to_owned(), font, Color32::WHITE)
        .size()
        .x
}

fn rule_chip_width(ui: &Ui, text: &str) -> f32 {
    rule_text_width(ui, text, 10.0, false) + RULE_ROW_CHIP_CHROME
}

fn rule_max_mid_width(row_rect: Rect, badge_width: f32) -> f32 {
    let left_right = row_rect.left() + RULE_ROW_LEFT_WIDTH.min(row_rect.width().max(0.0));
    let actions_left = row_rect.right() - RULE_ROW_ACTIONS_WIDTH.min(row_rect.width().max(0.0));
    let mid_left = left_right + RULE_ROW_GAP;
    let latest_badge_left = actions_left - RULE_ROW_GAP - badge_width;
    (latest_badge_left - RULE_ROW_GAP - mid_left).max(0.0)
}

fn rule_row_zones(row_rect: Rect, content_width: f32, badge_width: f32) -> RuleRowZones {
    let left_width = RULE_ROW_LEFT_WIDTH.min(row_rect.width().max(0.0));
    let left = Rect::from_min_max(
        row_rect.left_top(),
        pos2(row_rect.left() + left_width, row_rect.bottom()),
    );
    let actions_width = RULE_ROW_ACTIONS_WIDTH.min(row_rect.width().max(0.0));
    let actions = Rect::from_min_max(
        pos2(row_rect.right() - actions_width, row_rect.top()),
        row_rect.right_bottom(),
    );
    let mid_left = left.right() + RULE_ROW_GAP;
    let max_mid_width = rule_max_mid_width(row_rect, badge_width);
    let mid_width = content_width.clamp(0.0, max_mid_width);
    let mid = Rect::from_min_max(
        pos2(mid_left, row_rect.top()),
        pos2(mid_left + mid_width, row_rect.bottom()),
    );
    // The badge follows the pattern column immediately (fixed RULE_ROW_GAP),
    // so a short pattern never leaves an artificial empty span before it. Long
    // patterns expand the middle column up to the point where the badge would
    // touch the trailing controls, then truncate with an ellipsis.
    let badge_left = mid.right() + RULE_ROW_GAP;
    let badge = Rect::from_min_max(
        pos2(
            badge_left,
            row_rect.center().y - RULE_ROW_BADGE_HEIGHT / 2.0,
        ),
        pos2(
            badge_left + badge_width,
            row_rect.center().y + RULE_ROW_BADGE_HEIGHT / 2.0,
        ),
    );
    let badge_clip = badge.expand(1.0).intersect(row_rect);
    RuleRowZones {
        left,
        mid,
        badge,
        badge_clip,
        actions,
    }
}

struct RuleMidLayout {
    compact: bool,
    compact_line: String,
    desired_width: f32,
    chip_width: f32,
    title_width: f32,
    pattern_width: f32,
    title_natural: f32,
    pattern_natural: f32,
    line_natural: f32,
}

fn plan_rule_mid(ui: &Ui, display: &RuleDisplayText, max_width: f32) -> RuleMidLayout {
    let max_width = max_width.max(0.0);
    if max_width < RULE_ROW_COMPACT_WIDTH {
        let compact_line = if display.show_pattern {
            format!("{} · {}", display.title, display.pattern)
        } else {
            display.title.clone()
        };
        let line_natural = rule_text_width(ui, &compact_line, 11.5, false);
        return RuleMidLayout {
            compact: true,
            compact_line,
            desired_width: line_natural.min(max_width),
            chip_width: 0.0,
            title_width: 0.0,
            pattern_width: 0.0,
            title_natural: 0.0,
            pattern_natural: 0.0,
            line_natural,
        };
    }

    let chip_width = rule_chip_width(ui, display.matcher_chip);
    let title_natural = rule_text_width(ui, &display.title, 12.0, false);
    let pattern_natural = if display.show_pattern {
        rule_text_width(ui, &display.pattern, 10.5, true)
    } else {
        0.0
    };
    let desired = if display.show_pattern {
        chip_width + RULE_ROW_INNER_GAP + title_natural + RULE_ROW_INNER_GAP + pattern_natural
    } else {
        chip_width + RULE_ROW_INNER_GAP + title_natural
    };
    if desired <= max_width {
        return RuleMidLayout {
            compact: false,
            compact_line: String::new(),
            desired_width: desired,
            chip_width,
            title_width: title_natural,
            pattern_width: pattern_natural,
            title_natural,
            pattern_natural,
            line_natural: 0.0,
        };
    }

    let remaining = (max_width - chip_width - RULE_ROW_INNER_GAP).max(0.0);
    let (title_width, pattern_width) = if display.show_pattern {
        let min_pattern = 60.0_f32.min(remaining * 0.5);
        let title_width = title_natural
            .min((remaining * 0.40).clamp(48.0, 220.0))
            .min((remaining - RULE_ROW_INNER_GAP - min_pattern).max(0.0));
        let pattern_width = (remaining - title_width - RULE_ROW_INNER_GAP).max(0.0);
        (title_width, pattern_width)
    } else {
        (title_natural.min(remaining), 0.0)
    };
    let desired_width = (chip_width
        + RULE_ROW_INNER_GAP
        + title_width
        + if display.show_pattern {
            RULE_ROW_INNER_GAP + pattern_width
        } else {
            0.0
        })
    .min(max_width);
    RuleMidLayout {
        compact: false,
        compact_line: String::new(),
        desired_width,
        chip_width,
        title_width,
        pattern_width,
        title_natural,
        pattern_natural,
        line_natural: 0.0,
    }
}

fn rule_label(
    ui: &mut Ui,
    text: &str,
    size: f32,
    strong: bool,
    monospace: bool,
    color: Color32,
    natural_width: f32,
    available_width: f32,
    tooltip: &str,
) {
    let mut rich = RichText::new(text).size(size).color(color);
    if strong {
        rich = rich.strong();
    }
    if monospace {
        rich = rich.monospace();
    }
    let label = egui::Label::new(rich)
        .truncate()
        .show_tooltip_when_elided(false);
    let response = ui.add(label);
    if natural_width > available_width + 0.5 {
        response.on_hover_text(tooltip);
    }
}

fn rule_row(ui: &mut Ui, index: usize, total: usize, rule: &RoutingRule) -> Option<RowAction> {
    let mut action = None;
    let enabled = rule.enabled;
    let display = rule_display_label(rule);

    let row_out = Frame::new()
        .fill(if index % 2 == 1 {
            CARD_ALT.gamma_multiply(0.45)
        } else {
            Color32::TRANSPARENT
        })
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            // Lay the three zones out inside one explicit row rectangle.
            // Deriving the middle width from `ui.available_width()` inside
            // nested layouts let the pattern label paint right up to (or
            // under) the trailing badge; fixed rects plus a 12 px gutter
            // keep the domain column visually separated from "Direct".
            let row_width = ui.available_width();
            let (row_rect, _) = ui.allocate_exact_size(vec2(row_width, 26.0), Sense::hover());
            let badge_width = rule_chip_width(ui, display.action_badge) + RULE_ROW_BADGE_SLACK;
            let max_mid_width = rule_max_mid_width(row_rect, badge_width);
            let mid_layout = plan_rule_mid(ui, &display, max_mid_width);
            let RuleRowZones {
                left: left_rect,
                mid: mid_rect,
                badge: badge_rect,
                badge_clip: badge_clip_rect,
                actions: actions_rect,
            } = rule_row_zones(row_rect, mid_layout.desired_width, badge_width);

            // 1. Order badge + interactive enable/disable checkbox.
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(left_rect)
                    .layout(Layout::left_to_right(Align::Center)),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        RichText::new(format!("#{}", index + 1))
                            .size(10.5)
                            .monospace()
                            .color(if enabled { MUTED } else { FAINT }),
                    );
                    let mut checked = enabled;
                    if ui
                        .add(egui::Checkbox::without_text(&mut checked))
                        .on_hover_text(if enabled {
                            "Disable rule"
                        } else {
                            "Enable rule"
                        })
                        .changed()
                    {
                        action = Some(RowAction::Toggle(rule.id, checked));
                    }
                },
            );

            // 2. Concise deduplicated title + matcher chip + pattern once.
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(mid_rect)
                    .layout(Layout::left_to_right(Align::Center)),
                |ui| {
                    ui.set_clip_rect(mid_rect.intersect(ui.clip_rect()));
                    ui.spacing_mut().item_spacing.x = RULE_ROW_INNER_GAP;
                    let title_color = if enabled { TEXT } else { FAINT };
                    if mid_layout.compact {
                        rule_label(
                            ui,
                            &mid_layout.compact_line,
                            11.5,
                            false,
                            false,
                            title_color,
                            mid_layout.line_natural,
                            mid_rect.width(),
                            display.tooltip.as_str(),
                        );
                        return;
                    }

                    ui.allocate_ui_with_layout(
                        vec2(mid_layout.chip_width, 22.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            chip(ui, display.matcher_chip, MUTED);
                        },
                    );
                    if display.show_pattern {
                        ui.allocate_ui_with_layout(
                            vec2(mid_layout.title_width, 26.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                rule_label(
                                    ui,
                                    display.title.as_str(),
                                    12.0,
                                    true,
                                    false,
                                    title_color,
                                    mid_layout.title_natural,
                                    mid_layout.title_width,
                                    display.tooltip.as_str(),
                                );
                            },
                        );
                        ui.allocate_ui_with_layout(
                            vec2(mid_layout.pattern_width, 26.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                rule_label(
                                    ui,
                                    display.pattern.as_str(),
                                    10.5,
                                    false,
                                    true,
                                    if enabled { MUTED } else { FAINT },
                                    mid_layout.pattern_natural,
                                    mid_layout.pattern_width,
                                    display.tooltip.as_str(),
                                );
                            },
                        );
                    } else {
                        ui.allocate_ui_with_layout(
                            vec2(mid_layout.title_width, 26.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                rule_label(
                                    ui,
                                    display.title.as_str(),
                                    12.0,
                                    true,
                                    false,
                                    title_color,
                                    mid_layout.title_natural,
                                    mid_layout.title_width,
                                    display.tooltip.as_str(),
                                );
                            },
                        );
                    }
                },
            );

            // 3. Action badge in its own non-clipping slot, followed by the
            // right-aligned reorder/edit/delete controls.
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(badge_rect)
                    .layout(Layout::left_to_right(Align::Center)),
                |ui| {
                    ui.set_clip_rect(badge_clip_rect.intersect(ui.clip_rect()));
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let _ = chip_response(
                        ui,
                        display.action_badge,
                        if enabled {
                            action_color(rule.action)
                        } else {
                            FAINT
                        },
                    );
                },
            );
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(actions_rect)
                    .layout(Layout::right_to_left(Align::Center)),
                |ui| {
                    ui.set_clip_rect(actions_rect.expand(2.0).intersect(ui.clip_rect()));
                    ui.spacing_mut().item_spacing.x = RULE_ROW_ICON_GAP;
                    if ui
                        .add(row_icon_button(TRASH, RED))
                        .on_hover_text("Delete rule")
                        .clicked()
                    {
                        action = Some(RowAction::Delete(rule.id));
                    }
                    if ui
                        .add(row_icon_button(WRENCH, MUTED))
                        .on_hover_text("Edit rule")
                        .clicked()
                    {
                        action = Some(RowAction::Edit(index));
                    }
                    if ui
                        .add_enabled(index + 1 < total, row_icon_button(ARROW_DOWN, MUTED))
                        .on_hover_text("Move down")
                        .clicked()
                    {
                        action = Some(RowAction::MoveDown(index));
                    }
                    if ui
                        .add_enabled(index > 0, row_icon_button(ARROW_UP, MUTED))
                        .on_hover_text("Move up")
                        .clicked()
                    {
                        action = Some(RowAction::MoveUp(index));
                    }
                },
            );
        });

    let rect = row_out.response.rect;
    if row_out.response.hovered() {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(6),
            Color32::from_rgba_unmultiplied(96, 165, 250, 12),
        );
    }
    if index + 1 < total {
        ui.painter().line_segment(
            [
                egui::pos2(rect.left() + 4.0, rect.bottom()),
                egui::pos2(rect.right() - 4.0, rect.bottom()),
            ],
            Stroke::new(1.0, BORDER.gamma_multiply(0.55)),
        );
    }

    action
}

fn row_icon_button(icon: &'static str, color: Color32) -> egui::Button<'static> {
    // Leave fill/stroke unset so egui's native hover state supplies the
    // highlight frame; frame_when_inactive(false) keeps idle rows clean.
    egui::Button::new(RichText::new(icon).size(11.5).color(color))
        .frame(true)
        .frame_when_inactive(false)
        .corner_radius(CornerRadius::same(6))
        .min_size(vec2(28.0, 28.0))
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

            if editor.match_type.is_process() && !editor.running_apps_queried {
                editor.running_apps = Some(crate::core::process_lookup::list_running_processes());
                editor.running_apps_queried = true;
            }
            field_label(ui, "PATTERN");
            let pattern = text_input(ui, &mut editor.pattern, editor.match_type.placeholder());
            if !editor.focus_requested {
                pattern.request_focus();
                editor.focus_requested = true;
            }
            if editor.match_type.is_process() {
                ui.add_space(5.0);
                let apps = editor.running_apps.clone().unwrap_or_default();
                egui::ComboBox::from_id_salt("routing_pick_running_app")
                    .selected_text("Pick running app")
                    .width(ui.available_width())
                    .truncate()
                    .show_ui(ui, |ui| {
                        if apps.is_empty() {
                            ui.label(
                                RichText::new("No running user applications found")
                                    .size(10.5)
                                    .color(FAINT),
                            );
                            return;
                        }
                        ScrollArea::vertical()
                            .id_salt("routing_running_apps")
                            .max_height(220.0)
                            .show(ui, |ui| {
                                for process in &apps {
                                    if ui
                                        .selectable_label(
                                            false,
                                            clean_inline(&process.display_label()),
                                        )
                                        .clicked()
                                    {
                                        editor.pattern = match editor.match_type {
                                            RuleMatchType::ProcessPath => process
                                                .path
                                                .clone()
                                                .unwrap_or_else(|| process.name.clone()),
                                            _ => process.name.clone(),
                                        };
                                        editor.error = None;
                                    }
                                }
                            });
                    })
                    .response
                    .on_hover_text(
                        "Choose from running user applications. The list is scanned only when this dialog needs it; no background polling runs.",
                    );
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
                    "\"{name}\" will stop applying immediately to the active connection."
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

    fn collect_painted_texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        let mut texts = Vec::new();
        for clipped in shapes {
            if let egui::Shape::Text(text_shape) = &clipped.shape {
                texts.push(text_shape.galley.text().to_owned());
            }
        }
        texts
    }

    fn synthetic_rule(id: u64, name: &str, pattern: &str) -> RoutingRule {
        RoutingRule {
            id,
            enabled: id % 5 != 0,
            name: name.to_owned(),
            match_type: RuleMatchType::DomainSuffix,
            pattern: pattern.to_owned(),
            action: RouteAction::ProxyIpv4Only,
        }
    }

    #[test]
    fn rule_display_deduplication_never_repeats_identical_pattern() {
        let preset = synthetic_rule(1, "Google AI · example.com", "example.com");
        let d = rule_display_label(&preset);
        assert_eq!(d.title, "Google AI");
        assert!(d.show_pattern);
        assert_eq!(d.pattern, "example.com");
        assert!(!d.title.contains("example.com"));
        assert_eq!(d.matcher_chip, "Domain suffix");
        assert_eq!(d.action_badge, "IPv4");

        let prefix_first = synthetic_rule(2, "example.com · Google AI", "example.com");
        assert_eq!(rule_display_label(&prefix_first).title, "Google AI");

        let case_dup = synthetic_rule(3, "Google AI · EXAMPLE.COM", "example.com");
        assert_eq!(rule_display_label(&case_dup).title, "Google AI");

        let identical = synthetic_rule(4, "example.com", "example.com");
        let di = rule_display_label(&identical);
        assert_eq!(di.title, "example.com");
        assert!(!di.show_pattern);

        let blank_name = synthetic_rule(5, "  ", "example.com");
        let db = rule_display_label(&blank_name);
        assert_eq!(db.title, "example.com");
        assert!(!db.show_pattern);

        let custom = synthetic_rule(6, "  Team   AI\nextra  ", "example.com");
        let dc = rule_display_label(&custom);
        assert_eq!(dc.title, "Team AI extra");
        assert!(dc.show_pattern);
        assert!(!dc.title.contains('\n'));

        let distinct = synthetic_rule(7, "Work bypass", "10.0.0.0/8");
        let dd = rule_display_label(&distinct);
        assert_eq!(dd.title, "Work bypass");
        assert!(dd.show_pattern);
        assert_eq!(dd.matcher_chip, "Domain suffix");
    }

    #[test]
    fn rules_count_badge_formats_total_and_enabled_counts() {
        assert_eq!(rules_count_badge(0, 0), "0 rules");
        assert_eq!(rules_count_badge(6, 6), "6 rules");
        assert_eq!(rules_count_badge(6, 5), "6 rules · 5 active");
        assert_eq!(rules_count_badge(1, 1), "1 rule");
        assert_eq!(rules_count_badge(1, 0), "1 rule · 0 active");
    }

    #[test]
    fn layout_breakpoint_stacks_below_threshold() {
        assert!(!use_two_column_top_grid(320.0));
        assert!(!use_two_column_top_grid(800.0));
        assert!(!use_two_column_top_grid(919.9));
        assert!(use_two_column_top_grid(920.0));
        assert!(use_two_column_top_grid(1400.0));
    }

    #[test]
    fn strategy_and_action_badges_match_expected_short_labels() {
        let strategy_labels: Vec<&str> = RouteAction::ALL
            .iter()
            .map(|action| strategy_short_label(*action))
            .collect();
        assert_eq!(
            strategy_labels,
            vec!["Proxy (auto)", "IPv4 only", "IPv6 only", "Direct", "Block"]
        );
        assert_eq!(rule_action_badge(RouteAction::ProxyAuto), "Proxy");
        assert_eq!(rule_action_badge(RouteAction::ProxyIpv4Only), "IPv4");
        assert_eq!(rule_action_badge(RouteAction::ProxyIpv6Only), "IPv6");
        assert_eq!(rule_action_badge(RouteAction::Direct), "Direct");
        assert_eq!(rule_action_badge(RouteAction::Block), "Block");
        assert_eq!(match_type_chip_label(RuleMatchType::DomainExact), "Domain");
        assert_eq!(
            match_type_chip_label(RuleMatchType::DomainKeyword),
            "Keyword"
        );
        assert_eq!(match_type_chip_label(RuleMatchType::IpCidr), "IP/CIDR");
        assert_eq!(match_type_chip_label(RuleMatchType::ProcessName), "App");
        assert_eq!(match_type_chip_label(RuleMatchType::ProcessPath), "Path");
        assert_eq!(
            match_type_chip_label(RuleMatchType::ProcessKeyword),
            "Keyword"
        );
    }

    #[test]
    fn app_rule_badge_and_add_rule_modal_fit_without_overflow_or_missing_glyphs() {
        use crate::models::ProcessIdentity;

        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.settings.routing_rules = vec![RoutingRule {
            id: 1,
            enabled: true,
            name: String::from("Example App"),
            match_type: RuleMatchType::ProcessName,
            pattern: String::from("example-app"),
            action: RouteAction::Direct,
        }];
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800.0, 616.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(crate::ui::BG)
                        .inner_margin(Margin::symmetric(16, 12)),
                )
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    show(ui, &mut state, &mut secondary);
                });
        });
        let texts = collect_painted_texts(&output.shapes);
        output.textures_delta.clear();
        assert!(
            texts.iter().any(|text| text.trim() == "App"),
            "the App rule badge must render in the rule list: {texts:?}"
        );
        assert!(
            texts.iter().all(|text| !text.contains('\u{25A1}')),
            "the App badge must not paint a missing-glyph box: {texts:?}"
        );

        let mut editor = RoutingRuleEditor::adding();
        editor.match_type = RuleMatchType::ProcessName;
        editor.pattern = String::from("example-app");
        editor.running_apps = Some(vec![
            ProcessIdentity::new("example-app", Some(String::from("/usr/bin/example-app"))),
            ProcessIdentity::new("other-app", None),
        ]);
        editor.running_apps_queried = true;
        state.routing_editor = Some(editor);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 640.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ctx| {
            show_editor_modal(ctx, &mut state);
        });
        let texts = collect_painted_texts(&output.shapes);
        let mut max_x = 0.0f32;
        let mut max_y = 0.0f32;
        for clipped in &output.shapes {
            if let egui::Shape::Text(text_shape) = &clipped.shape {
                let size = text_shape.galley.size();
                max_x = max_x.max(text_shape.pos.x + size.x);
                max_y = max_y.max(text_shape.pos.y + size.y);
            }
        }
        output.textures_delta.clear();
        assert!(
            texts.iter().any(|text| text.contains("App / Process")),
            "the process match type must be selected in the modal: {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text.trim() == "Pick running app"),
            "the on-demand running-app picker must render: {texts:?}"
        );
        assert!(
            texts.iter().all(|text| !text.contains('\u{25A1}')),
            "the process modal must not paint a missing-glyph box: {texts:?}"
        );
        assert!(
            max_x <= 1000.0 + 0.5 && max_y <= 640.0 + 0.5,
            "the process modal overflows the 1000x640 viewport: max=({max_x}, {max_y})"
        );
        assert!(
            state
                .routing_editor
                .as_ref()
                .is_some_and(|editor| editor.running_apps_queried),
            "an open process modal keeps its on-demand picker data"
        );
    }

    #[test]
    fn six_rules_render_above_the_fold_without_scrolling() {
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.settings.routing_rules.clear();
        for index in 0..6 {
            let pattern = format!("rule-{index}.example.com");
            state.settings.routing_rules.push(synthetic_rule(
                (index as u64) + 1,
                &format!("Label {index} · {pattern}"),
                &pattern,
            ));
        }

        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800.0, 616.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(crate::ui::BG)
                        .inner_margin(Margin::symmetric(16, 12)),
                )
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    show(ui, &mut state, &mut secondary);
                });
        });
        let texts = collect_painted_texts(&output.shapes);
        output.textures_delta.clear();
        for order in 1..=6 {
            let badge = format!("#{order}");
            assert!(
                texts.iter().any(|t| t.trim() == badge),
                "rule order badge {badge} must be visible above the fold without scrolling"
            );
        }
        for index in 0..6 {
            let pattern = format!("rule-{index}.example.com");
            assert!(
                texts.iter().any(|t| t.trim() == pattern),
                "pattern {pattern} must render once as visible row pattern"
            );
            let duplicated = format!("Label {index} · {pattern}");
            assert!(
                !texts.iter().any(|t| t.trim() == duplicated),
                "duplicated preset title {duplicated} must not be rendered"
            );
        }
    }

    #[test]
    fn fifty_rules_map_and_render_with_no_cap() {
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.settings.routing_rules.clear();
        for index in 0..50 {
            state.settings.routing_rules.push(synthetic_rule(
                (index as u64) + 1,
                &format!("Rule {index}"),
                &format!("host-{index}.example.com"),
            ));
        }
        let mapped: Vec<RuleDisplayText> = state
            .settings
            .routing_rules
            .iter()
            .map(rule_display_label)
            .collect();
        assert_eq!(mapped.len(), 50);
        assert_eq!(mapped[49].title, "Rule 49");

        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 3200.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(Frame::new().fill(crate::ui::BG))
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    show(ui, &mut state, &mut secondary);
                });
        });
        let texts = collect_painted_texts(&output.shapes);
        output.textures_delta.clear();
        for order in 1..=50 {
            let badge = format!("#{order}");
            assert!(
                texts.iter().any(|t| t.trim() == badge),
                "rule #{order} was not rendered"
            );
        }
    }

    fn painted_text_rects(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, Rect)> {
        shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some((
                    text.galley.text().to_owned(),
                    Rect::from_min_size(text.pos, text.galley.size()),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn rule_row_zones_reserve_a_clear_gutter_at_every_width() {
        for width in [900.0_f32, 724.0, 520.0, 360.0, 320.0] {
            let row = Rect::from_min_size(Pos2::new(10.0, 20.0), vec2(width, 26.0));
            let zones = rule_row_zones(row, 160.0, 54.0);
            assert!(row.contains_rect(zones.left), "left escaped at {width}");
            assert!(row.contains_rect(zones.mid), "middle escaped at {width}");
            assert!(row.contains_rect(zones.badge), "badge escaped at {width}");
            assert!(
                row.contains_rect(zones.actions),
                "actions escaped at {width}"
            );
            assert!(
                zones.left.right() + RULE_ROW_GAP <= zones.mid.left() + 0.001,
                "left/middle gutter collapsed at {width}: {:?}",
                zones
            );
            assert!(
                zones.mid.right() + RULE_ROW_GAP <= zones.badge.left() + 0.001,
                "pattern/badge gutter collapsed at {width}: {:?}",
                zones
            );
            assert!(
                zones.badge.right() + RULE_ROW_GAP <= zones.actions.left() + 0.001,
                "badge/actions gutter collapsed at {width}: {:?}",
                zones
            );
            assert!(
                zones.badge_clip.contains_rect(zones.badge)
                    && zones.badge.left() > zones.badge_clip.left()
                    && zones.badge.right() < zones.badge_clip.right()
                    && zones.badge.top() > zones.badge_clip.top()
                    && zones.badge.bottom() < zones.badge_clip.bottom(),
                "badge is not strictly inside its clip rect at {width}: badge {:?}, clip {:?}",
                zones.badge,
                zones.badge_clip
            );
        }
    }

    #[test]
    fn short_pattern_keeps_badge_close_and_fully_unclipped_across_widths() {
        for width in [720.0_f32, 1000.0, 1400.0] {
            let mut state = AppState::new();
            state.apply_settings(AppSettings::default());
            state.settings.routing_rules.clear();
            let mut plain = synthetic_rule(1, "example.com", "example.com");
            plain.action = RouteAction::Direct;
            state.settings.routing_rules.push(plain);

            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 760.0))),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(
                        Frame::new()
                            .fill(crate::ui::BG)
                            .inner_margin(Margin::symmetric(16, 12)),
                    )
                    .show(ctx, |ui| {
                        let mut secondary = SecondaryProxyUi::default();
                        show(ui, &mut state, &mut secondary);
                    });
            });
            let shapes = output.shapes.clone();
            output.textures_delta.clear();

            let domain = shapes
                .iter()
                .find_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) if text.galley.text().trim() == "example.com" => {
                        Some(Rect::from_min_size(text.pos, text.galley.size()))
                    }
                    _ => None,
                })
                .expect("short domain label must be painted");
            let badge = shapes
                .iter()
                .find_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text)
                        if text.galley.text().trim() == "Direct"
                            && (text.pos.y + text.galley.size().y / 2.0 - domain.center().y)
                                .abs()
                                <= 8.0 =>
                    {
                        Some((
                            Rect::from_min_size(text.pos, text.galley.size()),
                            clipped.clip_rect,
                        ))
                    }
                    _ => None,
                })
                .expect("Direct badge must be painted on the rule row");
            let (badge_rect, badge_clip) = badge;
            assert!(
                badge_clip.contains_rect(badge_rect)
                    && badge_rect.left() > badge_clip.left()
                    && badge_rect.right() < badge_clip.right()
                    && badge_rect.top() > badge_clip.top()
                    && badge_rect.bottom() < badge_clip.bottom(),
                "badge text touches its clip at width {width}: rect {badge_rect:?}, clip {badge_clip:?}"
            );

            let gap = badge_rect.left() - domain.right();
            assert!(
                gap >= 0.0 && gap <= RULE_ROW_GAP + 10.0,
                "short pattern left a broken gap of {gap} px at width {width}"
            );
        }
    }

    #[test]
    fn long_domain_and_title_never_touch_the_action_badge() {
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.settings.routing_rules.clear();
        let mut plain = synthetic_rule(1, "example.com", "example.com");
        plain.action = RouteAction::Direct;
        let mut long = synthetic_rule(
            2,
            "Long descriptive rule label",
            "a-very-long-domain-name-for-layout-testing.example.com",
        );
        long.action = RouteAction::Direct;
        state.settings.routing_rules.push(plain);
        state.settings.routing_rules.push(long);

        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 760.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(crate::ui::BG)
                        .inner_margin(Margin::symmetric(16, 12)),
                )
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    show(ui, &mut state, &mut secondary);
                });
        });
        let rects = painted_text_rects(&output.shapes);
        output.textures_delta.clear();

        let badge_near = |y: f32| {
            rects
                .iter()
                .find(|(text, rect)| text.trim() == "Direct" && (rect.center().y - y).abs() <= 8.0)
                .expect("Direct badge must be painted on the rule row")
        };
        let domain = rects
            .iter()
            .find(|(text, _)| text.trim() == "example.com")
            .expect("domain label must be painted");
        let badge = badge_near(domain.1.center().y);
        assert!(
            domain.1.right() + RULE_ROW_GAP <= badge.1.left() + 0.001,
            "domain {:?} touches Direct badge {:?}",
            domain.1,
            badge.1
        );
        let title = rects
            .iter()
            .find(|(text, _)| text.trim().starts_with("Long descriptive"))
            .expect("rule title must be painted");
        let badge = badge_near(title.1.center().y);
        assert!(
            title.1.right() + RULE_ROW_GAP <= badge.1.left() + 0.001,
            "title {:?} touches Direct badge {:?}",
            title.1,
            badge.1
        );
        for (text, rect) in &rects {
            if text.contains("a-very-long") {
                assert!(
                    rect.right() + RULE_ROW_GAP <= badge.1.left() + 0.001,
                    "pattern label {text:?} {:?} touches Direct badge {:?}",
                    rect,
                    badge.1
                );
            }
        }
    }
}
