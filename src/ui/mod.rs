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

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Order, Response,
    RichText, Sense, Stroke, StrokeKind, TextStyle, Ui, vec2,
};

pub use egui_phosphor::regular::{
    ARROW_CLOCKWISE, ARROW_DOWN, ARROW_UP, CHART_LINE, CHECK, CLIPBOARD_TEXT, COPY, GEAR, GLOBE,
    HOUSE, LIGHTNING, MAGNIFYING_GLASS, PLUS, POWER, SHIELD_CHECK, TERMINAL_WINDOW, TRASH, WARNING,
    WRENCH, X,
};

use crate::core::system_proxy::{SystemProxyAction, SystemProxyController, SystemProxyEvent};
use crate::core::xray_engine::{EngineEvent, EngineHandle};
use crate::models::{AppState, ConnectionStatus, LogLevel, Page, Protocol, SOCKS5_PORT, ToastKind};

pub mod dashboard;
pub mod logs;
pub mod profiles;
pub mod settings;
pub mod tools;

/// Deep slate app background (#0E1219).
pub const BG: Color32 = Color32::from_rgb(14, 18, 25);
/// Top navigation bar surface.
pub const NAV: Color32 = Color32::from_rgb(11, 15, 22);
/// Elevated card surface (#151B24).
pub const CARD: Color32 = Color32::from_rgb(21, 27, 36);
/// Raised surface for hovered / selected rows.
pub const CARD_ALT: Color32 = Color32::from_rgb(29, 38, 51);
/// Text field and chart well surface.
pub const INPUT: Color32 = Color32::from_rgb(11, 16, 24);
/// 1px card border (#222B38).
pub const BORDER: Color32 = Color32::from_rgb(34, 43, 56);
/// Soft border for the top bar.
pub const BORDER_SOFT: Color32 = Color32::from_rgb(26, 35, 47);
/// Primary text.
pub const TEXT: Color32 = Color32::from_rgb(235, 240, 248);
/// Muted text.
pub const MUTED: Color32 = Color32::from_rgb(143, 155, 173);
pub const FAINT: Color32 = Color32::from_rgb(89, 103, 123);
/// Primary blue (#3B82F6).
pub const ACCENT: Color32 = Color32::from_rgb(59, 130, 246);
/// Bright blue for text on dark surfaces.
pub const ACCENT_BRIGHT: Color32 = Color32::from_rgb(96, 165, 250);
/// Upload cyan (#38BDF8).
pub const CYAN: Color32 = Color32::from_rgb(56, 189, 248);
/// Connected / download emerald (#10B981).
pub const GREEN: Color32 = Color32::from_rgb(16, 185, 129);
pub const AMBER: Color32 = Color32::from_rgb(251, 191, 36);
pub const RED: Color32 = Color32::from_rgb(248, 113, 113);
pub const PURPLE: Color32 = Color32::from_rgb(167, 139, 250);
/// Rust-orange brand accent (#EA580C).
pub const ORANGE: Color32 = Color32::from_rgb(234, 88, 12);
/// Terminal surface.
pub const TERMINAL: Color32 = Color32::from_rgb(10, 14, 20);

/// Consistent card geometry.
pub const CARD_RADIUS: u8 = 10;
pub const CARD_PADDING: i8 = 14;

/// Height of the top navigation bar in pixels.
pub const TOP_BAR_HEIGHT: f32 = 56.0;

/// Delay before retrying a failed desktop-proxy restore.
const SYSTEM_PROXY_RESTORE_RETRY: Duration = Duration::from_secs(5);

/// The eframe application. All durable widget state lives in [`AppState`].
pub struct NetrustApp {
    state: AppState,
    engine: EngineHandle,
    system_proxy: Option<SystemProxyController>,
    system_proxy_applied: bool,
    system_proxy_pending: Option<(u64, SystemProxyAction)>,
    system_proxy_retry_at: Option<Instant>,
}

impl NetrustApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_style(&cc.egui_ctx);
        let mut state = AppState::new();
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
                "No profiles.json yet; using starter profiles",
            ),
            Err(error) => state.push_log(
                LogLevel::Error,
                "PROFILES",
                format!("Could not load profiles: {error}"),
            ),
        }
        match crate::storage::load_settings() {
            Ok(Some(settings)) => {
                let saved = settings.save_sudo_password && !settings.saved_sudo_password.is_empty();
                state.apply_settings(settings);
                state.push_log(
                    LogLevel::Info,
                    "SETTINGS",
                    if saved {
                        "Loaded settings; a saved sudo password is available"
                    } else {
                        "Loaded settings; no sudo password is saved"
                    },
                );
            }
            Ok(None) => state.push_log(
                LogLevel::Debug,
                "SETTINGS",
                "No settings.json yet; sudo password is not saved",
            ),
            Err(error) => state.push_log(
                LogLevel::Error,
                "SETTINGS",
                format!("Could not load settings: {error}"),
            ),
        }
        let engine = EngineHandle::spawn();
        state.push_log(
            LogLevel::Debug,
            "CORE",
            "Background engine thread initializing",
        );
        let system_proxy = match SystemProxyController::new() {
            Ok(controller) => Some(controller),
            Err(error) => {
                state.push_log(
                    LogLevel::Error,
                    "SYSTEM",
                    format!("Could not start system proxy worker: {error}"),
                );
                None
            }
        };
        Self {
            state,
            engine,
            system_proxy,
            system_proxy_applied: false,
            system_proxy_pending: None,
            system_proxy_retry_at: None,
        }
    }

    fn consume_clipboard_paste(&mut self, ctx: &egui::Context) {
        if !self.state.clipboard_import_pending {
            return;
        }
        let pasted = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Paste(text) if !text.trim().is_empty() => Some(text.clone()),
                _ => None,
            })
        });
        if let Some(text) = pasted
            && self.state.complete_clipboard_import(&text)
        {
            persist_profiles(&mut self.state);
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
                EngineEvent::Connected => {
                    self.state.mark_connected();
                    self.state.notify(ToastKind::Success, "Tunnel connected");
                }
                EngineEvent::Disconnected => self.state.mark_disconnected(),
                EngineEvent::SudoAuthFailed => {
                    self.state.handle_sudo_auth_failed();
                    persist_settings_quiet(&mut self.state);
                }
                EngineEvent::Failed(message) => self.state.mark_failed(message),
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
        ctx.request_repaint();
    }

    fn dispatch_pending(&mut self) {
        if self.state.take_pending_disconnect() && !self.engine.disconnect() {
            self.state.push_log(
                LogLevel::Warn,
                "CORE",
                "Engine command queue is full; press STOP again",
            );
            self.state
                .notify(ToastKind::Warning, "Engine is busy; try again");
        }
        if let Some(request) = self.state.take_pending_connection()
            && !self
                .engine
                .connect(request.profile, request.mode, request.sudo_password)
        {
            self.state
                .mark_failed(String::from("Engine command queue is full"));
        }
        if let Some(request) = self.state.take_pending_probe() {
            let retry = request.clone();
            if !self.engine.probe(request) {
                self.state.fail_probe_request(&retry);
            }
        }
    }

    fn sync_system_proxy(&mut self) {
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
                match controller.enable(SOCKS5_PORT, SOCKS5_PORT) {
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
}

/// Save settings after an explicit user action.
pub(crate) fn persist_settings(state: &mut AppState) -> bool {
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

/// Clear a rejected password on disk without replacing the auth-failure toast.
pub(crate) fn persist_settings_quiet(state: &mut AppState) {
    if let Err(error) = crate::storage::save_settings(&state.settings) {
        state.push_log(
            LogLevel::Error,
            "SETTINGS",
            format!("Could not save cleared settings: {error}"),
        );
    }
}

/// Save the profile list after an explicit add, edit, delete, or import.
pub(crate) fn persist_profiles(state: &mut AppState) {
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

impl eframe::App for NetrustApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_engine_events(&ctx);
        self.state.tick();
        self.dispatch_pending();
        self.consume_clipboard_paste(&ctx);

        top_nav(ui, &mut self.state);

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG))
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::symmetric(16, 0))
                    .show(ui, |ui| {
                        if self.state.page == Page::Home {
                            ui.add_space(12.0);
                            dashboard::show(ui, &mut self.state);
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("main_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.add_space(18.0);
                                    match self.state.page {
                                        Page::Profiles => profiles::show(ui, &mut self.state),
                                        Page::Tools => tools::show(ui, &mut self.state),
                                        Page::Logs => logs::show(ui, &mut self.state),
                                        Page::Settings => settings::show(ui, &mut self.state),
                                        Page::Home => {}
                                    }
                                    ui.add_space(24.0);
                                });
                        }
                    });
            });

        profiles::show_editor_modal(&ctx, &mut self.state);
        profiles::show_delete_modal(&ctx, &mut self.state);
        settings::show_sudo_modal(&ctx, &mut self.state);
        toast(&ctx, &self.state);

        self.dispatch_pending();
        self.drain_engine_events(&ctx);
        self.sync_system_proxy();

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

        if self.state.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(toast) = &self.state.toast {
            // Wake exactly when the toast expires instead of polling at 10 Hz.
            ctx.request_repaint_after(toast.until.saturating_duration_since(Instant::now()));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Dropping the controller sends a shutdown request, joins its worker,
        // and lets the guard restore the desktop snapshot before exit.
        self.system_proxy = None;
        self.engine.shutdown();
    }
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

fn top_nav(ui: &mut Ui, state: &mut AppState) {
    egui::Panel::top("top_bar")
        .exact_size(TOP_BAR_HEIGHT)
        .frame(
            Frame::new()
                .fill(NAV)
                .stroke(Stroke::new(1.0, BORDER_SOFT))
                .inner_margin(Margin::symmetric(18, 10)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                brand(ui);
                ui.add_space(24.0);
                for page in Page::ALL {
                    if nav_tab(ui, page, state.page).clicked() {
                        state.page = page;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    status_badge(ui, state.status);
                });
            });
        });
}

fn brand(ui: &mut Ui) {
    let (badge, response) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
    let rect = badge.shrink(1.0);
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(9), CARD);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0, Color32::from_rgb(42, 52, 68)),
        StrokeKind::Inside,
    );

    let point = |x: f32, y: f32| rect.min + vec2(x, y);
    painter.add(egui::Shape::line(
        vec![
            point(8.0, 27.0),
            point(8.0, 9.0),
            point(26.0, 27.0),
            point(26.0, 9.0),
        ],
        Stroke::new(2.4, ACCENT),
    ));
    painter.add(egui::Shape::line(
        vec![
            point(11.5, 26.0),
            point(11.5, 12.0),
            point(23.5, 24.0),
            point(23.5, 10.0),
        ],
        Stroke::new(1.1, ORANGE.gamma_multiply(0.9)),
    ));
    painter.rect_filled(
        egui::Rect::from_min_size(rect.min + vec2(24.0, 27.0), vec2(6.0, 2.0)),
        CornerRadius::same(1),
        ORANGE,
    );

    ui.add_space(3.0);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.label(RichText::new("NetRust").size(15.5).strong().color(TEXT));
        ui.label(
            RichText::new("PRIVATE NETWORK")
                .size(8.5)
                .strong()
                .color(FAINT),
        );
    });
    response.on_hover_text("NetRust native tunnel client");
}

fn nav_icon(page: Page) -> &'static str {
    match page {
        Page::Home => HOUSE,
        Page::Profiles => GLOBE,
        Page::Tools => WRENCH,
        Page::Logs => TERMINAL_WINDOW,
        Page::Settings => GEAR,
    }
}

fn nav_tab(ui: &mut Ui, page: Page, current: Page) -> Response {
    let selected = page == current;
    let fill = if selected {
        ACCENT.gamma_multiply(0.14)
    } else {
        Color32::TRANSPARENT
    };
    let color = if selected { ACCENT_BRIGHT } else { MUTED };
    let stroke = if selected {
        Stroke::new(1.0, ACCENT.gamma_multiply(0.38))
    } else {
        Stroke::NONE
    };
    let label = format!("{}  {}", nav_icon(page), page.label());
    ui.add(
        egui::Button::new(RichText::new(label).size(12.0).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(84.0, 32.0)),
    )
}

fn status_badge(ui: &mut Ui, status: ConnectionStatus) {
    let color = status_color(status);
    let (icon, text) = match status {
        ConnectionStatus::Disconnected => (POWER, status.label()),
        ConnectionStatus::Connecting => (LIGHTNING, status.label()),
        ConnectionStatus::Connected => (SHIELD_CHECK, status.label()),
    };
    Frame::new()
        .fill(color.gamma_multiply(0.11))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.34)))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(12, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(icon).size(13.0).color(color));
                ui.label(RichText::new(text).size(11.0).strong().color(color));
            });
        });
}

pub fn status_color(status: ConnectionStatus) -> Color32 {
    match status {
        ConnectionStatus::Disconnected => FAINT,
        ConnectionStatus::Connecting => AMBER,
        ConnectionStatus::Connected => GREEN,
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
pub fn icon_text(icon: &str, text: &str) -> String {
    format!("{icon}  {text}")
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
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.set_min_width(232.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(MAGNIFYING_GLASS).size(13.0).color(FAINT));
                ui.add(
                    egui::TextEdit::singleline(value)
                        .hint_text(hint)
                        .desired_width(f32::INFINITY)
                        .frame(egui::Frame::NONE)
                        .margin(Margin::ZERO)
                        .font(TextStyle::Body),
                )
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

pub fn chip(ui: &mut Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.25)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.0).color(color));
        });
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
