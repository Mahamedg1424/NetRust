//! Tools page: host checker, bulk link tester, platform-aware TUN control,
//! and the NetMod-compatible payload generator.

use std::sync::mpsc::{self, TryRecvError};
use std::time::Duration;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, Rect, Response, RichText,
    Stroke, Ui, vec2,
};

use crate::core::bulk_tester::{
    self, BulkEntry, BulkTestEvent, BulkTestHandle, BulkTestOptions, ProbeStatus,
};
use crate::models::{
    AppState, ConnectionMode, ConnectionStatus, HostCheckMode, HostCheckResult, Profile,
};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, ARROW_DOWN, ARROW_UP, BORDER, CARD_ALT,
    CLIPBOARD_TEXT, COPY, CYAN, FAINT, FLAG_HEIGHT, FLAG_WIDTH, FOLDER, GLOBE, GREEN, INPUT,
    LIGHTNING, MAGNIFYING_GLASS, MUTED, RED, SHIELD_CHECK, TERMINAL, TERMINAL_WINDOW, TEXT, TRASH,
    WARNING, WRENCH, X, card, chip, field_label, icon_text, page_heading_with_icon,
    paint_country_flag, persist_settings, secondary_button, speed_label, text_input,
    tun_privilege_hint, tun_privilege_label,
};

pub(crate) fn show(ui: &mut Ui, state: &mut AppState, bulk: &mut BulkToolsUi) {
    egui::ScrollArea::vertical()
        .id_salt("tools_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            show_inner(ui, state, bulk);
            ui.add_space(12.0);
        });
}

/// Tools sub-pages. Only one card renders at a time so the page never
/// stacks the bulk tester, host checker, and payload generator into a
/// single clipped scroll column at the minimum window height.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ToolsTab {
    #[default]
    Bulk,
    Host,
    Payload,
}

impl ToolsTab {
    const ALL: [Self; 3] = [Self::Bulk, Self::Host, Self::Payload];

    fn label(self) -> &'static str {
        match self {
            Self::Bulk => "Bulk Tester & Importer",
            Self::Host => "Host & DNS Probe",
            Self::Payload => "Payload Generator",
        }
    }
}

fn tools_tab_button(ui: &mut Ui, tab: ToolsTab, selected: bool) -> Response {
    let (fill, color, stroke) = if selected {
        (
            ACCENT.gamma_multiply(0.20),
            TEXT,
            Stroke::new(1.0, ACCENT_BRIGHT),
        )
    } else {
        (CARD_ALT, MUTED, Stroke::new(1.0, BORDER))
    };
    ui.add(
        egui::Button::new(RichText::new(tab.label()).size(11.5).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(0.0, 30.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn show_inner(ui: &mut Ui, state: &mut AppState, bulk: &mut BulkToolsUi) {
    page_heading_with_icon(
        ui,
        WRENCH,
        "Tools",
        "Validate routing, switch TUN mode, compose payloads, and bulk-test server links.",
    );
    ui.add_space(12.0);
    let mut tab_clicked: Option<ToolsTab> = None;
    ui.horizontal(|ui| {
        for tab in ToolsTab::ALL {
            if tools_tab_button(ui, tab, bulk.tab == tab).clicked() {
                tab_clicked = Some(tab);
            }
        }
    });
    if let Some(tab) = tab_clicked {
        bulk.tab = tab;
    }
    ui.add_space(12.0);
    match bulk.tab {
        ToolsTab::Bulk => bulk_tester_card(ui, state, bulk),
        ToolsTab::Host => host_checker_card(ui, state),
        ToolsTab::Payload => payload_card(ui, state),
    }
    ui.add_space(16.0);
    tun_card(ui, state);
}

/// Platform-aware TUN control.
///
/// The card names the virtual adapter and the privilege model of the OS that
/// is actually running, and it switches the routing mode instead of letting a
/// TUN start fail after the click. The action is disabled while a tunnel is
/// live, with the reason on hover.
fn tun_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(SHIELD_CHECK).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "TUN MODE");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, platform_badge(), FAINT);
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Virtual adapter")
                .size(18.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Route every system flow through the tunnel instead of the loopback proxy.",
            )
            .size(11.5)
            .color(MUTED),
        );
        ui.add_space(10.0);
        tun_fact(ui, "DEVICE", crate::core::tun_mode::TUN_NAME);
        tun_fact(ui, "PRIVILEGE", tun_privilege_label());
        tun_fact(ui, "ROUTING", state.mode.label());
        ui.add_space(10.0);

        let can_switch =
            state.status == ConnectionStatus::Disconnected && state.sudo_prompt.is_none();
        let tun_enabled = state.mode == ConnectionMode::Tun;
        let label = if tun_enabled {
            icon_text(GLOBE, "Switch to Proxy mode")
        } else {
            icon_text(SHIELD_CHECK, "Enable TUN mode")
        };
        let full_width = ui.available_width();
        let button = ui.add_enabled(
            can_switch,
            egui::Button::new(
                RichText::new(label)
                    .size(12.0)
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(ACCENT)
            .stroke(Stroke::new(1.0, ACCENT_BRIGHT))
            .corner_radius(CornerRadius::same(8))
            .min_size(vec2(full_width, 34.0)),
        );
        let button = if can_switch {
            button.on_hover_text(if tun_enabled {
                "Use the local SOCKS5 / HTTP listener again"
            } else {
                "Route all system traffic through the virtual adapter on the next START"
            })
        } else {
            button.on_disabled_hover_text("Stop the connection before changing the routing mode")
        };
        if button.clicked() {
            state.set_mode(if tun_enabled {
                ConnectionMode::Proxy
            } else {
                ConnectionMode::Tun
            });
            persist_settings(state);
        }
        ui.add_space(8.0);
        ui.label(RichText::new(tun_privilege_hint()).size(10.0).color(FAINT));
    });
}

/// One `LABEL  value` row with the value truncated and revealed on hover.
fn tun_fact(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(70.0, 16.0),
            Layout::left_to_right(Align::Center),
            |ui| field_label(ui, label),
        );
        ui.add(
            egui::Label::new(RichText::new(value).monospace().size(10.5).color(TEXT)).truncate(),
        )
        .on_hover_text(value);
    });
}

/// Platform badge for the TUN card: the adapter and privilege model differ per
/// OS, so the label has to come from the compiled target, not a constant.
fn platform_badge() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "WINDOWS · WINTUN"
    }
    #[cfg(target_os = "linux")]
    {
        "LINUX"
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        "UNSUPPORTED"
    }
}

fn host_checker_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(MAGNIFYING_GLASS)
                    .size(11.0)
                    .color(ACCENT_BRIGHT),
            );
            field_label(ui, "HOST CHECKER");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, "HTTP / SNI", FAINT);
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Probe a host")
                .size(18.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new("Send a request directly or through the active proxy.")
                .size(11.5)
                .color(MUTED),
        );
        ui.add_space(10.0);

        field_label(ui, "URL OR SNI");
        text_input(
            ui,
            &mut state.host_check.target,
            "https://example.com or example.com",
        );
        ui.add_space(9.0);
        field_label(ui, "ROUTE");
        let mut next_mode = state.host_check.mode;
        ui.horizontal(|ui| {
            // Subtract the gap between the two buttons; using a hardcoded 8 px
            // reserve left the pair one pixel wider than the column.
            let spacing = ui.spacing().item_spacing.x;
            let width = ((ui.available_width() - spacing) * 0.5).max(80.0);
            if route_button(
                ui,
                width,
                icon_text(GLOBE, "Direct"),
                next_mode == HostCheckMode::Direct,
            )
            .on_hover_text("Send the probe straight to the host, bypassing the tunnel")
            .clicked()
            {
                next_mode = HostCheckMode::Direct;
            }
            if route_button(
                ui,
                width,
                icon_text(SHIELD_CHECK, "Active Proxy"),
                next_mode == HostCheckMode::ActiveProxy,
            )
            .on_hover_text("Send the probe through the active tunnel and listener")
            .clicked()
            {
                next_mode = HostCheckMode::ActiveProxy;
            }
        });
        if next_mode != state.host_check.mode {
            state.host_check.mode = next_mode;
            state.host_check.result = None;
            state.host_check.error = None;
        }
        ui.add_space(10.0);

        let checking = state.host_check.checking;
        let mut run_check = false;
        ui.add_enabled_ui(!checking, |ui| {
            let label = if checking {
                icon_text(ARROW_CLOCKWISE, "Checking...")
            } else {
                icon_text(MAGNIFYING_GLASS, "Check Host")
            };
            if action_button(ui, &label, ACCENT).clicked() {
                run_check = true;
            }
        });
        if run_check {
            state.start_host_check();
        }
        if checking {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Resolving route and waiting for headers...")
                        .size(11.5)
                        .color(AMBER),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    // The 5 s deadline is short, but a stuck TLS handshake
                    // should still be cancellable instead of forcing a wait.
                    if secondary_button(ui, icon_text(crate::ui::X, "Cancel")).clicked() {
                        state.cancel_host_check();
                    }
                });
            });
        }

        ui.add_space(12.0);
        if let Some(result) = &state.host_check.result {
            result_panel(ui, result);
        } else if let Some(error) = &state.host_check.error {
            Frame::new()
                .fill(RED.gamma_multiply(0.07))
                .stroke(Stroke::new(1.0, RED.gamma_multiply(0.28)))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(RichText::new(error.as_str()).size(11.5).color(RED));
                });
        } else {
            Frame::new()
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("The HTTP status and response headers will appear here.")
                            .size(11.0)
                            .color(FAINT),
                    );
                });
        }
    });
}

fn result_panel(ui: &mut Ui, result: &HostCheckResult) {
    let status_color = if (200..300).contains(&result.status) {
        GREEN
    } else if (300..400).contains(&result.status) {
        AMBER
    } else {
        RED
    };
    Frame::new()
        .fill(CARD_ALT)
        .stroke(Stroke::new(1.0, status_color.gamma_multiply(0.32)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(13))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                chip(ui, &result.status_text, status_color);
                ui.label(
                    RichText::new(format!("{} ms", result.elapsed_ms))
                        .monospace()
                        .size(10.5)
                        .color(MUTED),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    chip(ui, result.mode.label(), ACCENT_BRIGHT);
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(result.target.as_str())
                    .monospace()
                    .size(10.0)
                    .color(FAINT),
            );
            ui.add_space(8.0);
            field_label(ui, "RESPONSE");
            ui.add_space(3.0);

            // Full status line plus every header, wrapped and scrollable, so a
            // long `set-cookie` or `content-security-policy` is never clipped.
            let mut raw = format!("HTTP {} {}\n", result.status, result.status_text);
            for (name, value) in &result.headers {
                raw.push_str(name);
                raw.push_str(": ");
                raw.push_str(value);
                raw.push('\n');
            }
            Frame::new()
                .fill(TERMINAL)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("host_check_response")
                        .auto_shrink([false, false])
                        .max_height(260.0)
                        .show(ui, |ui| {
                            ui.set_min_height(150.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(raw).monospace().size(10.5).color(GREEN),
                                )
                                .selectable(true)
                                .wrap(),
                            );
                        });
                });
        });
}

fn payload_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(TERMINAL_WINDOW)
                    .size(11.0)
                    .color(ACCENT_BRIGHT),
            );
            field_label(ui, "PAYLOAD GENERATOR");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, "NETMOD STYLE", FAINT);
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Custom HTTP payload")
                .size(18.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new("Build a [crlf] payload for HTTP header injection.")
                .size(11.5)
                .color(MUTED),
        );
        ui.add_space(10.0);

        field_label(ui, "ONLINE HOST");
        text_input(ui, &mut state.payload.host, "example.com");
        ui.add_space(8.0);
        field_label(ui, "HEADERS");
        // A real two-column grid keeps the four checkboxes aligned row by row
        // instead of relying on two independent top-down stacks.
        ui.columns(2, |columns| {
            columns[0].spacing_mut().item_spacing.y = 8.0;
            columns[1].spacing_mut().item_spacing.y = 8.0;
            columns[0].checkbox(&mut state.payload.keep_alive, "Keep-Alive");
            columns[1].checkbox(&mut state.payload.online_host, "Online Host");
            columns[0].checkbox(&mut state.payload.forward_host, "Forward Host");
            columns[1].checkbox(&mut state.payload.split, "Split");
        });
        ui.add_space(10.0);

        let preview = state.payload.generate();
        Frame::new()
            .fill(TERMINAL)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(
                    egui::Label::new(
                        RichText::new(preview.as_str())
                            .monospace()
                            .size(10.0)
                            .color(GREEN),
                    )
                    .selectable(true)
                    .wrap(),
                );
            });
        ui.add_space(10.0);
        let mut copy = false;
        let mut apply = false;
        // Two half-width actions that subtract the gap between them, so the
        // narrow column never overflows by the item spacing.
        let width = ((ui.available_width() - ui.spacing().item_spacing.x) * 0.5).max(110.0);
        ui.horizontal(|ui| {
            let copy_response = ui.add_sized(
                vec2(width, 32.0),
                egui::Button::new(
                    RichText::new(icon_text(COPY, "Copy Payload"))
                        .size(11.0)
                        .color(TEXT),
                )
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(7)),
            );
            if copy_response
                .on_hover_text("Copy this payload to the clipboard")
                .clicked()
            {
                copy = true;
            }
            // Applying writes into the selected profile, so the action is
            // disabled (with an explanation) when nothing is selected.
            let has_selection = state.selected_profile_id.is_some();
            let apply_response = ui.add_enabled(
                has_selection,
                egui::Button::new(
                    RichText::new(icon_text(WRENCH, "Apply"))
                        .size(11.0)
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(ACCENT)
                .stroke(Stroke::new(1.0, ACCENT_BRIGHT))
                .corner_radius(CornerRadius::same(7))
                .min_size(vec2(width, 32.0)),
            );
            let apply_response = if has_selection {
                apply_response.on_hover_text("Write this payload into the selected profile")
            } else {
                apply_response
                    .on_disabled_hover_text("Select a saved profile before applying a payload")
            };
            if apply_response.clicked() {
                apply = true;
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} chars", preview.chars().count()))
                    .size(10.0)
                    .color(FAINT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(
                    ui,
                    if state.payload.split {
                        "SPLIT"
                    } else {
                        "SINGLE"
                    },
                    CYAN,
                );
            });
        });
        if copy {
            ui.ctx().copy_text(preview.clone());
            state.notify(
                crate::models::ToastKind::Success,
                "Payload copied to clipboard",
            );
        }
        if apply {
            match state.apply_custom_payload(preview.clone()) {
                Ok(name) => {
                    crate::ui::persist_profiles(state);
                    state.notify(
                        crate::models::ToastKind::Success,
                        format!("Payload applied to {name}"),
                    );
                }
                Err(error) => state.notify(crate::models::ToastKind::Warning, error),
            }
        }
    });
}

fn route_button(ui: &mut Ui, width: f32, label: String, selected: bool) -> Response {
    let fill = if selected { ACCENT } else { CARD_ALT };
    let color = if selected { Color32::WHITE } else { MUTED };
    let stroke = if selected {
        Stroke::new(1.0, ACCENT_BRIGHT)
    } else {
        Stroke::new(1.0, BORDER)
    };
    ui.add_sized(
        vec2(width, 34.0),
        egui::Button::new(RichText::new(label).size(12.0).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(8)),
    )
}

fn action_button(ui: &mut Ui, label: &str, color: Color32) -> Response {
    ui.add_sized(
        vec2(ui.available_width(), 38.0),
        egui::Button::new(
            RichText::new(label)
                .size(12.5)
                .strong()
                .color(Color32::WHITE),
        )
        .fill(color)
        .stroke(Stroke::new(1.0, color.gamma_multiply(1.2)))
        .corner_radius(CornerRadius::same(8)),
    )
}

/// UI state for the Bulk Server Tester.
///
/// Worker handles and event receivers stay on the desktop side so
/// netrust-core models keeps its documented dependency boundary.
pub(crate) struct BulkToolsUi {
    /// Selected sub-tab; kept here so it survives page switches.
    tab: ToolsTab,
    input: String,
    show_input: bool,
    deduplicate: bool,
    measure_download: bool,
    max_ping_ms: u32,
    group: String,
    entries: Vec<BulkEntry>,
    /// First `bulk_tester::MAX_BULK_ERROR_DETAILS` diagnostics.
    errors: Vec<String>,
    /// Exact invalid-line count, including diagnostics beyond the retained cap.
    errors_total: usize,
    show_errors: bool,
    skipped: usize,
    duplicates: usize,
    testing: bool,
    tested: usize,
    working: usize,
    dead: usize,
    status: Option<String>,
    paste_pending: bool,
    test_handle: Option<BulkTestHandle>,
    test_events: Option<mpsc::Receiver<BulkTestEvent>>,
}

impl Default for BulkToolsUi {
    fn default() -> Self {
        Self {
            tab: ToolsTab::Bulk,
            input: String::new(),
            show_input: true,
            deduplicate: true,
            measure_download: false,
            max_ping_ms: 300,
            group: String::from("Tested"),
            entries: Vec::new(),
            errors: Vec::new(),
            errors_total: 0,
            show_errors: false,
            skipped: 0,
            duplicates: 0,
            testing: false,
            tested: 0,
            working: 0,
            dead: 0,
            status: None,
            paste_pending: false,
            test_handle: None,
            test_events: None,
        }
    }
}

impl BulkToolsUi {
    /// Release capacity held by the bulk-test buffers while the window is
    /// hidden. Rows and text stay available for a later restore.
    pub(crate) fn shrink_buffers(&mut self) {
        self.input.shrink_to_fit();
        self.group.shrink_to_fit();
        self.entries.shrink_to_fit();
        for entry in &mut self.entries {
            entry.uri.shrink_to_fit();
            entry.country_code.shrink_to_fit();
            entry.country.shrink_to_fit();
        }
        self.errors.shrink_to_fit();
        for error in &mut self.errors {
            error.shrink_to_fit();
        }
        if let Some(status) = self.status.as_mut() {
            status.shrink_to_fit();
        }
    }

    fn parse(&mut self) {
        if self.testing {
            return;
        }
        self.test_handle = None;
        self.test_events = None;
        self.testing = false;
        self.tested = 0;
        self.working = 0;
        self.dead = 0;
        self.show_errors = false;

        if self.input.trim().is_empty() {
            self.entries.clear();
            self.errors.clear();
            self.errors_total = 0;
            self.skipped = 0;
            self.duplicates = 0;
            self.status = Some(String::from("Paste at least one proxy link first."));
            return;
        }

        let report = bulk_tester::parse_bulk_links(&self.input, self.deduplicate);
        self.entries = report.entries;
        self.errors = report.errors.iter().map(|error| error.describe()).collect();
        self.errors_total = report.error_count;
        self.skipped = report.skipped;
        self.duplicates = report.duplicates;
        let mut status = format!("Parsed {} server(s)", self.entries.len());
        if report.duplicates > 0 {
            let _ = std::fmt::Write::write_fmt(
                &mut status,
                format_args!("; {} duplicate(s) removed", report.duplicates),
            );
        }
        if !self.errors.is_empty() {
            let _ = std::fmt::Write::write_fmt(
                &mut status,
                format_args!("; {} invalid line(s)", self.errors_total),
            );
        }
        self.status = Some(status);
    }

    fn start_test(&mut self) {
        if self.testing || self.entries.is_empty() {
            return;
        }
        for entry in &mut self.entries {
            entry.status = ProbeStatus::Pending;
            entry.country_code.clear();
            entry.country.clear();
            entry.profile.country_code = None;
            entry.exit_ip = None;
            entry.download_kbps = None;
        }
        // Country resolution is part of each successful probe: parsed rows stay
        // blank until Test All resolves the exit node through the tunnel.
        self.tested = 0;
        self.working = 0;
        self.dead = 0;
        let total = self.entries.len();
        let (handle, receiver) = bulk_tester::spawn_bulk_test(
            self.entries.clone(),
            BulkTestOptions {
                measure_download: self.measure_download,
                ..BulkTestOptions::default()
            },
        );
        self.test_handle = Some(handle);
        self.test_events = Some(receiver);
        self.testing = true;
        self.status = Some(format!(
            "Testing {total} server(s) with up to {} concurrent probes...",
            bulk_tester::DEFAULT_PROBE_CONCURRENCY
        ));
    }

    fn cancel_test(&mut self) {
        if let Some(handle) = &self.test_handle {
            handle.cancel();
            self.status = Some(String::from("Cancelling the probe batch..."));
        }
    }

    /// Drain worker events even when another page is visible, so the bounded
    /// worker queue keeps moving instead of stalling the probe batch.
    pub(crate) fn poll(&mut self) {
        if let Some(receiver) = self.test_events.take() {
            let mut keep = true;
            for _ in 0..512 {
                match receiver.try_recv() {
                    Ok(BulkTestEvent::Testing { index }) => {
                        if let Some(entry) = self.entries.get_mut(index) {
                            entry.status = ProbeStatus::Testing;
                        }
                    }
                    Ok(BulkTestEvent::Result {
                        index,
                        status,
                        country,
                        exit_ip,
                        download_kbps,
                    }) => {
                        match &status {
                            ProbeStatus::Working(_) => {
                                self.working = self.working.saturating_add(1);
                            }
                            ProbeStatus::Dead(_) => {
                                self.dead = self.dead.saturating_add(1);
                            }
                            ProbeStatus::Pending | ProbeStatus::Testing => {}
                        }
                        self.tested = self.tested.saturating_add(1);
                        if let Some(entry) = self.entries.get_mut(index) {
                            entry.status = status;
                            if let Some(country) = country {
                                entry.country_code = country.code.clone();
                                entry.country = country.country;
                                entry.profile.country_code = Some(country.code);
                            }
                            entry.exit_ip = exit_ip;
                            entry.download_kbps = download_kbps;
                        }
                    }
                    Ok(BulkTestEvent::Finished { cancelled, error }) => {
                        keep = false;
                        self.testing = false;
                        self.test_handle = None;
                        self.recount();
                        self.status = Some(match error {
                            Some(error) => format!("Probe worker failed: {error}"),
                            None if cancelled => String::from("Probe batch cancelled."),
                            None => format!(
                                "Tested {} server(s): {} working, {} dead.",
                                self.tested, self.working, self.dead
                            ),
                        });
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        keep = false;
                        self.testing = false;
                        self.test_handle = None;
                        self.recount();
                        break;
                    }
                }
            }
            if keep {
                self.test_events = Some(receiver);
            }
        }
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.testing
    }

    fn total(&self) -> usize {
        self.entries.len()
    }

    fn sort_by_ping(&mut self) {
        bulk_tester::sort_entries_by_ping(&mut self.entries);
        self.status = Some(String::from(
            "Sorted by ping: working servers first, dead and untested last.",
        ));
    }

    fn sort_by_download(&mut self) {
        bulk_tester::sort_entries_by_download(&mut self.entries);
        self.status = Some(String::from(
            "Sorted by download: working servers with a measured speed first.",
        ));
    }

    fn clean(&mut self) {
        let removed = bulk_tester::clean_entries(&mut self.entries, self.max_ping_ms);
        self.recount();
        self.status = Some(format!(
            "Removed {removed} dead or slower-than-{}-ms server(s).",
            self.max_ping_ms
        ));
    }

    fn rename_by_country(&mut self) {
        bulk_tester::rename_entries_by_country(&mut self.entries);
        self.status = Some(format!(
            "Renamed {} server(s) from their country codes.",
            self.entries.len()
        ));
    }

    fn working_profiles(&self) -> Vec<Profile> {
        self.entries
            .iter()
            .filter(|entry| entry.status.is_working())
            .map(|entry| entry.profile.clone())
            .collect()
    }

    fn working_uris(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|entry| entry.status.is_working())
            .map(|entry| entry.uri.clone())
            .collect()
    }

    fn working_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.status.is_working())
            .count()
    }

    fn remove(&mut self, index: usize) {
        if index < self.entries.len() {
            self.entries.remove(index);
            self.recount();
            self.status = Some(String::from("Removed one server from the results."));
        }
    }

    fn recount(&mut self) {
        let mut working = 0usize;
        let mut dead = 0usize;
        for entry in &self.entries {
            match &entry.status {
                ProbeStatus::Working(_) => working = working.saturating_add(1),
                ProbeStatus::Dead(_) => dead = dead.saturating_add(1),
                ProbeStatus::Pending | ProbeStatus::Testing => {}
            }
        }
        self.working = working;
        self.dead = dead;
        self.tested = working.saturating_add(dead);
    }
}

fn bulk_tester_card(ui: &mut Ui, state: &mut AppState, bulk: &mut BulkToolsUi) {
    bulk.poll();
    if bulk.is_busy() {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(GLOBE).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "BULK SERVER TESTER");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, "RTT + GEO", FAINT);
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Bulk Server Tester & Importer")
                .size(18.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Paste share links, probe them concurrently, filter by real tunnel RTT, then import the survivors into a group.",
            )
            .size(11.5)
            .color(MUTED),
        );
        ui.add_space(10.0);

        if bulk.show_input {
            field_label(ui, "SERVER LINKS");
            Frame::new()
                .fill(INPUT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("bulk_input_scroll")
                        .max_height(120.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut bulk.input)
                                    .desired_rows(5)
                                    .desired_width(f32::INFINITY)
                                    .font(egui::TextStyle::Monospace)
                                    .hint_text(
                                        "vless://...\nvmess://...\n# comment lines are ignored",
                                    ),
                            );
                        });
                });
            ui.add_space(8.0);
        }

        let mut paste = false;
        let mut clear = false;
        let mut parse = false;
        ui.horizontal_wrapped(|ui| {
            let (input_icon, input_label) = if bulk.show_input {
                (ARROW_UP, "Hide Input")
            } else {
                (ARROW_DOWN, "Show Input")
            };
            if bulk_action(ui, icon_text(input_icon, input_label), false, true).clicked() {
                bulk.show_input = !bulk.show_input;
            }
            if bulk_action(ui, icon_text(CLIPBOARD_TEXT, "Paste"), false, true).clicked() {
                paste = true;
            }
            if bulk_action(ui, icon_text(TRASH, "Clear"), false, true).clicked() {
                clear = true;
            }
            if bulk_action(
                ui,
                icon_text(MAGNIFYING_GLASS, "Parse Links"),
                true,
                !bulk.testing,
            )
            .clicked()
            {
                parse = true;
            }
            ui.checkbox(&mut bulk.deduplicate, "Remove Duplicates");
            ui.label(
                RichText::new(format!(
                    "{} parsed · {} comments · {} duplicate(s)",
                    bulk.total(),
                    bulk.skipped,
                    bulk.duplicates
                ))
                .size(10.5)
                .color(FAINT),
            );
        });
        if paste {
            bulk.show_input = true;
            bulk.paste_pending = true;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
        if clear {
            bulk.input.clear();
            bulk.paste_pending = false;
        }
        if parse {
            bulk.parse();
            if !bulk.entries.is_empty() {
                bulk.show_input = false;
            }
        }
        if bulk.paste_pending {
            let pasted = ui.ctx().input(|input| {
                input.events.iter().find_map(|event| match event {
                    egui::Event::Paste(text) if !text.trim().is_empty() => Some(text.clone()),
                    _ => None,
                })
            });
            if let Some(text) = pasted {
                if bulk.input.trim().is_empty() {
                    bulk.input = text;
                } else {
                    bulk.input.push('\n');
                    bulk.input.push_str(&text);
                }
                bulk.paste_pending = false;
            }
        }

        if let Some(status) = &bulk.status {
            ui.add_space(6.0);
            ui.label(RichText::new(status.as_str()).size(11.0).color(MUTED));
        }
        if !bulk.errors.is_empty() {
            ui.add_space(6.0);
            let count = bulk.errors_total;
            let shown = bulk.errors.len();
            let label = if shown < count {
                format!("{count} invalid line(s) — showing first {shown}, click to show/hide")
            } else {
                format!("{count} invalid line(s) — click to show/hide details")
            };
            let width = ui.available_width();
            let bar = ui.add_sized(
                vec2(width, 24.0),
                egui::Button::new(
                    RichText::new(icon_text(WARNING, &label))
                        .size(10.5)
                        .color(AMBER),
                )
                .fill(AMBER.gamma_multiply(0.07))
                .stroke(Stroke::new(1.0, AMBER.gamma_multiply(0.24)))
                .corner_radius(CornerRadius::same(6)),
            );
            if bar.clicked() {
                bulk.show_errors = !bulk.show_errors;
            }
            if bulk.show_errors {
                Frame::new()
                    .fill(INPUT)
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(7))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("bulk_errors_scroll")
                            .max_height(96.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                for error in &bulk.errors {
                                    ui.label(RichText::new(error.as_str()).size(10.0).color(RED));
                                }
                            });
                    });
            }
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);

        let has_entries = !bulk.entries.is_empty();
        ui.horizontal_wrapped(|ui| {
            if bulk.testing {
                if bulk_action(ui, icon_text(X, "Cancel"), false, true).clicked() {
                    bulk.cancel_test();
                }
                ui.spinner();
                ui.label(
                    RichText::new(format!("{} / {}", bulk.tested, bulk.total()))
                        .monospace()
                        .size(11.0)
                        .color(AMBER),
                );
                ui.label(
                    RichText::new(format!("{} working · {} dead", bulk.working, bulk.dead))
                        .size(10.5)
                        .color(MUTED),
                );
            } else if bulk_action(ui, icon_text(LIGHTNING, "Test All"), true, has_entries).clicked()
            {
                bulk.start_test();
            }
            if !bulk.testing {
                ui.add(egui::Checkbox::new(&mut bulk.measure_download, "Speed"))
                    .on_hover_text("Also download 256 KiB through each working node");
            }
            if bulk_action(ui, "Sort by Ping", false, has_entries && !bulk.testing).clicked() {
                bulk.sort_by_ping();
            }
            if bulk_action(ui, "Sort by Speed", false, has_entries && !bulk.testing).clicked() {
                bulk.sort_by_download();
            }
            ui.label(RichText::new("Max Ping").size(10.5).color(MUTED));
            ui.add(
                egui::DragValue::new(&mut bulk.max_ping_ms)
                    .range(1..=10_000)
                    .speed(10.0)
                    .suffix(" ms"),
            );
            if bulk_action(
                ui,
                "Clean Dead & > Max Ping",
                false,
                has_entries && !bulk.testing,
            )
            .clicked()
            {
                bulk.clean();
            }
        });
        ui.add_space(8.0);
        let mut create_group = false;
        let group_name = bulk.group.trim().to_owned();
        let has_country = bulk
            .entries
            .iter()
            .any(|entry| !entry.country_code.is_empty());
        let can_create = !group_name.is_empty() && bulk.working_count() > 0 && !bulk.testing;
        ui.horizontal_wrapped(|ui| {
            if bulk_action(
                ui,
                icon_text(GLOBE, "Rename by Country"),
                false,
                has_entries && has_country && !bulk.testing,
            )
            .on_disabled_hover_text(if bulk.testing {
                "Wait for Test All to resolve exit countries"
            } else if has_entries {
                "Run Test All to resolve countries first"
            } else {
                "Parse links first"
            })
            .clicked()
            {
                bulk.rename_by_country();
            }
            if bulk_action(
                ui,
                icon_text(COPY, "Copy Working"),
                false,
                has_entries && !bulk.testing,
            )
            .clicked()
            {
                let uris = bulk.working_uris();
                if uris.is_empty() {
                    state.notify(
                        crate::models::ToastKind::Warning,
                        "No working servers to copy",
                    );
                } else {
                    ui.ctx().copy_text(uris.join("\n"));
                    state.notify(
                        crate::models::ToastKind::Success,
                        format!("Copied {} working link(s)", uris.len()),
                    );
                }
            }
            ui.label(RichText::new("Group").size(10.5).color(MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut bulk.group)
                    .desired_width(140.0)
                    .hint_text("Tested"),
            );
            let create = ui.add_enabled(
                can_create,
                egui::Button::new(icon_text(FOLDER, "Create Group"))
                    .fill(if can_create { ACCENT } else { CARD_ALT })
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(7))
                    .min_size(vec2(0.0, 30.0)),
            );
            let create = if can_create {
                create.on_hover_text("Save every working server into this group")
            } else {
                create.on_disabled_hover_text("Test at least one working server first")
            };
            if create.clicked() {
                create_group = true;
            }
        });
        if create_group {
            let profiles = bulk.working_profiles();
            let count = state.add_profiles_to_group(profiles, &group_name);
            if count > 0 {
                crate::ui::persist_profiles(state);
                state.notify(
                    crate::models::ToastKind::Success,
                    format!("Added {count} server(s) to group {group_name}"),
                );
            } else {
                state.notify(
                    crate::models::ToastKind::Warning,
                    "No working servers were imported",
                );
            }
        }

        ui.add_space(10.0);
        if bulk.entries.is_empty() {
            Frame::new()
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "Parsed servers, their country, and ping results appear here.",
                        )
                        .size(11.0)
                        .color(FAINT),
                    );
                });
        } else {
            let mut remove = None;
            Frame::new()
                .fill(INPUT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    bulk_table_row(ui, BULK_HEADER_HEIGHT, Some(CARD_ALT), |row, name_width| {
                        bulk_header_cell(row, BULK_COL_INDEX, "#", false);
                        bulk_header_cell(row, BULK_COL_COUNTRY, "COUNTRY", false);
                        bulk_header_cell(row, name_width, "NAME", false);
                        bulk_header_cell(row, BULK_COL_HOST, "HOST:PORT", false);
                        bulk_header_cell(row, BULK_COL_PROTO, "PROTO", false);
                        bulk_header_cell(row, BULK_COL_PING, "PING / SPEED", true);
                        bulk_header_cell(row, BULK_COL_REMOVE, "", false);
                    });
                    // show_rows needs a zero row gap so the virtual row offsets
                    // match the exact row heights painted below. A solid
                    // scrollbar allocates its own gutter, so it never covers
                    // the remove button on the right edge.
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
                    let total = bulk.entries.len();
                    egui::ScrollArea::vertical()
                        .id_salt("bulk_results_scroll")
                        .max_height(260.0)
                        .auto_shrink([false, true])
                        .show_rows(ui, BULK_ROW_HEIGHT, total, |ui, row_range| {
                            for index in row_range {
                                let entry = &bulk.entries[index];
                                let fill = Some(if index % 2 == 1 {
                                    CARD_ALT.gamma_multiply(0.55)
                                } else {
                                    CARD_ALT.gamma_multiply(0.22)
                                });
                                bulk_table_row(ui, BULK_ROW_HEIGHT, fill, |row, name_width| {
                                    bulk_text_cell(
                                        row,
                                        BULK_COL_INDEX,
                                        &(index + 1).to_string(),
                                        MUTED,
                                        true,
                                    );
                                    bulk_country_cell(row, BULK_COL_COUNTRY, entry);
                                    let name = sanitized_entry_name(entry);
                                    bulk_text_cell(row, name_width, &name, TEXT, false);
                                    bulk_text_cell(
                                        row,
                                        BULK_COL_HOST,
                                        &entry.profile.endpoint(),
                                        FAINT,
                                        true,
                                    );
                                    bulk_proto_badge(
                                        row,
                                        BULK_COL_PROTO,
                                        &entry.profile.protocol.label().to_ascii_uppercase(),
                                    );
                                    let (text, color) = ping_style(&entry.status);
                                    let cell = bulk_ping_cell(
                                        row,
                                        BULK_COL_PING,
                                        &text,
                                        color,
                                        entry.download_kbps,
                                    );
                                    if let ProbeStatus::Dead(reason) = &entry.status {
                                        let _ = cell.on_hover_text(reason);
                                    }
                                    if bulk_remove_cell(row, BULK_COL_REMOVE, !bulk.testing) {
                                        remove = Some(index);
                                    }
                                });
                            }
                        });
                });
            if let Some(index) = remove {
                bulk.remove(index);
            }
        }
    });
    // A parse, probe, or country lookup can start after the check at the top of
    // this frame; keep the progress spinners and counters advancing.
    if bulk.is_busy() {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
}

fn bulk_action(ui: &mut Ui, label: impl Into<String>, accent: bool, enabled: bool) -> Response {
    let (fill, text, stroke) = if accent {
        (
            ACCENT,
            Color32::WHITE,
            Stroke::new(1.0, ACCENT_BRIGHT.gamma_multiply(0.55)),
        )
    } else {
        (CARD_ALT, TEXT, Stroke::new(1.0, BORDER))
    };
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label.into()).size(11.5).strong().color(text))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(0.0, 30.0)),
    )
}

const BULK_HEADER_HEIGHT: f32 = 26.0;
const BULK_ROW_HEIGHT: f32 = 34.0;
const BULK_ROW_PAD: f32 = 8.0;
const BULK_COLUMN_GAP: f32 = 8.0;
const BULK_COL_INDEX: f32 = 32.0;
const BULK_COL_COUNTRY: f32 = 138.0;
const BULK_COL_NAME_MIN: f32 = 140.0;
const BULK_COL_HOST: f32 = 165.0;
const BULK_COL_PROTO: f32 = 68.0;
const BULK_COL_PING: f32 = 72.0;
const BULK_COL_REMOVE: f32 = 26.0;
const BULK_FIXED_COLUMNS: f32 = BULK_COL_INDEX
    + BULK_COL_COUNTRY
    + BULK_COL_HOST
    + BULK_COL_PROTO
    + BULK_COL_PING
    + BULK_COL_REMOVE;

/// One full-width table row with the column padding shared by header and body.
///
/// The row is allocated first so the zebra fill and separator paint behind the
/// text; new_child then renders into that exact rect without advancing the
/// parent cursor twice.
fn bulk_table_row<R>(
    ui: &mut Ui,
    height: f32,
    fill: Option<Color32>,
    add: impl FnOnce(&mut Ui, f32) -> R,
) -> R {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), egui::Sense::hover());
    if let Some(fill) = fill {
        ui.painter().rect_filled(rect, CornerRadius::same(3), fill);
    }
    ui.painter().hline(
        rect.x_range(),
        rect.bottom(),
        Stroke::new(1.0, BORDER.gamma_multiply(0.35)),
    );
    let inner = rect.shrink2(vec2(BULK_ROW_PAD, 0.0));
    let mut row = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::left_to_right(Align::Center)),
    );
    row.spacing_mut().item_spacing.x = BULK_COLUMN_GAP;
    let name_width =
        (inner.width() - BULK_FIXED_COLUMNS - BULK_COLUMN_GAP * 6.0).max(BULK_COL_NAME_MIN);
    add(&mut row, name_width)
}

/// Reserve exactly one column cell and render into it.
///
/// egui's normal layout helper shrinks a row to the widgets it actually used,
/// which would let a short name pull every following column left. Allocating
/// the rect in the parent keeps header and body columns on the same grid.
fn bulk_exact_cell<R>(
    ui: &mut Ui,
    width: f32,
    height: f32,
    layout: Layout,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), egui::Sense::hover());
    let mut cell = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
    add(&mut cell)
}

fn bulk_text_cell(
    ui: &mut Ui,
    width: f32,
    text: &str,
    color: Color32,
    monospace: bool,
) -> Response {
    let mut rich = RichText::new(text).size(10.5).color(color);
    if monospace {
        rich = rich.monospace();
    }
    bulk_exact_cell(
        ui,
        width,
        18.0,
        Layout::left_to_right(Align::Center),
        |ui| ui.add(egui::Label::new(rich).truncate()),
    )
    .on_hover_text(text)
}

fn bulk_header_cell(ui: &mut Ui, width: f32, label: &str, right_aligned: bool) {
    let rich = RichText::new(label).size(9.0).color(FAINT);
    let layout = if right_aligned {
        Layout::right_to_left(Align::Center)
    } else {
        Layout::left_to_right(Align::Center)
    };
    let _ = bulk_exact_cell(ui, width, 16.0, layout, |ui| {
        ui.add(egui::Label::new(rich).truncate())
    });
}

fn bulk_ping_cell(
    ui: &mut Ui,
    width: f32,
    text: &str,
    color: Color32,
    speed: Option<u32>,
) -> Response {
    bulk_exact_cell(
        ui,
        width,
        BULK_ROW_HEIGHT,
        Layout::top_down(Align::Min),
        |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let response = ui.add(
                egui::Label::new(RichText::new(text).monospace().size(10.0).color(color))
                    .truncate(),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(speed_label(speed))
                        .monospace()
                        .size(9.0)
                        .color(if speed.is_some() { CYAN } else { FAINT }),
                )
                .truncate(),
            );
            response
        },
    )
}

/// Country cell: a painted vector flag followed by `FI · Finland`.
fn bulk_country_cell(ui: &mut Ui, width: f32, entry: &BulkEntry) {
    let (rect, _) = ui.allocate_exact_size(vec2(width, BULK_ROW_HEIGHT), egui::Sense::hover());
    let mut cell = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    if !entry.country_code.trim().is_empty() {
        let (flag_rect, _) =
            cell.allocate_exact_size(vec2(FLAG_WIDTH, FLAG_HEIGHT), egui::Sense::hover());
        paint_country_flag(&cell, flag_rect, &entry.country_code);
        cell.add_space(5.0);
    }
    let text = country_label(entry);
    let _ = cell
        .add(egui::Label::new(RichText::new(text.as_str()).size(10.5).color(MUTED)).truncate())
        .on_hover_text(text);
}

/// Fixed-width protocol pill, painted so its width cannot depend on the label
/// and the header/body grids stay identical.
fn bulk_proto_badge(ui: &mut Ui, width: f32, label: &str) {
    let (rect, _) = ui.allocate_exact_size(vec2(width, BULK_ROW_HEIGHT), egui::Sense::hover());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(9.0), CYAN);
    let pill = Rect::from_center_size(
        rect.center(),
        vec2((galley.size().x + 12.0).min(width), 17.0),
    );
    let painter = ui.painter();
    painter.rect_filled(pill, CornerRadius::same(4), CYAN.gamma_multiply(0.10));
    painter.galley(pill.center() - galley.size() / 2.0, galley, CYAN);
}

/// Dedicated trailing remove column, separated from PING by a fixed gutter.
fn bulk_remove_cell(ui: &mut Ui, width: f32, enabled: bool) -> bool {
    let (rect, _) = ui.allocate_exact_size(vec2(width, BULK_ROW_HEIGHT), egui::Sense::hover());
    let button_rect = Rect::from_center_size(rect.center(), vec2(20.0, 20.0));
    if enabled && ui.rect_contains_pointer(button_rect) {
        ui.painter()
            .rect_filled(button_rect, CornerRadius::same(4), RED.gamma_multiply(0.14));
    }
    let mut cell = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(button_rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    cell.add_enabled(
        enabled,
        egui::Button::new(RichText::new("×").size(14.0).color(FAINT))
            .frame(false)
            .min_size(vec2(20.0, 20.0)),
    )
    .on_hover_text("Remove server")
    .clicked()
}

fn country_label(entry: &BulkEntry) -> String {
    if entry.country_code.is_empty() {
        String::from("—")
    } else if entry.country.is_empty() {
        entry.country_code.clone()
    } else {
        format!("{} · {}", entry.country_code, entry.country)
    }
}

fn sanitized_entry_name(entry: &BulkEntry) -> String {
    let name = bulk_tester::sanitize_display_name(&entry.profile.name);
    if name.is_empty() {
        entry.profile.endpoint()
    } else {
        name
    }
}

fn ping_style(status: &ProbeStatus) -> (String, Color32) {
    match status {
        ProbeStatus::Pending => (String::from("—"), FAINT),
        ProbeStatus::Testing => (String::from("..."), AMBER),
        ProbeStatus::Working(milliseconds) if *milliseconds < 150 => {
            (format!("{milliseconds} ms"), GREEN)
        }
        ProbeStatus::Working(milliseconds) if *milliseconds <= 350 => {
            (format!("{milliseconds} ms"), AMBER)
        }
        ProbeStatus::Working(milliseconds) => (format!("{milliseconds} ms"), RED),
        ProbeStatus::Dead(_) => (String::from("Dead"), RED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AppSettings, Profile};

    /// Render the whole Tools page in a headless context sized like the
    /// content area of the 1000x640 minimum window.
    fn render_tools(size: egui::Vec2) -> (egui::Rect, AppState) {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        let mut bulk = BulkToolsUi::default();
        let mut used = egui::Rect::NOTHING;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    show(ui, &mut state, &mut bulk);
                    used = ui.min_rect();
                });
        });
        // Drive the QR-style texture channel to completion like the other page
        // tests do, so epaint's drop assertion stays quiet.
        let mut textures = output.textures_delta;
        textures.clear();
        (used, state)
    }

    #[test]
    fn tools_page_fits_the_minimum_window() {
        let size = vec2(768.0, 616.0);
        let (used, _state) = render_tools(size);
        assert!(
            used.width() <= size.x + 1.0,
            "tools used {} px of {} available",
            used.width(),
            size.x
        );
        assert!(
            used.height() <= size.y + 1.0,
            "tools used {} px of {} available",
            used.height(),
            size.y
        );
    }

    #[test]
    fn bulk_results_table_renders_country_ping_and_remove() {
        let size = vec2(900.0, 700.0);
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        let mut report = bulk_tester::parse_bulk_links(
            "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443#One\n\
             vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.org:443#Two",
            false,
        );
        assert_eq!(report.entries.len(), 2);
        report.entries[0].country_code = String::from("DE");
        report.entries[0].country = String::from("Germany");
        report.entries[0].status = ProbeStatus::Working(90);
        report.entries[1].country_code = String::from("US");
        report.entries[1].country = String::from("United States");
        report.entries[1].status = ProbeStatus::Dead(String::from("connect timeout"));
        let mut bulk = BulkToolsUi {
            entries: report.entries,
            ..BulkToolsUi::default()
        };

        let mut used = egui::Rect::NOTHING;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    show(ui, &mut state, &mut bulk);
                    used = ui.min_rect();
                });
        });
        assert!(used.width() <= size.x + 1.0, "bulk table widened the page");
        assert!(!bulk.testing);
        let mut textures = output.textures_delta;
        textures.clear();
    }

    #[test]
    fn country_label_stays_blank_until_the_lookup_runs() {
        let mut report = bulk_tester::parse_bulk_links("vless://id@example.com:443#One", false);
        assert_eq!(country_label(&report.entries[0]), "—");
        report.entries[0].country_code = String::from("DE");
        report.entries[0].country = String::from("Germany");
        assert_eq!(country_label(&report.entries[0]), "DE · Germany");
    }

    #[test]
    fn bulk_columns_fit_the_minimum_content_pane() {
        // 1000 px minimum window - 200 px nav rail - 32 px page margins -
        // 28 px card padding - 16 px results-frame margins - 10 px solid
        // scrollbar gutter - 16 px row padding.
        const MIN_ROW_INNER: f32 = 698.0;
        let needed = BULK_FIXED_COLUMNS + BULK_COLUMN_GAP * 6.0 + BULK_COL_NAME_MIN;
        assert!(
            needed <= MIN_ROW_INNER,
            "columns need {needed} px of {MIN_ROW_INNER}"
        );
        assert_eq!(BULK_ROW_HEIGHT, 34.0);
        assert_eq!(BULK_COL_COUNTRY, 138.0);
        assert_eq!(BULK_COL_HOST, 165.0);
        assert_eq!(BULK_COL_PING, 72.0);
        assert_eq!(BULK_COL_REMOVE, 26.0);
    }

    #[test]
    fn tun_card_renders_in_both_routing_modes() {
        // The card names the platform adapter and privilege model; rendering it
        // in both modes exercises those labels and the disabled-mode path.
        for mode in [ConnectionMode::Proxy, ConnectionMode::Tun] {
            let mut state = AppState::new();
            state.apply_settings(AppSettings::default());
            let mut profile =
                Profile::new(1, crate::models::Protocol::Vless, "T", "example.com", 443);
            profile.credential = String::from("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
            state.profiles.push(profile);
            state.selected_profile_id = Some(1);
            state.set_mode(mode);
            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(324.0, 600.0),
                )),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show(ctx, |ui| tun_card(ui, &mut state));
            });
            let mut textures = output.textures_delta;
            textures.clear();
        }
    }
}
