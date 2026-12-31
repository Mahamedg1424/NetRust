//! Dashboard page: a two-row layout with a compact control strip and a
//! full-height analytics card.
//!
//! Row one is a fixed-height strip split into three balanced columns
//! (endpoint, session action, routing mode). Row two is the live traffic card,
//! which claims the remaining vertical space so the chart is never clipped.
//! Nothing here clones a whole `Profile`: the endpoint column renders a cached
//! lightweight snapshot keyed by the selection and the profile revision.

use std::collections::VecDeque;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Pos2, Response,
    RichText, Sense, Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};
use egui_phosphor::regular::{GAUGE, WIFI_HIGH, WIFI_LOW, WIFI_MEDIUM, WIFI_SLASH};

use crate::core::xray_engine::StabilitySnapshot;
use crate::models::{
    AppState, ConnectionMode, ConnectionStatus, LatencyMode, Page, ProbeOutcome, ToastKind,
};
use crate::ui::routing::SecondaryProxyUi;
use crate::ui::theme;
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_DOWN, ARROW_UP, BORDER, CARD, CARD_ALT, CARD_PADDING,
    CARD_RADIUS, CHART_LINE, CYAN, FAINT, GLOBE, GREEN, MUTED, PURPLE, RED, SHIELD_CHECK, TEXT,
    chip, detected_lan_addresses, field_label, icon_text, persist_settings, protocol_color,
    persist_profiles, tun_driver_label, tun_privilege_hint, tun_privilege_label,
};

/// Fixed height of the top control strip: ~188 px standby, keeping the
/// three columns inside the card with the session orb at 64 px and 3 px
/// row spacing (an active secondary listener adds its 24 px copy row,
/// for ~212 px total).
const STRIP_HEIGHT: f32 = 188.0;
/// Height of the first-run card, which has no routing column to fill.
const ONBOARDING_HEIGHT: f32 = 148.0;
const STRIP_GAP: f32 = 12.0;
/// Diameter of the compact START / STOP button.
const ORB_SIZE: f32 = 64.0;
/// Tight row spacing inside a control-strip column.
const COLUMN_SPACING: f32 = 3.0;
const MIN_CHART_SCALE: f64 = 64.0 * 1024.0;
/// Vertical room reserved below the plot for the time axis.
const AXIS_HEIGHT: f32 = 16.0;
/// Fixed label column of the routing summary, so every value starts at the
/// same x even though `GATEWAY`, `TUNNEL`, `DNS`, and `PRIVILEGE` differ in
/// width.
const STATUS_LABEL_WIDTH: f32 = 68.0;
/// Width of the outline drawn by [`Frame::stroke`], which egui includes in the
/// frame's layout margins in addition to the inner padding.
const CARD_STROKE_WIDTH: f32 = 1.0;

/// Inner content width that makes the outer card exactly `card_outer_w` wide.
fn card_inner_width(card_outer_w: f32) -> f32 {
    (card_outer_w - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(580.0)
}

#[cfg(test)]
pub fn show(ui: &mut Ui, state: &mut AppState, secondary: &mut SecondaryProxyUi) {
    show_with_health(ui, state, secondary, None);
}

/// Dashboard entry point with the lock-free engine health snapshot used by the
/// telemetry tiles and expandable Direct L3 details.
pub fn show_with_health(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    health: Option<&StabilitySnapshot>,
) {
    // One shared width budget for the whole page: every card fills exactly
    // this width, so their right edges align flush and never exceed the
    // central panel.
    let card_outer_w = ui.available_width();
    #[cfg(test)]
    eprintln!("DEBUG show available_rect={:?} card_outer_w={}", ui.available_rect_before_wrap(), card_outer_w);
    if state.profiles.is_empty() {
        onboarding_card(ui, state, card_outer_w);
    } else {
        control_strip(ui, state, secondary, card_outer_w);
    }
    ui.add_space(STRIP_GAP);
    telemetry_and_quick_controls(ui, state, health, card_outer_w);
    ui.add_space(STRIP_GAP);
    analytics_card(ui, state, card_outer_w);
}

/// v0.50 unified Dashboard: live telemetry tile grid plus one-tap controls for
/// the settings shared with Desktop Settings/Routing and Android Compose.
///
/// The card height adapts to its rows: the tile row is a fixed 6-column grid
/// inside the shared inner width budget, and the control row wraps instead of
/// widening the card, so a narrow window never pushes the right border past
/// the LIVE TRAFFIC card below.
fn telemetry_and_quick_controls(
    ui: &mut Ui,
    state: &mut AppState,
    health: Option<&StabilitySnapshot>,
    card_outer_w: f32,
) {
    let inner_w = card_inner_width(card_outer_w);
    #[cfg(test)]
    eprintln!("DEBUG telemetry start rect={:?} inner_w={}", ui.available_rect_before_wrap(), inner_w);
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.spacing_mut().item_spacing.y = 5.0;
            let ping = state
                .latest_probe_latency_ms()
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| String::from("—"));
            let jitter = state
                .probe_jitter_ms()
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_else(|| String::from("—"));
            let loss = state
                .probe_loss_pct()
                .map(|pct| format!("{pct}%"))
                .unwrap_or_else(|| String::from("—"));
            let speed = format!(
                "{} / {}",
                format_speed_kbps(state.download_kbps),
                format_speed_kbps(state.upload_kbps)
            );
            let uptime = format_duration(state.session_duration());
            let (backend, backend_detail, backend_color) = match (state.mode, health) {
                (ConnectionMode::Tun, Some(snapshot)) => (
                    String::from("Direct L3"),
                    format!(
                        "UDP {}/{} · drops {}",
                        snapshot.active_udp,
                        snapshot.max_active_udp_flows,
                        snapshot.udp_queue_drops.saturating_add(snapshot.dropped_flows_full)
                    ),
                    GREEN,
                ),
                (ConnectionMode::Tun, None) => (
                    String::from("Direct L3"),
                    String::from("ipstack UDP live"),
                    GREEN,
                ),
                (ConnectionMode::Proxy, _) => (
                    String::from("Mixed proxy"),
                    String::from("SOCKS5 + HTTP"),
                    ACCENT_BRIGHT,
                ),
            };
            let tiles = [
                theme::StatTile {
                    label: "PING",
                    value: ping,
                    detail: String::from("profile"),
                    color: latency_tier_color(state.latest_probe_latency_ms()),
                },
                theme::StatTile {
                    label: "JITTER",
                    value: jitter,
                    detail: String::from("samples"),
                    color: CYAN,
                },
                theme::StatTile {
                    label: "LOSS",
                    value: loss,
                    detail: String::from("failures"),
                    color: AMBER,
                },
                theme::StatTile {
                    label: "SPEED",
                    value: speed,
                    detail: String::from("down / up"),
                    color: ACCENT_BRIGHT,
                },
                theme::StatTile {
                    label: "UPTIME",
                    value: uptime,
                    detail: String::from("session"),
                    color: TEXT,
                },
                theme::StatTile {
                    label: "TUN BACKEND",
                    value: backend,
                    detail: backend_detail,
                    color: backend_color,
                },
            ];
            theme::stat_rows_spanning(ui, &tiles, inner_w);
            #[cfg(test)]
            eprintln!("DEBUG after tiles rect={:?} min_rect={:?}", ui.available_rect_before_wrap(), ui.min_rect());

            // Wrap instead of widening: at the 1000 px minimum window the
            // profile toggles move to a second line inside the same card.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                field_label(ui, "QUICK CONTROLS");
                let mut changed = false;
                for mode in LatencyMode::ALL {
                    let selected = state.settings.latency_mode == mode;
                    if theme::pill_button(ui, mode.label(), selected, ACCENT_BRIGHT).clicked()
                        && !selected
                    {
                        state.settings.latency_mode = mode;
                        changed = true;
                    }
                }
                let failover = state.settings.auto_failover_enabled;
                if theme::pill_button(
                    ui,
                    if failover { "Auto-Failover ON" } else { "Auto-Failover OFF" },
                    failover,
                    GREEN,
                )
                .clicked()
                {
                    state.settings.auto_failover_enabled = !failover;
                    changed = true;
                }
                let block_quic = state.settings.block_quic_udp;
                if theme::pill_button(
                    ui,
                    if block_quic { "Block QUIC ON" } else { "Block QUIC OFF" },
                    block_quic,
                    AMBER,
                )
                .clicked()
                {
                    state.set_block_quic_udp(!block_quic);
                    changed = true;
                }
                if let Some(profile) = state.selected_profile_cloned() {
                    let mux = profile.mux_enabled;
                    if theme::pill_button(
                        ui,
                        if mux { "Mux ON" } else { "Mux OFF" },
                        mux,
                        CYAN,
                    )
                    .on_hover_text("Opt-in sing-mux/h2mux; lowers game-flow setup latency when the server supports Mux")
                    .clicked()
                    {
                        if let Some(target) =
                            state.profiles.iter_mut().find(|item| item.id == profile.id)
                        {
                            target.mux_enabled = !mux;
                        }
                        persist_profiles(state);
                    }
                    let fragment = profile.tls_client_hello_fragment;
                    if theme::pill_button(
                        ui,
                        if fragment { "TLS Fragment ON" } else { "TLS Fragment OFF" },
                        fragment,
                        PURPLE,
                    )
                    .on_hover_text("Split only the first TLS ClientHello write; certificate checks stay unchanged")
                    .clicked()
                    {
                        if let Some(target) =
                            state.profiles.iter_mut().find(|item| item.id == profile.id)
                        {
                            target.tls_client_hello_fragment = !fragment;
                        }
                        persist_profiles(state);
                    }
                }
                if theme::pill_button(ui, "Settings →", false, MUTED).clicked() {
                    state.page = Page::Settings;
                }
                if changed {
                    persist_settings(state);
                }
            });
            #[cfg(test)]
            eprintln!("DEBUG after quick rect={:?} min_rect={:?}", ui.available_rect_before_wrap(), ui.min_rect());
        });
}

/// Green under 120 ms, amber through 300 ms, red above, faint with no sample.
fn latency_tier_color(latency: Option<u32>) -> Color32 {
    match latency {
        None => FAINT,
        Some(ms) => match latency_tier(ms) {
            LatencyTier::Excellent => GREEN,
            LatencyTier::Fair => AMBER,
            LatencyTier::Poor => RED,
        },
    }
}

fn format_speed_kbps(kbps: f32) -> String {
    if kbps >= 1024.0 {
        format!("{:.1} MB/s", kbps / 1024.0)
    } else {
        format!("{kbps:.0} KB/s")
    }
}

/// First-run card shown instead of the control strip while no profile exists.
fn onboarding_card(ui: &mut Ui, state: &mut AppState, card_outer_w: f32) {
    fixed_card(ui, card_outer_w, ONBOARDING_HEIGHT, |ui| {
        ui.spacing_mut().item_spacing.y = COLUMN_SPACING;
        field_label(ui, "GET STARTED");
        ui.add_space(2.0);
        ui.label(
            RichText::new("No profiles yet")
                .size(17.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Import a proxy URI from the clipboard or create a profile by hand. NetRust starts empty, so no demo endpoints are ever saved.",
            )
            .size(11.0)
            .color(MUTED),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if crate::ui::secondary_button(
                ui,
                icon_text(crate::ui::CLIPBOARD_TEXT, "Import from Clipboard"),
            )
            .clicked()
            {
                state.request_clipboard_import();
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            }
            ui.add_space(8.0);
            if crate::ui::primary_button(ui, icon_text(crate::ui::PLUS, "Create Profile")).clicked()
            {
                let id = state.allocate_profile_id();
                state.editor = Some(crate::models::ProfileEditor::new(id));
            }
        });
    });
}

/// Wrap `add` in a card whose total outer size is exactly
/// `card_outer_w` × `height`, including the shared inner padding. Both
/// Home cards derive their inner budget from the same captured outer
/// width, so neither can render wider or narrower than the other.
fn fixed_card<R>(ui: &mut Ui, card_outer_w: f32, height: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let inner_w = card_inner_width(card_outer_w);
    let inner_h = (height - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(0.0);
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.set_min_height(inner_h);
            ui.set_max_height(inner_h);
            add(ui)
        })
        .inner
}

fn control_strip(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    card_outer_w: f32,
) {
    let summary = selected_profile_summary(ui, state);
    // The LAN badge is one extra compact row under the routing summary.
    let mut height = STRIP_HEIGHT;
    if state.lan_sharing_active() {
        height += 24.0;
    }
    if state.secondary_proxy_active {
        height += 24.0;
    }
    fixed_card(ui, card_outer_w, height, |ui| {
        // Explicit column budget summing exactly to the card inner width:
        // ENDPOINT 31%, SESSION 25%, ROUTING takes the remainder, each in
        // a hard-capped allocation so the strip's right border aligns
        // flush with the LIVE TRAFFIC card below.
        let inner_w = card_inner_width(card_outer_w);
        let col_gap = 10.0;
        let usable_w = inner_w - 2.0 * col_gap;
        let col1_w = (usable_w * 0.31).floor();
        let col2_w = (usable_w * 0.25).floor();
        let col3_w = (usable_w - col1_w - col2_w).max(180.0);
        let column_height = ui.available_height();
        ui.horizontal(|ui| {
            // Exact gaps only: with the default 8 px item spacing the row
            // would add 8 px on both sides of each `add_space(col_gap)`,
            // inflating the two gaps by 32 px total and pushing the
            // strip's right border past the LIVE TRAFFIC card. Zero it
            // for this row; each column restores normal spacing inside
            // its own allocation below.
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.allocate_ui_with_layout(
                vec2(col1_w, column_height),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_max_width(col1_w);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    endpoint_column(ui, state, &summary, col1_w);
                },
            );
            ui.add_space(col_gap);
            ui.allocate_ui_with_layout(
                vec2(col2_w, column_height),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_max_width(col2_w);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    session_column(ui, state, &summary, column_height);
                },
            );
            ui.add_space(col_gap);
            ui.allocate_ui_with_layout(
                vec2(col3_w, column_height),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_max_width(col3_w);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    routing_column(ui, state, secondary, col3_w);
                },
            );
        });
    });
}

// ---------------------------------------------------------------------------
// Row 1, column 1: endpoint selection
// ---------------------------------------------------------------------------

fn safe_display_name(name: &str, fallback: &str) -> String {
    let sanitized = crate::models::sanitize_display_name(name);
    if sanitized.is_empty() {
        fallback.to_owned()
    } else {
        sanitized
    }
}

/// Shorten a selector label to fit `combo_w` pixels: egui's
/// `ComboBox::width` is only a minimum and its button still grows with
/// long text, so the displayed string itself is ellipsized (full name
/// stays available in the popup list). ~6.5 px per char at selector
/// font size, minus button padding and the dropdown arrow.
fn ellipsize_label(text: &str, combo_w: f32) -> String {
    let max_chars = (((combo_w - 34.0) / 6.5) as usize).max(10);
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let head: String = text.chars().take(keep).collect();
    format!("{head}…")
}

fn endpoint_column(ui: &mut Ui, state: &mut AppState, summary: &ProfileCardCache, col_w: f32) {
    ui.spacing_mut().item_spacing.y = COLUMN_SPACING;
    field_label(ui, "ENDPOINT");

    match summary.profile.as_ref() {
        Some(profile) => {
            let mut next_id = state.selected_profile_id;
            // Hard clamp: fixed-width container capped at the column, and
            // the label itself ellipsized to fit it.
            let combo_w = (col_w - 4.0).max(95.0);
            let popup_w = combo_w.max(240.0);
            let combo_label = ellipsize_label(profile.title.as_str(), combo_w);
            ui.allocate_ui_with_layout(
                vec2(combo_w, 32.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_max_width(combo_w);
                    egui::ComboBox::from_id_salt("home_profile")
                        .selected_text(combo_label.as_str())
                        .width(combo_w)
                        .truncate()
                        .show_ui(ui, |ui| {
                            for candidate in &state.profiles {
                                let label = ellipsize_label(
                                    &format!(
                                        "{}  ({})",
                                        safe_display_name(&candidate.name, &candidate.endpoint()),
                                        candidate.protocol.label()
                                    ),
                                    popup_w,
                                );
                                ui.selectable_value(&mut next_id, Some(candidate.id), label);
                            }
                        });
                },
            );
            if let Some(next_id) = next_id
                && Some(next_id) != state.selected_profile_id
            {
                if state.status == ConnectionStatus::Disconnected {
                    state.select_profile(next_id);
                } else {
                    state.notify(
                        ToastKind::Warning,
                        "Stop the connection before switching profiles",
                    );
                }
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                compact_badge(
                    ui,
                    profile.protocol.label(),
                    protocol_color(profile.protocol),
                );
                compact_badge(ui, profile.transport.display(), CYAN);
                compact_badge(
                    ui,
                    profile.security.display(),
                    security_color(profile.security),
                );
            });
            ui.add_space(4.0);

            // Ping state is read before any mutation so the latency pill can
            // borrow the state mutably afterwards.
            let testing = state.ping.in_progress && state.ping.profile_id == Some(profile.id);
            let outcome = state
                .ping
                .result
                .as_ref()
                .filter(|_| state.ping.profile_id == Some(profile.id));
            // Own the presentation state before the closure: `outcome` borrows
            // `state`, while the click handler needs unique access to it.
            let visual = PingVisual::from_state(testing, outcome);
            ui.horizontal(|ui| {
                let response = ping_button(ui, &visual);
                if response.clicked() && !testing {
                    state.start_ping();
                }
            });
            ui.add_space(4.0);
            // Compact info block filling the column remainder at the same
            // visual density as the routing summary: selected endpoint,
            // plus the local gateway with one-click copy.
            let gateway = format!("127.0.0.1:{}", state.settings.listener_port());
            let mut copy_gateway = false;
            Frame::new()
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.set_max_width((col_w - 16.0).max(120.0));
                    ui.horizontal(|ui| {
                        field_label(ui, "ENDPOINT");
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(profile.endpoint.as_str())
                                    .size(10.5)
                                    .monospace()
                                    .color(TEXT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(profile.endpoint.as_str());
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        field_label(ui, "LOCAL GATEWAY");
                        ui.add_space(6.0);
                        let response = ui.add(
                            egui::Button::new(
                                RichText::new(gateway.as_str())
                                    .size(10.5)
                                    .monospace()
                                    .color(MUTED),
                            )
                            .frame(false)
                            .sense(Sense::click()),
                        );
                        if response
                            .on_hover_text("Click to copy the local gateway address")
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            copy_gateway = true;
                        }
                    });
                });
            if copy_gateway {
                ui.ctx().copy_text(gateway);
                state.notify(ToastKind::Success, "Local gateway address copied");
            }
        }
        None => {
            ui.label(
                RichText::new("No profile selected")
                    .size(13.0)
                    .strong()
                    .color(MUTED),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("Import a URI on the Profiles page to get started.")
                    .size(10.5)
                    .color(FAINT),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Row 1, column 2: session action
// ---------------------------------------------------------------------------

fn session_column(ui: &mut Ui, state: &mut AppState, summary: &ProfileCardCache, col_h: f32) {
    ui.spacing_mut().item_spacing.y = COLUMN_SPACING;
    field_label(ui, "SESSION");
    // Vertically center the orb/readout/subtitle block in the column:
    // symmetric padding derived from the remaining column height so it
    // sits cleanly between the taller side columns (no dead zone below).
    let content_h = 13.0 + ORB_SIZE + 2.0 + 20.0 + 2.0 + 14.0;
    let top_pad = ((col_h - 13.0 - content_h) / 2.0).max(0.0);
    ui.add_space(top_pad);
    ui.vertical_centered(|ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        if connect_orb(ui, state.status).clicked() {
            state.toggle_connection();
            // Paint STARTING/STOPPING on the next frame instead of waiting
            // for the engine event that completes the transition.
            ui.ctx().request_repaint();
        }
        ui.add_space(2.0);
        session_time_pill(ui, state.status.is_connected(), state.session_duration());
        ui.add_space(2.0);
        let endpoint = summary
            .profile
            .as_ref()
            .map(|profile| profile.endpoint.as_str())
            .unwrap_or("no profile selected");
        // Truncate instead of letting a long IPv6 endpoint spill into the
        // neighbouring routing column.
        ui.add(
            egui::Label::new(RichText::new(endpoint).monospace().size(10.0).color(FAINT))
                .truncate(),
        )
        .on_hover_text(endpoint);
    });
}

/// Dedicated uptime slot under the orb. Label and monospace clock are painted
/// into one fixed-height pill at opposite edges, so the clock can never be
/// clipped by the neighbouring endpoint column at the minimum window width.
fn session_time_pill(ui: &mut Ui, active: bool, duration: std::time::Duration) {
    let width = ui.available_width().clamp(118.0, 190.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 20.0), Sense::hover());
    let _ = response.on_hover_text(format!(
        "Session time {} — monotonic since this session first connected; soft route rebuilds keep it running",
        format_duration(duration)
    ));
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(7), CARD_ALT);
    painter.rect_stroke(
        rect,
        CornerRadius::same(7),
        Stroke::new(
            1.0,
            if active {
                GREEN.gamma_multiply(0.28)
            } else {
                BORDER
            },
        ),
        StrokeKind::Inside,
    );
    painter.text(
        pos2(rect.left() + 9.0, rect.center().y),
        Align2::LEFT_CENTER,
        "SESSION",
        FontId::proportional(9.0),
        MUTED,
    );
    painter.text(
        pos2(rect.right() - 9.0, rect.center().y),
        Align2::RIGHT_CENTER,
        format_duration(duration),
        FontId::monospace(10.5),
        if active { TEXT } else { MUTED },
    );
}

/// Compact circular START / STOP control: breathing ring while connected and
/// a rotating arc while the tunnel negotiates.
fn connect_orb(ui: &mut Ui, status: ConnectionStatus) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(ORB_SIZE, ORB_SIZE), Sense::click());
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(match status {
            ConnectionStatus::Disconnected => "Start the tunnel",
            ConnectionStatus::Connecting => "Cancel connection",
            ConnectionStatus::Connected => "Stop the tunnel",
            ConnectionStatus::Disconnecting => "Finishing shutdown",
        });
    let center = rect.center();
    let hovered = response.hovered();
    let pressed = response.is_pointer_button_down_on();
    let time = ui.input(|input| input.time) as f32;
    // Ease the affordance instead of snapping between hover/rest or tunnel
    // states. The interpolation is driven by events on visible frames only;
    // minimized/tray-hidden windows return before this page is built.
    let hover_t = ui.ctx().animate_value_with_time(
        Id::unique("home_connect_hover"),
        if hovered { 1.0 } else { 0.0 },
        0.14,
    );
    let active_t = ui.ctx().animate_value_with_time(
        Id::unique("home_connect_active"),
        if status == ConnectionStatus::Connected {
            1.0
        } else {
            0.0
        },
        0.20,
    );

    let (fill, ring, foreground, label) = match status {
        ConnectionStatus::Disconnected => {
            let fill = if pressed || hovered {
                ACCENT_BRIGHT
            } else {
                ACCENT
            };
            (fill, ACCENT_BRIGHT, Color32::WHITE, "START")
        }
        ConnectionStatus::Connecting => (Color32::from_rgb(39, 32, 20), AMBER, AMBER, "CANCEL"),
        ConnectionStatus::Connected => (Color32::from_rgb(43, 21, 27), RED, RED, "STOP"),
        ConnectionStatus::Disconnecting => {
            (Color32::from_rgb(39, 32, 20), AMBER, AMBER, "STOPPING")
        }
    };

    let radius = ORB_SIZE * 0.5 - 8.0 + hover_t * 1.2 + active_t * 0.8;
    let painter = ui.painter();
    match status {
        ConnectionStatus::Connected => {
            let breath = 0.5 + 0.5 * (time * 2.1).sin();
            painter.circle_filled(
                center,
                radius + 10.0 + breath * 2.5 + hover_t * 1.2,
                RED.gamma_multiply(0.06),
            );
            painter.circle_stroke(
                center,
                radius + 6.0 + breath * 3.0 + hover_t * 1.2,
                Stroke::new(1.0, RED.gamma_multiply(0.18 + 0.12 * breath)),
            );
        }
        ConnectionStatus::Connecting | ConnectionStatus::Disconnecting => {
            painter.circle_stroke(center, radius + 6.0, Stroke::new(1.0, BORDER));
            let start = time * 4.2;
            let points = (0..=24)
                .map(|index| {
                    let angle = start + index as f32 / 24.0 * std::f32::consts::TAU * 0.68;
                    center + vec2(angle.cos(), angle.sin()) * (radius + 6.0)
                })
                .collect::<Vec<_>>();
            painter.add(Shape::line(points, Stroke::new(2.0, AMBER)));
        }
        ConnectionStatus::Disconnected => {
            painter.circle_filled(center, radius + 8.0, ACCENT.gamma_multiply(0.055));
        }
    }
    painter.circle_filled(center, radius, fill);
    painter.circle_stroke(center, radius, Stroke::new(1.0, ring.gamma_multiply(0.45)));
    if hover_t > 0.001 && status == ConnectionStatus::Disconnected {
        painter.circle_stroke(
            center,
            radius + 3.0 + hover_t * 2.0,
            Stroke::new(1.0, ACCENT_BRIGHT.gamma_multiply(0.22 * hover_t)),
        );
    }

    let icon_center = center + vec2(0.0, -6.0);
    match status {
        ConnectionStatus::Disconnected => {
            painter.add(Shape::convex_polygon(
                vec![
                    icon_center + vec2(-5.0, -7.0),
                    icon_center + vec2(9.0, 0.0),
                    icon_center + vec2(-5.0, 7.0),
                ],
                foreground,
                Stroke::NONE,
            ));
        }
        ConnectionStatus::Connected => {
            let square = egui::Rect::from_center_size(icon_center, vec2(15.0, 15.0));
            painter.rect_filled(square, CornerRadius::same(3), foreground);
        }
        ConnectionStatus::Connecting | ConnectionStatus::Disconnecting => {
            let start = time * 4.6;
            let points = (0..=16)
                .map(|index| {
                    let angle = start + index as f32 / 16.0 * std::f32::consts::TAU * 0.72;
                    icon_center + vec2(angle.cos(), angle.sin()) * 9.0
                })
                .collect::<Vec<_>>();
            painter.add(Shape::line(points, Stroke::new(2.2, AMBER)));
        }
    }

    painter.text(
        center + vec2(0.0, radius * 0.52),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(9.5),
        foreground,
    );
    response
}

// ---------------------------------------------------------------------------
// Row 1, column 3: routing mode
// ---------------------------------------------------------------------------

fn routing_column(ui: &mut Ui, state: &mut AppState, secondary: &mut SecondaryProxyUi, col_w: f32) {
    ui.spacing_mut().item_spacing.y = COLUMN_SPACING;
    field_label(ui, "ROUTING MODE");
    let mut next_mode = state.mode;
    // Switching while a route is live (or a sudo prompt is open) would strand
    // the running tunnel, so the segmented control is visibly disabled and
    // explains itself on hover instead of failing after the click.
    let can_switch = state.status == ConnectionStatus::Disconnected && state.sudo_prompt.is_none();
    let switch_hint = if state.sudo_prompt.is_some() {
        "Finish the administrator prompt before changing the routing mode"
    } else {
        "Stop the connection before changing the routing mode"
    };
    ui.add_enabled_ui(can_switch, |ui| {
        ui.horizontal(|ui| {
            // Two equal halves of the routing column, sized from the
            // column budget itself (not remaining width), so the pair
            // can never spill one pixel past col3_w.
            let mode_btn_w = ((col_w - ui.spacing().item_spacing.x) * 0.5)
                .floor()
                .max(72.0);
            let proxy = mode_button(
                ui,
                mode_btn_w,
                icon_text(GLOBE, "Proxy"),
                state.mode == ConnectionMode::Proxy,
            );
            let proxy = if can_switch {
                proxy.on_hover_text("Route traffic through the local SOCKS5 / HTTP listener")
            } else {
                proxy.on_disabled_hover_text(switch_hint)
            };
            if proxy.clicked() {
                next_mode = ConnectionMode::Proxy;
            }
            let tun = mode_button(
                ui,
                mode_btn_w,
                icon_text(SHIELD_CHECK, "TUN"),
                state.mode == ConnectionMode::Tun,
            );
            let tun = if can_switch {
                tun.on_hover_text("Route every system flow through a virtual network adapter")
            } else {
                tun.on_disabled_hover_text(switch_hint)
            };
            if tun.clicked() {
                next_mode = ConnectionMode::Tun;
            }
        });
    });
    if next_mode != state.mode {
        state.set_mode(next_mode);
        // The routing mode is restored on the next launch, so persist it here
        // rather than waiting for another settings action.
        persist_settings(state);
    }
    ui.add_space(3.0);

    let host = if state.listener_uses_lan() {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let port = state.active_listener_port();
    match state.mode {
        ConnectionMode::Proxy => {
            status_line(ui, "GATEWAY", &format!("{host}:{port}"));
            let mut system_proxy = state.system_proxy;
            if ui
                .checkbox(&mut system_proxy, "Set System Proxy")
                .on_hover_text(
                    "Apply this listener as the desktop proxy while connected, and restore the previous setting on STOP",
                )
                .changed()
            {
                state.set_system_proxy(system_proxy);
                persist_settings(state);
            }
        }
        ConnectionMode::Tun => {
            let tunnel = if state.status.is_connected() {
                format!(
                    "{} · {}",
                    crate::core::tun_mode::TUN_NAME,
                    tun_driver_label()
                )
            } else {
                String::from("standby · starts on START")
            };
            status_line(ui, "TUNNEL", &tunnel);
            status_line(
                ui,
                "DNS",
                &format!(
                    "{} / {} · IPv6 {}",
                    state.settings.primary_dns,
                    state.settings.secondary_dns,
                    if state.settings.block_ipv6_in_tun {
                        "blocked"
                    } else {
                        "allowed"
                    }
                ),
            );
            // The privilege model is platform-specific: Linux authenticates a
            // sudo worker, Windows elevates the whole process through UAC.
            status_line_with_hover(ui, "PRIVILEGE", tun_privilege_label(), tun_privilege_hint());
        }
    }

    second_proxy_block(ui, state, secondary, col_w);

    if state.lan_sharing_active() {
        let addresses = detected_lan_addresses(ui);
        if let Some(primary) = addresses.first() {
            let endpoint = primary.endpoint(state.active_listener_port());
            ui.add_space(2.0);
            let response = ui.add(
                egui::Button::new(
                    RichText::new(format!("LAN: {endpoint}"))
                        .monospace()
                        .size(9.5)
                        .color(GREEN),
                )
                .fill(Color32::TRANSPARENT)
                .stroke(Stroke::new(1.0, GREEN.gamma_multiply(0.45)))
                .corner_radius(CornerRadius::same(6)),
            );
            if response
                .on_hover_text("Click to copy the LAN proxy address")
                .clicked()
            {
                ui.ctx().copy_text(endpoint);
                state.notify(ToastKind::Success, "LAN proxy address copied");
            }
        }
    }
}

/// Always-visible secondary-proxy controls in the routing column: profile
/// selector plus Start/Stop for the independent listener, mirroring the
/// Routing page card. Changing the profile while the listener is active
/// hot-restarts it on the new exit.
fn second_proxy_block(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    col_w: f32,
) {
    let active = secondary.status().active;
    let busy = secondary.is_busy();
    // The selector below is budgeted from the explicit column width so
    // long profile names ellipsize inside the box and can never widen
    // the routing column or the control strip.
    const TOGGLE_WIDTH: f32 = 54.0;
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        field_label(ui, "2ND PROXY");
        chip(
            ui,
            if active { "ACTIVE" } else { "STANDBY" },
            if active { GREEN } else { FAINT },
        );
    });
    ui.add_space(2.0);
    let mut restart_with: Option<String> = None;
    let mut toggle: Option<bool> = None;
    ui.horizontal(|ui| {
        let selected = secondary.effective_profile_id(state);
        let label = selected
            .as_deref()
            .and_then(|id| {
                state
                    .profiles
                    .iter()
                    .find(|profile| profile.id.to_string() == id)
            })
            .map(|profile| safe_display_name(&profile.name, &profile.endpoint()))
            .unwrap_or_else(|| String::from("No profiles"));
        // Combo + item spacing + Start/Stop toggle (+ spinner while busy)
        // must fit the column exactly; the 95 px floor is well under the
        // narrowest routing column at the minimum window size.
        let spacing = ui.spacing().item_spacing.x;
        let spinner_reserve = if busy { 26.0 } else { 0.0 };
        let combo_w = (col_w - TOGGLE_WIDTH - spacing - spinner_reserve).max(95.0);
        let popup_w = combo_w.max(240.0);
        let combo_label = ellipsize_label(&label, combo_w);
        let mut next = selected.clone();
        // Hard clamp: egui's ComboBox::width is only a minimum, so the
        // selector sits in a fixed-width, max-width-capped container and
        // its label is ellipsized to fit — it can never widen col_w.
        ui.allocate_ui_with_layout(
            vec2(combo_w, 28.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_max_width(combo_w);
                egui::ComboBox::from_id_salt("home_secondary_profile")
                    .width(combo_w)
                    .selected_text(combo_label.as_str())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for profile in &state.profiles {
                            let id = profile.id.to_string();
                            let text = ellipsize_label(
                                &format!(
                                    "{}  ({})",
                                    safe_display_name(&profile.name, &profile.endpoint()),
                                    profile.protocol.label()
                                ),
                                popup_w,
                            );
                            if ui
                                .selectable_label(next.as_deref() == Some(id.as_str()), text)
                                .clicked()
                            {
                                next = Some(id);
                            }
                        }
                    });
            },
        );
        if next.is_some() && next != selected {
            restart_with = next;
        }
        let toggle_label = if active { "Stop" } else { "Start" };
        let toggle_response = ui
            .add_enabled(
                !busy && selected.is_some(),
                egui::Button::new(
                    RichText::new(toggle_label)
                        .size(11.0)
                        .strong()
                        .color(if active { RED } else { Color32::WHITE }),
                )
                .fill(if active {
                    RED.gamma_multiply(0.16)
                } else {
                    ACCENT
                })
                .stroke(Stroke::new(
                    1.0,
                    if active {
                        RED.gamma_multiply(0.45)
                    } else {
                        ACCENT_BRIGHT
                    },
                ))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(TOGGLE_WIDTH, 28.0)),
            )
            .on_hover_text(if active {
                "Stop the secondary proxy listener"
            } else {
                "Start the secondary proxy on the selected profile"
            });
        if toggle_response.clicked() {
            toggle = Some(active);
        }
        if busy {
            ui.spinner();
        }
    });
    if let Some(profile_id) = restart_with {
        state.settings.secondary_profile_id = Some(profile_id.clone());
        persist_settings(state);
        if active {
            secondary.spawn_start(profile_id, state.settings.secondary_proxy_port);
        }
    } else if let Some(was_active) = toggle {
        if was_active {
            secondary.spawn_stop();
        } else if let Some(profile_id) = secondary.effective_profile_id(state) {
            state.settings.secondary_profile_id = Some(profile_id.clone());
            persist_settings(state);
            secondary.spawn_start(profile_id, state.settings.secondary_proxy_port);
        }
    }
    if active {
        let endpoint = format!("127.0.0.1:{}", state.secondary_proxy_port);
        let safe_name = safe_display_name(&state.secondary_proxy_name, "");
        let label = if safe_name.is_empty() {
            format!("2nd Proxy: Active · :{}", state.secondary_proxy_port)
        } else {
            format!("2nd Proxy: {} · :{}", safe_name, state.secondary_proxy_port)
        };
        let bounded = ellipsize_label(&label, col_w);
        let truncated = bounded != label;
        ui.add_space(2.0);
        let text = RichText::new(bounded.as_str())
            .monospace()
            .size(9.5)
            .color(GREEN);
        let response = ui
            .scope(|ui| {
                ui.set_max_width(col_w);
                ui.add(
                    egui::Button::new(text)
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0, GREEN.gamma_multiply(0.45)))
                        .corner_radius(CornerRadius::same(6)),
                )
            })
            .inner;
        let hover = if truncated {
            format!("{safe_name}\nClick to copy the secondary proxy address")
        } else {
            String::from("Click to copy the secondary proxy address")
        };
        if response.on_hover_text(hover).clicked() {
            ui.ctx().copy_text(endpoint);
            state.notify(ToastKind::Success, "Secondary proxy address copied");
        }
    }
}

fn status_line(ui: &mut Ui, label: &str, value: &str) {
    status_line_with_hover(ui, label, value, value);
}

/// One routing-summary row with a fixed label column, a truncating value, and
/// a hover that reveals the untruncated value or a longer explanation.
fn status_line_with_hover(ui: &mut Ui, label: &str, value: &str, hover: &str) {
    let mut response = None;
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(STATUS_LABEL_WIDTH, 16.0),
            Layout::left_to_right(Align::Center),
            |ui| field_label(ui, label),
        );
        response = Some(ui.add(
            egui::Label::new(RichText::new(value).monospace().size(10.0).color(TEXT)).truncate(),
        ));
    });
    if let Some(response) = response {
        response.on_hover_text(hover);
    }
}

fn mode_button(ui: &mut Ui, width: f32, label: String, selected: bool) -> Response {
    let fill = if selected { ACCENT } else { CARD_ALT };
    let color = if selected { Color32::WHITE } else { MUTED };
    let stroke = if selected {
        Stroke::new(1.0, ACCENT_BRIGHT)
    } else {
        Stroke::new(1.0, BORDER)
    };
    ui.add_sized(
        vec2(width, 30.0),
        egui::Button::new(RichText::new(label).size(11.0).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7)),
    )
}

// ---------------------------------------------------------------------------
// Row 2: analytics
// ---------------------------------------------------------------------------

fn analytics_card(ui: &mut Ui, state: &mut AppState, card_outer_w: f32) {
    let height = (ui.available_height() - 4.0).max(200.0);
    // Same outer width budget as the control strip (captured in `show`):
    // header pill/legend right-align inside it and the sparkline allocates
    // exactly the remaining inner width, so the `now` axis label at the
    // plot's right edge stays inside the card at minimum window size.
    let inner_width = card_inner_width(card_outer_w);
    let inner_height = (height - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(160.0);
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(inner_width);
            ui.set_max_width(inner_width);
            ui.set_min_height(inner_height);
            let labels = traffic_labels(ui, state);

            ui.horizontal(|ui| {
                ui.label(RichText::new(CHART_LINE).size(12.0).color(CYAN));
                field_label(ui, "LIVE TRAFFIC");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    chip(ui, "1 S SAMPLE", FAINT);
                    ui.add_space(5.0);
                    let (status_text, status_color) = match state.status {
                        ConnectionStatus::Disconnected => ("OFFLINE", FAINT),
                        ConnectionStatus::Connecting => ("CONNECTING", AMBER),
                        ConnectionStatus::Connected => ("STREAMING", GREEN),
                        ConnectionStatus::Disconnecting => ("STOPPING", AMBER),
                    };
                    chip(ui, status_text, status_color);
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                traffic_metric(
                    ui,
                    ARROW_DOWN,
                    "DOWNLOAD",
                    &labels.download_speed,
                    &labels.download_total,
                    GREEN,
                );
                ui.add_space(26.0);
                traffic_metric(
                    ui,
                    ARROW_UP,
                    "UPLOAD",
                    &labels.upload_speed,
                    &labels.upload_total,
                    CYAN,
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    legend_item(ui, CYAN, "UPLOAD");
                    ui.add_space(10.0);
                    legend_item(ui, GREEN, "DOWNLOAD");
                });
            });
            ui.add_space(8.0);

            // Everything that is left belongs to the chart, minus the legend
            // row drawn underneath it, so the plot can never be clipped.
            let reserved = 18.0;
            let chart_height = (ui.available_height() - reserved).max(96.0);
            sparkline(ui, &state.traffic_history, chart_height);
            ui.add_space(2.0);
            ui.label(
                RichText::new("Auto-scaled · 64 KB/s floor · hover the chart for exact rates")
                    .size(9.0)
                    .color(FAINT),
            );
        });
}

#[derive(Clone)]
struct TrafficLabels {
    download_kbps: f32,
    upload_kbps: f32,
    downloaded: u64,
    uploaded: u64,
    download_speed: String,
    download_total: String,
    upload_speed: String,
    upload_total: String,
}

impl Default for TrafficLabels {
    fn default() -> Self {
        Self {
            download_kbps: f32::NAN,
            upload_kbps: f32::NAN,
            downloaded: u64::MAX,
            uploaded: u64::MAX,
            download_speed: String::new(),
            download_total: String::new(),
            upload_speed: String::new(),
            upload_total: String::new(),
        }
    }
}

/// Format traffic values only when the engine publishes a new sample. The
/// Home page repaints faster than the 250 ms traffic cadence, so formatting
/// every frame would allocate four strings per frame for identical values.
fn traffic_labels(ui: &Ui, state: &AppState) -> Arc<TrafficLabels> {
    let id = Id::unique("dashboard_traffic_labels");
    ui.data_mut(|data| {
        let cache = data.get_temp_mut_or_insert_with(id, || Arc::new(TrafficLabels::default()));
        if cache.download_kbps.to_bits() != state.download_kbps.to_bits()
            || cache.upload_kbps.to_bits() != state.upload_kbps.to_bits()
            || cache.downloaded != state.session_downloaded
            || cache.uploaded != state.session_uploaded
        {
            *cache = Arc::new(TrafficLabels {
                download_kbps: state.download_kbps,
                upload_kbps: state.upload_kbps,
                downloaded: state.session_downloaded,
                uploaded: state.session_uploaded,
                download_speed: format_speed(state.download_kbps),
                download_total: format!("Total {}", format_bytes(state.session_downloaded)),
                upload_speed: format_speed(state.upload_kbps),
                upload_total: format!("Total {}", format_bytes(state.session_uploaded)),
            });
        }
        Arc::clone(cache)
    })
}

fn traffic_metric(ui: &mut Ui, icon: &str, label: &str, speed: &str, total: &str, color: Color32) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        ui.horizontal(|ui| {
            ui.label(RichText::new(icon).size(11.0).color(color));
            ui.label(RichText::new(label).size(9.0).strong().color(MUTED));
        });
        ui.label(
            RichText::new(speed)
                .monospace()
                .size(20.0)
                .strong()
                .color(color),
        );
        ui.label(RichText::new(total).monospace().size(9.5).color(FAINT));
    });
}

fn legend_item(ui: &mut Ui, color: Color32, text: &str) {
    let (dot, _) = ui.allocate_exact_size(vec2(6.0, 6.0), Sense::hover());
    ui.painter().circle_filled(dot.center(), 3.0, color);
    ui.label(RichText::new(text).size(8.5).strong().color(MUTED));
}

/// Painter-drawn 60 second dual-series area chart with a hover crosshair and a
/// bottom time axis. `height` is supplied by the caller so the plot always
/// fills the analytics card instead of a fixed height that used to overflow.
fn sparkline(ui: &mut Ui, history: &VecDeque<(f64, f64)>, height: f32) {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), crate::ui::INPUT);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0, crate::ui::BORDER_SOFT),
        StrokeKind::Inside,
    );
    if history.len() < 2 {
        return;
    }

    let plot = egui::Rect::from_min_max(
        rect.min + vec2(10.0, 8.0),
        rect.max - vec2(10.0, AXIS_HEIGHT),
    );
    if plot.height() < 24.0 {
        return;
    }
    for step in 1..4 {
        let y = plot.top() + plot.height() * step as f32 / 4.0;
        painter.line_segment(
            [pos2(plot.left(), y), pos2(plot.right(), y)],
            Stroke::new(1.0, crate::ui::BORDER_SOFT.gamma_multiply(0.8)),
        );
    }

    let peak = history
        .iter()
        .map(|(download, upload)| download.max(*upload))
        .fold(0.0_f64, f64::max);
    let target = ((peak * 1.12).max(MIN_CHART_SCALE)) as f32;
    let scale = ui
        .ctx()
        .animate_value_with_time(Id::unique("live_traffic_scale"), target, 0.45)
        .max(MIN_CHART_SCALE as f32) as f64;
    let last = (history.len() - 1) as f32;
    let x_at = |index: usize| plot.left() + plot.width() * index as f32 / last;
    let y_at = |value: f64| plot.bottom() - plot.height() * (value / scale).clamp(0.0, 1.0) as f32;
    let mut download_points = Vec::with_capacity(history.len());
    let mut upload_points = Vec::with_capacity(history.len());
    for (index, (download, upload)) in history.iter().enumerate() {
        download_points.push(pos2(x_at(index), y_at(*download)));
        upload_points.push(pos2(x_at(index), y_at(*upload)));
    }

    painter.add(Shape::Mesh(Arc::new(area_mesh(
        &download_points,
        plot.bottom(),
        GREEN,
    ))));
    painter.add(Shape::Mesh(Arc::new(area_mesh(
        &upload_points,
        plot.bottom(),
        CYAN,
    ))));
    painter.add(Shape::line(download_points, Stroke::new(1.7, GREEN)));
    painter.add(Shape::line(upload_points, Stroke::new(1.4, CYAN)));
    painter.line_segment(
        [plot.left_bottom(), plot.right_bottom()],
        Stroke::new(1.0, BORDER),
    );

    // Bottom time axis, drawn inside the reserved strip so it never clips.
    let axis_y = rect.bottom() - AXIS_HEIGHT * 0.5;
    for (fraction, label, align) in [
        (0.0_f32, "-60s", Align2::LEFT_CENTER),
        (0.5, "-30s", Align2::CENTER_CENTER),
        (1.0, "now", Align2::RIGHT_CENTER),
    ] {
        painter.text(
            pos2(plot.left() + plot.width() * fraction, axis_y),
            align,
            label,
            FontId::monospace(9.0),
            FAINT,
        );
    }

    if let Some(pointer) = response.hover_pos()
        && plot.x_range().contains(pointer.x)
    {
        let ratio = (pointer.x - plot.left()) / plot.width();
        let index = ((ratio * last).round() as usize).min(history.len() - 1);
        let (download, upload) = history[index];
        let x = x_at(index);
        painter.line_segment(
            [pos2(x, plot.top()), pos2(x, plot.bottom())],
            Stroke::new(1.0, TEXT.gamma_multiply(0.45)),
        );
        painter.circle_filled(pos2(x, y_at(download)), 3.2, GREEN);
        painter.circle_filled(pos2(x, y_at(upload)), 3.2, CYAN);
        let ago = history.len() - 1 - index;
        response.on_hover_ui_at_pointer(|ui| {
            ui.set_min_width(150.0);
            ui.label(
                RichText::new(format!("{ago} s ago"))
                    .size(9.5)
                    .strong()
                    .color(FAINT),
            );
            ui.horizontal(|ui| {
                ui.label(RichText::new(ARROW_DOWN).size(11.0).color(GREEN));
                ui.label(
                    RichText::new(format_speed((download / 1024.0) as f32))
                        .monospace()
                        .size(11.0)
                        .color(GREEN),
                );
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new(ARROW_UP).size(11.0).color(CYAN));
                ui.label(
                    RichText::new(format_speed((upload / 1024.0) as f32))
                        .monospace()
                        .size(11.0)
                        .color(CYAN),
                );
            });
        });
    }
}

/// Build a vertical-gradient triangle strip below a chart line.
fn area_mesh(points: &[Pos2], baseline: f32, color: Color32) -> egui::Mesh {
    let mut mesh = egui::Mesh {
        vertices: Vec::with_capacity(points.len() * 2),
        indices: Vec::with_capacity(points.len().saturating_sub(1) * 6),
        ..Default::default()
    };
    let top = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 52);
    let bottom = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 0);
    for (index, point) in points.iter().enumerate() {
        mesh.colored_vertex(*point, top);
        mesh.colored_vertex(pos2(point.x, baseline), bottom);
        if index > 0 {
            let base = index as u32 * 2;
            mesh.add_triangle(base - 2, base - 1, base);
            mesh.add_triangle(base - 1, base + 1, base);
        }
    }
    mesh
}

// ---------------------------------------------------------------------------
// Cached endpoint snapshot, badges, and formatting helpers
// ---------------------------------------------------------------------------

/// Lightweight snapshot of the profile the endpoint column renders. The full
/// `Profile` carries credentials, tags, and protocol options, so cloning it on
/// every frame (the Home page repaints every 50 ms while connected) is waste;
/// the snapshot is rebuilt only when the selection or the store changes.
#[derive(Clone)]
struct DashboardProfile {
    id: u64,
    title: String,
    endpoint: String,
    protocol: crate::models::Protocol,
    security: crate::models::Security,
    transport: crate::models::Transport,
}

#[derive(Clone, Default)]
struct ProfileCardCache {
    valid: bool,
    selected_id: Option<u64>,
    revision: u64,
    profile: Option<DashboardProfile>,
}

fn selected_profile_summary(ui: &Ui, state: &AppState) -> Arc<ProfileCardCache> {
    let id = Id::unique("dashboard_profile_summary");
    let selected_id = state.selected_profile_id;
    let revision = state.profile_revision();
    ui.data_mut(|data| {
        let cache = data.get_temp_mut_or_insert_with(id, || Arc::new(ProfileCardCache::default()));
        if !cache.valid || cache.selected_id != selected_id || cache.revision != revision {
            let profile = state.selected_profile().map(|profile| {
                let endpoint = profile.endpoint();
                DashboardProfile {
                    id: profile.id,
                    title: safe_display_name(&profile.name, &endpoint),
                    endpoint,
                    protocol: profile.protocol,
                    security: profile.security,
                    transport: profile.transport,
                }
            });
            *cache = Arc::new(ProfileCardCache {
                valid: true,
                selected_id,
                revision,
                profile,
            });
        }
        Arc::clone(cache)
    })
}

fn compact_badge(ui: &mut Ui, text: &str, color: Color32) {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = vec2(7.0, 1.0);
        ui.spacing_mut().interact_size.y = 20.0;
        ui.add(
            egui::Button::new(RichText::new(text).size(9.5).strong().color(color))
                .fill(color.gamma_multiply(0.13))
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.32)))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(0.0, 20.0)),
        );
    });
}

/// Presentation state for the endpoint card's latency control.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PingVisual {
    Idle,
    Testing,
    Latency(u32),
    Timeout,
    Error(Option<String>),
}

impl PingVisual {
    fn from_state(testing: bool, outcome: Option<&ProbeOutcome>) -> Self {
        if testing {
            return Self::Testing;
        }
        match outcome {
            Some(ProbeOutcome::Latency(millis)) => Self::Latency(*millis),
            Some(ProbeOutcome::Timeout) => Self::Timeout,
            Some(ProbeOutcome::Unreachable(message)) => Self::Error(concise_probe_detail(message)),
            None => Self::Idle,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Idle => String::from("Ping"),
            Self::Testing => String::from("Testing"),
            Self::Latency(millis) => format!("{millis} ms"),
            Self::Timeout => String::from("Timeout"),
            Self::Error(_) => String::from("Failed"),
        }
    }

    fn tooltip(&self) -> String {
        match self {
            Self::Idle => String::from("Measure steady-state tunnel RTT for this profile"),
            Self::Testing => String::from("Measuring steady-state tunnel RTT…"),
            Self::Latency(millis) => {
                format!("Tunnel RTT {millis} ms · click to measure again")
            }
            Self::Timeout => String::from(
                "No response within the 3.5 s handshake + 2.5 s RTT budget · click to retry",
            ),
            Self::Error(Some(detail)) => {
                format!("Latency probe failed: {detail} · click to retry")
            }
            Self::Error(None) => String::from("Latency probe failed · click to retry"),
        }
    }

    fn accent(&self) -> Color32 {
        match self {
            Self::Idle => ACCENT_BRIGHT,
            Self::Testing => AMBER,
            Self::Latency(millis) => latency_color(*millis),
            Self::Timeout | Self::Error(_) => RED,
        }
    }

    fn icon(&self) -> &'static str {
        match self {
            Self::Idle => GAUGE,
            Self::Testing => "",
            Self::Latency(millis) => match latency_tier(*millis) {
                LatencyTier::Excellent => WIFI_HIGH,
                LatencyTier::Fair => WIFI_MEDIUM,
                LatencyTier::Poor => WIFI_LOW,
            },
            Self::Timeout | Self::Error(_) => WIFI_SLASH,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LatencyTier {
    Excellent,
    Fair,
    Poor,
}

/// User-facing latency bands: green below 120 ms, amber 120–300 ms, red above
/// 300 ms. Kept pure so the thresholds are covered without a GPU context.
fn latency_tier(millis: u32) -> LatencyTier {
    if millis < 120 {
        LatencyTier::Excellent
    } else if millis <= 300 {
        LatencyTier::Fair
    } else {
        LatencyTier::Poor
    }
}

fn latency_color(millis: u32) -> Color32 {
    match latency_tier(millis) {
        LatencyTier::Excellent => GREEN,
        LatencyTier::Fair => AMBER,
        LatencyTier::Poor => RED,
    }
}

/// One-line, bounded error hint. Stack traces/panic payloads are never shown;
/// the pill itself only says "Failed" and the tooltip stays concise.
fn concise_probe_detail(raw: &str) -> Option<String> {
    let cleaned = raw
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let lower = collapsed.to_ascii_lowercase();
    if lower.contains("panicked at")
        || lower.contains("stack backtrace")
        || lower.contains("rust_backtrace")
        || lower.contains("backtrace:")
    {
        return None;
    }
    Some(collapsed.chars().take(120).collect())
}

/// Compact latency pill: gauge while idle, rotating arc while probing, Wi-Fi
/// signal glyph coloured by RTT, and a slashed signal on failure. Hover and
/// colour transitions are eased over 150 ms; hidden/minimized windows never
/// build the dashboard, so no animation timers run in the background.
fn ping_button(ui: &mut Ui, visual: &PingVisual) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(98.0, 26.0), Sense::click());
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(visual.tooltip());
    let hover_t = ui.ctx().animate_value_with_time(
        Id::unique("home_ping_hover"),
        if response.hovered() { 1.0 } else { 0.0 },
        0.15,
    );
    let pressed = response.is_pointer_button_down_on();
    let accent = visual.accent();
    let idle = matches!(visual, PingVisual::Idle);
    let fill = if idle {
        CARD_ALT.gamma_multiply(1.0 + hover_t * 0.28 + if pressed { 0.12 } else { 0.0 })
    } else {
        accent.gamma_multiply(0.12 + hover_t * 0.08 + if pressed { 0.08 } else { 0.0 })
    };
    let stroke = if idle {
        BORDER.gamma_multiply(1.0 + hover_t * 0.65)
    } else {
        accent.gamma_multiply(0.34 + hover_t * 0.30)
    };
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(8), fill);
        painter.rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        );
        let icon_center = pos2(rect.left() + 15.0, rect.center().y);
        if matches!(visual, PingVisual::Testing) {
            // Lightweight rotating arc in the icon slot. Repaints are only
            // requested while the visible button is actually probing.
            let time = ui.input(|input| input.time) as f32;
            let pulse = 0.72 + 0.28 * (time * 5.2).sin().abs();
            let radius = 5.2;
            let start = time * 5.0;
            let points = (0..=12)
                .map(|index| {
                    let angle = start + index as f32 / 12.0 * std::f32::consts::TAU * 0.72;
                    icon_center + vec2(angle.cos(), angle.sin()) * radius
                })
                .collect::<Vec<_>>();
            painter.add(Shape::line(
                points,
                Stroke::new(1.8, AMBER.gamma_multiply(pulse)),
            ));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(33));
        } else {
            painter.text(
                icon_center,
                Align2::CENTER_CENTER,
                visual.icon(),
                FontId::proportional(13.0),
                accent,
            );
        }
        painter.text(
            pos2(rect.left() + 27.0, rect.center().y),
            Align2::LEFT_CENTER,
            visual.label(),
            FontId::proportional(10.5),
            if idle {
                MUTED.gamma_multiply(1.0 + hover_t * 0.35)
            } else {
                accent
            },
        );
    }
    response
}

fn security_color(security: crate::models::Security) -> Color32 {
    match security {
        crate::models::Security::None => FAINT,
        crate::models::Security::Tls => GREEN,
        crate::models::Security::Reality => PURPLE,
    }
}

fn format_duration(duration: std::time::Duration) -> String {
    let seconds = duration.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

fn format_speed(kilobytes_per_second: f32) -> String {
    const KIB: f32 = 1024.0;
    if kilobytes_per_second >= KIB {
        format!("{:.2} MB/s", kilobytes_per_second / KIB)
    } else {
        format!("{kilobytes_per_second:.1} KB/s")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AppSettings;

    /// Render the whole shell — left rail plus this page — in a headless egui
    /// context of exactly `window` and return `(page rect, sidebar card rect)`.
    /// A rect taller than the window is what "clipped widgets" looks like from
    /// the layout's side.
    fn shell_used_rect(window: egui::Vec2) -> (egui::Rect, crate::ui::RailStatusLayout) {
        // A first run has no profiles, so this exercises the onboarding card.
        shell_used_rect_with_profile(window, false)
    }

    /// Render the shell with an optional saved profile so both the onboarding
    /// card and the control strip are covered by the layout tests.
    fn shell_used_rect_with_profile(
        window: egui::Vec2,
        with_profile: bool,
    ) -> (egui::Rect, crate::ui::RailStatusLayout) {
        shell_used_rect_in_mode(window, with_profile, ConnectionMode::Proxy)
    }

    /// Same shell with an explicit routing mode, so the TUN summary (device,
    /// DNS, and platform privilege line) is covered as well.
    fn shell_used_rect_in_mode(
        window: egui::Vec2,
        with_profile: bool,
        mode: ConnectionMode,
    ) -> (egui::Rect, crate::ui::RailStatusLayout) {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        if with_profile {
            let mut profile = crate::models::Profile::new(
                1,
                crate::models::Protocol::Vless,
                "Test",
                "example.com",
                443,
            );
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
            state.selected_profile_id = Some(1);
        }
        if mode != state.mode {
            state.set_mode(mode);
        }
        let mut page = egui::Rect::NOTHING;
        let mut rail = crate::ui::RailStatusLayout::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, window)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(Frame::NONE)
                .show(ctx, |ui| {
                    rail = crate::ui::nav_rail(ui, &mut state, false);
                    let mut secondary = SecondaryProxyUi::default();
                    show(ui, &mut state, &mut secondary);
                    page = ui.min_rect();
                });
        });
        // The headless run still produces font texture deltas; consume them so
        // the test does not trip epaint's drop assertion.
        let mut textures = output.textures_delta;
        textures.clear();
        (page, rail)
    }

    #[test]
    fn tun_routing_summary_fits_the_minimum_window() {
        // TUN mode adds a third summary line (the platform privilege model).
        // The fixed-height strip must still hold it at 1000x640.
        let window = vec2(1000.0, 640.0);
        let (used, rail) = shell_used_rect_in_mode(window, true, ConnectionMode::Tun);
        assert!(
            used.height() <= window.y + 1.0,
            "TUN dashboard used {} px of {} available",
            used.height(),
            window.y
        );
        assert!(
            used.width() <= window.x + 1.0,
            "TUN dashboard used {} px of {} available",
            used.width(),
            window.x
        );
        assert!(rail.card.max.y <= window.y);
        assert!(!rail.state_text.intersects(rail.mode_pill));
    }

    #[test]
    fn dashboard_fits_a_1024x700_window() {
        let window = vec2(1024.0, 700.0);
        let (used, rail) = shell_used_rect(window);

        // The sidebar status card must end above the window edge.
        assert!(
            rail.card.max.y <= window.y,
            "sidebar status card bottom {} exceeds the {} px window",
            rail.card.max.y,
            window.y
        );
        assert!(
            rail.card.height() > 0.0,
            "sidebar status card was never laid out"
        );
        // The state label and the mode pill must never overlap: the pill lives
        // on row two, the state on row one.
        assert!(
            !rail.state_text.intersects(rail.mode_pill),
            "state label {:?} overlaps the mode pill {:?}",
            rail.state_text,
            rail.mode_pill
        );
        assert!(
            rail.card.contains_rect(rail.state_text) && rail.card.contains_rect(rail.mode_pill),
            "status card children escaped the card: card {:?}, state {:?}, pill {:?}",
            rail.card,
            rail.state_text,
            rail.mode_pill
        );
        // A sub-pixel rounding overshoot is expected from fractional glyph
        // metrics; a real overflow is tens of pixels.
        assert!(
            used.height() <= window.y + 1.0,
            "dashboard used {} px of {} available",
            used.height(),
            window.y
        );
        assert!(
            used.width() <= window.x + 1.0,
            "dashboard used {} px of {} available (rect {:?})",
            used.width(),
            window.x,
            used
        );
    }

    #[test]
    fn dashboard_fits_a_1280x800_window() {
        let window = vec2(1280.0, 800.0);
        let (used, rail) = shell_used_rect(window);
        assert!(
            rail.card.max.y <= window.y,
            "sidebar status card bottom {} exceeds the {} px window",
            rail.card.max.y,
            window.y
        );
        assert!(!rail.state_text.intersects(rail.mode_pill));
        // A sub-pixel rounding overshoot is expected from fractional glyph
        // metrics; a real overflow is tens of pixels.
        assert!(
            used.height() <= window.y + 1.0,
            "dashboard used {} px of {} available",
            used.height(),
            window.y
        );
        assert!(
            used.width() <= window.x + 1.0,
            "dashboard used {} px of {} available",
            used.width(),
            window.x
        );
    }

    #[test]
    fn dashboard_fits_with_a_selected_profile() {
        let window = vec2(1024.0, 700.0);
        let (used, rail) = shell_used_rect_with_profile(window, true);
        assert!(
            used.height() <= window.y + 1.0,
            "dashboard used {} px of {} available",
            used.height(),
            window.y
        );
        assert!(!rail.state_text.intersects(rail.mode_pill));
    }

    #[test]
    fn sidebar_status_card_fits_a_640px_window() {
        let window = vec2(1024.0, 640.0);
        let (_page, rail) = shell_used_rect(window);
        assert!(
            rail.card.max.y <= window.y,
            "sidebar status card bottom {} exceeds the {} px window",
            rail.card.max.y,
            window.y
        );
        assert!(
            rail.card.max.y >= window.y - 24.0,
            "card should stay pinned to the bottom margin, bottom was {}",
            rail.card.max.y
        );
        assert!(!rail.state_text.intersects(rail.mode_pill));
    }

    #[test]
    fn display_names_strip_embedded_uris_and_bound_length() {
        let dirty = "YFZ 840 @Outline_Vpnvless://00000000-0000-4000-8000-000000000001@node1.example.com:443#Node1ss://YWVzLTEyOC1nY206dGVzdA@node2.example.com:8388#Node2";
        let clean = safe_display_name(dirty, "fallback");
        assert_eq!(clean, "YFZ 840 @Outline_Vpn");
        assert!(!clean.contains("vless://"));
        assert!(!clean.contains("00000000-0000-4000-8000-000000000001"));
        assert_eq!(
            safe_display_name(
                "vless://00000000-0000-4000-8000-000000000001@node.example.com:443#Only",
                "fallback",
            ),
            "fallback"
        );
        let long = "سيرفر 🚀 ".repeat(20);
        let bounded = safe_display_name(&long, "fallback");
        assert!(bounded.chars().count() <= crate::models::MAX_DISPLAY_NAME_CHARS);
        assert!(bounded.ends_with("..."));
        assert!(bounded.contains("سيرفر"));
        assert!(bounded.contains("🚀"));
    }

    #[test]
    fn latency_tile_colors_cover_every_band_and_the_empty_state() {
        assert_eq!(latency_tier_color(None), FAINT);
        assert_eq!(latency_tier_color(Some(40)), GREEN);
        assert_eq!(latency_tier_color(Some(200)), AMBER);
        assert_eq!(latency_tier_color(Some(900)), RED);
    }

    #[test]
    fn telemetry_tiles_fit_the_minimum_inner_width() {
        // Six tiles plus five 6 px gaps must fit the 1000 px window's inner
        // budget without forcing a seventh column or an overflowing card.
        let window = vec2(1000.0, 640.0);
        let inner = card_inner_width(window.x - crate::ui::NAV_RAIL_WIDTH);
        let tile_inner = ((inner - 6.0 * 5.0 - 6.0 * 22.0) / 6.0).floor();
        assert!(tile_inner >= 84.0, "tile width {tile_inner} below minimum");
        assert!(
            6.0 * (tile_inner + 22.0) + 6.0 * 5.0 <= inner,
            "tile row {} px exceeds inner width {inner}",
            6.0 * (tile_inner + 22.0) + 6.0 * 5.0
        );
    }

    #[test]
    fn traffic_formats_use_binary_units() {
        assert_eq!(format_speed(512.0), "512.0 KB/s");
        assert_eq!(format_speed(1024.0), "1.00 MB/s");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GB");
    }

    #[test]
    fn session_time_uses_hh_mm_ss() {
        assert_eq!(
            format_duration(std::time::Duration::from_secs(0)),
            "00:00:00"
        );
        assert_eq!(
            format_duration(std::time::Duration::from_secs(3_661)),
            "01:01:01"
        );
    }

    #[test]
    fn ping_latency_bands_follow_green_amber_red_thresholds() {
        assert_eq!(latency_tier(0), LatencyTier::Excellent);
        assert_eq!(latency_tier(119), LatencyTier::Excellent);
        assert_eq!(latency_color(119), GREEN);
        assert_eq!(latency_tier(120), LatencyTier::Fair);
        assert_eq!(latency_tier(300), LatencyTier::Fair);
        assert_eq!(latency_color(120), AMBER);
        assert_eq!(latency_tier(301), LatencyTier::Poor);
        assert_eq!(latency_color(1_200), RED);
    }

    #[test]
    fn ping_visual_has_concise_states_and_sanitizes_errors() {
        let latency = PingVisual::from_state(false, Some(&ProbeOutcome::Latency(84)));
        assert_eq!(latency.label(), "84 ms");
        assert_eq!(latency.icon(), WIFI_HIGH);
        assert!(latency.tooltip().contains("84 ms"));

        let testing = PingVisual::from_state(true, Some(&ProbeOutcome::Latency(84)));
        assert_eq!(testing, PingVisual::Testing);
        assert_eq!(testing.label(), "Testing");

        let timeout = PingVisual::from_state(false, Some(&ProbeOutcome::Timeout));
        assert_eq!(timeout.label(), "Timeout");
        assert_eq!(timeout.icon(), WIFI_SLASH);

        let panic = PingVisual::from_state(
            false,
            Some(&ProbeOutcome::Unreachable(String::from(
                "thread 'main' panicked at crates/core/src/x.rs:10\nstack backtrace:",
            ))),
        );
        assert_eq!(panic, PingVisual::Error(None));
        assert!(!panic.tooltip().contains("backtrace"));

        let long = "upstream reset\n".repeat(40);
        let detail = concise_probe_detail(&long).expect("sanitized detail");
        assert!(detail.chars().count() <= 120);
        assert!(!detail.contains('\n'));
        assert_eq!(PingVisual::Error(Some(detail)).label(), "Failed");
    }
}
