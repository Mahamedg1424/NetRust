//! Dashboard page: one single-page layout with four top-to-bottom bands:
//! the three-column Hero Card, the compact KPI strip, the Quick Controls
//! strip, and the LIVE TRAFFIC card that fills every remaining pixel of the
//! viewport. Tunnel details live in a centered modal, never below the chart.
//! Nothing here clones a whole `Profile`: the endpoint column renders a cached
//! lightweight snapshot keyed by the selection and the profile revision.

use std::collections::VecDeque;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Pos2, Rect,
    Response, RichText, Sense, Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};
use egui_phosphor::regular::{
    CARET_RIGHT, GAUGE, GEAR, WIFI_HIGH, WIFI_LOW, WIFI_MEDIUM, WIFI_SLASH,
};

use crate::core::xray_engine::StabilitySnapshot;
use crate::models::{
    AppState, ConnectionMode, ConnectionStatus, LatencyMode, Page, ProbeOutcome, Profile,
    ToastKind, Transport,
};
use crate::ui::routing::SecondaryProxyUi;
use crate::ui::theme;
use crate::ui::{
    AMBER, ARROW_DOWN, ARROW_UP, BORDER, BORDER_SOFT, CARD, CARD_ALT, CARD_PADDING, CARD_RADIUS,
    CHART_LINE, CYAN, EMERALD, FAINT, GLOBE, GREEN, MUTED, PURPLE, RED, SHIELD_CHECK, TEXT, chip,
    detected_lan_addresses, field_label, icon_text, persist_profiles, persist_settings,
    tun_driver_label, tun_privilege_hint, tun_privilege_label,
};

/// Fixed height of the three-column desktop Hero Card (outer border box).
const HERO_HEIGHT: f32 = 134.0;
/// Height of the first-run card.
const ONBOARDING_HEIGHT: f32 = 132.0;
/// Below this page content width the Hero columns stack instead of clipping.
const HERO_WRAP_WIDTH: f32 = 780.0;
/// Narrow Hero Card rows: profile + mode on top, centered START / STOP below.
const HERO_NARROW_TOP_HEIGHT: f32 = 100.0;
const HERO_NARROW_GAP: f32 = 8.0;
const HERO_NARROW_SESSION_HEIGHT: f32 = 104.0;
const HERO_NARROW_INNER_HEIGHT: f32 =
    HERO_NARROW_TOP_HEIGHT + HERO_NARROW_GAP + HERO_NARROW_SESSION_HEIGHT;
const SECTION_GAP: f32 = 10.0;
/// Diameter of the prominent START / STOP button.
const ORB_SIZE: f32 = 74.0;
/// Painted disc radius; the single circle is 68 px across inside the 74 px hit rect.
const ORB_RADIUS: f32 = 34.0;
const ORB_STATUS_GAP: f32 = 4.0;
const ORB_STATUS_HEIGHT: f32 = 14.0;
const ORB_STACK_HEIGHT: f32 = ORB_SIZE + ORB_STATUS_GAP + ORB_STATUS_HEIGHT;
const ORB_TEXT: Color32 = Color32::from_rgb(244, 244, 246);
/// Symmetric desktop Hero columns around a compact center action column.
const HERO_CENTER_WIDTH: f32 = 140.0;
const HERO_COLUMN_GAP: f32 = 16.0;
/// Fixed vertical rhythm shared by the left profile and right mode columns.
const HERO_LABEL_ROW_HEIGHT: f32 = 14.0;
const HERO_LABEL_GAP: f32 = 6.0;
const HERO_CONTROL_HEIGHT: f32 = 36.0;
const HERO_SECTION_GAP: f32 = 4.0;
const HERO_BADGE_ROW_HEIGHT: f32 = 18.0;
const HERO_ENDPOINT_ROW_HEIGHT: f32 = 16.0;
const HERO_PROFILE_STACK_HEIGHT: f32 = HERO_LABEL_ROW_HEIGHT
    + HERO_LABEL_GAP
    + HERO_CONTROL_HEIGHT
    + HERO_SECTION_GAP
    + HERO_BADGE_ROW_HEIGHT
    + HERO_SECTION_GAP
    + HERO_ENDPOINT_ROW_HEIGHT;
const MODE_TRACK_FILL: Color32 = Color32::from_rgb(16, 16, 20);
const MODE_TRACK_BORDER: Color32 = Color32::from_rgb(38, 38, 47);
const MODE_TRACK_RADIUS: u8 = 8;
const MODE_SEGMENT_RADIUS: u8 = 6;
const MODE_TRACK_PADDING: f32 = 3.0;
const MODE_TRACK_BORDER_WIDTH: f32 = 1.0;
/// Tight row spacing inside a control-strip column.
const COLUMN_SPACING: f32 = 1.0;
/// The KPI strip wraps 2x2 only below this page content width.
const KPI_WRAP_WIDTH: f32 = 680.0;
const KPI_TILE_PAD_X: i8 = 12;
const KPI_TILE_PAD_Y: i8 = 7;
/// Standalone KPI tiles share this fixed outer height: 7 px padding + 15 px
/// header + 3 px gap + 18 px value + 7 px padding + 2 px border = 52 px.
const KPI_TILE_HEIGHT: f32 = 52.0;
const KPI_HEADER_HEIGHT: f32 = 15.0;
const KPI_HEADER_GAP: f32 = 3.0;
const KPI_VALUE_HEIGHT: f32 = 18.0;
const KPI_GAP: f32 = 10.0;
/// Height of the single-row Quick Controls strip (outer border box).
const QUICK_CONTROLS_HEIGHT: f32 = 36.0;
const QUICK_CONTROLS_PAD_X: i8 = 10;
const QUICK_CONTROLS_PAD_Y: i8 = 5;
/// Below this inner width the LIVE TRAFFIC header wraps instead of clipping.
const HEADER_WRAP_WIDTH: f32 = 500.0;
/// Centered Details modal width and its transient open flag.
const DETAILS_MODAL_WIDTH: f32 = 480.0;
const DETAILS_OPEN_ID: &str = "home_details_open";
const DETAILS_MODAL_ID: &str = "home_details_modal";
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
    (card_outer_w - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(0.0)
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
    let _ = render_dashboard(ui, state, secondary, health);
}

/// Rendered geometry of the four Home bands, captured for headless layout
/// tests so they can assert actual painted bounds rather than estimates.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
struct DashboardMetrics {
    hero_rect: Rect,
    kpi_rect: Rect,
    controls_rect: Rect,
    chart_rect: Rect,
    chart_canvas_rect: Rect,
    connect_button_rect: Rect,
    kpi_columns: u8,
    kpi_tile_rects: [Rect; 4],
    ping_icon_rect: Rect,
    profile_label_rect: Rect,
    mode_label_rect: Rect,
    hero_left_column_rect: Rect,
    hero_right_column_rect: Rect,
    profile_dropdown_rect: Rect,
    mode_track_rect: Rect,
    proxy_segment_rect: Rect,
    tun_segment_rect: Rect,
}

impl Default for DashboardMetrics {
    fn default() -> Self {
        Self {
            hero_rect: Rect::NOTHING,
            kpi_rect: Rect::NOTHING,
            controls_rect: Rect::NOTHING,
            chart_rect: Rect::NOTHING,
            chart_canvas_rect: Rect::NOTHING,
            connect_button_rect: Rect::NOTHING,
            kpi_columns: 0,
            kpi_tile_rects: [Rect::NOTHING; 4],
            ping_icon_rect: Rect::NOTHING,
            profile_label_rect: Rect::NOTHING,
            mode_label_rect: Rect::NOTHING,
            hero_left_column_rect: Rect::NOTHING,
            hero_right_column_rect: Rect::NOTHING,
            profile_dropdown_rect: Rect::NOTHING,
            mode_track_rect: Rect::NOTHING,
            proxy_segment_rect: Rect::NOTHING,
            tun_segment_rect: Rect::NOTHING,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct HeroGeometry {
    card: Rect,
    orb: Rect,
    left_column: Rect,
    right_column: Rect,
    profile_label: Rect,
    mode_label: Rect,
    profile_dropdown: Rect,
    mode_track: Rect,
    proxy_segment: Rect,
    tun_segment: Rect,
}

impl Default for HeroGeometry {
    fn default() -> Self {
        Self {
            card: Rect::NOTHING,
            orb: Rect::NOTHING,
            left_column: Rect::NOTHING,
            right_column: Rect::NOTHING,
            profile_label: Rect::NOTHING,
            mode_label: Rect::NOTHING,
            profile_dropdown: Rect::NOTHING,
            mode_track: Rect::NOTHING,
            proxy_segment: Rect::NOTHING,
            tun_segment: Rect::NOTHING,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ModeZoneGeometry {
    label: Rect,
    track: Rect,
    proxy: Rect,
    tun: Rect,
}

impl Default for ModeZoneGeometry {
    fn default() -> Self {
        Self {
            label: Rect::NOTHING,
            track: Rect::NOTHING,
            proxy: Rect::NOTHING,
            tun: Rect::NOTHING,
        }
    }
}

fn render_dashboard(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    health: Option<&StabilitySnapshot>,
) -> DashboardMetrics {
    // One shared width budget for the whole page: every card fills exactly
    // this width, so their right edges align flush and never exceed the
    // central panel.
    let card_outer_w = ui.available_width();
    let hero = if state.profiles.is_empty() {
        HeroGeometry {
            card: onboarding_card(ui, state, card_outer_w),
            ..HeroGeometry::default()
        }
    } else {
        hero_card(ui, state, card_outer_w)
    };
    ui.add_space(SECTION_GAP);
    let (kpi_rect, kpi_columns, kpi_tile_rects, ping_icon_rect) =
        kpi_strip(ui, state, card_outer_w);
    ui.add_space(SECTION_GAP);
    let controls_rect = quick_controls_band(ui, state, card_outer_w);
    ui.add_space(SECTION_GAP);
    // The chart owns every remaining pixel of the viewport; there is no
    // below-the-fold card and no outer ScrollArea.
    let remaining = ui.available_height().max(0.0);
    let (chart_rect, chart_canvas_rect) = analytics_card(ui, state, card_outer_w, remaining);
    let metrics = DashboardMetrics {
        hero_rect: hero.card,
        kpi_rect,
        controls_rect,
        chart_rect,
        chart_canvas_rect,
        connect_button_rect: hero.orb,
        kpi_columns,
        kpi_tile_rects,
        ping_icon_rect,
        profile_label_rect: hero.profile_label,
        mode_label_rect: hero.mode_label,
        hero_left_column_rect: hero.left_column,
        hero_right_column_rect: hero.right_column,
        profile_dropdown_rect: hero.profile_dropdown,
        mode_track_rect: hero.mode_track,
        proxy_segment_rect: hero.proxy_segment,
        tun_segment_rect: hero.tun_segment,
    };
    if details_open(ui) {
        let ctx = ui.ctx().clone();
        details_modal(&ctx, state, secondary, health);
    }
    metrics
}

/// Second band: four standalone equal-width KPI tiles sitting directly on the
/// canvas in one compact 52 px row at normal desktop width, wrapping to 2x2
/// only below 680 px of page content width. There is no outer wrapper card.
fn kpi_strip(ui: &mut Ui, state: &mut AppState, card_outer_w: f32) -> (Rect, u8, [Rect; 4], Rect) {
    let selected_id = state.selected_profile_id;
    let ping_testing = state.ping.in_progress && state.ping.profile_id == selected_id;
    let outcome = state
        .ping
        .result
        .as_ref()
        .filter(|_| state.ping.profile_id == selected_id);
    let ping_visual = PingVisual::from_state(ping_testing, outcome);
    let ping_tooltip = ping_visual.tooltip();
    let ping_color = ping_visual.accent();
    let jitter = state
        .probe_jitter_ms()
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| String::from("—"));
    let loss = state
        .probe_loss_pct()
        .map(|pct| format!("{pct}%"))
        .unwrap_or_else(|| String::from("—"));
    let wrap = card_outer_w < KPI_WRAP_WIDTH;
    let columns = if wrap { 2_u8 } else { 4_u8 };
    let tile_w =
        ((card_outer_w - KPI_GAP * (f32::from(columns) - 1.0)) / f32::from(columns)).max(0.0);
    let response = ui.scope(|ui| {
        ui.spacing_mut().item_spacing = vec2(KPI_GAP, KPI_GAP);
        if wrap {
            let ((ping_rect, ping_icon_rect), jitter_rect) = ui
                .horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = KPI_GAP;
                    let ping = ping_tile(
                        ui,
                        state,
                        tile_w,
                        &ping_visual,
                        ping_color,
                        ping_tooltip.as_str(),
                        ping_testing,
                    );
                    let jitter = metric_tile(ui, tile_w, "JITTER", &jitter, EMERALD);
                    (ping, jitter)
                })
                .inner;
            let (loss_rect, total_rect) = ui
                .horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = KPI_GAP;
                    let loss = metric_tile(ui, tile_w, "LOSS", &loss, AMBER);
                    let total = total_tile(ui, tile_w, state);
                    (loss, total)
                })
                .inner;
            (
                ping_rect,
                ping_icon_rect,
                jitter_rect,
                loss_rect,
                total_rect,
            )
        } else {
            let ((ping_rect, ping_icon_rect), jitter_rect, loss_rect, total_rect) = ui
                .horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = KPI_GAP;
                    let ping = ping_tile(
                        ui,
                        state,
                        tile_w,
                        &ping_visual,
                        ping_color,
                        ping_tooltip.as_str(),
                        ping_testing,
                    );
                    let jitter = metric_tile(ui, tile_w, "JITTER", &jitter, EMERALD);
                    let loss = metric_tile(ui, tile_w, "LOSS", &loss, AMBER);
                    let total = total_tile(ui, tile_w, state);
                    (ping, jitter, loss, total)
                })
                .inner;
            (
                ping_rect,
                ping_icon_rect,
                jitter_rect,
                loss_rect,
                total_rect,
            )
        }
    });
    let (ping_rect, ping_icon_rect, jitter_rect, loss_rect, total_rect) = response.inner;
    let tiles = [ping_rect, jitter_rect, loss_rect, total_rect];
    let strip_rect = tiles
        .iter()
        .skip(1)
        .fold(tiles[0], |rect, tile| rect.union(*tile));
    (strip_rect, columns, tiles, ping_icon_rect)
}

fn ping_tile(
    ui: &mut Ui,
    state: &mut AppState,
    tile_w: f32,
    ping_visual: &PingVisual,
    ping_color: Color32,
    ping_tooltip: &str,
    ping_testing: bool,
) -> (Rect, Rect) {
    let mut icon_clicked = false;
    let mut icon_rect = Rect::NOTHING;
    let content_width = (tile_w - 2.0 * (f32::from(KPI_TILE_PAD_X) + CARD_STROKE_WIDTH)).max(0.0);
    let (tile_response, ()) = kpi_shell_with_response(ui, tile_w, KPI_TILE_HEIGHT, |ui| {
        kpi_header_row(ui, content_width, |ui| {
            let label = ui.label(RichText::new("PING").size(9.0).strong().color(FAINT));
            let button_w = 20.0;
            let gap_w = (content_width - label.rect.width() - button_w).max(0.0);
            ui.add_space(gap_w);
            let icon = ping_visual.icon();
            let icon = if icon.is_empty() { GAUGE } else { icon };
            let (rect, response) =
                ui.allocate_exact_size(vec2(button_w, KPI_HEADER_HEIGHT), Sense::click());
            icon_rect = rect;
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                icon,
                FontId::proportional(11.0),
                ping_color,
            );
            let response = response
                .on_hover_text(ping_tooltip)
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if response.clicked() {
                icon_clicked = true;
            }
        });
        ui.add_space(KPI_HEADER_GAP);
        kpi_value_row(ui, content_width, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(ping_visual.label())
                        .size(14.0)
                        .strong()
                        .color(ping_color),
                )
                .truncate(),
            );
        });
    });
    // The whole tile is a probe target, not just the tiny top-right icon.
    let tile_click = ui
        .interact(
            tile_response.rect,
            ui.scope_id().with("home_ping_tile_click"),
            Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if (tile_click.clicked() || icon_clicked) && !ping_testing {
        state.start_ping();
    }
    (tile_response.rect, icon_rect)
}

fn quick_controls_bar(ui: &mut Ui, state: &mut AppState) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().button_padding = vec2(10.0, 4.0);
        ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
        let mut changed = false;
        for mode in LatencyMode::ALL {
            let selected = state.settings.latency_mode == mode;
            if theme::pill_button(ui, mode.label(), selected, EMERALD).clicked() && !selected {
                state.settings.latency_mode = mode;
                changed = true;
            }
        }
        let failover = state.settings.auto_failover_enabled;
        if theme::pill_button(
            ui,
            if failover {
                "Auto-Failover On"
            } else {
                "Auto-Failover Off"
            },
            failover,
            EMERALD,
        )
        .clicked()
        {
            state.settings.auto_failover_enabled = !failover;
            changed = true;
        }
        let block_quic = state.settings.block_quic_udp;
        if theme::pill_button(
            ui,
            if block_quic {
                "Block QUIC On"
            } else {
                "Block QUIC Off"
            },
            block_quic,
            EMERALD,
        )
        .clicked()
        {
            state.set_block_quic_udp(!block_quic);
            changed = true;
        }
        let connected = state.status != ConnectionStatus::Disconnected;
        let (mux, fragment, mux_tooltip, fragment_tooltip) = {
            let selected = state.selected_profile();
            let mux = selected.is_some_and(|profile| profile.mux_enabled);
            let fragment = selected.is_some_and(|profile| profile.tls_client_hello_fragment);
            (
                mux,
                fragment,
                mux_chip_tooltip(selected, mux, connected),
                tls_fragment_chip_tooltip(selected, fragment, connected),
            )
        };
        if theme::pill_button(ui, if mux { "Mux On" } else { "Mux Off" }, mux, EMERALD)
            .on_hover_text(mux_tooltip)
            .clicked()
        {
            if let Some(enabled) = state.toggle_selected_profile_mux() {
                persist_profiles(state);
                notify_profile_toggle(state, "Mux", enabled, connected);
            } else {
                state.notify(ToastKind::Warning, "Select a profile to configure Mux");
            }
        }
        if theme::pill_button(
            ui,
            if fragment {
                "TLS Fragment On"
            } else {
                "TLS Fragment Off"
            },
            fragment,
            EMERALD,
        )
        .on_hover_text(fragment_tooltip)
        .clicked()
        {
            if let Some(enabled) = state.toggle_selected_profile_tls_fragment() {
                persist_profiles(state);
                notify_profile_toggle(state, "TLS Fragment", enabled, connected);
            } else {
                state.notify(
                    ToastKind::Warning,
                    "Select a profile to configure TLS Fragment",
                );
            }
        }
        if theme::pill_button(ui, icon_text(GEAR, "Settings"), false, MUTED).clicked() {
            state.page = Page::Settings;
        }
        if changed {
            persist_settings(state);
        }
    });
}

pub(crate) fn notify_profile_toggle(
    state: &mut AppState,
    label: &str,
    enabled: bool,
    connected: bool,
) {
    let state_label = if enabled { "On" } else { "Off" };
    if connected {
        state.notify(
            ToastKind::Warning,
            format!("{label} {state_label}. Reconnect to apply."),
        );
    } else {
        state.notify(ToastKind::Success, format!("{label} {state_label}"));
    }
}

pub(crate) fn mux_chip_tooltip(
    profile: Option<&Profile>,
    enabled: bool,
    connected: bool,
) -> String {
    let Some(profile) = profile else {
        return String::from(
            "Select a profile to configure Mux. The saved preference applies on supported transports like TCP/WS.",
        );
    };
    let state = if enabled { "On" } else { "Off" };
    let mut text = if profile.mux_applies() {
        format!(
            "Mux {state}: shares one tunnel session across streams on supported transports like TCP/WS."
        )
    } else if matches!(
        profile.transport,
        Transport::Grpc | Transport::Http2 | Transport::Xhttp
    ) {
        format!(
            "Mux {state}: saved preference, but {} already multiplexes over HTTP/2 and skips this layer. It applies on supported transports like TCP/WS.",
            profile.transport.display()
        )
    } else {
        format!(
            "Mux {state}: saved preference, but {} uses single streams and skips Mux. It applies on supported transports like TCP/WS.",
            profile.protocol.label()
        )
    };
    if connected {
        text.push_str("\nConnected: Reconnect to apply.");
    }
    text
}

pub(crate) fn tls_fragment_chip_tooltip(
    profile: Option<&Profile>,
    enabled: bool,
    connected: bool,
) -> String {
    let Some(profile) = profile else {
        return String::from(
            "Select a profile to configure TLS Fragment. It applies only on TLS/REALITY connections.",
        );
    };
    let state = if enabled { "On" } else { "Off" };
    let mut text = if profile.tls_fragment_applies() {
        format!(
            "TLS Fragment {state}: splits the initial TLS ClientHello into paced chunks (anti-DPI) on TLS/REALITY connections."
        )
    } else {
        format!(
            "TLS Fragment {state}: saved preference, but it applies only on TLS/REALITY connections; this profile has no TLS layer and skips it."
        )
    };
    if connected {
        text.push_str("\nConnected: Reconnect to apply.");
    }
    text
}

/// Third band: one sleek horizontal strip (36 px tall while it fits on one
/// row). It grows naturally only when the pills wrap on narrow widths.
fn quick_controls_band(ui: &mut Ui, state: &mut AppState, card_outer_w: f32) -> Rect {
    let inner_w =
        (card_outer_w - 2.0 * (f32::from(QUICK_CONTROLS_PAD_X) + CARD_STROKE_WIDTH)).max(0.0);
    let inner_min_h = (QUICK_CONTROLS_HEIGHT
        - 2.0 * (f32::from(QUICK_CONTROLS_PAD_Y) + CARD_STROKE_WIDTH))
        .max(0.0);
    let response = Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::symmetric(
            QUICK_CONTROLS_PAD_X,
            QUICK_CONTROLS_PAD_Y,
        ))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.set_min_height(inner_min_h);
            quick_controls_bar(ui, state);
        });
    response.response.rect
}

fn kpi_shell_with_response<R>(
    ui: &mut Ui,
    width: f32,
    height: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> (Response, R) {
    let content_width = (width - 2.0 * (f32::from(KPI_TILE_PAD_X) + CARD_STROKE_WIDTH)).max(0.0);
    let content_height = (height - 2.0 * (f32::from(KPI_TILE_PAD_Y) + CARD_STROKE_WIDTH)).max(0.0);
    let response = Frame::new()
        .fill(Color32::from_rgb(21, 21, 26))
        .stroke(Stroke::new(1.0, Color32::from_rgb(38, 38, 47)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(KPI_TILE_PAD_X, KPI_TILE_PAD_Y))
        .show(ui, |ui| {
            ui.set_min_width(content_width);
            ui.set_max_width(content_width);
            ui.set_min_height(content_height);
            ui.set_max_height(content_height);
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.with_layout(Layout::top_down(Align::Min), add).inner
        });
    (response.response, response.inner)
}

fn kpi_header_row(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        vec2(width, KPI_HEADER_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.set_min_height(KPI_HEADER_HEIGHT);
            ui.set_max_height(KPI_HEADER_HEIGHT);
            ui.spacing_mut().item_spacing.x = 0.0;
            add(ui);
        },
    );
}

fn kpi_value_row(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        vec2(width, KPI_VALUE_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.set_min_height(KPI_VALUE_HEIGHT);
            ui.set_max_height(KPI_VALUE_HEIGHT);
            ui.spacing_mut().item_spacing.x = 0.0;
            add(ui);
        },
    );
}

fn metric_tile(ui: &mut Ui, width: f32, label: &str, value: &str, color: Color32) -> Rect {
    let content_width = (width - 2.0 * (f32::from(KPI_TILE_PAD_X) + CARD_STROKE_WIDTH)).max(0.0);
    let (response, ()) = kpi_shell_with_response(ui, width, KPI_TILE_HEIGHT, |ui| {
        kpi_header_row(ui, content_width, |ui| {
            ui.label(RichText::new(label).size(9.0).strong().color(FAINT));
        });
        ui.add_space(KPI_HEADER_GAP);
        kpi_value_row(ui, content_width, |ui| {
            ui.add(
                egui::Label::new(RichText::new(value).size(14.0).strong().color(color)).truncate(),
            );
        });
    });
    response.rect
}

fn lifetime_tooltip(state: &AppState) -> String {
    let lifetime = &state.lifetime;
    let mut lines = vec![format!(
        "App lifetime total: {} (Download {} / Upload {})",
        format_bytes(lifetime.combined_bytes()),
        format_bytes(lifetime.rx_bytes),
        format_bytes(lifetime.tx_bytes)
    )];
    if lifetime.profiles.is_empty() {
        lines.push(String::from("No profile traffic recorded yet"));
        return lines.join("\n");
    }
    lines.push(String::from("Per profile since app launch:"));
    for entry in lifetime.profiles.iter().take(8) {
        let name = state
            .profiles
            .iter()
            .find(|profile| profile.id == entry.profile_id)
            .map(|profile| safe_display_name(&profile.name, "Unnamed profile"))
            .unwrap_or_else(|| format!("Profile #{}", entry.profile_id));
        lines.push(format!(
            "{name}: Download {} / Upload {}",
            format_bytes(entry.rx_bytes),
            format_bytes(entry.tx_bytes)
        ));
    }
    if lifetime.profiles.len() > 8 {
        lines.push(format!(
            "... and {} more profiles",
            lifetime.profiles.len().saturating_sub(8)
        ));
    }
    lines.join("\n")
}

fn total_tile(ui: &mut Ui, width: f32, state: &AppState) -> Rect {
    let content_width = (width - 2.0 * (f32::from(KPI_TILE_PAD_X) + CARD_STROKE_WIDTH)).max(0.0);
    let (response, ()) = kpi_shell_with_response(ui, width, KPI_TILE_HEIGHT, |ui| {
        kpi_header_row(ui, content_width, |ui| {
            ui.label(RichText::new("TOTAL").size(9.0).strong().color(FAINT));
        });
        ui.add_space(KPI_HEADER_GAP);
        kpi_value_row(ui, content_width, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.label(RichText::new(ARROW_DOWN).size(11.0).color(GREEN));
            ui.add(
                egui::Label::new(
                    RichText::new(format_bytes(state.lifetime.rx_bytes))
                        .size(12.0)
                        .strong()
                        .color(GREEN),
                )
                .truncate(),
            );
            ui.add_space(2.0);
            ui.label(RichText::new(ARROW_UP).size(11.0).color(CYAN));
            ui.add(
                egui::Label::new(
                    RichText::new(format_bytes(state.lifetime.tx_bytes))
                        .size(12.0)
                        .strong()
                        .color(CYAN),
                )
                .truncate(),
            );
        });
    });
    response.on_hover_text(lifetime_tooltip(state)).rect
}

/// Green under 120 ms, amber through 300 ms, red above, faint with no sample.
#[allow(dead_code)]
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

/// First-run card shown instead of the control strip while no profile exists.
fn onboarding_card(ui: &mut Ui, state: &mut AppState, card_outer_w: f32) -> Rect {
    let (rect, ()) = fixed_card(ui, card_outer_w, ONBOARDING_HEIGHT, |ui| {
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
    rect
}

/// Wrap `add` in a card whose total outer size is exactly
/// `card_outer_w` × `height`, including the shared inner padding. Both
/// Home cards derive their inner budget from the same captured outer
/// width, so neither can render wider or narrower than the other.
fn fixed_card<R>(
    ui: &mut Ui,
    card_outer_w: f32,
    height: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> (Rect, R) {
    let inner_w = card_inner_width(card_outer_w);
    let inner_h = (height - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(0.0);
    let response = Frame::new()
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
        });
    (response.response.rect, response.inner)
}

fn hero_card(ui: &mut Ui, state: &mut AppState, card_outer_w: f32) -> HeroGeometry {
    let summary = selected_profile_summary(ui, state);
    let inner_w = card_inner_width(card_outer_w);
    let inner_h = (HERO_HEIGHT - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(0.0);
    let mut geometry = HeroGeometry::default();
    if card_outer_w >= HERO_WRAP_WIDTH {
        // Equal-width side columns around a compact centered action column.
        let side_w = ((inner_w - HERO_CENTER_WIDTH - 2.0 * HERO_COLUMN_GAP) * 0.5).max(0.0);
        let top_inset = ((inner_h - HERO_PROFILE_STACK_HEIGHT) * 0.5).max(0.0);
        let (rect, ()) = fixed_card(ui, card_outer_w, HERO_HEIGHT, |ui| {
            ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
            ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let left = ui.allocate_ui_with_layout(
                    vec2(side_w, inner_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(side_w);
                        ui.set_max_width(side_w);
                        ui.set_min_height(inner_h);
                        ui.set_max_height(inner_h);
                        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                        ui.add_space(top_inset);
                        profile_zone(ui, state, &summary, side_w)
                    },
                );
                geometry.left_column = left.response.rect;
                geometry.profile_label = left.inner.0;
                geometry.profile_dropdown = left.inner.1;
                ui.add_space(HERO_COLUMN_GAP);
                let center = ui.allocate_ui_with_layout(
                    vec2(HERO_CENTER_WIDTH, inner_h),
                    Layout::top_down(Align::Center),
                    |ui| {
                        ui.set_min_width(HERO_CENTER_WIDTH);
                        ui.set_max_width(HERO_CENTER_WIDTH);
                        ui.set_min_height(inner_h);
                        ui.set_max_height(inner_h);
                        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                        session_zone(ui, state, inner_h)
                    },
                );
                geometry.orb = center.inner;
                ui.add_space(HERO_COLUMN_GAP);
                let right = ui.allocate_ui_with_layout(
                    vec2(side_w, inner_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(side_w);
                        ui.set_max_width(side_w);
                        ui.set_min_height(inner_h);
                        ui.set_max_height(inner_h);
                        ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                        ui.add_space(top_inset);
                        mode_zone(ui, state, side_w)
                    },
                );
                geometry.right_column = right.response.rect;
                geometry.mode_label = right.inner.label;
                geometry.mode_track = right.inner.track;
                geometry.proxy_segment = right.inner.proxy;
                geometry.tun_segment = right.inner.tun;
            });
        });
        geometry.card = rect;
    } else {
        // Narrow content: profile and mode share the top row, then the
        // START / STOP action gets its own centered row underneath.
        let top_inset = ((HERO_NARROW_TOP_HEIGHT - HERO_PROFILE_STACK_HEIGHT) * 0.5).max(0.0);
        let response = Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
            .corner_radius(CornerRadius::same(CARD_RADIUS))
            .inner_margin(Margin::same(CARD_PADDING))
            .show(ui, |ui| {
                ui.set_min_width(inner_w);
                ui.set_max_width(inner_w);
                ui.set_min_height(HERO_NARROW_INNER_HEIGHT);
                ui.set_max_height(HERO_NARROW_INNER_HEIGHT);
                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                let mode_w = 190.0_f32.min((inner_w * 0.42).max(150.0));
                let gap = 10.0;
                let left_w = (inner_w - mode_w - gap).max(0.0);
                ui.allocate_ui_with_layout(
                    vec2(inner_w, HERO_NARROW_TOP_HEIGHT),
                    Layout::left_to_right(Align::Min),
                    |ui| {
                        ui.set_min_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let left = ui.allocate_ui_with_layout(
                            vec2(left_w, HERO_NARROW_TOP_HEIGHT),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_min_width(left_w);
                                ui.set_max_width(left_w);
                                ui.set_min_height(HERO_NARROW_TOP_HEIGHT);
                                ui.set_max_height(HERO_NARROW_TOP_HEIGHT);
                                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                                ui.add_space(top_inset);
                                profile_zone(ui, state, &summary, left_w)
                            },
                        );
                        geometry.left_column = left.response.rect;
                        geometry.profile_label = left.inner.0;
                        geometry.profile_dropdown = left.inner.1;
                        ui.add_space(gap);
                        let right = ui.allocate_ui_with_layout(
                            vec2(mode_w, HERO_NARROW_TOP_HEIGHT),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_min_width(mode_w);
                                ui.set_max_width(mode_w);
                                ui.set_min_height(HERO_NARROW_TOP_HEIGHT);
                                ui.set_max_height(HERO_NARROW_TOP_HEIGHT);
                                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                                ui.add_space(top_inset);
                                mode_zone(ui, state, mode_w)
                            },
                        );
                        geometry.right_column = right.response.rect;
                        geometry.mode_label = right.inner.label;
                        geometry.mode_track = right.inner.track;
                        geometry.proxy_segment = right.inner.proxy;
                        geometry.tun_segment = right.inner.tun;
                    },
                );
                ui.add_space(HERO_NARROW_GAP);
                let session = ui.allocate_ui_with_layout(
                    vec2(inner_w, HERO_NARROW_SESSION_HEIGHT),
                    Layout::top_down(Align::Center),
                    |ui| {
                        ui.set_min_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.set_min_height(HERO_NARROW_SESSION_HEIGHT);
                        ui.set_max_height(HERO_NARROW_SESSION_HEIGHT);
                        session_zone(ui, state, HERO_NARROW_SESSION_HEIGHT)
                    },
                );
                geometry.orb = session.inner;
            });
        geometry.card = response.response.rect;
    }
    geometry
}

fn hero_field_label(ui: &mut Ui, width: f32, text: &str) -> Rect {
    ui.allocate_ui_with_layout(
        vec2(width, HERO_LABEL_ROW_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.set_min_height(HERO_LABEL_ROW_HEIGHT);
            ui.set_max_height(HERO_LABEL_ROW_HEIGHT);
            ui.label(RichText::new(text).size(11.0).strong().color(MUTED))
                .rect
        },
    )
    .inner
}

fn profile_zone(
    ui: &mut Ui,
    state: &mut AppState,
    summary: &ProfileCardCache,
    col_w: f32,
) -> (Rect, Rect) {
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    let label_rect = hero_field_label(ui, col_w, "PROFILE");
    let mut profile_dropdown_rect = Rect::NOTHING;
    match summary.profile.as_ref() {
        Some(profile) => {
            let mut next_id = state.selected_profile_id;
            let combo_w = (col_w - 4.0).max(120.0);
            let popup_w = combo_w.max(240.0);
            let combo_label = ellipsize_label(profile.title.as_str(), combo_w);
            ui.add_space(HERO_LABEL_GAP);
            ui.allocate_ui_with_layout(
                vec2(combo_w, HERO_CONTROL_HEIGHT),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_height(HERO_CONTROL_HEIGHT);
                    ui.set_max_height(HERO_CONTROL_HEIGHT);
                    ui.set_max_width(combo_w);
                    ui.spacing_mut().interact_size.y = HERO_CONTROL_HEIGHT;
                    ui.spacing_mut().button_padding = vec2(10.0, 5.0);
                    let combo_response = egui::ComboBox::from_id_salt("home_profile")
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
                    profile_dropdown_rect = combo_response.response.rect;
                },
            );
            if let Some(next_id) = next_id
                && Some(next_id) != state.selected_profile_id
            {
                if state.status == ConnectionStatus::Disconnected {
                    state.select_profile(next_id);
                } else if state.status == ConnectionStatus::Connected {
                    if state.switch_profile_live(next_id) {
                        state.notify(
                            ToastKind::Success,
                            "Switching profile live; existing connections drain",
                        );
                    } else {
                        state.notify(ToastKind::Warning, "Could not switch profile live");
                    }
                } else {
                    state.notify(
                        ToastKind::Warning,
                        "Stop the connection before switching profiles",
                    );
                }
            }
            ui.add_space(HERO_SECTION_GAP);
            ui.allocate_ui_with_layout(
                vec2(col_w, HERO_BADGE_ROW_HEIGHT),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_width(col_w);
                    ui.set_max_width(col_w);
                    ui.set_min_height(HERO_BADGE_ROW_HEIGHT);
                    ui.set_max_height(HERO_BADGE_ROW_HEIGHT);
                    ui.spacing_mut().item_spacing.x = 5.0;
                    compact_badge(ui, profile.protocol.label(), EMERALD);
                    compact_badge(ui, profile.transport.display(), MUTED);
                    compact_badge(
                        ui,
                        profile.security.display(),
                        security_color(profile.security),
                    );
                },
            );
            ui.add_space(HERO_SECTION_GAP);
            // Dedicated one-line endpoint; the fixed row height keeps the
            // Hero Card's bottom padding identical to its top padding.
            ui.allocate_ui_with_layout(
                vec2(col_w, HERO_ENDPOINT_ROW_HEIGHT),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_width(col_w);
                    ui.set_max_width(col_w);
                    ui.set_min_height(HERO_ENDPOINT_ROW_HEIGHT);
                    ui.set_max_height(HERO_ENDPOINT_ROW_HEIGHT);
                    ui.add(
                        egui::Label::new(
                            RichText::new(profile.endpoint.as_str())
                                .size(9.5)
                                .monospace()
                                .color(MUTED),
                        )
                        .truncate(),
                    )
                    .on_hover_text(profile.endpoint.as_str());
                },
            );
        }
        None => {
            ui.label(
                RichText::new("No profile selected")
                    .size(12.0)
                    .strong()
                    .color(MUTED),
            );
            ui.label(
                RichText::new("Import a profile on the Profiles page to get started.")
                    .size(10.0)
                    .color(FAINT),
            );
        }
    }
    (label_rect, profile_dropdown_rect)
}

/// Hero right column: one recessed Proxy | TUN segmented track with two
/// mathematically equal inset segments, plus the Details pill below.
fn mode_zone(ui: &mut Ui, state: &mut AppState, col_w: f32) -> ModeZoneGeometry {
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    let label_rect = hero_field_label(ui, col_w, "MODE");
    ui.add_space(HERO_LABEL_GAP);
    let can_switch = state.status == ConnectionStatus::Disconnected && state.sudo_prompt.is_none();
    let switch_hint = if state.sudo_prompt.is_some() {
        "Finish the administrator prompt before changing the routing mode"
    } else {
        "Stop the connection before changing the routing mode"
    };
    let track_w = (col_w - 4.0).clamp(140.0, 360.0).min(col_w).max(0.0);
    let (track_rect, _) =
        ui.allocate_exact_size(vec2(track_w, HERO_CONTROL_HEIGHT), Sense::hover());
    let inset = MODE_TRACK_PADDING + MODE_TRACK_BORDER_WIDTH;
    let inner_rect = track_rect.shrink(inset);
    let segment_w = inner_rect.width() * 0.5;
    let proxy_rect = Rect::from_min_size(inner_rect.min, vec2(segment_w, inner_rect.height()));
    let tun_rect = Rect::from_min_size(
        pos2(inner_rect.left() + segment_w, inner_rect.top()),
        vec2(segment_w, inner_rect.height()),
    );
    let sense = if can_switch {
        Sense::click()
    } else {
        Sense::hover()
    };
    let proxy_response = ui.interact(
        proxy_rect,
        ui.scope_id().with("home_mode_proxy_segment"),
        sense,
    );
    let tun_response = ui.interact(tun_rect, ui.scope_id().with("home_mode_tun_segment"), sense);
    let proxy_hover = proxy_response.hovered();
    let tun_hover = tun_response.hovered();
    let cursor = if can_switch {
        egui::CursorIcon::PointingHand
    } else {
        egui::CursorIcon::Default
    };
    let proxy_response = proxy_response
        .on_hover_cursor(cursor)
        .on_hover_text(if can_switch {
            "Route traffic through the local SOCKS5 / HTTP listener"
        } else {
            switch_hint
        });
    let tun_response = tun_response
        .on_hover_cursor(cursor)
        .on_hover_text(if can_switch {
            "Route every system flow through a virtual network adapter"
        } else {
            switch_hint
        });
    let mut next_mode = state.mode;
    if proxy_response.clicked() {
        next_mode = ConnectionMode::Proxy;
    }
    if tun_response.clicked() {
        next_mode = ConnectionMode::Tun;
    }
    let painter = ui.painter();
    painter.rect_filled(
        track_rect,
        CornerRadius::same(MODE_TRACK_RADIUS),
        MODE_TRACK_FILL,
    );
    painter.rect_stroke(
        track_rect,
        CornerRadius::same(MODE_TRACK_RADIUS),
        Stroke::new(MODE_TRACK_BORDER_WIDTH, MODE_TRACK_BORDER),
        StrokeKind::Inside,
    );
    let segments = [
        (
            proxy_rect,
            proxy_hover,
            state.mode == ConnectionMode::Proxy,
            icon_text(GLOBE, "Proxy"),
        ),
        (
            tun_rect,
            tun_hover,
            state.mode == ConnectionMode::Tun,
            icon_text(SHIELD_CHECK, "TUN"),
        ),
    ];
    for (rect, hovered, selected, label) in segments {
        if selected {
            let fill_alpha = if can_switch { 46 } else { 28 };
            let border_alpha = if can_switch { 170 } else { 90 };
            painter.rect_filled(
                rect,
                CornerRadius::same(MODE_SEGMENT_RADIUS),
                Color32::from_rgba_unmultiplied(16, 185, 129, fill_alpha),
            );
            painter.rect_stroke(
                rect,
                CornerRadius::same(MODE_SEGMENT_RADIUS),
                Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(52, 211, 153, border_alpha),
                ),
                StrokeKind::Inside,
            );
        } else if can_switch && hovered {
            painter.rect_filled(
                rect,
                CornerRadius::same(MODE_SEGMENT_RADIUS),
                Color32::from_rgba_unmultiplied(255, 255, 255, 10),
            );
        }
        let text_color = if selected {
            if can_switch {
                ORB_TEXT
            } else {
                Color32::from_rgba_unmultiplied(244, 244, 246, 130)
            }
        } else if can_switch {
            MUTED
        } else {
            FAINT
        };
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(10.0),
            text_color,
        );
    }
    if next_mode != state.mode {
        state.set_mode(next_mode);
        persist_settings(state);
    }
    ui.add_space(6.0);
    let details = ui
        .scope(|ui| {
            ui.spacing_mut().button_padding = vec2(10.0, 4.0);
            ui.add(
                egui::Button::new(
                    RichText::new(format!("{CARET_RIGHT} Details"))
                        .size(10.0)
                        .strong()
                        .color(MUTED),
                )
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER_SOFT))
                .corner_radius(CornerRadius::same(7))
                .min_size(vec2(0.0, 22.0)),
            )
        })
        .inner;
    if details
        .on_hover_text("Open tunnel, DNS, privilege and secondary proxy details")
        .clicked()
    {
        ui.data_mut(|data| data.insert_temp(Id::unique(DETAILS_OPEN_ID), true));
        ui.ctx().request_repaint();
    }
    ModeZoneGeometry {
        label: label_rect,
        track: track_rect,
        proxy: proxy_rect,
        tun: tun_rect,
    }
}

fn session_zone(ui: &mut Ui, state: &mut AppState, col_h: f32) -> Rect {
    ui.add_space(((col_h - ORB_STACK_HEIGHT) / 2.0).max(0.0));
    let orb = connect_orb(ui, state.status);
    if orb.clicked() {
        state.toggle_connection();
        ui.ctx().request_repaint();
    }
    ui.add_space(ORB_STATUS_GAP);
    let (text, color) = match state.status {
        ConnectionStatus::Disconnected => (String::from("Standby"), MUTED),
        ConnectionStatus::Connecting => (String::from("Starting"), AMBER),
        ConnectionStatus::Connected => (format_duration(state.session_duration()), EMERALD),
        ConnectionStatus::Disconnecting => (String::from("Stopping"), AMBER),
    };
    let status_w = ui.available_width().max(ORB_SIZE);
    ui.allocate_ui_with_layout(
        vec2(status_w, ORB_STATUS_HEIGHT),
        Layout::top_down(Align::Center),
        |ui| {
            ui.set_min_width(status_w);
            ui.set_max_width(status_w);
            ui.set_min_height(ORB_STATUS_HEIGHT);
            ui.set_max_height(ORB_STATUS_HEIGHT);
            ui.add(
                egui::Label::new(RichText::new(text).size(10.5).strong().color(color)).truncate(),
            );
        },
    );
    orb.rect
}

/// Minimal matte START / STOP control: one filled circle and one crisp 2 px
/// ring, with an optional low-alpha ambient ring on hover only.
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
    let time = ui.input(|input| input.time) as f32;
    let hover_t = ui.ctx().animate_value_with_time(
        Id::unique("home_connect_hover"),
        if hovered { 1.0 } else { 0.0 },
        0.14,
    );
    let label = match status {
        ConnectionStatus::Disconnected => "START",
        ConnectionStatus::Connecting => "CANCEL",
        ConnectionStatus::Connected => "STOP",
        ConnectionStatus::Disconnecting => "STOPPING",
    };
    let foreground = ORB_TEXT;
    let (fill, ring, ambient_rgb) = match status {
        ConnectionStatus::Disconnected => (
            if hovered {
                Color32::from_rgb(21, 54, 46)
            } else {
                Color32::from_rgb(17, 42, 36)
            },
            if hovered {
                Color32::from_rgb(52, 211, 153)
            } else {
                Color32::from_rgb(16, 185, 129)
            },
            (52_u8, 211_u8, 153_u8),
        ),
        ConnectionStatus::Connected => (
            if hovered {
                Color32::from_rgb(54, 25, 28)
            } else {
                Color32::from_rgb(42, 20, 22)
            },
            if hovered {
                Color32::from_rgb(248, 113, 113)
            } else {
                Color32::from_rgb(239, 68, 68)
            },
            (248_u8, 113_u8, 113_u8),
        ),
        ConnectionStatus::Connecting | ConnectionStatus::Disconnecting => {
            let pulse = 0.5 + 0.5 * (time * 2.6).sin();
            let alpha = (150.0 + pulse * 80.0) as u8;
            (
                Color32::from_rgb(26, 26, 32),
                Color32::from_rgba_unmultiplied(245, 158, 11, alpha),
                (245_u8, 158_u8, 11_u8),
            )
        }
    };
    let painter = ui.painter();
    if hover_t > 0.01 {
        let (red, green, blue) = ambient_rgb;
        let alpha = (hover_t.clamp(0.0, 1.0) * 24.0) as u8;
        painter.circle_stroke(
            center,
            ORB_RADIUS + 4.0,
            Stroke::new(
                1.0,
                Color32::from_rgba_unmultiplied(red, green, blue, alpha),
            ),
        );
    }
    painter.circle_filled(center, ORB_RADIUS, fill);
    painter.circle_stroke(center, ORB_RADIUS, Stroke::new(2.0, ring));

    // Center the [icon + gap + label] group mathematically around the circle
    // center. Both the triangle and the stop square share the same 14 px
    // height, so every state keeps the icon on the same optical axis.
    let icon_h = match status {
        ConnectionStatus::Connecting | ConnectionStatus::Disconnecting => 16.0,
        _ => 14.0,
    };
    let icon_gap = 4.0;
    let label_galley =
        painter.layout_no_wrap(label.to_owned(), FontId::proportional(11.0), foreground);
    let total_h = icon_h + icon_gap + label_galley.size().y;
    let group_top = center.y - total_h * 0.5;
    let icon_center = pos2(center.x, group_top + icon_h * 0.5);
    match status {
        ConnectionStatus::Disconnected => {
            painter.add(Shape::convex_polygon(
                vec![
                    icon_center + vec2(-7.0, -7.0),
                    icon_center + vec2(7.0, 0.0),
                    icon_center + vec2(-7.0, 7.0),
                ],
                foreground,
                Stroke::NONE,
            ));
        }
        ConnectionStatus::Connected => {
            let square = egui::Rect::from_center_size(icon_center, vec2(14.0, 14.0));
            painter.rect_filled(square, CornerRadius::same(3), foreground);
        }
        ConnectionStatus::Connecting | ConnectionStatus::Disconnecting => {
            let start = time * 4.6;
            let points = (0..=16)
                .map(|index| {
                    let angle = start + index as f32 / 16.0 * std::f32::consts::TAU * 0.72;
                    icon_center + vec2(angle.cos(), angle.sin()) * 8.0
                })
                .collect::<Vec<_>>();
            painter.add(Shape::line(points, Stroke::new(2.0, foreground)));
        }
    }

    let label_pos = pos2(
        center.x - label_galley.size().x * 0.5,
        group_top + icon_h + icon_gap,
    );
    painter.galley(label_pos, label_galley, foreground);
    response
}

fn details_open(ui: &Ui) -> bool {
    let id = Id::unique(DETAILS_OPEN_ID);
    ui.data(|data| data.get_temp::<bool>(id)).unwrap_or(false)
}

fn direct_l3_summary(health: Option<&StabilitySnapshot>) -> String {
    match health {
        Some(snapshot) => format!(
            "Direct L3 · UDP {} · drops {}",
            snapshot.active_udp,
            snapshot
                .udp_queue_drops
                .saturating_add(snapshot.dropped_flows_full)
        ),
        None => String::from("Direct L3 · UDP — · drops —"),
    }
}

fn backend_summary(state: &AppState, health: Option<&StabilitySnapshot>) -> String {
    match state.mode {
        ConnectionMode::Tun => direct_l3_summary(health),
        ConnectionMode::Proxy => String::from("Mixed proxy"),
    }
}

/// Centered tunnel and routing details modal. Rendering it never contributes
/// to the Home page height because it lives in egui's modal overlay layer.
fn details_modal(
    ctx: &egui::Context,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    health: Option<&StabilitySnapshot>,
) {
    let mut close = false;
    let response = egui::Modal::new(Id::unique(DETAILS_MODAL_ID))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
                .corner_radius(CornerRadius::same(CARD_RADIUS))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(DETAILS_MODAL_WIDTH);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.horizontal(|ui| {
                ui.label(RichText::new("Details").size(17.0).strong().color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if crate::ui::secondary_button(ui, "Close").clicked() {
                        close = true;
                    }
                });
                });
            ui.add_space(4.0);
            let host = if state.listener_uses_lan() {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            let port = state.active_listener_port();
            let tunnel = if state.mode == ConnectionMode::Tun && state.status.is_connected() {
                format!(
                    "{} · {}",
                    crate::core::tun_mode::TUN_NAME,
                    tun_driver_label()
                )
            } else {
                String::from("standby · starts on START")
            };
            let dns = format!(
                "{} / {} · IPv6 {}",
                state.settings.primary_dns,
                state.settings.secondary_dns,
                if state.settings.block_ipv6_in_tun {
                    "blocked"
                } else {
                    "allowed"
                }
            );
            let backend = backend_summary(state, health);
            let direct_l3 = direct_l3_summary(health);
            let listener = format!("{host}:{port}");
            Frame::new()
                .fill(crate::ui::INPUT)
                .stroke(Stroke::new(1.0, BORDER_SOFT))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    let summary_w = (DETAILS_MODAL_WIDTH - 2.0 * (12.0 + CARD_STROKE_WIDTH))
                        .max(0.0);
                    ui.set_min_width(summary_w);
                    ui.set_max_width(summary_w);
                    ui.spacing_mut().item_spacing.y = 4.0;
                    status_line(ui, "TUNNEL", &tunnel);
                    status_line(ui, "DNS", &dns);
                    status_line_with_hover(
                        ui,
                        "PRIVILEGE",
                        tun_privilege_label(),
                        tun_privilege_hint(),
                    );
                    status_line(ui, "BACKEND", &backend);
                    if state.mode == ConnectionMode::Proxy {
                        status_line(ui, "DIRECT L3", &direct_l3);
                    }
                    status_line(ui, "LISTENER", &listener);
                    if state.mode == ConnectionMode::Proxy {
                        let mut system_proxy = state.system_proxy;
                        if ui
                            .checkbox(&mut system_proxy, "Set System Proxy")
                            .on_hover_text(
                                "Apply this listener as the desktop proxy while connected, and restore the previous setting on STOP. Covers apps that honor the system proxy; raw UDP :53 from apps that ignore it still requires TUN mode.",
                            )
                            .changed()
                        {
                            state.set_system_proxy(system_proxy);
                            persist_settings(state);
                        }
                    }
            });
            ui.add_space(4.0);
            second_proxy_block(ui, state, secondary, DETAILS_MODAL_WIDTH);
            if state.lan_sharing_active() {
                let addresses = detected_lan_addresses(ui);
                if let Some(primary) = addresses.first() {
                    let endpoint = primary.endpoint(state.active_listener_port());
                    let response = ui.add(
                        egui::Button::new(
                            RichText::new(format!("LAN: {endpoint}"))
                                .monospace()
                                .size(9.5)
                                .color(EMERALD),
                        )
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0, EMERALD.gamma_multiply(0.45)))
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
        });
    if response.should_close() || close {
        ctx.data_mut(|data| data.insert_temp(Id::unique(DETAILS_OPEN_ID), false));
        ctx.request_repaint();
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
    let expanded_id = Id::unique("home_secondary_proxy_expanded");
    let mut expanded = ui
        .data(|data| data.get_temp::<bool>(expanded_id))
        .unwrap_or(false);
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        field_label(ui, "2ND PROXY");
        chip(
            ui,
            if active { "ON" } else { "OFF" },
            if active { GREEN } else { FAINT },
        );
        if ui
            .add(
                egui::Button::new(
                    RichText::new(if expanded { "Hide" } else { "Configure" })
                        .size(9.5)
                        .color(MUTED),
                )
                .frame(false),
            )
            .on_hover_text("Secondary proxy listener on a separate profile")
            .clicked()
        {
            expanded = !expanded;
            ui.data_mut(|data| data.insert_temp(expanded_id, expanded));
        }
    });
    if !expanded {
        if active {
            let endpoint = format!("127.0.0.1:{}", state.secondary_proxy_port);
            let label = ellipsize_label(&endpoint, col_w);
            if ui
                .add(
                    egui::Button::new(RichText::new(label).monospace().size(9.5).color(GREEN))
                        .frame(false),
                )
                .on_hover_text("Click to copy the secondary proxy address")
                .clicked()
            {
                ui.ctx().copy_text(endpoint);
                state.notify(ToastKind::Success, "Secondary proxy address copied");
            }
        }
        return;
    }
    const TOGGLE_WIDTH: f32 = 50.0;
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
        let combo_w = (col_w - TOGGLE_WIDTH - spacing - spinner_reserve).max(80.0);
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
                        .size(10.0)
                        .strong()
                        .color(if active { RED } else { TEXT }),
                )
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(TOGGLE_WIDTH, 26.0)),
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
                        .frame(false),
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

// ---------------------------------------------------------------------------
// Row 2: analytics
// ---------------------------------------------------------------------------

fn analytics_card(
    ui: &mut Ui,
    state: &mut AppState,
    card_outer_w: f32,
    height: f32,
) -> (Rect, Rect) {
    // Same outer width budget as the other bands: the header items right-align
    // inside it and the sparkline allocates exactly the remaining inner width
    // and height, so the `now` axis label and the bottom edge never clip.
    let inner_width = card_inner_width(card_outer_w);
    let inner_height = (height - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH)).max(0.0);
    let mut canvas_rect = Rect::NOTHING;
    let response = Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(CARD_STROKE_WIDTH, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(inner_width);
            ui.set_max_width(inner_width);
            ui.set_min_height(inner_height);
            ui.set_max_height(inner_height);
            let content_top = ui.cursor().top();
            let content_bottom = content_top + inner_height;
            let labels = traffic_labels(ui, state);
            traffic_header(ui, state, &labels, inner_width);
            ui.add_space(6.0);
            // Every remaining pixel below the single header row belongs to
            // the chart canvas, all the way down to the card's bottom padding.
            let chart_height = (content_bottom - ui.cursor().top()).max(0.0);
            canvas_rect = sparkline(ui, &state.traffic_history, chart_height);
        });
    (response.response.rect, canvas_rect)
}

fn traffic_header(ui: &mut Ui, state: &AppState, labels: &TrafficLabels, inner_width: f32) {
    let (status_text, status_color) = match state.status {
        ConnectionStatus::Disconnected => ("OFFLINE", FAINT),
        ConnectionStatus::Connecting => ("CONNECTING", AMBER),
        ConnectionStatus::Connected => ("LIVE", GREEN),
        ConnectionStatus::Disconnecting => ("STOPPING", AMBER),
    };
    if inner_width >= HEADER_WRAP_WIDTH {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            ui.label(RichText::new(CHART_LINE).size(12.0).color(EMERALD));
            field_label(ui, "LIVE TRAFFIC");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                chip(ui, "1s", FAINT);
                ui.add_space(6.0);
                chip(ui, status_text, status_color);
                ui.add_space(10.0);
                // Right-to-left: add each rate's pieces in reverse so the
                // visual order is icon, speed.
                ui.label(
                    RichText::new(labels.upload_speed.as_str())
                        .monospace()
                        .size(11.0)
                        .strong()
                        .color(CYAN),
                );
                ui.label(RichText::new(ARROW_UP).size(11.0).color(CYAN));
                ui.add_space(10.0);
                ui.label(
                    RichText::new(labels.download_speed.as_str())
                        .monospace()
                        .size(11.0)
                        .strong()
                        .color(GREEN),
                );
                ui.label(RichText::new(ARROW_DOWN).size(11.0).color(GREEN));
            });
        });
    } else {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
            ui.label(RichText::new(CHART_LINE).size(12.0).color(EMERALD));
            field_label(ui, "LIVE TRAFFIC");
            ui.add_space(8.0);
            ui.label(RichText::new(ARROW_DOWN).size(11.0).color(GREEN));
            ui.label(
                RichText::new(labels.download_speed.as_str())
                    .monospace()
                    .size(11.0)
                    .strong()
                    .color(GREEN),
            );
            ui.add_space(8.0);
            ui.label(RichText::new(ARROW_UP).size(11.0).color(CYAN));
            ui.label(
                RichText::new(labels.upload_speed.as_str())
                    .monospace()
                    .size(11.0)
                    .strong()
                    .color(CYAN),
            );
            ui.add_space(8.0);
            chip(ui, status_text, status_color);
            chip(ui, "1s", FAINT);
        });
    }
}

#[derive(Clone)]
struct TrafficLabels {
    download_kbps: f32,
    upload_kbps: f32,
    download_speed: String,
    upload_speed: String,
}

impl Default for TrafficLabels {
    fn default() -> Self {
        Self {
            download_kbps: f32::NAN,
            upload_kbps: f32::NAN,
            download_speed: String::new(),
            upload_speed: String::new(),
        }
    }
}

/// Format traffic values only when the engine publishes a new sample. The
/// Home page repaints faster than the 250 ms traffic cadence, so formatting
/// every frame would allocate strings per frame for identical values.
fn traffic_labels(ui: &Ui, state: &AppState) -> Arc<TrafficLabels> {
    let id = Id::unique("dashboard_traffic_labels");
    ui.data_mut(|data| {
        let cache = data.get_temp_mut_or_insert_with(id, || Arc::new(TrafficLabels::default()));
        if cache.download_kbps.to_bits() != state.download_kbps.to_bits()
            || cache.upload_kbps.to_bits() != state.upload_kbps.to_bits()
        {
            *cache = Arc::new(TrafficLabels {
                download_kbps: state.download_kbps,
                upload_kbps: state.upload_kbps,
                download_speed: format_speed(state.download_kbps),
                upload_speed: format_speed(state.upload_kbps),
            });
        }
        Arc::clone(cache)
    })
}

/// Painter-drawn 60 second dual-series area chart with a hover crosshair and a
/// bottom time axis. `height` is supplied by the caller so the plot always
/// fills the analytics card instead of a fixed height that used to overflow.
fn sparkline(ui: &mut Ui, history: &VecDeque<(f64, f64)>, height: f32) -> Rect {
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
        return rect;
    }

    let plot = egui::Rect::from_min_max(
        rect.min + vec2(10.0, 8.0),
        rect.max - vec2(10.0, AXIS_HEIGHT),
    );
    if plot.height() < 24.0 {
        return rect;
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
    rect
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
        ui.spacing_mut().button_padding = vec2(6.0, 0.0);
        ui.spacing_mut().interact_size.y = 16.0;
        ui.add(
            egui::Button::new(RichText::new(text).size(9.0).strong().color(color))
                .fill(color.gamma_multiply(0.13))
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.32)))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(0.0, 16.0)),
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
            Self::Idle => String::from("—"),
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
            Self::Idle => EMERALD,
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

    struct HomeSnapshot {
        page: Rect,
        rail: crate::ui::RailStatusLayout,
        metrics: DashboardMetrics,
        painted: Vec<(String, Rect)>,
    }

    fn collect_painted_text(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
        match shape {
            egui::Shape::Text(text) => {
                let size = text.galley.size();
                // Labels painted in a centered/right-aligned layout store the
                // galley anchor position, not its top-left corner.
                let min = match text.galley.job.halign {
                    Align::Center => pos2(text.pos.x - size.x * 0.5, text.pos.y),
                    Align::Max => pos2(text.pos.x - size.x, text.pos.y),
                    _ => text.pos,
                };
                out.push((
                    text.galley.text().to_owned(),
                    Rect::from_min_size(min, size),
                ));
            }
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_painted_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn painted_texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, Rect)> {
        let mut out = Vec::new();
        for clipped in shapes {
            collect_painted_text(&clipped.shape, &mut out);
        }
        out
    }

    fn render_home_snapshot(
        window: egui::Vec2,
        with_profile: bool,
        mode: ConnectionMode,
        details_open: bool,
        health: Option<&StabilitySnapshot>,
    ) -> HomeSnapshot {
        render_home_snapshot_with_lifetime(
            window,
            with_profile,
            mode,
            details_open,
            health,
            crate::models::LifetimeTrafficSnapshot::default(),
        )
    }

    fn render_home_snapshot_with_lifetime(
        window: egui::Vec2,
        with_profile: bool,
        mode: ConnectionMode,
        details_open: bool,
        health: Option<&StabilitySnapshot>,
        lifetime: crate::models::LifetimeTrafficSnapshot,
    ) -> HomeSnapshot {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        state.lifetime = lifetime;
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
        let mut page = Rect::NOTHING;
        let mut rail = crate::ui::RailStatusLayout::default();
        let mut metrics = DashboardMetrics::default();
        let mut painted = Vec::new();
        // Two frames: egui Areas (including Modal) perform an invisible sizing
        // pass on their first frame and paint their contents on the second.
        for frame in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, window)),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(Frame::NONE)
                    .show(ctx, |ui| {
                        rail = crate::ui::nav_rail(ui, &mut state, false);
                        let mut secondary = SecondaryProxyUi::default();
                        if details_open {
                            ui.data_mut(|data| {
                                data.insert_temp(Id::unique(DETAILS_OPEN_ID), true);
                            });
                        }
                        metrics = render_dashboard(ui, &mut state, &mut secondary, health);
                        page = ui.min_rect();
                    });
            });
            let mut textures = output.textures_delta;
            textures.clear();
            if frame == 1 {
                painted = painted_texts(&output.shapes);
            }
        }
        HomeSnapshot {
            page,
            rail,
            metrics,
            painted,
        }
    }

    fn has_text(painted: &[(String, Rect)], expected: &str) -> bool {
        painted.iter().any(|(text, _)| text.as_str() == expected)
    }

    fn has_text_containing(painted: &[(String, Rect)], needle: &str) -> bool {
        painted.iter().any(|(text, _)| text.contains(needle))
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
            "dashboard used {} px of {} available",
            used.width(),
            window.x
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
    fn dashboard_fits_a_1200x760_window_with_the_chart_above_the_fold() {
        let window = vec2(1200.0, 760.0);
        let (used, rail) = shell_used_rect_with_profile(window, true);
        assert!(
            used.height() <= 760.0 && used.height() <= 780.0,
            "Home content used {} px; expected a comfortable fit inside 780 px",
            used.height()
        );
        assert!(
            used.width() <= window.x + 1.0,
            "Home content used {} px width of {}",
            used.width(),
            window.x
        );
        assert!(rail.card.max.y <= window.y);
        assert!(!rail.state_text.intersects(rail.mode_pill));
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
    fn dashboard_fits_a_780px_narrow_window() {
        for mode in [ConnectionMode::Proxy, ConnectionMode::Tun] {
            let window = vec2(780.0, 640.0);
            let (used, rail) = shell_used_rect_in_mode(window, true, mode);
            assert!(
                used.width() <= window.x + 1.0,
                "{mode:?} dashboard width {} exceeds {} px",
                used.width(),
                window.x
            );
            assert!(
                used.height() <= window.y + 1.0,
                "{mode:?} dashboard height {} exceeds {} px",
                used.height(),
                window.y
            );
            assert!(rail.card.max.y <= window.y);
        }
    }

    #[test]
    fn home_bands_fit_all_widths_without_horizontal_overflow() {
        for width in [780.0_f32, 1000.0, 1024.0, 1200.0, 1280.0] {
            let window = vec2(width, 800.0);
            let snapshot = render_home_snapshot(window, true, ConnectionMode::Proxy, false, None);
            let metrics = snapshot.metrics;
            let screen = Rect::from_min_size(Pos2::ZERO, window);
            let bands = [
                ("hero", metrics.hero_rect),
                ("kpi", metrics.kpi_rect),
                ("controls", metrics.controls_rect),
                ("chart", metrics.chart_rect),
                ("canvas", metrics.chart_canvas_rect),
            ];
            for (name, rect) in bands {
                assert!(
                    rect.width() > 0.0 && rect.height() > 0.0,
                    "{name} band was not laid out at width {width}: {rect:?}"
                );
                assert!(
                    rect.left() >= crate::ui::NAV_RAIL_WIDTH - 1.0,
                    "{name} at width {width} started at {} (left of the content area)",
                    rect.left()
                );
                assert!(
                    rect.right() <= screen.right() + 1.0,
                    "{name} at width {width} ended at {} (beyond the {} px window)",
                    rect.right(),
                    width
                );
                assert!(
                    rect.width() <= width - crate::ui::NAV_RAIL_WIDTH + 1.0,
                    "{name} at width {width} was {} px wide; content budget is {}",
                    rect.width(),
                    width - crate::ui::NAV_RAIL_WIDTH
                );
            }
            for rect in [metrics.kpi_rect, metrics.controls_rect, metrics.chart_rect] {
                assert!(
                    (rect.left() - metrics.hero_rect.left()).abs() <= 1.0
                        && (rect.right() - metrics.hero_rect.right()).abs() <= 1.0,
                    "bands must share flush left/right edges at width {width}: hero {:?}, band {:?}",
                    metrics.hero_rect,
                    rect
                );
            }
            assert!(metrics.hero_rect.bottom() <= metrics.kpi_rect.top() + 0.01);
            assert!(metrics.kpi_rect.bottom() <= metrics.controls_rect.top() + 0.01);
            assert!(metrics.controls_rect.bottom() <= metrics.chart_rect.top() + 0.01);
            assert!(
                metrics.chart_canvas_rect.bottom() <= metrics.chart_rect.bottom() + 0.01,
                "chart canvas escaped the analytics card at width {width}"
            );

            let outer = metrics.hero_rect.width();
            if outer < HERO_WRAP_WIDTH {
                assert!(
                    metrics.hero_rect.height() > 200.0,
                    "narrow hero should stack cleanly at width {width}"
                );
            } else {
                assert!(
                    (124.0..=136.0).contains(&metrics.hero_rect.height()),
                    "desktop hero height {} out of range at width {width}",
                    metrics.hero_rect.height()
                );
            }
            if outer < KPI_WRAP_WIDTH {
                assert_eq!(metrics.kpi_columns, 2, "KPI should wrap 2x2 at {width}");
                let expected_kpi_h = KPI_TILE_HEIGHT * 2.0 + KPI_GAP;
                assert!(
                    (metrics.kpi_rect.height() - expected_kpi_h).abs() <= 0.5,
                    "2x2 KPI height {} expected {expected_kpi_h} at width {width}",
                    metrics.kpi_rect.height(),
                );
            } else {
                assert_eq!(metrics.kpi_columns, 4, "KPI should stay 1x4 at {width}");
                let expected_kpi_h = KPI_TILE_HEIGHT;
                assert!(
                    (metrics.kpi_rect.height() - expected_kpi_h).abs() <= 0.5,
                    "1x4 KPI height {} expected {expected_kpi_h} at width {width}",
                    metrics.kpi_rect.height(),
                );
            }
            for (index, tile) in metrics.kpi_tile_rects.iter().enumerate() {
                assert!(
                    (tile.height() - KPI_TILE_HEIGHT).abs() <= 0.5,
                    "KPI tile {index} height {} differs from fixed {KPI_TILE_HEIGHT} at width {width}",
                    tile.height()
                );
            }
            let tiles = metrics.kpi_tile_rects;
            if metrics.kpi_columns == 4 {
                assert!(
                    (tiles[0].left() - metrics.kpi_rect.left()).abs() <= 0.5
                        && (tiles[3].right() - metrics.kpi_rect.right()).abs() <= 0.5,
                    "standalone 1x4 tiles must be flush with the strip edges at width {width}: strip {:?}, tiles {:?}",
                    metrics.kpi_rect,
                    tiles
                );
                assert!(
                    (tiles[0].top() - metrics.kpi_rect.top()).abs() <= 0.5
                        && (tiles[0].bottom() - metrics.kpi_rect.bottom()).abs() <= 0.5,
                    "KPI strip must have no outer wrapper height at width {width}: strip {:?}, tile {:?}",
                    metrics.kpi_rect,
                    tiles[0]
                );
                for pair in [(0, 1), (1, 2), (2, 3)] {
                    assert!(
                        ((tiles[pair.1].left() - tiles[pair.0].right()) - KPI_GAP).abs() <= 0.5,
                        "KPI gap between tiles {} and {} is {:.2}, expected {KPI_GAP} at width {width}",
                        pair.0,
                        pair.1,
                        tiles[pair.1].left() - tiles[pair.0].right()
                    );
                }
            } else {
                assert!(
                    (tiles[0].left() - metrics.kpi_rect.left()).abs() <= 0.5
                        && (tiles[1].right() - metrics.kpi_rect.right()).abs() <= 0.5
                        && (tiles[2].left() - metrics.kpi_rect.left()).abs() <= 0.5
                        && (tiles[3].right() - metrics.kpi_rect.right()).abs() <= 0.5,
                    "standalone 2x2 tiles must be flush with the strip edges at width {width}: strip {:?}, tiles {:?}",
                    metrics.kpi_rect,
                    tiles
                );
                assert!(
                    (tiles[0].top() - metrics.kpi_rect.top()).abs() <= 0.5
                        && (tiles[2].bottom() - metrics.kpi_rect.bottom()).abs() <= 0.5,
                    "2x2 KPI strip must have no outer wrapper height at width {width}: strip {:?}, tiles {:?}",
                    metrics.kpi_rect,
                    tiles
                );
                assert!(
                    ((tiles[1].left() - tiles[0].right()) - KPI_GAP).abs() <= 0.5
                        && ((tiles[3].left() - tiles[2].right()) - KPI_GAP).abs() <= 0.5
                        && ((tiles[2].top() - tiles[0].bottom()) - KPI_GAP).abs() <= 0.5,
                    "2x2 KPI gaps must be {KPI_GAP} px at width {width}: {:?}",
                    tiles
                );
            }
            for (text, rect) in &snapshot.painted {
                assert!(
                    rect.left() >= -1.0 && rect.right() <= screen.right() + 1.0,
                    "painted text {text:?} escaped horizontally at width {width}: {rect:?}"
                );
                assert!(
                    !text.contains('□'),
                    "painted text {text:?} contains a tofu glyph at width {width}"
                );
            }
            assert!(
                snapshot.page.width() <= width + 1.0,
                "Home content used {} px of {width} available",
                snapshot.page.width()
            );
        }
    }

    #[test]
    fn home_bands_fit_the_viewport_with_no_below_fold_card() {
        for window in [vec2(1200.0, 760.0), vec2(1280.0, 800.0)] {
            let snapshot = render_home_snapshot(window, true, ConnectionMode::Proxy, false, None);
            let metrics = snapshot.metrics;
            assert!(
                (124.0..=136.0).contains(&metrics.hero_rect.height()),
                "hero height {} out of range at {window:?}",
                metrics.hero_rect.height()
            );
            assert!(
                (metrics.kpi_rect.height() - KPI_TILE_HEIGHT).abs() <= 0.5,
                "KPI strip height {} differs from standalone tile height {KPI_TILE_HEIGHT} px at {window:?}",
                metrics.kpi_rect.height(),
            );
            assert!(
                (metrics.kpi_rect.height() - metrics.kpi_tile_rects[0].height()).abs() <= 0.5,
                "KPI strip must not add an outer wrapper around tiles at {window:?}: strip {:?}, tile {:?}",
                metrics.kpi_rect,
                metrics.kpi_tile_rects[0]
            );
            assert!(
                (34.0..=38.5).contains(&metrics.controls_rect.height()),
                "Quick Controls height {} out of range at {window:?}",
                metrics.controls_rect.height()
            );
            assert!(
                metrics.chart_rect.height() >= 180.0,
                "chart card height {} below 180 px at {window:?}",
                metrics.chart_rect.height()
            );
            assert!(
                metrics.chart_canvas_rect.height() >= 160.0,
                "chart canvas height {} below 160 px at {window:?}",
                metrics.chart_canvas_rect.height()
            );
            assert!(
                snapshot.page.max.y <= window.y + 1.0,
                "Home content used {} px of {} available at {window:?}",
                snapshot.page.height(),
                window.y
            );
            assert!(
                metrics.chart_rect.bottom() <= window.y + 1.0,
                "chart card bottom {} exceeds viewport {} at {window:?}",
                metrics.chart_rect.bottom(),
                window.y
            );
            assert!(
                metrics.chart_canvas_rect.bottom() <= window.y + 1.0,
                "chart canvas bottom {} exceeds viewport {} at {window:?}",
                metrics.chart_canvas_rect.bottom(),
                window.y
            );
            let bottom_chrome = f32::from(CARD_PADDING) + CARD_STROKE_WIDTH;
            assert!(
                (metrics.chart_rect.bottom() - metrics.chart_canvas_rect.bottom() - bottom_chrome)
                    .abs()
                    <= 1.5,
                "chart canvas should fill down to the card bottom padding at {window:?}: card {:?}, canvas {:?}",
                metrics.chart_rect,
                metrics.chart_canvas_rect
            );
            for (text, rect) in &snapshot.painted {
                assert!(
                    rect.bottom() <= window.y + 1.0,
                    "painted text {text:?} at {rect:?} falls below the {window:?} viewport"
                );
            }
            assert!(
                !has_text(&snapshot.painted, "TUNNEL"),
                "Details content must not render in the main column flow"
            );
            assert!(
                !has_text(&snapshot.painted, "2ND PROXY"),
                "secondary proxy controls must only render inside the modal"
            );
            assert!(snapshot.rail.card.max.y <= window.y);
            assert!(!snapshot.rail.state_text.intersects(snapshot.rail.mode_pill));
        }
    }

    #[test]
    fn home_layout_metrics_report_exact_rendered_geometry() {
        use std::io::Write as _;

        for window in [
            vec2(1000.0, 800.0),
            vec2(1200.0, 760.0),
            vec2(1280.0, 800.0),
        ] {
            let snapshot = render_home_snapshot(window, true, ConnectionMode::Proxy, false, None);
            let metrics = snapshot.metrics;
            let button_offset =
                (metrics.connect_button_rect.center().x - metrics.hero_rect.center().x).abs();
            assert!(
                button_offset <= 1.0,
                "START / STOP button center offset {button_offset} px"
            );
            let line = format!(
                "HOME_LAYOUT_METRICS {}x{} hero={:.2} kpi={:.2} kpi_tile_h={:.2} controls={:.2} chart={:.2} canvas={:.2} hero_cx={:.2} button_cx={:.2} button_offset={:.2} kpi_columns={} profile_label_top={:.2} mode_label_top={:.2} profile_dropdown_top={:.2} mode_track_top={:.2} profile_dropdown_h={:.2} mode_track_h={:.2} left_col_w={:.2} right_col_w={:.2} orb_d={:.2} orb_painted_d={:.2} proxy_rect=[{:.2},{:.2},{:.2},{:.2}] tun_rect=[{:.2},{:.2},{:.2},{:.2}] kpi_tile_tops=[{:.2},{:.2},{:.2},{:.2}] ping_icon_top={:.2} ping_icon_right={:.2}\n",
                window.x,
                window.y,
                metrics.hero_rect.height(),
                metrics.kpi_rect.height(),
                metrics.kpi_tile_rects[0].height(),
                metrics.controls_rect.height(),
                metrics.chart_rect.height(),
                metrics.chart_canvas_rect.height(),
                metrics.hero_rect.center().x,
                metrics.connect_button_rect.center().x,
                button_offset,
                metrics.kpi_columns,
                metrics.profile_label_rect.top(),
                metrics.mode_label_rect.top(),
                metrics.profile_dropdown_rect.top(),
                metrics.mode_track_rect.top(),
                metrics.profile_dropdown_rect.height(),
                metrics.mode_track_rect.height(),
                metrics.hero_left_column_rect.width(),
                metrics.hero_right_column_rect.width(),
                metrics.connect_button_rect.width(),
                ORB_RADIUS * 2.0,
                metrics.proxy_segment_rect.left(),
                metrics.proxy_segment_rect.top(),
                metrics.proxy_segment_rect.width(),
                metrics.proxy_segment_rect.height(),
                metrics.tun_segment_rect.left(),
                metrics.tun_segment_rect.top(),
                metrics.tun_segment_rect.width(),
                metrics.tun_segment_rect.height(),
                metrics.kpi_tile_rects[0].top(),
                metrics.kpi_tile_rects[1].top(),
                metrics.kpi_tile_rects[2].top(),
                metrics.kpi_tile_rects[3].top(),
                metrics.ping_icon_rect.top(),
                metrics.ping_icon_rect.right(),
            );
            let mut stderr = std::io::stderr();
            let _ = stderr.write_all(line.as_bytes());
        }
    }

    #[test]
    fn start_stop_button_is_large_and_centered_in_the_hero_card() {
        for window in [
            vec2(1000.0, 800.0),
            vec2(1200.0, 760.0),
            vec2(1280.0, 800.0),
        ] {
            let snapshot = render_home_snapshot(window, true, ConnectionMode::Proxy, false, None);
            let metrics = snapshot.metrics;
            let offset =
                (metrics.connect_button_rect.center().x - metrics.hero_rect.center().x).abs();
            assert!(
                offset <= 1.0,
                "START / STOP center x {:.2} is {:.2} px from hero center x {:.2} at {window:?}",
                metrics.connect_button_rect.center().x,
                offset,
                metrics.hero_rect.center().x
            );
            let orb = metrics.connect_button_rect;
            assert!(
                (orb.width() - ORB_SIZE).abs() <= 0.5 && (orb.height() - ORB_SIZE).abs() <= 0.5,
                "START / STOP button should be {ORB_SIZE} px square: {orb:?}"
            );
            assert!(
                (orb.width() - 74.0).abs() <= 0.5,
                "START / STOP hit rect should be 74 px: {orb:?}"
            );
            assert!(
                (ORB_RADIUS * 2.0 - 68.0).abs() <= 0.01,
                "painted orb disc should be 68 px across: {}",
                ORB_RADIUS * 2.0
            );
            assert!(
                metrics.hero_rect.contains_rect(metrics.connect_button_rect),
                "START / STOP button {:?} escaped hero {:?}",
                metrics.connect_button_rect,
                metrics.hero_rect
            );
            let left = metrics.hero_left_column_rect;
            let right = metrics.hero_right_column_rect;
            assert!(
                left.width() > 0.0 && right.width() > 0.0,
                "Hero columns were not laid out: left {left:?}, right {right:?}"
            );
            assert!(
                (left.width() - right.width()).abs() <= 1.0,
                "Hero columns must have equal widths: left {:.2}, right {:.2} at {window:?}",
                left.width(),
                right.width()
            );
            let inner_top = metrics.hero_rect.top() + f32::from(CARD_PADDING) + CARD_STROKE_WIDTH;
            let inner_h =
                metrics.hero_rect.height() - 2.0 * (f32::from(CARD_PADDING) + CARD_STROKE_WIDTH);
            let expected_inset = ((inner_h - HERO_PROFILE_STACK_HEIGHT) * 0.5).max(0.0);
            assert!(
                (metrics.profile_label_rect.top() - inner_top - expected_inset).abs() <= 1.0,
                "PROFILE top padding from inner top {:.2} expected {:.2} at {window:?}",
                metrics.profile_label_rect.top() - inner_top,
                expected_inset
            );
            assert!(
                metrics.profile_label_rect.top() - metrics.hero_rect.top() >= 16.0,
                "PROFILE needs comfortable top padding from the Hero Card top at {window:?}: {:.2}",
                metrics.profile_label_rect.top() - metrics.hero_rect.top()
            );
            assert!(
                metrics.profile_label_rect.top() - inner_top >= 2.0,
                "PROFILE needs breathing room below the Hero inner top border at {window:?}"
            );
            assert!(
                (metrics.profile_label_rect.top() - metrics.mode_label_rect.top()).abs() <= 0.5,
                "PROFILE top {:.2} and MODE top {:.2} must share one baseline at {window:?}",
                metrics.profile_label_rect.top(),
                metrics.mode_label_rect.top()
            );
            assert!(
                (metrics.profile_label_rect.left() - left.left()).abs() <= 1.0
                    && (metrics.mode_label_rect.left() - right.left()).abs() <= 1.0,
                "PROFILE and MODE must be left-aligned with their columns at {window:?}: left col {left:?}, profile {:?}, right col {right:?}, mode {:?}",
                metrics.profile_label_rect,
                metrics.mode_label_rect
            );
            let profile_dropdown = metrics.profile_dropdown_rect;
            let mode_track = metrics.mode_track_rect;
            let proxy = metrics.proxy_segment_rect;
            let tun = metrics.tun_segment_rect;
            assert!(
                profile_dropdown.width() > 0.0 && profile_dropdown.height() > 0.0,
                "profile dropdown rect was not captured at {window:?}: {profile_dropdown:?}"
            );
            assert!(
                (mode_track.top() - profile_dropdown.top()).abs() <= 1.0,
                "Proxy | TUN track top {:.2} must align with profile dropdown top {:.2} at {window:?}",
                mode_track.top(),
                profile_dropdown.top()
            );
            assert!(
                (mode_track.height() - profile_dropdown.height()).abs() <= 1.0,
                "Proxy | TUN track height {:.2} must match profile dropdown height {:.2} at {window:?}",
                mode_track.height(),
                profile_dropdown.height()
            );
            assert!(
                (mode_track.height() - HERO_CONTROL_HEIGHT).abs() <= 0.5
                    && (profile_dropdown.height() - HERO_CONTROL_HEIGHT).abs() <= 1.0,
                "track and dropdown should be {HERO_CONTROL_HEIGHT} px tall: track {mode_track:?}, dropdown {profile_dropdown:?} at {window:?}"
            );
            assert!(
                (34.0..=37.0).contains(&profile_dropdown.height()),
                "profile dropdown height {:.2} should be about 34-36 px at {window:?}",
                profile_dropdown.height()
            );
            assert!(
                proxy.width() > 0.0
                    && tun.width() > 0.0
                    && proxy.height() > 0.0
                    && tun.height() > 0.0,
                "Proxy and TUN segment rects were not captured at {window:?}: {proxy:?}, {tun:?}"
            );
            assert!(
                (proxy.width() - tun.width()).abs() <= 0.5,
                "Proxy width {:.2} and TUN width {:.2} must be identical within 0.5 px at {window:?}",
                proxy.width(),
                tun.width()
            );
            assert!(
                (proxy.height() - tun.height()).abs() <= 0.5,
                "Proxy height {:.2} and TUN height {:.2} must be identical within 0.5 px at {window:?}",
                proxy.height(),
                tun.height()
            );
            let expected_segment_h =
                HERO_CONTROL_HEIGHT - 2.0 * (MODE_TRACK_PADDING + MODE_TRACK_BORDER_WIDTH);
            assert!(
                (proxy.height() - expected_segment_h).abs() <= 0.5,
                "Proxy/TUN inner segments should be {expected_segment_h} px tall: {proxy:?}, {tun:?} at {window:?}"
            );
            assert!(
                mode_track.contains_rect(proxy) && mode_track.contains_rect(tun),
                "segments must stay inside the unified track: track {mode_track:?}, proxy {proxy:?}, tun {tun:?} at {window:?}"
            );
            assert!(
                (proxy.right() - tun.left()).abs() <= 0.01,
                "Proxy and TUN segments must meet without a gap or overlap: proxy {proxy:?}, tun {tun:?} at {window:?}"
            );
            assert!(
                (profile_dropdown.left() - metrics.profile_label_rect.left()).abs() <= 1.0
                    && (mode_track.left() - metrics.mode_label_rect.left()).abs() <= 1.0,
                "controls should start at their column label left edge at {window:?}: profile {profile_dropdown:?}, track {mode_track:?}"
            );
            let stack_top = metrics.connect_button_rect.top();
            let stack_bottom =
                metrics.connect_button_rect.bottom() + ORB_STATUS_GAP + ORB_STATUS_HEIGHT;
            let stack_center = (stack_top + stack_bottom) * 0.5;
            assert!(
                (stack_center - metrics.hero_rect.center().y).abs() <= 1.0,
                "circle + status stack center y {:.2} differs from hero center y {:.2} at {window:?}",
                stack_center,
                metrics.hero_rect.center().y
            );
            let start = snapshot
                .painted
                .iter()
                .find(|(text, rect)| {
                    text.as_str() == "START" && metrics.connect_button_rect.contains_rect(*rect)
                })
                .expect("START label should be painted inside the orb");
            assert!(
                (start.1.center().x - metrics.connect_button_rect.center().x).abs() <= 0.75,
                "START label center x {:.2} differs from orb center x {:.2} at {window:?}",
                start.1.center().x,
                metrics.connect_button_rect.center().x
            );
            let group_top = start.1.top() - 14.0 - 4.0;
            let group_center = (group_top + start.1.bottom()) * 0.5;
            assert!(
                (group_center - metrics.connect_button_rect.center().y).abs() <= 0.75,
                "icon + START group center y {:.2} differs from circle center y {:.2} at {window:?}",
                group_center,
                metrics.connect_button_rect.center().y
            );
            let standby = snapshot
                .painted
                .iter()
                .find(|entry| entry.0.as_str() == "Standby")
                .expect("Standby status line should be painted under the button");
            assert!(
                standby.1.center().y > metrics.connect_button_rect.bottom(),
                "status line should sit directly below the START / STOP button"
            );
            assert!(
                (standby.1.center().x - metrics.hero_rect.center().x).abs() <= 1.0,
                "status line center x {:.2} is not centered under hero center {:.2}",
                standby.1.center().x,
                metrics.hero_rect.center().x
            );
            let details = snapshot
                .painted
                .iter()
                .find(|entry| entry.0.contains("Details"))
                .expect("Details trigger should be painted in the hero card");
            assert!(
                details.1.top() >= metrics.hero_rect.top()
                    && details.1.bottom() <= metrics.hero_rect.bottom()
                    && details.1.center().x > metrics.hero_rect.center().x,
                "Details trigger should live in the hero right column: {:?}",
                details.1
            );
        }
    }

    #[test]
    fn kpi_tiles_share_identical_height_header_row_and_value_baseline() {
        for (window, desktop_row) in [
            (vec2(1000.0, 800.0), true),
            (vec2(1200.0, 760.0), true),
            (vec2(1280.0, 800.0), true),
            (vec2(780.0, 800.0), false),
        ] {
            let snapshot = render_home_snapshot(window, true, ConnectionMode::Proxy, false, None);
            let metrics = snapshot.metrics;
            let tiles = metrics.kpi_tile_rects;
            let first_h = tiles[0].height();
            for (index, tile) in tiles.iter().enumerate() {
                assert!(
                    (tile.height() - first_h).abs() <= 0.5,
                    "KPI tile {index} height {:.2} differs from PING tile height {:.2} at {window:?}",
                    tile.height(),
                    first_h
                );
                assert!(
                    (tile.height() - KPI_TILE_HEIGHT).abs() <= 0.5,
                    "KPI tile {index} height {:.2} differs from fixed {KPI_TILE_HEIGHT} at {window:?}",
                    tile.height()
                );
                assert!(
                    metrics.kpi_rect.contains_rect(*tile),
                    "KPI tile {index} {tile:?} escaped the strip {:?} at {window:?}",
                    metrics.kpi_rect
                );
            }
            if desktop_row {
                for index in 1..4 {
                    assert!(
                        (tiles[index].top() - tiles[0].top()).abs() <= 0.5,
                        "KPI tile {index} top {:.2} differs from PING top {:.2} at {window:?}",
                        tiles[index].top(),
                        tiles[0].top()
                    );
                }
            } else {
                for pair in [(0, 1), (2, 3)] {
                    assert!(
                        (tiles[pair.0].top() - tiles[pair.1].top()).abs() <= 0.5,
                        "2x2 KPI row tops differ at {window:?}: {:?}",
                        tiles
                    );
                }
            }
            let headers = ["PING", "JITTER", "LOSS", "TOTAL"];
            let mut header_rects = Vec::new();
            for (index, label) in headers.iter().enumerate() {
                let (_, rect) = snapshot
                    .painted
                    .iter()
                    .find(|(text, rect)| {
                        text.as_str() == *label && tiles[index].contains_rect(*rect)
                    })
                    .unwrap_or_else(|| {
                        panic!("missing header {label:?} inside KPI tile {index} at {window:?}")
                    });
                let content_top =
                    tiles[index].top() + f32::from(KPI_TILE_PAD_Y) + CARD_STROKE_WIDTH;
                assert!(
                    rect.top() >= content_top - 0.5
                        && rect.bottom() <= content_top + KPI_HEADER_HEIGHT + 0.5,
                    "header {label:?} at {rect:?} escaped the {KPI_HEADER_HEIGHT} px header row of tile {index} at {window:?}"
                );
                header_rects.push(*rect);
            }
            if desktop_row {
                for index in 1..4 {
                    assert!(
                        (header_rects[index].top() - header_rects[0].top()).abs() <= 0.5
                            && (header_rects[index].center().y - header_rects[0].center().y).abs()
                                <= 0.5,
                        "header baselines differ at {window:?}: {:?}",
                        header_rects
                    );
                }
            }
            let icon = metrics.ping_icon_rect;
            let ping_content_top = tiles[0].top() + f32::from(KPI_TILE_PAD_Y) + CARD_STROKE_WIDTH;
            let ping_content_right =
                tiles[0].right() - f32::from(KPI_TILE_PAD_X) - CARD_STROKE_WIDTH;
            assert!(
                (icon.top() - ping_content_top).abs() <= 0.5
                    && (icon.bottom() - (ping_content_top + KPI_HEADER_HEIGHT)).abs() <= 0.5,
                "PING probe icon {icon:?} must stay on the {KPI_HEADER_HEIGHT} px header row at {window:?}"
            );
            assert!(
                (icon.right() - ping_content_right).abs() <= 0.5,
                "PING probe icon right edge {:.2} should align to content right {:.2} at {window:?}",
                icon.right(),
                ping_content_right
            );
            let is_kpi_value = |text: &str| {
                text == "—"
                    || text.ends_with(" ms")
                    || text.ends_with('%')
                    || text.ends_with(" B")
                    || text.ends_with(" KB")
                    || text.ends_with(" MB")
                    || text.ends_with(" GB")
            };
            let values: Vec<(String, Rect)> = snapshot
                .painted
                .iter()
                .filter(|(text, rect)| {
                    metrics.kpi_rect.contains_rect(*rect) && is_kpi_value(text.as_str())
                })
                .cloned()
                .collect();
            assert!(
                values.len() >= 5,
                "expected 3 placeholders + 2 lifetime totals, found {:?} at {window:?}",
                values
            );
            for (text, rect) in &values {
                let tile_index = tiles
                    .iter()
                    .position(|tile| tile.contains_rect(*rect))
                    .unwrap_or_else(|| {
                        panic!("value {text:?} at {rect:?} escaped every KPI tile at {window:?}")
                    });
                assert!(
                    rect.top() >= header_rects[tile_index].bottom() + 2.0,
                    "value {text:?} at {rect:?} sits too close to its header {:?} at {window:?}",
                    header_rects[tile_index]
                );
                assert!(
                    rect.top() > icon.bottom(),
                    "value {text:?} at {rect:?} must sit below the PING icon {icon:?} at {window:?}"
                );
            }
            if desktop_row {
                let baseline = values[0].1.center().y;
                for (text, rect) in &values {
                    assert!(
                        (rect.center().y - baseline).abs() <= 0.5,
                        "value {text:?} center y {:.2} differs from shared baseline {:.2} at {window:?}",
                        rect.center().y,
                        baseline
                    );
                }
            } else {
                for pair in [(0usize, 1usize), (2, 3)] {
                    let top_baseline = values[pair.0].1.center().y;
                    assert!(
                        (values[pair.1].1.center().y - top_baseline).abs() <= 0.5,
                        "2x2 KPI row value baselines differ at {window:?}: {:?}",
                        values
                    );
                }
            }
        }
    }

    #[test]
    fn home_kpis_and_quick_controls_use_clean_labels() {
        let snapshot = render_home_snapshot(
            vec2(1200.0, 760.0),
            true,
            ConnectionMode::Proxy,
            false,
            None,
        );
        assert!(
            !has_text(&snapshot.painted, "Ping"),
            "unprobed PING tile must show — instead of the redundant word Ping"
        );
        assert!(has_text(&snapshot.painted, "PING"));
        assert!(!has_text(&snapshot.painted, "Low latency"));
        for expected in [
            "Balanced",
            "Low Latency",
            "Auto-Failover Off",
            "Block QUIC Off",
            "Mux Off",
            "TLS Fragment Off",
        ] {
            assert!(
                has_text(&snapshot.painted, expected),
                "Quick Controls missing pill label {expected:?}"
            );
        }
        assert!(has_text_containing(&snapshot.painted, "Settings"));
        let em_dashes = snapshot
            .painted
            .iter()
            .filter(|entry| entry.0.as_str() == "—")
            .count();
        assert!(
            em_dashes >= 3,
            "expected PING, JITTER and LOSS placeholders to paint —, found {em_dashes}"
        );
        assert!(
            snapshot
                .painted
                .iter()
                .filter(|entry| entry.0.as_str() == "—")
                .all(|(_, rect)| snapshot.metrics.kpi_rect.contains_rect(*rect)),
            "unprobed placeholders should all live inside the KPI strip"
        );
        assert_eq!(PingVisual::from_state(false, None).label(), "—");
        assert_eq!(PingVisual::from_state(false, None).icon(), GAUGE);
        assert_eq!(LatencyMode::LowLatency.label(), "Low Latency");
        for (text, _) in &snapshot.painted {
            assert!(!text.contains('□'), "tofu glyph in painted text {text:?}");
        }
    }

    #[test]
    fn details_modal_contains_routing_summary_without_changing_page_height() {
        let health = StabilitySnapshot {
            active_udp: 3,
            udp_queue_drops: 1,
            dropped_flows_full: 2,
            ..Default::default()
        };
        let window = vec2(1200.0, 760.0);
        let closed = render_home_snapshot(window, true, ConnectionMode::Tun, false, Some(&health));
        let open = render_home_snapshot(window, true, ConnectionMode::Tun, true, Some(&health));
        for (label, closed_rect, open_rect) in [
            ("hero", closed.metrics.hero_rect, open.metrics.hero_rect),
            ("kpi", closed.metrics.kpi_rect, open.metrics.kpi_rect),
            (
                "controls",
                closed.metrics.controls_rect,
                open.metrics.controls_rect,
            ),
            ("chart", closed.metrics.chart_rect, open.metrics.chart_rect),
            (
                "canvas",
                closed.metrics.chart_canvas_rect,
                open.metrics.chart_canvas_rect,
            ),
        ] {
            assert!(
                (closed_rect.min - open_rect.min).length() <= 0.01
                    && (closed_rect.max - open_rect.max).length() <= 0.01,
                "opening Details moved the {label} band: closed {closed_rect:?}, open {open_rect:?}"
            );
        }
        for expected in [
            "Details",
            "Close",
            "TUNNEL",
            "DNS",
            "PRIVILEGE",
            "BACKEND",
            "LISTENER",
            "Direct L3 · UDP 3 · drops 3",
            "127.0.0.1:10808",
            "2ND PROXY",
            "Configure",
        ] {
            assert!(
                has_text(&open.painted, expected) || has_text_containing(&open.painted, expected),
                "Details modal missing {expected:?}"
            );
        }
        assert!(!has_text(&closed.painted, "TUNNEL"));
        assert!(!has_text(&closed.painted, "2ND PROXY"));
        assert!(open.page.max.y <= window.y + 1.0);
        for (text, rect) in &open.painted {
            assert!(
                rect.left() >= -1.0 && rect.right() <= window.x + 1.0,
                "modal text {text:?} escaped horizontally: {rect:?}"
            );
            assert!(
                rect.bottom() <= window.y + 1.0,
                "modal text {text:?} fell below the viewport: {rect:?}"
            );
        }

        let proxy_open = render_home_snapshot(window, true, ConnectionMode::Proxy, true, None);
        for expected in [
            "Mixed proxy",
            "DIRECT L3",
            "Direct L3 · UDP — · drops —",
            "127.0.0.1:10808",
            "2ND PROXY",
            "Configure",
            "Close",
        ] {
            assert!(
                has_text(&proxy_open.painted, expected)
                    || has_text_containing(&proxy_open.painted, expected),
                "Proxy Details modal missing {expected:?}"
            );
        }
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
        // Four equal-width KPI tiles fit in one compact row at 1000 px and
        // wrap to 2x2 only below 680 px of page content width.
        let window = vec2(1000.0, 640.0);
        let outer = window.x - crate::ui::NAV_RAIL_WIDTH;
        assert!(outer >= KPI_WRAP_WIDTH);
        assert!(
            (52.0..=54.0).contains(&KPI_TILE_HEIGHT),
            "KPI tile height {KPI_TILE_HEIGHT} out of range"
        );
        let tile_w = (outer - KPI_GAP * 3.0) / 4.0;
        assert!(
            tile_w >= 120.0,
            "tile width {tile_w} below comfortable minimum"
        );
        assert!(
            (4.0 * tile_w + 3.0 * KPI_GAP - outer).abs() <= 0.01,
            "standalone KPI row should fill the page width {outer} exactly"
        );
        let narrow_outer = 780.0 - crate::ui::NAV_RAIL_WIDTH;
        assert!(narrow_outer < KPI_WRAP_WIDTH);
        let narrow_tile = (narrow_outer - KPI_GAP) / 2.0;
        assert!(narrow_tile >= 90.0);
        assert!((2.0 * narrow_tile + KPI_GAP - narrow_outer).abs() <= 0.01);
    }

    #[test]
    fn total_tile_replaces_traffic_header_and_live_header_has_no_session_totals() {
        let snapshot = render_home_snapshot_with_lifetime(
            vec2(1200.0, 760.0),
            true,
            ConnectionMode::Proxy,
            false,
            None,
            crate::models::LifetimeTrafficSnapshot {
                rx_bytes: 701 * (1024 * 1024) / 10,
                tx_bytes: 641 * (1024 * 1024) / 10,
                profiles: vec![
                    crate::models::ProfileTraffic {
                        profile_id: 1,
                        rx_bytes: 400 * (1024 * 1024) / 10,
                        tx_bytes: 340 * (1024 * 1024) / 10,
                    },
                    crate::models::ProfileTraffic {
                        profile_id: 2,
                        rx_bytes: 301 * (1024 * 1024) / 10,
                        tx_bytes: 301 * (1024 * 1024) / 10,
                    },
                ],
            },
        );
        assert!(has_text(&snapshot.painted, "TOTAL"));
        assert!(!has_text(&snapshot.painted, "TRAFFIC"));
        assert!(has_text(&snapshot.painted, "LIVE TRAFFIC"));
        assert!(
            !snapshot
                .painted
                .iter()
                .any(|(text, _)| text.contains("Total")),
            "LIVE TRAFFIC header must not paint Total <rx>/<tx> text"
        );
        let tile = snapshot.metrics.kpi_tile_rects[3];
        let has_total_header = snapshot
            .painted
            .iter()
            .any(|(text, rect)| text.as_str() == "TOTAL" && tile.contains_rect(*rect));
        assert!(has_total_header);
        for expected in ["70.1 MB", "64.1 MB"] {
            assert!(
                has_text(&snapshot.painted, expected),
                "TOTAL tile missing {expected:?}"
            );
        }
        for (text, rect) in &snapshot.painted {
            assert!(rect.left() >= -1.0 && rect.right() <= 1201.0);
            assert!(!text.contains('□'), "tofu glyph in painted text {text:?}");
        }
    }

    #[test]
    fn total_tile_large_values_fit_without_overflow_at_every_width() {
        let mib = 1024u64 * 1024;
        let gib = mib * 1024;
        let cases = [
            ((9_999 * mib) / 10, (9_999 * mib) / 10),
            ((124 * gib) / 10, (82 * gib) / 10),
        ];
        for width in [780.0_f32, 1000.0, 1024.0, 1200.0, 1280.0] {
            for (rx_bytes, tx_bytes) in cases {
                let rx_text = format_bytes(rx_bytes);
                let tx_text = format_bytes(tx_bytes);
                let snapshot = render_home_snapshot_with_lifetime(
                    vec2(width, 800.0),
                    true,
                    ConnectionMode::Proxy,
                    false,
                    None,
                    crate::models::LifetimeTrafficSnapshot {
                        rx_bytes,
                        tx_bytes,
                        profiles: vec![crate::models::ProfileTraffic {
                            profile_id: 1,
                            rx_bytes,
                            tx_bytes,
                        }],
                    },
                );
                let tile = snapshot.metrics.kpi_tile_rects[3];
                assert!(
                    (tile.height() - KPI_TILE_HEIGHT).abs() <= 0.5,
                    "TOTAL tile height {} differs from {KPI_TILE_HEIGHT} at width {width}",
                    tile.height()
                );
                let content_left = tile.left() + f32::from(KPI_TILE_PAD_X) + CARD_STROKE_WIDTH;
                let content_right = tile.right() - f32::from(KPI_TILE_PAD_X) - CARD_STROKE_WIDTH;
                assert!(
                    has_text(&snapshot.painted, &rx_text) && has_text(&snapshot.painted, &tx_text),
                    "TOTAL tile clipped {rx_text:?}/{tx_text:?} at width {width}: {:?}",
                    snapshot
                        .painted
                        .iter()
                        .filter(|(_, rect)| tile.contains_rect(*rect))
                        .map(|(text, rect)| (text.clone(), *rect))
                        .collect::<Vec<_>>()
                );
                for (text, rect) in &snapshot.painted {
                    if text == &rx_text || text == &tx_text {
                        assert!(
                            tile.contains_rect(*rect),
                            "TOTAL value {text:?} at {rect:?} escaped tile {tile:?} at {width} px"
                        );
                        assert!(
                            rect.left() >= content_left - 0.5
                                && rect.right() <= content_right + 0.5,
                            "TOTAL value {text:?} at {rect:?} overflowed content {content_left:.2}..{content_right:.2} at {width} px"
                        );
                    }
                }
                assert!(
                    snapshot.page.width() <= width + 1.0,
                    "page width {} exceeded {width} at large values",
                    snapshot.page.width()
                );
            }
        }
    }

    #[test]
    fn total_tile_tooltip_reports_combined_total_and_profile_breakdown() {
        let mut state = AppState::new();
        for (id, name) in [(1, "Profile A"), (2, "Profile B")] {
            let mut profile = crate::models::Profile::new(
                id,
                crate::models::Protocol::Vless,
                name,
                "example.com",
                443,
            );
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
        }
        let rx_bytes = 70_100_000;
        let tx_bytes = 64_100_000;
        state.lifetime = crate::models::LifetimeTrafficSnapshot {
            rx_bytes,
            tx_bytes,
            profiles: vec![
                crate::models::ProfileTraffic {
                    profile_id: 1,
                    rx_bytes: 40_000_000,
                    tx_bytes: 34_000_000,
                },
                crate::models::ProfileTraffic {
                    profile_id: 2,
                    rx_bytes: 30_100_000,
                    tx_bytes: 30_100_000,
                },
            ],
        };
        let tooltip = lifetime_tooltip(&state);
        assert!(tooltip.contains("App lifetime total:"));
        assert!(tooltip.contains(&format_bytes(rx_bytes + tx_bytes)));
        assert!(tooltip.contains("Profile A"));
        assert!(tooltip.contains("Profile B"));
        assert!(tooltip.contains(&format_bytes(40_000_000)));
        assert!(tooltip.contains(&format_bytes(30_100_000)));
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
        let idle = PingVisual::from_state(false, None);
        assert_eq!(idle.label(), "—");
        assert_eq!(idle.icon(), GAUGE);
        assert_eq!(LatencyMode::LowLatency.label(), "Low Latency");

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

    struct HomeHarness {
        ctx: egui::Context,
        state: AppState,
        window: egui::Vec2,
        painted: Vec<(String, Rect)>,
        metrics: DashboardMetrics,
        page: Rect,
    }

    impl HomeHarness {
        fn new(window: egui::Vec2) -> Self {
            let mut state = AppState::new();
            state.apply_settings(AppSettings::default());
            let mut profile = crate::models::Profile::new(
                1,
                crate::models::Protocol::Vless,
                "Profile A",
                "example.com",
                443,
            );
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
            state.selected_profile_id = Some(1);
            let mut harness = Self {
                ctx: egui::Context::default(),
                state,
                window,
                painted: Vec::new(),
                metrics: DashboardMetrics::default(),
                page: Rect::NOTHING,
            };
            harness.render();
            harness.render();
            harness
        }

        fn render(&mut self) {
            self.render_events(Vec::new());
        }

        fn render_events(&mut self, events: Vec<egui::Event>) {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.window)),
                events,
                ..Default::default()
            };
            let mut metrics = DashboardMetrics::default();
            let mut page = Rect::NOTHING;
            let output = self.ctx.run_ui(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(Frame::NONE)
                    .show(ctx, |ui| {
                        let _ = crate::ui::nav_rail(ui, &mut self.state, false);
                        let mut secondary = crate::ui::routing::SecondaryProxyUi::default();
                        metrics = render_dashboard(ui, &mut self.state, &mut secondary, None);
                        page = ui.min_rect();
                    });
            });
            let mut textures = output.textures_delta;
            textures.clear();
            self.painted = painted_texts(&output.shapes);
            self.metrics = metrics;
            self.page = page;
        }

        fn text_rect(&self, text: &str) -> Rect {
            self.painted
                .iter()
                .find(|(painted, _)| painted == text)
                .map(|(_, rect)| *rect)
                .unwrap_or_else(|| {
                    panic!(
                        "missing painted text {text:?}; painted: {:?}",
                        self.painted
                            .iter()
                            .map(|(text, _)| text)
                            .collect::<Vec<_>>()
                    )
                })
        }

        fn click(&mut self, pos: Pos2) {
            self.render_events(vec![egui::Event::PointerMoved(pos)]);
            self.render_events(vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }]);
            self.render_events(vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }]);
            self.render_events(vec![egui::Event::PointerMoved(pos2(-40.0, -40.0))]);
        }

        fn click_text(&mut self, text: &str) {
            let pos = self.text_rect(text).center();
            self.click(pos);
        }
    }

    #[test]
    fn quick_control_mux_and_tls_fragment_chips_toggle_shared_profile_state() {
        crate::ui::with_test_persistence_disabled(|| {
            let mut harness = HomeHarness::new(vec2(1200.0, 800.0));
            assert!(has_text(&harness.painted, "Mux Off"));
            assert!(has_text(&harness.painted, "TLS Fragment Off"));

            harness.click_text("Mux Off");
            assert!(
                harness
                    .state
                    .selected_profile()
                    .expect("selected profile")
                    .mux_enabled
            );
            assert!(has_text(&harness.painted, "Mux On"));
            assert!(!has_text(&harness.painted, "Mux Off"));
            assert!(
                harness
                    .metrics
                    .controls_rect
                    .contains_rect(harness.text_rect("Mux On"))
            );

            harness.click_text("Mux On");
            assert!(
                !harness
                    .state
                    .selected_profile()
                    .expect("selected profile")
                    .mux_enabled
            );
            assert!(has_text(&harness.painted, "Mux Off"));

            harness.click_text("TLS Fragment Off");
            assert!(
                harness
                    .state
                    .selected_profile()
                    .expect("selected profile")
                    .tls_client_hello_fragment
            );
            assert!(has_text(&harness.painted, "TLS Fragment On"));
            assert!(!has_text(&harness.painted, "TLS Fragment Off"));
            assert!(
                harness
                    .metrics
                    .controls_rect
                    .contains_rect(harness.text_rect("TLS Fragment On"))
            );

            harness.click_text("TLS Fragment On");
            assert!(
                !harness
                    .state
                    .selected_profile()
                    .expect("selected profile")
                    .tls_client_hello_fragment
            );
            assert!(has_text(&harness.painted, "TLS Fragment Off"));
        });
    }

    #[test]
    fn quick_controls_mux_and_tls_chips_share_one_36px_row_and_wrap_at_780() {
        let labels = [
            "Auto-Failover Off",
            "Block QUIC Off",
            "Mux Off",
            "TLS Fragment Off",
        ];
        for width in [1000.0_f32, 1024.0, 1200.0, 1280.0] {
            let harness = HomeHarness::new(vec2(width, 800.0));
            let controls = harness.metrics.controls_rect;
            assert!(
                (34.0..=38.5).contains(&controls.height()),
                "Quick Controls height {} at {width}",
                controls.height()
            );
            let baseline = harness.text_rect(labels[0]).center().y;
            for label in labels {
                let rect = harness.text_rect(label);
                assert!(
                    controls.contains_rect(rect),
                    "{label:?} at {rect:?} escaped controls {controls:?} at {width}"
                );
                assert!(
                    (rect.center().y - baseline).abs() <= 0.75,
                    "{label:?} wrapped to a different row at {width}: {} vs {baseline}",
                    rect.center().y
                );
            }
            assert!(harness.page.width() <= width + 1.0);
            for (text, rect) in &harness.painted {
                assert!(
                    rect.left() >= -1.0 && rect.right() <= width + 1.0,
                    "painted text {text:?} at {rect:?} overflowed {width} px"
                );
                assert!(!text.contains('□'), "tofu glyph in {text:?}");
            }
        }
        let narrow = HomeHarness::new(vec2(780.0, 900.0));
        assert!(
            narrow.metrics.controls_rect.height() > 38.5,
            "Quick Controls should wrap at 780 px, got height {}",
            narrow.metrics.controls_rect.height()
        );
        let controls = narrow.metrics.controls_rect;
        let ys: Vec<f32> = narrow
            .painted
            .iter()
            .filter(|(_, rect)| controls.contains_rect(*rect))
            .map(|(_, rect)| rect.center().y)
            .collect();
        assert!(
            ys.iter().any(|y| (y - ys[0]).abs() > 4.0),
            "expected wrapped chip rows at 780 px, got {ys:?}"
        );
        assert!(narrow.page.width() <= 781.0);
        for (text, rect) in &narrow.painted {
            assert!(
                rect.left() >= -1.0 && rect.right() <= 781.0,
                "painted text {text:?} at {rect:?} overflowed 780 px"
            );
        }
    }

    #[test]
    fn mux_and_tls_fragment_tooltips_explain_transport_and_connected_state() {
        let mut grpc = Profile::new(
            1,
            crate::models::Protocol::Vless,
            "Profile A",
            "example.com",
            443,
        );
        grpc.transport = Transport::Grpc;
        grpc.security = crate::models::Security::Tls;
        assert!(!grpc.mux_applies());
        assert!(grpc.tls_fragment_applies());
        let mux_tip = mux_chip_tooltip(Some(&grpc), false, true);
        assert!(mux_tip.contains("saved preference"), "{mux_tip}");
        assert!(mux_tip.contains("HTTP/2"), "{mux_tip}");
        assert!(mux_tip.contains("TCP/WS"), "{mux_tip}");
        assert!(mux_tip.contains("Reconnect to apply"), "{mux_tip}");
        let fragment_tip = tls_fragment_chip_tooltip(Some(&grpc), true, false);
        assert!(fragment_tip.contains("TLS/REALITY"), "{fragment_tip}");
        assert!(!fragment_tip.contains("Reconnect to apply"));

        let mut plain = Profile::new(
            2,
            crate::models::Protocol::Vless,
            "Profile B",
            "example.net",
            443,
        );
        plain.security = crate::models::Security::None;
        let plain_tip = tls_fragment_chip_tooltip(Some(&plain), false, true);
        assert!(plain_tip.contains("saved preference"), "{plain_tip}");
        assert!(plain_tip.contains("TLS/REALITY"), "{plain_tip}");
        assert!(plain_tip.contains("Reconnect to apply"), "{plain_tip}");
        assert!(mux_chip_tooltip(None, false, false).contains("Select a profile"));
        assert!(tls_fragment_chip_tooltip(None, false, false).contains("Select a profile"));
    }
}
