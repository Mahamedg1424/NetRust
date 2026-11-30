//! Dashboard page: active profile bar, central connection card, and the
//! bottom traffic / routing row.
//!
//! Sections use fixed outer heights so the whole Home tab fits a 1020x720
//! window without scrolling. Rows are plain `ui.horizontal(...)` inside
//! explicit allocations; icons are Phosphor glyphs and the logo/chart are
//! vector-painted.

use std::collections::VecDeque;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Pos2, Response,
    RichText, Sense, Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};

use crate::models::{
    AppState, ConnectionMode, ConnectionStatus, ProbeOutcome, SOCKS5_PORT, ToastKind,
};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, ARROW_DOWN, ARROW_UP, BORDER, CARD, CARD_ALT,
    CARD_PADDING, CARD_RADIUS, CHART_LINE, CYAN, FAINT, GLOBE, GREEN, MUTED, PLUS, PURPLE, RED,
    SHIELD_CHECK, TEXT, chip, field_label, icon_text, persist_settings, primary_button,
    protocol_color, secondary_button,
};

/// Total outer heights of the three Home sections.
const PROFILE_CARD_HEIGHT: f32 = 80.0;
const CONNECTION_CARD_HEIGHT: f32 = 300.0;
const BOTTOM_CARD_HEIGHT: f32 = 257.0;
/// Diameter of the circular START / STOP button.
const ORB_SIZE: f32 = 124.0;
const CHART_HEIGHT: f32 = 68.0;
const MIN_CHART_SCALE: f64 = 64.0 * 1024.0;

pub fn show(ui: &mut Ui, state: &mut AppState) {
    profile_card(ui, state);
    ui.add_space(10.0);
    connection_card(ui, state);
    ui.add_space(10.0);
    traffic_and_mode(ui, state);
}

/// Wrap `add` in a card whose total outer height is exactly `height`,
/// including the shared 14 px inner padding.
fn fixed_card<R>(ui: &mut Ui, height: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(height - 2.0 * f32::from(CARD_PADDING));
            add(ui)
        })
        .inner
}

fn profile_card(ui: &mut Ui, state: &mut AppState) {
    let summary = selected_profile_summary(ui, state);
    fixed_card(ui, PROFILE_CARD_HEIGHT, |ui| {
        ui.allocate_ui(vec2(ui.available_width(), 52.0), |ui| {
            match summary.profile.as_ref() {
                None => {
                    ui.horizontal(|ui| {
                        icon_tile(ui, GLOBE, FAINT);
                        ui.add_space(2.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            field_label(ui, "SELECTED PROFILE");
                            ui.label(
                                RichText::new("No profile selected")
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_button(ui, icon_text(GLOBE, "Profiles")).clicked() {
                                state.page = crate::models::Page::Profiles;
                            }
                            if primary_button(ui, icon_text(PLUS, "New Profile")).clicked() {
                                let id = state.allocate_profile_id();
                                state.editor = Some(crate::models::ProfileEditor::new(id));
                            }
                        });
                    });
                }
                Some(profile) => {
                    ui.horizontal(|ui| {
                        compact_badge(
                            ui,
                            profile.protocol.label(),
                            protocol_color(profile.protocol),
                        );
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            if let Some(next_id) = profile_selector(
                                ui,
                                &state.profiles,
                                &profile.title,
                                state.selected_profile_id,
                            ) {
                                if state.status == ConnectionStatus::Disconnected {
                                    state.select_profile(next_id);
                                } else {
                                    state.notify(
                                        ToastKind::Warning,
                                        "Stop the connection before switching profiles",
                                    );
                                }
                            }
                            ui.label(
                                RichText::new(&profile.endpoint)
                                    .monospace()
                                    .size(11.0)
                                    .color(MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let ping_result = state
                                .ping
                                .result
                                .as_ref()
                                .filter(|_| state.ping.profile_id == Some(profile.id));
                            let ping_label = if state.ping.in_progress
                                && state.ping.profile_id == Some(profile.id)
                            {
                                icon_text(ARROW_CLOCKWISE, "PING ...")
                            } else if let Some(outcome) = ping_result {
                                icon_text(ARROW_CLOCKWISE, &format!("PING {}", outcome.summary()))
                            } else {
                                icon_text(ARROW_CLOCKWISE, "PING -- ms")
                            };
                            let mut response = compact_action_button(ui, ping_label);
                            if let Some(ProbeOutcome::Unreachable(message)) = ping_result {
                                response = response.on_hover_text(message);
                            }
                            if response.clicked() {
                                state.start_ping();
                            }
                            if state.ping.in_progress && state.ping.profile_id == Some(profile.id) {
                                ui.spinner();
                            }
                            compact_badge(
                                ui,
                                profile.security.display(),
                                security_color(profile.security),
                            );
                            compact_badge(ui, profile.transport.display(), CYAN);
                        });
                    });
                }
            }
        });
    });
}

fn icon_tile(ui: &mut Ui, icon: &str, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(CARD_RADIUS),
        color.gamma_multiply(0.09),
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(CARD_RADIUS),
        Stroke::new(1.0, color.gamma_multiply(0.22)),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon,
        FontId::proportional(17.0),
        color,
    );
}

/// Lightweight snapshot of the profile the Home bar renders. The full
/// `Profile` carries credentials, protocol options, and tags, so cloning it on
/// every frame (Home repaints at 50 ms while connected) is pure waste; the
/// snapshot is rebuilt only when the selection or the profile store changes.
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
                    title: if profile.name.trim().is_empty() {
                        endpoint.clone()
                    } else {
                        profile.name.clone()
                    },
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

/// ComboBox profile switcher with the Phosphor caret supplied by egui.
fn profile_selector(
    ui: &mut Ui,
    profiles: &[crate::models::Profile],
    title: &str,
    selected_id: Option<u64>,
) -> Option<u64> {
    let mut next_id = selected_id;
    egui::ComboBox::from_id_salt("home_profile")
        .selected_text(title)
        .width(210.0)
        .show_ui(ui, |ui| {
            for candidate in profiles {
                let label = format!("{}  ({})", candidate.name, candidate.protocol.label());
                ui.selectable_value(&mut next_id, Some(candidate.id), label);
            }
        });
    next_id.filter(|id| Some(*id) != selected_id)
}

fn compact_badge(ui: &mut Ui, text: &str, color: Color32) {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = vec2(8.0, 2.0);
        ui.spacing_mut().interact_size.y = 22.0;
        ui.add(
            egui::Button::new(RichText::new(text).size(10.0).strong().color(color))
                .fill(color.gamma_multiply(0.13))
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.32)))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(0.0, 22.0)),
        );
    });
}

fn compact_action_button(ui: &mut Ui, text: String) -> Response {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = vec2(9.0, 3.0);
        ui.spacing_mut().interact_size.y = 24.0;
        ui.add(
            egui::Button::new(RichText::new(text).size(10.0).color(MUTED))
                .fill(CARD_ALT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(0.0, 24.0)),
        )
    })
    .inner
}

fn connection_card(ui: &mut Ui, state: &mut AppState) {
    fixed_card(ui, CONNECTION_CARD_HEIGHT, |ui| {
        ui.allocate_ui(vec2(ui.available_width(), 272.0), |ui| {
            ui.horizontal(|ui| {
                chip(
                    ui,
                    if state.mode == ConnectionMode::Proxy {
                        "PROXY MODE"
                    } else {
                        "TUN MODE"
                    },
                    ACCENT_BRIGHT,
                );
                ui.label(
                    RichText::new(status_sentence(state.status))
                        .size(11.0)
                        .color(MUTED),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if state.status.is_connected() {
                        ui.label(
                            RichText::new(icon_text(SHIELD_CHECK, "ENCRYPTED"))
                                .size(10.0)
                                .strong()
                                .color(GREEN),
                        );
                    } else if state.status == ConnectionStatus::Connecting {
                        ui.spinner();
                    }
                });
            });

            ui.add_space(12.0);
            let status = state.status;
            ui.horizontal(|ui| {
                let offset = ((ui.available_width() - ORB_SIZE) / 2.0).max(0.0);
                ui.add_space(offset);
                if connect_orb(ui, status).clicked() {
                    state.toggle_connection();
                }
            });
            ui.add_space(4.0);

            let duration = state.session_duration();
            let timer = format!(
                "{:02}:{:02}:{:02}",
                duration.as_secs() / 3600,
                (duration.as_secs() / 60) % 60,
                duration.as_secs() % 60
            );
            let timer_color = if status.is_connected() { TEXT } else { MUTED };
            let width = ui.available_width();
            let (timer_rect, _) = ui.allocate_exact_size(vec2(width, 42.0), Sense::hover());
            ui.painter().text(
                timer_rect.center() + vec2(0.0, -9.0),
                Align2::CENTER_CENTER,
                "SESSION TIME",
                FontId::proportional(9.0),
                FAINT,
            );
            ui.painter().text(
                timer_rect.center() + vec2(0.0, 9.0),
                Align2::CENTER_CENTER,
                timer,
                FontId::monospace(24.0),
                timer_color,
            );

            let sub = state
                .selected_profile()
                .map(|profile| profile.endpoint())
                .unwrap_or_else(|| String::from("No profile selected"));
            let (sub_rect, _) = ui.allocate_exact_size(vec2(width, 18.0), Sense::hover());
            ui.painter().text(
                sub_rect.center(),
                Align2::CENTER_CENTER,
                format!("{GLOBE}  {sub}"),
                FontId::monospace(11.0),
                FAINT,
            );
        });
    });
}

/// Circular START / STOP button: breathing red halo while connected and a
/// rotating amber arc while the tunnel is negotiating.
fn connect_orb(ui: &mut Ui, status: ConnectionStatus) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(ORB_SIZE, ORB_SIZE), Sense::click());
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(match status {
            ConnectionStatus::Disconnected => "Start the tunnel",
            ConnectionStatus::Connecting => "Cancel connection",
            ConnectionStatus::Connected => "Stop the tunnel",
        });
    let center = rect.center();
    let hovered = response.hovered();
    let pressed = response.is_pointer_button_down_on();
    let time = ui.input(|input| input.time) as f32;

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
    };

    let radius = 54.0 - if pressed { 1.5 } else { 0.0 };
    let painter = ui.painter();
    match status {
        ConnectionStatus::Connected => {
            let breath = 0.5 + 0.5 * (time * 2.1).sin();
            painter.circle_filled(
                center,
                radius + 16.0 + breath * 3.0,
                RED.gamma_multiply(0.06),
            );
            painter.circle_stroke(
                center,
                radius + 9.0 + breath * 5.0,
                Stroke::new(1.0, RED.gamma_multiply(0.18 + 0.12 * breath)),
            );
        }
        ConnectionStatus::Connecting => {
            painter.circle_stroke(center, radius + 8.0, Stroke::new(1.0, BORDER));
            let start = time * 4.2;
            let points = (0..=26)
                .map(|index| {
                    let angle = start + index as f32 / 26.0 * std::f32::consts::TAU * 0.68;
                    center + vec2(angle.cos(), angle.sin()) * (radius + 8.0)
                })
                .collect::<Vec<_>>();
            painter.add(Shape::line(points, Stroke::new(2.2, AMBER)));
        }
        ConnectionStatus::Disconnected => {
            painter.circle_filled(center, radius + 13.0, ACCENT.gamma_multiply(0.055));
        }
    }
    painter.circle_filled(center, radius, fill);
    painter.circle_stroke(center, radius, Stroke::new(1.0, ring.gamma_multiply(0.45)));

    let icon_center = center + vec2(0.0, -8.0);
    match status {
        ConnectionStatus::Disconnected => {
            painter.add(Shape::convex_polygon(
                vec![
                    icon_center + vec2(-7.0, -9.0),
                    icon_center + vec2(11.0, 0.0),
                    icon_center + vec2(-7.0, 9.0),
                ],
                foreground,
                Stroke::NONE,
            ));
        }
        ConnectionStatus::Connected => {
            let square = egui::Rect::from_center_size(icon_center, vec2(18.0, 18.0));
            painter.rect_filled(square, CornerRadius::same(3), foreground);
        }
        ConnectionStatus::Connecting => {
            let start = time * 4.6;
            let points = (0..=18)
                .map(|index| {
                    let angle = start + index as f32 / 18.0 * std::f32::consts::TAU * 0.72;
                    icon_center + vec2(angle.cos(), angle.sin()) * 11.0
                })
                .collect::<Vec<_>>();
            painter.add(Shape::line(points, Stroke::new(2.5, AMBER)));
        }
    }

    painter.text(
        center + vec2(0.0, 30.0),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(10.5),
        foreground,
    );
    response
}

fn traffic_and_mode(ui: &mut Ui, state: &mut AppState) {
    ui.columns(2, |columns| {
        fixed_card(&mut columns[0], BOTTOM_CARD_HEIGHT, |ui| {
            traffic_card(ui, state);
        });
        fixed_card(&mut columns[1], BOTTOM_CARD_HEIGHT, |ui| {
            mode_card(ui, state);
        });
    });
}

fn traffic_card(ui: &mut Ui, state: &AppState) {
    let labels = traffic_labels(ui, state);
    ui.horizontal(|ui| {
        ui.label(RichText::new(CHART_LINE).size(12.0).color(CYAN));
        field_label(ui, "LIVE TRAFFIC");
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            chip(ui, "60 SEC", FAINT);
        });
    });
    ui.add_space(8.0);
    ui.columns(2, |columns| {
        traffic_metric(
            &mut columns[0],
            ARROW_DOWN,
            "DOWNLOAD",
            &labels.download_speed,
            &labels.download_total,
            GREEN,
        );
        traffic_metric(
            &mut columns[1],
            ARROW_UP,
            "UPLOAD",
            &labels.upload_speed,
            &labels.upload_total,
            CYAN,
        );
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        legend_item(ui, GREEN, "DOWNLOAD");
        ui.add_space(10.0);
        legend_item(ui, CYAN, "UPLOAD");
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new("1 S SAMPLE").size(8.5).strong().color(FAINT));
        });
    });
    ui.add_space(3.0);
    sparkline(ui, &state.traffic_history);
    ui.add_space(4.0);
    ui.label(
        RichText::new("Auto-scaled · 64 KB/s floor · hover for exact rates")
            .size(9.0)
            .color(FAINT),
    );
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
                .size(23.0)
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

/// Painter-drawn 60 second dual-series area chart with a hover crosshair.
fn sparkline(ui: &mut Ui, history: &VecDeque<(f64, f64)>) {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), CHART_HEIGHT), Sense::hover());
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

    let plot = rect.shrink2(vec2(8.0, 7.0));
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

fn mode_card(ui: &mut Ui, state: &mut AppState) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(GLOBE).size(12.0).color(ACCENT_BRIGHT));
        field_label(ui, "ROUTING MODE");
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            chip(ui, state.mode.label(), ACCENT_BRIGHT);
        });
    });
    ui.add_space(8.0);
    let mut next_mode = state.mode;
    ui.horizontal(|ui| {
        let width = (ui.available_width() - 8.0) * 0.5;
        if mode_button(
            ui,
            width,
            icon_text(GLOBE, "Proxy"),
            state.mode == ConnectionMode::Proxy,
        )
        .clicked()
        {
            next_mode = ConnectionMode::Proxy;
        }
        if mode_button(
            ui,
            width,
            icon_text(SHIELD_CHECK, "TUN"),
            state.mode == ConnectionMode::Tun,
        )
        .clicked()
        {
            next_mode = ConnectionMode::Tun;
        }
    });
    state.set_mode(next_mode);
    ui.add_space(10.0);

    Frame::new()
        .fill(crate::ui::INPUT)
        .stroke(Stroke::new(1.0, crate::ui::BORDER_SOFT))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            field_label(ui, "LOCAL GATEWAY");
            ui.label(
                RichText::new(format!("socks5://127.0.0.1:{SOCKS5_PORT}"))
                    .monospace()
                    .size(11.0)
                    .color(CYAN),
            );
            ui.add_space(4.0);
            match state.mode {
                ConnectionMode::Proxy => {
                    let mut system_proxy = state.system_proxy;
                    if ui.checkbox(&mut system_proxy, "Set System Proxy").changed() {
                        state.set_system_proxy(system_proxy);
                        persist_settings(state);
                    }
                    ui.label(
                        RichText::new("Applies while connected · restored on STOP")
                            .size(9.0)
                            .color(FAINT),
                    );
                }
                ConnectionMode::Tun => {
                    ui.label(
                        RichText::new("Full-device L3 tunnel; local SOCKS5 stays active")
                            .size(10.0)
                            .color(MUTED),
                    );
                    ui.label(
                        RichText::new("Administrator access requested on START")
                            .size(9.5)
                            .color(FAINT),
                    );
                }
            }
        });
    ui.add_space(6.0);
    ui.label(
        RichText::new(match state.mode {
            ConnectionMode::Proxy => "Loopback-only listeners · native engine routing",
            ConnectionMode::Tun => "L3 split-default · DNS handled by the tunnel",
        })
        .size(9.0)
        .color(FAINT),
    );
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
        vec2(width, 36.0),
        egui::Button::new(RichText::new(label).size(12.0).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7)),
    )
}

fn status_sentence(status: ConnectionStatus) -> &'static str {
    match status {
        ConnectionStatus::Disconnected => "Ready · press START to connect",
        ConnectionStatus::Connecting => "Connecting · establishing tunnel",
        ConnectionStatus::Connected => "Connected · tunnel is active",
    }
}

fn security_color(security: crate::models::Security) -> Color32 {
    match security {
        crate::models::Security::None => FAINT,
        crate::models::Security::Tls => GREEN,
        crate::models::Security::Reality => PURPLE,
    }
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

    #[test]
    fn traffic_formats_use_binary_units() {
        assert_eq!(format_speed(512.0), "512.0 KB/s");
        assert_eq!(format_speed(1024.0), "1.00 MB/s");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GB");
    }
}
