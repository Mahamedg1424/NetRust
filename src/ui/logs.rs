//! Logs page: color-coded, auto-scrolling terminal for engine output.

use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui, vec2};

use crate::models::{AppState, LogLevel, ToastKind};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, BORDER, CARD_RADIUS, COPY, FAINT, GREEN, RED, TERMINAL, TERMINAL_WINDOW,
    TEXT, TRASH, chip, danger_button, empty_state, field_label, icon_text, log_color,
    page_heading_with_icon, secondary_button,
};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    ui.horizontal(|ui| {
        page_heading_with_icon(
            ui,
            TERMINAL_WINDOW,
            "Logs",
            "Live engine events, handshakes, probes, and policy decisions.",
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if secondary_button(ui, icon_text(COPY, "Copy Logs")).clicked() {
                let text = state.clipboard_text();
                if text.is_empty() {
                    state.notify(ToastKind::Warning, "There are no logs to copy");
                } else {
                    ui.ctx().copy_text(text);
                    state.notify(ToastKind::Success, "Logs copied to clipboard");
                }
            }
            if danger_button(ui, icon_text(TRASH, "Clear")).clicked() {
                state.logs.clear();
                state.notify(ToastKind::Info, "Logs cleared");
            }
        });
    });

    ui.add_space(14.0);
    ui.horizontal(|ui| {
        let mut auto_scroll = state.auto_scroll;
        if ui.checkbox(&mut auto_scroll, "Auto-scroll").changed() {
            state.auto_scroll = auto_scroll;
        }
        ui.add_space(4.0);
        chip(ui, "INFO", ACCENT_BRIGHT);
        chip(ui, "OK", GREEN);
        chip(ui, "WARN", AMBER);
        chip(ui, "ERROR", RED);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            chip(ui, &format!("{} LINES", state.logs.len()), FAINT);
        });
    });
    ui.add_space(10.0);

    let terminal_height = (ui.ctx().content_rect().height() - 255.0).clamp(300.0, 610.0);
    Frame::new()
        .fill(TERMINAL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            Frame::new()
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (dot, _) = ui.allocate_exact_size(vec2(7.0, 7.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, GREEN);
                        ui.label(
                            RichText::new(TERMINAL_WINDOW)
                                .size(11.0)
                                .color(ACCENT_BRIGHT),
                        );
                        field_label(ui, "ENGINE LOG");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new("tail -f netrust.log")
                                    .monospace()
                                    .size(9.5)
                                    .color(FAINT),
                            );
                        });
                    });
                });
            ui.separator();
            if state.logs.is_empty() {
                ui.add_space(20.0);
                empty_state(
                    ui,
                    "No log entries",
                    "Start a connection or run a tool to generate activity.",
                );
                ui.add_space(20.0);
            } else {
                const LOG_ROW_HEIGHT: f32 = 16.0;
                ui.spacing_mut().item_spacing.y = 2.0;
                egui::ScrollArea::vertical()
                    .id_salt("log_terminal_scroll")
                    .max_height(terminal_height)
                    .auto_shrink([false, false])
                    .stick_to_bottom(state.auto_scroll)
                    .content_margin(Margin::symmetric(14, 8))
                    .show_rows(ui, LOG_ROW_HEIGHT, state.logs.len(), |ui, rows| {
                        for index in rows {
                            let entry = &state.logs[index];
                            let color = log_color(entry.level);
                            let message_color = if entry.level == LogLevel::Info {
                                TEXT
                            } else {
                                color
                            };
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    vec2(52.0, LOG_ROW_HEIGHT),
                                    egui::Label::new(
                                        RichText::new(entry.time.as_str())
                                            .monospace()
                                            .size(9.5)
                                            .color(FAINT),
                                    )
                                    .truncate(),
                                );
                                ui.add_sized(
                                    vec2(42.0, LOG_ROW_HEIGHT),
                                    egui::Label::new(
                                        RichText::new(entry.level.label())
                                            .monospace()
                                            .size(9.5)
                                            .strong()
                                            .color(color),
                                    )
                                    .truncate(),
                                );
                                ui.add_sized(
                                    vec2(94.0, LOG_ROW_HEIGHT),
                                    egui::Label::new(
                                        RichText::new(entry.target.as_str())
                                            .monospace()
                                            .size(9.5)
                                            .color(FAINT),
                                    )
                                    .truncate(),
                                );
                                let message_width = ui.available_width().max(40.0);
                                ui.add_sized(
                                    vec2(message_width, LOG_ROW_HEIGHT),
                                    egui::Label::new(
                                        RichText::new(entry.message.as_str())
                                            .monospace()
                                            .size(10.0)
                                            .color(message_color),
                                    )
                                    .truncate(),
                                );
                            });
                        }
                    });
            }
        });

    ui.add_space(8.0);
    ui.label(
        RichText::new("The view is capped at 1,000 entries and stays on the newest line unless auto-scroll is off.")
            .size(10.0)
            .color(FAINT),
    );
}
