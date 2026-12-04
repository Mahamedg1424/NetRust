//! Tools page: host checker, platform-aware TUN control, and the
//! NetMod-compatible payload generator.

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Response, RichText, Stroke, Ui, vec2,
};

use crate::models::{AppState, ConnectionMode, ConnectionStatus, HostCheckMode, HostCheckResult};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, BORDER, CARD_ALT, COPY, CYAN, FAINT, GLOBE,
    GREEN, MAGNIFYING_GLASS, MUTED, RED, SHIELD_CHECK, TERMINAL, TERMINAL_WINDOW, TEXT, WRENCH,
    card, chip, field_label, icon_text, page_heading_with_icon, persist_settings, secondary_button,
    text_input, tun_privilege_hint, tun_privilege_label,
};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    egui::ScrollArea::vertical()
        .id_salt("tools_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            show_inner(ui, state);
            ui.add_space(12.0);
        });
}

fn show_inner(ui: &mut Ui, state: &mut AppState) {
    page_heading_with_icon(
        ui,
        WRENCH,
        "Tools",
        "Validate routing, switch TUN mode, and compose the HTTP payload NetMod expects.",
    );
    ui.add_space(18.0);
    let gap = 16.0;
    let left_width = ((ui.available_width() - gap) * 0.57).max(360.0);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(vec2(left_width, 0.0), Layout::top_down(Align::Min), |ui| {
            host_checker_card(ui, state)
        });
        ui.add_space(gap);
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                payload_card(ui, state);
                ui.add_space(gap);
                tun_card(ui, state);
            },
        );
    });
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
        let mut used = egui::Rect::NOTHING;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    show(ui, &mut state);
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
