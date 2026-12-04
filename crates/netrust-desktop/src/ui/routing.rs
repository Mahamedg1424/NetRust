//! Routing page: the ordered outbound rule list, the default strategy, and the
//! two one-click presets.
//!
//! This page only edits the saved policy. A running route keeps the policy it
//! started with, so every change here applies on the next connection.

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Id, Layout, Margin, RichText, ScrollArea, Stroke,
    Ui, vec2,
};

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

/// One interaction collected while the rule list is borrowed immutably.
enum RowAction {
    Toggle(u64, bool),
    MoveUp(usize),
    MoveDown(usize),
    Edit(usize),
    Delete(u64),
}

pub fn show(ui: &mut Ui, state: &mut AppState) {
    page_heading_with_icon(
        ui,
        SIGNPOST,
        "Routing",
        "Ordered domain and IP rules for the outbound path.",
    );
    ui.add_space(12.0);

    let mut changed = default_card(ui, state);
    ui.add_space(12.0);
    changed |= preset_card(ui, state);
    ui.add_space(12.0);
    changed |= rules_card(ui, state);
    if changed {
        persist_settings(state);
    }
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
                    state.settings.default_route_action = action;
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
                    show(ui, state);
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
