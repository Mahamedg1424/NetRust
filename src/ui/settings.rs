//! Settings page and the centered sudo authentication modal.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Frame, Id, Layout, Margin, Order, Pos2, RichText,
    Sense, Stroke, Ui, vec2,
};

use crate::models::{AppState, ToastKind};
use crate::ui::{
    ACCENT_BRIGHT, BORDER, CARD, CHECK, CYAN, FAINT, GEAR, GREEN, MUTED, RED, SHIELD_CHECK, TEXT,
    TRASH, X, card, chip, field_label, icon_text, page_heading_with_icon, persist_settings,
    primary_button, secondary_button, secret_input,
};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    page_heading_with_icon(
        ui,
        GEAR,
        "Settings",
        "Manage the privilege prompt and the local configuration file.",
    );
    ui.add_space(18.0);
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(SHIELD_CHECK).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "TUN PRIVILEGE & SUDO SETTINGS");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if state.saved_sudo_password().is_some() {
                    chip(ui, "Saved", GREEN);
                } else {
                    chip(ui, "Not saved", FAINT);
                }
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Administrator access for TUN mode")
                .size(18.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "TUN setup runs in a separate privileged worker. Pressing START prompts for sudo on Linux unless a password is saved here.",
            )
            .size(11.5)
            .color(MUTED),
        );
        ui.add_space(12.0);

        let mut save_enabled = state.settings.save_sudo_password;
        if ui
            .checkbox(&mut save_enabled, "Save sudo password for TUN mode")
            .changed()
        {
            state.set_save_sudo_password(save_enabled);
            persist_settings(state);
        }
        ui.add_space(8.0);

        if state.settings.save_sudo_password {
            field_label(ui, "SUDO PASSWORD");
            secret_input(
                ui,
                &mut state.sudo_password_draft,
                "Enter the password used by sudo",
                false,
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "The password is sent to sudo on stdin and stored only in settings.json.",
                )
                .size(10.5)
                .color(FAINT),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if primary_button(ui, icon_text(CHECK, "Save")).clicked() {
                    let password = state.sudo_password_draft.clone();
                    if password.is_empty() {
                        state.notify(ToastKind::Warning, "Enter a sudo password first");
                    } else if password.contains('\n') || password.contains('\r') {
                        state.notify(ToastKind::Warning, "Password cannot contain a newline");
                    } else {
                        state.store_sudo_password(password);
                        if persist_settings(state) {
                            state.notify(ToastKind::Success, "Sudo password saved");
                        }
                    }
                }
                ui.add_space(8.0);
                if secondary_button(ui, icon_text(TRASH, "Clear Saved Password")).clicked() {
                    state.clear_saved_sudo_password();
                    if persist_settings(state) {
                        state.notify(ToastKind::Info, "Saved sudo password cleared");
                    }
                }
            });
        } else {
            ui.label(
                RichText::new(
                    "Password saving is off. TUN mode will ask for the sudo password each time.",
                )
                .size(11.0)
                .color(MUTED),
            );
            ui.add_space(8.0);
            if secondary_button(ui, icon_text(TRASH, "Clear Saved Password")).clicked() {
                state.clear_saved_sudo_password();
                if persist_settings(state) {
                    state.notify(ToastKind::Info, "Saved sudo password cleared");
                }
            }
        }
    });

    ui.add_space(16.0);
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(GEAR).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "LOCAL STORAGE");
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Settings file")
                .size(13.0)
                .strong()
                .color(TEXT),
        );
        let path = crate::storage::settings_path()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|error| error);
        ui.label(RichText::new(path).monospace().size(10.5).color(CYAN));
        ui.add_space(5.0);
        ui.label(
            RichText::new(
                "On Unix the file is mode 0600 and its directory is mode 0700. The password is never written to logs.",
            )
            .size(10.5)
            .color(FAINT),
        );
    });
}

/// Centered modal shown when TUN mode needs a sudo password.
pub fn show_sudo_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(prompt) = state.sudo_prompt.take() else {
        return;
    };
    sudo_backdrop(ctx);
    let mut prompt = prompt;
    let mut submit = false;
    let mut cancel = false;
    let shown = egui::Window::new(format!(
        "{SHIELD_CHECK}  Administrator Authentication Required"
    ))
    .id(egui::Id::unique("sudo_auth_modal"))
    .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
    .order(egui::Order::Foreground)
    .collapsible(false)
    .resizable(false)
    .movable(false)
    .frame(
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(20)),
    )
    .show(ctx, |ui| {
        ui.set_width(440.0);
        ui.label(
            RichText::new(format!(
                "Netrust needs administrator rights to create the TUN device for {}.",
                prompt.request.profile.name
            ))
            .size(12.0)
            .color(TEXT),
        );
        ui.label(
            RichText::new(format!(
                "{} | {}",
                prompt.request.profile.endpoint(),
                prompt.request.mode.label()
            ))
            .monospace()
            .size(10.5)
            .color(MUTED),
        );
        ui.add_space(10.0);
        field_label(ui, "SUDO PASSWORD");
        let response = secret_input(
            ui,
            &mut prompt.password,
            "Enter the administrator password",
            false,
        );
        if !prompt.focus_requested {
            response.request_focus();
            prompt.focus_requested = true;
        }
        let submitted_with_enter =
            response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        ui.checkbox(
            &mut prompt.remember,
            "Save sudo password in Settings (don't ask again)",
        );
        if let Some(error) = &prompt.error {
            ui.add_space(6.0);
            ui.label(RichText::new(error.as_str()).size(11.0).color(RED));
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                cancel = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if primary_button(ui, icon_text(SHIELD_CHECK, "Authenticate & Start")).clicked() {
                    submit = true;
                }
            });
        });
        if submitted_with_enter {
            submit = true;
        }
    });
    if shown.is_none() {
        state.sudo_prompt = Some(prompt);
        return;
    }

    if cancel {
        state.cancel_sudo_prompt();
        return;
    }
    if !submit {
        state.sudo_prompt = Some(prompt);
        return;
    }
    if prompt.password.is_empty() {
        prompt.error = Some(String::from("Enter your sudo password"));
        state.sudo_prompt = Some(prompt);
        return;
    }
    if prompt.password.contains('\n') || prompt.password.contains('\r') {
        prompt.error = Some(String::from("Password cannot contain a newline"));
        state.sudo_prompt = Some(prompt);
        return;
    }
    match state.begin_sudo_connection(prompt) {
        Ok(saved) => {
            if saved {
                let _ = persist_settings(state);
            }
        }
        Err(error) => state.notify(ToastKind::Error, error),
    }
}

/// Dim and intercept the rest of the window so the sudo prompt behaves like a
/// real modal even though `egui::Window` does not block background input.
fn sudo_backdrop(ctx: &egui::Context) {
    let screen = ctx.content_rect();
    egui::Area::new(Id::unique("sudo_auth_backdrop"))
        .order(Order::Foreground)
        .fixed_pos(Pos2::new(screen.min.x, screen.min.y))
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            ui.painter()
                .rect_filled(rect, 0.0, Color32::from_black_alpha(140));
        });
}
