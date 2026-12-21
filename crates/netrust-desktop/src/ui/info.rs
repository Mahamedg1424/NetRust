//! Info page: app identity, channel-aware updates, official links, and the
//! full Logs surface behind an Info | Logs segmented switcher.

use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};

use crate::models::{AppState, ToastKind};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, BORDER, CARD, CARD_PADDING, CARD_RADIUS, COPY, FOLDER, GLOBE,
    GREEN, INFO, MUTED, TERMINAL_WINDOW, TEXT, chip, field_label, icon_text,
    page_heading_with_icon, primary_button, secondary_button,
};
use crate::updater::{self, UpdateUi};

/// Active segment of the Info page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InfoTab {
    #[default]
    Info,
    Logs,
}

fn segment_button(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let (fill, text, stroke) = if selected {
        (ACCENT.gamma_multiply(0.28), ACCENT_BRIGHT, ACCENT_BRIGHT)
    } else {
        (CARD, MUTED, BORDER)
    };
    ui.add(
        egui::Button::new(RichText::new(label).size(12.0).strong().color(text))
            .fill(fill)
            .stroke(Stroke::new(1.0, stroke))
            .corner_radius(CornerRadius::same(8))
            .min_size(eframe::egui::vec2(92.0, 28.0)),
    )
}

fn section_card(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            field_label(ui, title);
            ui.add_space(4.0);
            add(ui);
        });
}

fn format_uptime(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes:02}m {secs:02}s")
    } else if minutes > 0 {
        format!("{minutes}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn open_link(state: &mut AppState, url: &str) {
    if let Err(error) = updater::open_external_url(url) {
        state.notify(ToastKind::Error, error);
    }
}

fn link_button(ui: &mut Ui, icon: &str, label: &str, tooltip: &str, clicked: &mut bool) {
    if secondary_button(ui, icon_text(icon, label))
        .on_hover_text(tooltip)
        .clicked()
    {
        *clicked = true;
    }
}

/// Render the Info page with its Info | Logs switcher.
pub fn show(
    ui: &mut Ui,
    state: &mut AppState,
    update: &mut UpdateUi,
    tab: &mut InfoTab,
    log_view: &mut crate::ui::logs::LogViewCache,
    diag_summary: &str,
) {
    page_heading_with_icon(
        ui,
        INFO,
        "Info",
        "App identity, updates, official links, and logs.",
    );
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        if segment_button(ui, "Info", *tab == InfoTab::Info).clicked() {
            *tab = InfoTab::Info;
        }
        if segment_button(ui, "Logs", *tab == InfoTab::Logs).clicked() {
            *tab = InfoTab::Logs;
        }
    });
    ui.add_space(12.0);

    if *tab == InfoTab::Logs {
        crate::ui::logs::show_tab(ui, state, log_view, diag_summary);
        return;
    }

    ScrollArea::vertical()
        .id_salt("info_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            identity_card(ui, state);
            ui.add_space(12.0);
            updates_card(ui, state, update);
            ui.add_space(12.0);
            links_card(ui, state);
            ui.add_space(12.0);
            shortcuts_card(ui, state, tab, diag_summary);
            ui.add_space(18.0);
        });
}

fn identity_card(ui: &mut Ui, state: &AppState) {
    section_card(ui, "APP IDENTITY", |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("NetRust").size(18.0).strong().color(TEXT));
            ui.label(
                RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .size(13.0)
                    .monospace()
                    .color(TEXT),
            );
            let nightly = updater::is_nightly_build(env!("CARGO_PKG_VERSION"));
            if nightly {
                chip(ui, "NIGHTLY", AMBER);
            } else {
                chip(ui, "STABLE", GREEN);
            }
        });
        ui.add_space(4.0);
        let platform = format!(
            "Platform: {} / {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        ui.label(RichText::new(platform).size(11.0).color(MUTED));
        let session = format!(
            "Session: {}  ·  uptime {}",
            state.status.label(),
            format_uptime(state.session_duration().as_secs())
        );
        ui.label(RichText::new(session).size(11.0).color(MUTED));
    });
}

fn updates_card(ui: &mut Ui, state: &mut AppState, update: &mut UpdateUi) {
    section_card(ui, "UPDATES", |ui| {
        let mut nightly = update.receive_nightly;
        let busy = update.is_busy();
        if ui
            .add_enabled_ui(!busy, |ui| {
                ui.checkbox(&mut nightly, "Experimental (Nightly) updates")
            })
            .inner
            .changed()
        {
            update.set_receive_nightly(state, nightly);
        }
        ui.label(
            RichText::new(if update.receive_nightly {
                "Nightly channel: newest pre-release, or the final stable release once it is newer."
            } else {
                "Stable channel: final releases from latest.json only. Pre-releases never trigger a downgrade."
            })
            .size(10.5)
            .color(MUTED),
        );
        ui.add_space(6.0);
        crate::updater::show_update_status(ui, state, update);
    });
}

fn links_card(ui: &mut Ui, state: &mut AppState) {
    section_card(ui, "LINKS", |ui| {
        ui.horizontal_wrapped(|ui| {
            let mut open_github = false;
            link_button(
                ui,
                GLOBE,
                "GitHub Repository",
                updater::GITHUB_REPO_URL,
                &mut open_github,
            );
            if open_github {
                open_link(state, updater::GITHUB_REPO_URL);
            }
            if !updater::TELEGRAM_CHANNEL_URL.trim().is_empty() {
                let mut open_telegram = false;
                link_button(
                    ui,
                    GLOBE,
                    "Telegram Channel",
                    updater::TELEGRAM_CHANNEL_URL,
                    &mut open_telegram,
                );
                if open_telegram {
                    open_link(state, updater::TELEGRAM_CHANNEL_URL);
                }
            }
            let mut open_releases = false;
            link_button(
                ui,
                FOLDER,
                "Releases",
                updater::GITHUB_RELEASES_URL,
                &mut open_releases,
            );
            if open_releases {
                open_link(state, updater::GITHUB_RELEASES_URL);
            }
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new("Only HTTPS links to official NetRust pages are opened.")
                .size(10.5)
                .color(MUTED),
        );
    });
}

fn shortcuts_card(ui: &mut Ui, state: &mut AppState, tab: &mut InfoTab, diag_summary: &str) {
    section_card(ui, "SHORTCUTS", |ui| {
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, icon_text(TERMINAL_WINDOW, "View Logs")).clicked() {
                *tab = InfoTab::Logs;
            }
            if secondary_button(ui, icon_text(COPY, "Copy diag")).clicked() {
                ui.ctx().copy_text(diag_summary.to_owned());
                state.notify(ToastKind::Success, "Diagnostics copied");
            }
        });
    });
}
