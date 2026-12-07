//! Info page: build identity, the official Telegram channel, and updates.
//!
//! The card is shared with Settings so both surfaces show the same version
//! string and the same green/yellow update banners. No repository URL appears
//! anywhere in the UI.

use eframe::egui::{ScrollArea, Ui};

use crate::ui::{INFO, page_heading_with_icon};

pub fn show(ui: &mut Ui, update: &mut crate::updater::UpdateUi) {
    page_heading_with_icon(
        ui,
        INFO,
        "Info",
        "Build identity, official links, and update status.",
    );
    ui.add_space(14.0);

    ScrollArea::vertical()
        .id_salt("info_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            crate::updater::about_card(ui, update);
            ui.add_space(18.0);
        });
}
