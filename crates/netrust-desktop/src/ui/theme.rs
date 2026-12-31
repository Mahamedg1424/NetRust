//! Unified NetRust v0.50 design tokens and reusable egui primitives.
//!
//! These are the shared page primitives (also mirrored by Android
//! `Components.kt`). Some are adopted page by page, so the module keeps the
//! complete vocabulary available instead of deleting unused helpers.
//!
//! The palette mirrors Android's Material3 `Theme.kt` (same obsidian surfaces,
//! electric-teal accent, green/amber/red status tones). Cards, badges, stat
//! tiles, setting rows, toggle rows, and pill buttons are layout-driven and
//! never depend on manual `clip_rect` arithmetic.

#![allow(dead_code)]

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Response, RichText, Stroke, Ui, vec2,
};

use super::{BORDER, BORDER_SOFT, CARD, CARD_ALT, CARD_PADDING, FAINT, MUTED, TEXT};

/// 4 px spacing scale shared with Android Compose layouts.
pub const SPACE_1: f32 = 4.0;
pub const SPACE_2: f32 = 8.0;
pub const SPACE_3: f32 = 12.0;
pub const SPACE_4: f32 = 16.0;
pub const SPACE_5: f32 = 20.0;
pub const SPACE_6: f32 = 24.0;

pub const RADIUS_SM: u8 = 8;
pub const RADIUS_MD: u8 = 10;
pub const RADIUS_LG: u8 = 14;

pub const FONT_CAPTION: f32 = 10.5;
pub const FONT_BODY: f32 = 12.5;
pub const FONT_TITLE: f32 = 16.0;
pub const FONT_HEADLINE: f32 = 23.0;

/// Rounded surface with the shared dark card fill, border, and padding.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(RADIUS_MD))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// Compact status pill/badge with a tinted fill and border.
pub fn status_badge(ui: &mut Ui, text: impl Into<String>, color: Color32) -> Response {
    Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.36)))
        .corner_radius(CornerRadius::same(RADIUS_SM))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text.into())
                    .size(FONT_CAPTION)
                    .strong()
                    .color(color),
            );
        })
        .response
}

/// Fixed-size telemetry tile (label + large value + optional detail).
pub fn stat_tile(
    ui: &mut Ui,
    width: f32,
    label: &str,
    value: &str,
    detail: &str,
    color: Color32,
) -> Response {
    Frame::new()
        .fill(CARD_ALT)
        .stroke(Stroke::new(1.0, BORDER_SOFT))
        .corner_radius(CornerRadius::same(RADIUS_SM))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_min_width(width.max(84.0));
            ui.set_max_width(width.max(84.0));
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.add(
                egui::Label::new(RichText::new(label).size(9.0).strong().color(FAINT)).truncate(),
            );
            ui.add(
                egui::Label::new(RichText::new(value).size(14.0).strong().color(color)).truncate(),
            );
            if !detail.is_empty() {
                ui.add(egui::Label::new(RichText::new(detail).size(9.0).color(MUTED)).truncate());
            }
        })
        .response
}

/// One labelled setting row with a right-aligned control closure.
pub fn setting_row<R>(ui: &mut Ui, label: &str, hint: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(label).size(FONT_BODY).strong().color(TEXT));
            if !hint.is_empty() {
                ui.label(RichText::new(hint).size(FONT_CAPTION).color(MUTED));
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), add)
            .inner
    })
    .inner
}

/// Checkbox row with title and helper text, returning the checkbox response.
pub fn toggle_row(ui: &mut Ui, checked: &mut bool, label: &str, hint: &str) -> Response {
    let response = ui.checkbox(checked, RichText::new(label).size(FONT_BODY).color(TEXT));
    if !hint.is_empty() {
        ui.label(RichText::new(hint).size(FONT_CAPTION).color(MUTED));
    }
    response
}

/// One live telemetry value rendered by [`stat_rows_spanning`].
pub struct StatTile {
    pub label: &'static str,
    pub value: String,
    pub detail: String,
    pub color: Color32,
}

/// Lay tiles out in rows that span `total_width`, at most three per row. The
/// budget includes each tile's 10 px inner margin and 1 px stroke on both
/// sides, so the rendered row can never exceed the caller's card inner width.
pub fn stat_rows_spanning(ui: &mut Ui, tiles: &[StatTile], total_width: f32) {
    const GAP: f32 = 6.0;
    // Horizontal padding plus stroke on both sides of `stat_tile`.
    const TILE_CHROME: f32 = 22.0;
    // Keep room for labels such as "Mixed proxy" before dropping a column.
    const MIN_TILE_INNER: f32 = 118.0;
    let columns_available = (total_width + GAP) / (MIN_TILE_INNER + TILE_CHROME + GAP);
    let max_columns = (columns_available.floor() as usize).clamp(1, 3);
    let mut remaining = tiles;
    while !remaining.is_empty() {
        let columns = remaining.len().min(max_columns);
        let columns_f = columns as f32;
        let usable = total_width - GAP * (columns_f - 1.0) - TILE_CHROME * columns_f;
        let width = (usable / columns_f).max(84.0).floor();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = GAP;
            for tile in &remaining[..columns] {
                stat_tile(ui, width, tile.label, &tile.value, &tile.detail, tile.color);
            }
        });
        remaining = &remaining[columns..];
    }
}

/// Small rounded pill button used for quick controls and filter chips.
pub fn pill_button(
    ui: &mut Ui,
    text: impl Into<String>,
    selected: bool,
    color: Color32,
) -> Response {
    let (fill, stroke, text_color) = if selected {
        (
            color.gamma_multiply(0.20),
            color.gamma_multiply(0.65),
            color,
        )
    } else {
        (CARD_ALT, BORDER, MUTED)
    };
    ui.add(
        egui::Button::new(
            RichText::new(text.into())
                .size(FONT_CAPTION)
                .strong()
                .color(text_color),
        )
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(16))
        .min_size(vec2(0.0, 24.0)),
    )
}
