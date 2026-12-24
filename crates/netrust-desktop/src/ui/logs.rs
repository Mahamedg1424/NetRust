//! Logs page: filterable, virtualized, wrapped terminal for engine output.
//!
//! Rows have variable heights because long messages wrap instead of ending in
//! an ellipsis, so the viewer computes each row's height from the monospace
//! glyph width and only paints the rows that intersect the viewport. A 1,000
//! line ring therefore stays O(visible rows) per frame.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText,
    ScrollArea, Sense, Stroke, Ui, pos2, vec2,
};

use crate::models::{AppState, LogEntry, LogFilters, LogLevel, ToastKind};
use crate::ui::{
    ACCENT_BRIGHT, BORDER, CARD_RADIUS, COPY, FAINT, GREEN, MUTED, TERMINAL, TEXT, TRASH, chip,
    danger_button, empty_state, field_label, icon_text, log_color, page_heading_with_icon,
    search_input, secondary_button,
};

const LOG_FONT: f32 = 11.0;
const LINE_HEIGHT: f32 = 15.0;
const ROW_PAD: f32 = 4.0;
/// Space kept below the last row so the final line never touches the border.
const BOTTOM_PADDING: f32 = 8.0;
/// Minimum pixels reserved on the left for the time/level/target prefix.
const PREFIX_GAP: f32 = 8.0;

/// Cached filter output and wrapped-row geometry for the log viewer.
///
/// Rebuilding is keyed by the ring revision, the level/search filters, and the
/// available text width. Normal repaints (traffic, hover, new frames) reuse
/// the index list, prefix column, row heights, and cumulative offsets, so the
/// page is O(visible rows) per frame instead of O(buffer).
#[derive(Default)]
pub struct LogViewCache {
    revision: u64,
    filters: LogFilters,
    search: String,
    width: f32,
    char_width: f32,
    indices: Vec<usize>,
    starts: Vec<f32>,
    heights: Vec<f32>,
    /// Wrapped message lines for each entry in `indices`, aligned with
    /// `heights`. Computed once per rebuild so a frame only paints the rows
    /// inside the viewport instead of re-wrapping every visible message.
    wrapped: Vec<Vec<String>>,
    total_height: f32,
    prefix_columns: usize,
    chars_per_line: usize,
    initialized: bool,
}

impl LogViewCache {
    fn sync(&mut self, state: &AppState, width: f32, char_width: f32) {
        let revision = state.log_revision();
        let search = state.log_search.trim();
        if self.initialized
            && self.revision == revision
            && self.filters == state.log_filters
            && self.search.as_str() == search
            && self.width == width
            && self.char_width == char_width
        {
            return;
        }
        self.initialized = true;
        self.revision = revision;
        self.filters = state.log_filters;
        self.search.clear();
        self.search.push_str(search);
        self.width = width;
        self.char_width = char_width;

        self.indices.clear();
        self.indices.extend(
            state
                .logs
                .iter()
                .enumerate()
                .filter(|(_, entry)| state.log_is_visible(entry))
                .map(|(index, _)| index),
        );
        self.prefix_columns = self
            .indices
            .iter()
            .filter_map(|index| state.logs.get(*index))
            .map(|entry| entry.target.chars().count())
            .max()
            .unwrap_or(6);
        self.prefix_columns = (8 + 1 + 5 + 1 + self.prefix_columns + 1).min(40);

        let prefix_width = self.prefix_columns as f32 * char_width + PREFIX_GAP;
        let message_width = (width - prefix_width).max(80.0);
        self.chars_per_line = (message_width / char_width).floor().max(12.0) as usize;

        self.starts.clear();
        self.heights.clear();
        self.wrapped.clear();
        let rows = self.indices.len();
        self.starts.reserve(rows);
        self.heights.reserve(rows);
        self.wrapped.reserve(rows);
        let mut y = 0.0_f32;
        for index in &self.indices {
            let Some(entry) = state.logs.get(*index) else {
                continue;
            };
            let lines = wrap_message(&entry.message, self.chars_per_line);
            let height = lines.len() as f32 * LINE_HEIGHT + ROW_PAD;
            self.starts.push(y);
            self.heights.push(height);
            self.wrapped.push(lines);
            y += height;
        }
        self.total_height = y;
    }

    fn len(&self) -> usize {
        self.indices.len()
    }

    /// Index of the first row whose bottom edge is below `y`.
    fn first_visible(&self, y: f32) -> usize {
        if self.starts.is_empty() {
            return 0;
        }
        self.starts
            .partition_point(|start| *start <= y)
            .saturating_sub(1)
    }
}

pub fn show(ui: &mut Ui, state: &mut AppState, cache: &mut LogViewCache, diag_summary: &str) {
    show_inner(
        ui,
        state,
        cache,
        diag_summary,
        Some((
            "Logs",
            "Live engine events, handshakes, probes, and policy decisions.",
        )),
    );
}

/// Log body embedded under the Info | Logs segmented switcher.
///
/// Every control (level filters, search, Copy Visible, Copy diag, Clear, and
/// session info) is identical to the standalone Logs page; only the page
/// heading row is omitted because the switcher supplies it.
pub fn show_tab(ui: &mut Ui, state: &mut AppState, cache: &mut LogViewCache, diag_summary: &str) {
    show_inner(ui, state, cache, diag_summary, None);
}

fn show_inner(
    ui: &mut Ui,
    state: &mut AppState,
    cache: &mut LogViewCache,
    diag_summary: &str,
    heading: Option<(&str, &str)>,
) {
    // Sync before the header so the SHOWN counter is exact. The width mirrors
    // the terminal body (card border plus the inner 14 px margins); the later
    // in-card sync is a no-op unless the window resized mid-frame.
    let char_width = glyph_width(ui.ctx(), 'M');
    let body_width = (ui.available_width() - 28.0).max(120.0);
    cache.sync(state, body_width, char_width);
    let visible = cache.len();
    let total = state.logs.len();
    let profile = state
        .selected_profile()
        .map(|profile| {
            format!(
                "{} {} / {}",
                profile.display_name(),
                profile.protocol.label(),
                profile.transport.display()
            )
        })
        .unwrap_or_else(|| String::from("No profile"));
    let session_line = format!(
        "NetRust v{}  ·  {}  ·  {}  ·  {}  ·  uptime {}s",
        env!("CARGO_PKG_VERSION"),
        state.status.label(),
        state.mode.label(),
        profile,
        state.session_duration().as_secs(),
    );
    ui.horizontal(|ui| {
        if let Some((title, subtitle)) = heading {
            page_heading_with_icon(ui, crate::ui::TERMINAL_WINDOW, title, subtitle);
        } else {
            ui.label(
                RichText::new(icon_text(crate::ui::TERMINAL_WINDOW, ""))
                    .size(14.0)
                    .color(ACCENT_BRIGHT),
            );
            field_label(ui, "LIVE ENGINE LOG");
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if secondary_button(ui, icon_text(COPY, "Copy diag"))
                .on_hover_text("Copy the session summary together with the filtered log lines")
                .clicked()
            {
                let text = format!("{session_line}\n{diag_summary}\n\n{}", copy_text(state));
                ui.ctx().copy_text(text);
                state.notify(ToastKind::Success, "Diagnostic summary copied");
            }
            ui.add_enabled_ui(visible > 0, |ui| {
                let copy = secondary_button(ui, icon_text(COPY, "Copy Visible"));
                let copy = if visible > 0 {
                    copy.on_hover_text("Copy every line that passes the level and search filters")
                } else {
                    copy.on_disabled_hover_text("Nothing to copy with the current filters")
                };
                if copy.clicked() {
                    // Reuse the count computed once for this frame instead of
                    // rescanning the whole ring buffer only to word the toast.
                    let text = copy_text(state);
                    ui.ctx().copy_text(text);
                    state.notify(ToastKind::Success, format!("Copied {visible} log line(s)"));
                }
            });
            ui.add_enabled_ui(!state.logs.is_empty(), |ui| {
                let empty = state.logs.is_empty();
                let clear = danger_button(ui, icon_text(TRASH, "Clear"));
                let clear = if empty {
                    clear.on_disabled_hover_text("The log buffer is already empty")
                } else {
                    clear.on_hover_text("Clear the 1,000-line in-memory buffer")
                };
                if clear.clicked() {
                    state.clear_logs();
                    ui.ctx().request_repaint();
                    state.notify(ToastKind::Info, "Logs cleared");
                }
            });
        });
    });

    ui.add_space(8.0);
    Frame::new()
        .fill(crate::ui::CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            field_label(ui, "SESSION INFO");
            ui.add(
                egui::Label::new(
                    RichText::new(session_line.as_str())
                        .monospace()
                        .size(10.0)
                        .color(TEXT),
                )
                .truncate(),
            )
            .on_hover_text(session_line.as_str());
        });
    ui.add_space(8.0);

    // Filter bar: level toggles, live search, and the visible line count.
    ui.horizontal(|ui| {
        field_label(ui, "LEVELS");
        for level in [
            LogLevel::Info,
            LogLevel::Success,
            LogLevel::Warn,
            LogLevel::Error,
            LogLevel::Debug,
        ] {
            if level_toggle(ui, level, state.log_filters.is_on(level)).clicked() {
                state.log_filters.toggle(level);
            }
        }
        ui.add_space(10.0);
        let mut auto_scroll = state.auto_scroll;
        if ui.checkbox(&mut auto_scroll, "Auto-scroll").changed() {
            state.auto_scroll = auto_scroll;
        }
    });
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(300.0, 30.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                search_input(
                    ui,
                    &mut state.log_search,
                    "Filter by message, domain, level, or module...",
                );
            },
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            chip(ui, &format!("{visible} SHOWN"), ACCENT_BRIGHT);
            chip(ui, &format!("{total} BUFFERED"), FAINT);
        });
    });
    ui.add_space(10.0);

    // The terminal card fills whatever the header and filter bars left.
    let height = (ui.available_height() - BOTTOM_PADDING).max(200.0);
    Frame::new()
        .fill(TERMINAL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(height);
            ui.set_max_height(height);
            Frame::new()
                .inner_margin(Margin::symmetric(14, 9))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (dot, _) = ui.allocate_exact_size(vec2(7.0, 7.0), Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, GREEN);
                        ui.label(
                            RichText::new(crate::ui::TERMINAL_WINDOW)
                                .size(11.0)
                                .color(ACCENT_BRIGHT),
                        );
                        field_label(ui, "ENGINE LOG");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            // Platform-neutral and truthful: entries stream from
                            // the engine thread into an in-memory ring, so a
                            // Unix-only "tail -f" hint would be wrong on
                            // Windows (and no log file is ever written).
                            let hint = ui.label(
                                RichText::new("live stream · 1,000-line ring")
                                    .monospace()
                                    .size(9.5)
                                    .color(FAINT),
                            );
                            hint.on_hover_text(
                                "Engine events are buffered in memory only; nothing is written to disk",
                            );
                        });
                    });
                });
            ui.separator();
            if visible == 0 {
                empty_state(
                    ui,
                    "No log lines match",
                    "Enable more levels or clear the search filter.",
                );
                return;
            }

            let width = body_width;

            // Fill exactly the space the log header and separator left. The
            // bottom padding keeps the last visible row off the card border.
            let viewport_height = (ui.available_height() - BOTTOM_PADDING).max(80.0);
            ScrollArea::vertical()
                .id_salt("log_scroll")
                .auto_shrink([false, false])
                .stick_to_bottom(state.auto_scroll)
                .max_height(viewport_height)
                .show_viewport(ui, |ui, viewport| {
                    // Rows are laid out from the content origin: `viewport` is
                    // reported in content coordinates, while `area.top()`
                    // already carries the scroll translation, so `area.top() +
                    // y` is the screen position of content row `y`. Keeping the
                    // cursor in content space top-aligns the first row and
                    // stops the last one from being pushed past the clip rect.
                    let (area, _) = ui.allocate_exact_size(
                        vec2(width, cache.total_height),
                        Sense::hover(),
                    );
                    let painter = ui.painter();
                    let start = cache.first_visible(viewport.min.y);
                    let mut row = start;
                    let mut y = cache
                        .starts
                        .get(start)
                        .copied()
                        .unwrap_or(cache.total_height);
                    while row < cache.len() {
                        if y >= viewport.max.y {
                            break;
                        }
                        let Some(entry) = state.logs.get(cache.indices[row]) else {
                            row += 1;
                            continue;
                        };
                        let Some(lines) = cache.wrapped.get(row) else {
                            row += 1;
                            continue;
                        };
                        paint_entry(
                            painter,
                            pos2(area.left(), area.top() + y),
                            entry,
                            lines,
                            char_width,
                            cache.prefix_columns,
                        );
                        y += cache.heights[row];
                        row += 1;
                    }
                });
        });
}

/// Row count one message occupies. Production paths take the cached wrap from
/// [`LogViewCache::sync`]; this wrapper keeps the row arithmetic next to the
/// painter's own wrapper so the two can never drift.
#[cfg(test)]
fn wrapped_lines(message: &str, chars_per_line: usize) -> usize {
    wrap_message(message, chars_per_line).len()
}

/// Paint one row: faint time, colored level, cyan target, and the wrapped
/// message. Monospace metrics make the column arithmetic exact. `lines` is the
/// row's cached wrap, so a frame never re-wraps a message it already measured.
fn paint_entry(
    painter: &egui::Painter,
    origin: egui::Pos2,
    entry: &LogEntry,
    lines: &[String],
    char_width: f32,
    prefix_columns: usize,
) {
    let font = FontId::monospace(LOG_FONT);
    let baseline = origin + vec2(0.0, ROW_PAD * 0.5);
    painter.text(
        baseline,
        Align2::LEFT_TOP,
        entry.time.as_str(),
        font.clone(),
        FAINT,
    );
    let level_x = origin.x + 9.0 * char_width;
    painter.text(
        pos2(level_x, baseline.y),
        Align2::LEFT_TOP,
        entry.level.label(),
        font.clone(),
        log_color(entry.level),
    );
    let target_x = level_x + 6.0 * char_width;
    painter.text(
        pos2(target_x, baseline.y),
        Align2::LEFT_TOP,
        entry.target.as_str(),
        font.clone(),
        MUTED,
    );

    let message_x = origin.x + prefix_columns as f32 * char_width + PREFIX_GAP;
    for (index, chunk) in lines.iter().enumerate() {
        painter.text(
            pos2(message_x, baseline.y + index as f32 * LINE_HEIGHT),
            Align2::LEFT_TOP,
            chunk,
            font.clone(),
            TEXT,
        );
    }
}

/// Word-aware message wrapping. Words move whole to the next line when
/// they do not fit the remainder — IPs, hostnames, and URLs are single
/// whitespace-free tokens and stay intact whenever they fit a fresh line.
/// Only a token longer than a full line is hard-split. Whitespace runs
/// collapse to single spaces, so joining the lines with `' '` reproduces
/// the message with normalized spacing (hard-split tokens excluded).
fn wrap_message(message: &str, chars_per_line: usize) -> Vec<String> {
    let limit = chars_per_line.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let place_token = |token: &str, lines: &mut Vec<String>, current: &mut String| {
        let token_len = token.chars().count();
        if token_len <= limit {
            if current.is_empty() {
                current.push_str(token);
            } else if current.chars().count() + 1 + token_len <= limit {
                current.push(' ');
                current.push_str(token);
            } else {
                lines.push(std::mem::take(current));
                current.push_str(token);
            }
            return;
        }
        // Token longer than a full line: flush, then hard-split.
        if !current.is_empty() {
            lines.push(std::mem::take(current));
        }
        let mut chunk_start = 0;
        let mut chunk_chars = 0usize;
        for (index, _) in token.char_indices() {
            if chunk_chars == limit {
                lines.push(token[chunk_start..index].to_owned());
                chunk_start = index;
                chunk_chars = 0;
            }
            chunk_chars += 1;
        }
        current.push_str(&token[chunk_start..]);
    };
    for word in message.split_whitespace() {
        place_token(word, &mut lines, &mut current);
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

fn level_toggle(ui: &mut Ui, level: LogLevel, enabled: bool) -> egui::Response {
    let color = log_color(level);
    let (fill, text_color, stroke) = if enabled {
        (
            color.gamma_multiply(0.16),
            color,
            Stroke::new(1.0, color.gamma_multiply(0.42)),
        )
    } else {
        (Color32::TRANSPARENT, FAINT, Stroke::new(1.0, BORDER))
    };
    ui.add(
        egui::Button::new(
            RichText::new(level.label())
                .size(10.0)
                .strong()
                .color(text_color),
        )
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .min_size(vec2(48.0, 24.0)),
    )
    .on_hover_text(if enabled {
        "Hide these lines"
    } else {
        "Show these lines"
    })
}

/// Sanitized copy of the lines that currently pass the filters. When nothing
/// is filtered out the shared full-buffer helper is used, which guarantees the
/// same ring order and no trailing newline.
fn copy_text(state: &AppState) -> String {
    if state.visible_log_count() == state.logs.len() {
        return state.clipboard_text();
    }
    let mut text = String::with_capacity(state.logs.len() * 96);
    for entry in state
        .logs
        .iter()
        .filter(|entry| state.log_is_visible(entry))
    {
        if !text.is_empty() {
            text.push('\n');
        }
        entry.write_formatted(&mut text);
    }
    text
}

/// Width of one monospace glyph at the log font size.
fn glyph_width(ctx: &egui::Context, glyph: char) -> f32 {
    ctx.fonts_mut(|fonts| fonts.glyph_width(&FontId::monospace(LOG_FONT), glyph))
        .max(4.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_wrap_instead_of_truncating() {
        assert_eq!(wrapped_lines("abcdefgh", 4), 2);
        assert_eq!(wrapped_lines("", 4), 1);
        let long = "hello world, this is a long log line that must wrap";
        let lines = wrap_message(long, 7);
        assert!(lines.len() > 1);
        assert!(
            lines.iter().all(|line| line.chars().count() <= 7),
            "no line may exceed the limit: {lines:?}"
        );
        assert_eq!(
            lines.join(" "),
            long,
            "word wrapping must not lose or split words"
        );
        assert_eq!(wrap_message("", 7), vec![String::new()]);
        // Height accounting and painting share one wrapper by construction.
        assert_eq!(wrapped_lines(long, 7), lines.len());
    }

    #[test]
    fn wrap_keeps_ip_tokens_whole_when_they_fit_a_fresh_line() {
        let lines = wrap_message("dialing server at 185.220.101.47 port 443 now", 20);
        assert!(
            lines.iter().any(|line| line.contains("185.220.101.47")),
            "the IPv4 token must stay intact: {lines:?}"
        );
        assert!(lines.iter().all(|line| line.chars().count() <= 20));
        // A token longer than a full line still hard-splits losslessly.
        let token = "a".repeat(30);
        let lines = wrap_message(&token, 10);
        assert_eq!(lines.concat(), token);
        assert!(lines.iter().all(|line| line.chars().count() <= 10));
    }

    #[test]
    fn logs_page_fits_a_1024x700_window() {
        use crate::models::AppSettings;
        let size = vec2(792.0, 676.0);
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(AppSettings::default());
        for index in 0..40 {
            state.push_log(
                LogLevel::Info,
                "PROXY",
                format!("line {index} with a deliberately long body to force wrapping behaviour"),
            );
        }
        let mut used = egui::Rect::NOTHING;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    show(ui, &mut state, &mut LogViewCache::default(), "");
                    used = ui.min_rect();
                });
        });
        let mut textures = output.textures_delta;
        textures.clear();
        assert!(
            used.height() <= size.y + 1.0,
            "logs used {} px of {} available",
            used.height(),
            size.y
        );
        assert!(
            used.width() <= size.x + 1.0,
            "logs used {} px of {} available",
            used.width(),
            size.x
        );
    }
}
