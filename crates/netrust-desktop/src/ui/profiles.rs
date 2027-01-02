//! Profiles page: saved list, clipboard import, editor modal, and deletion.

use std::collections::BTreeMap;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Rect, Response,
    RichText, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};

use crate::models::{
    AppState, BulkImportSummary, ConnectionStatus, DEFAULT_PROFILE_GROUP, Page, ProbeOutcome,
    Profile, ProfileEditor, Protocol, Security, ToastKind, Transport, normalize_connection_id,
};
use crate::ui::routing::SecondaryProxyUi;
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, ARROW_DOWN, ARROW_UP, BORDER, CARD, CARD_ALT,
    CARD_PADDING, CARET_DOWN, CARET_RIGHT, CHECK, CLIPBOARD_TEXT, COPY, CYAN, FAINT, FLAG_HEIGHT,
    FLAG_WIDTH, FOLDER, GLOBE, GREEN, MUTED, PLUS, POWER, PURPLE, QR_CODE, RED, SHIELD_CHECK, TEXT,
    TRASH, WRENCH, X, card, chip, danger_button, empty_state, field_label, icon_text,
    multiline_input, page_heading_with_icon, paint_country_flag, persist_settings, primary_button,
    protocol_badge, search_input, secondary_button, secret_input, text_input,
};

pub fn show(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    files: &mut super::files::ProfileFilesUi,
) {
    // The page header stays fixed; only the saved-profile list scrolls. The
    // list renders just the rows intersecting the viewport.
    show_inner(ui, state, secondary, files);
}

fn show_inner(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    files: &mut super::files::ProfileFilesUi,
) {
    page_heading_with_icon(
        ui,
        GLOBE,
        "Profiles",
        "Saved endpoints for proxies, tunnels, and local gateways. Press Ctrl+V to import.",
    );
    ui.add_space(12.0);
    // Actions get two deliberate toolbar rows with uniform button heights so
    // narrow windows never orphan a single button on a third row.
    let busy = state.ping_all.in_progress || state.ping.in_progress;
    ui.spacing_mut().interact_size.y = 34.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
        if primary_button(ui, icon_text(PLUS, "New Profile"))
            .on_hover_text("Create a profile by hand")
            .clicked()
        {
            let id = state.allocate_profile_id();
            state.editor = Some(ProfileEditor::new(id));
        }
        if secondary_button(ui, icon_text(CLIPBOARD_TEXT, "Import from Clipboard"))
            .on_hover_text("Import the proxy URI that is currently on the clipboard")
            .clicked()
        {
            state.request_clipboard_import();
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
        if secondary_button(ui, icon_text(ARROW_DOWN, "Bulk Import"))
            .on_hover_text("Paste many server URIs, one per line")
            .clicked()
        {
            state.open_bulk_import();
        }
        let label = if busy {
            icon_text(X, "Cancel Ping")
        } else {
            icon_text(ARROW_CLOCKWISE, "Test All Ping")
        };
        if secondary_button(ui, label)
            .on_hover_text(if busy {
                "Stop the probes that are still running"
            } else {
                "Measure steady-state RTT for every saved profile, four probes at a time"
            })
            .clicked()
        {
            if busy {
                state.cancel_profile_probes();
            } else {
                state.start_ping_all();
            }
        }
        if busy {
            ui.spinner();
        }
    });
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
        ui.add_enabled_ui(!files.is_busy(), |ui| {
            if secondary_button(ui, icon_text(FOLDER, "Import .nr / QR"))
                .on_hover_text(
                    "Open a versioned .nr profile archive or a PNG QR code. You can also drop a file on the window.",
                )
                .clicked()
            {
                files.pick_import(ui.ctx());
            }
            if secondary_button(ui, icon_text(ARROW_UP, "Export .nr"))
                .on_hover_text(
                    "Export every saved profile to one versioned archive, optionally locked with a password",
                )
                .clicked()
            {
                files.open_export(&state.profiles, crate::ui::files::ExportScope::All);
            }
            if secondary_button(ui, icon_text(QR_CODE, "Scan QR PNG"))
                .on_hover_text("Decode a QR code from a PNG image and preview the profile")
                .clicked()
            {
                files.pick_qr(ui.ctx());
            }
            if files.is_busy() {
                ui.spinner();
            }
        });
    });

    if state.clipboard_import_pending {
        ui.add_space(12.0);
        Frame::new()
            .fill(ACCENT.gamma_multiply(0.08))
            .stroke(Stroke::new(1.0, ACCENT.gamma_multiply(0.28)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("Waiting for clipboard text - copy a vless, vmess, trojan, ssh, socks5, or http URI.")
                            .size(11.5)
                            .color(ACCENT_BRIGHT),
                    );
                });
            });
    }

    ui.add_space(16.0);
    if state.profiles.is_empty() {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(GLOBE).size(11.0).color(ACCENT_BRIGHT));
                field_label(ui, "QUICK START");
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("No saved profiles yet")
                    .size(17.0)
                    .strong()
                    .color(TEXT),
            );
            ui.label(
                RichText::new(
                    "Copy a vless, vmess, trojan, ss, ssh, socks5, or http URI and press Ctrl+V to import, or build a profile by hand.",
                )
                .size(11.5)
                .color(MUTED),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(CLIPBOARD_TEXT, "Import from Clipboard"))
                    .clicked()
                {
                    state.request_clipboard_import();
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                }
                ui.add_space(8.0);
                if secondary_button(ui, icon_text(ARROW_DOWN, "Bulk Import...")).clicked() {
                    state.open_bulk_import();
                }
                ui.add_space(8.0);
                if primary_button(ui, icon_text(PLUS, "Create Profile")).clicked() {
                    let id = state.allocate_profile_id();
                    state.editor = Some(ProfileEditor::new(id));
                }
            });
        });
        return;
    }

    let (items, offsets, visible_profiles) = filtered_profiles(ui, state);
    // The card is a fixed-height viewport inside the page. Compute the list
    // height from the space available *outside* the card so the card's own
    // padding, header row, and gutter are all accounted for exactly; deriving
    // it from `ui.available_height()` inside the frame and clamping it up to a
    // minimum let the scroll viewport end short of the card's inner bottom,
    // slicing the selected row and leaving an empty dark band below it.
    let list_height = profiles_list_height(ui.available_height());
    card(ui, |ui| {
        // The search bar's own row is followed by exactly an 8 px gutter;
        // the viewport rows then manage their spacing inside the list.
        ui.spacing_mut().item_spacing.y = PROFILE_LIST_GAP;
        ui.horizontal(|ui| {
            ui.label(RichText::new(GLOBE).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "SAVED PROFILES");
            ui.add_space(8.0);
            // Reserve the filter and counter, then give every remaining pixel
            // to the search field instead of leaving a dead gap in the header.
            let trailing_width = PROFILE_FILTER_WIDTH + PROFILE_COUNTER_WIDTH + 20.0;
            let search_width = (ui.available_width() - trailing_width).max(180.0);
            ui.allocate_ui_with_layout(
                vec2(search_width, 32.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    let search_response = search_input(
                        ui,
                        &mut state.profile_search,
                        "Search name, host, or protocol...",
                    );
                    state.profile_search_focused = search_response.has_focus();
                },
            );
            ui.add_space(8.0);
            protocol_filter(ui, state);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(
                    ui,
                    &format!("{visible_profiles} OF {} SAVED", state.profiles.len()),
                    FAINT,
                );
            });
        });
        if items.is_empty() {
            empty_state(
                ui,
                "No matching profiles",
                "Try a shorter search, or clear the filter to show every saved endpoint.",
            );
            return;
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        // Variable row heights: group headers are shorter than profile
        // cards, so the viewport binary-searches the cached offsets instead
        // of forcing every item into one fixed stride.
        let total_height = (offsets.last().copied().unwrap_or(0.0)
            - items.last().map_or(0.0, ProfileListItem::trailing_gap))
        .max(0.0);
        egui::ScrollArea::vertical()
            .id_salt("profiles_list_scroll")
            .auto_shrink([false, false])
            .max_height(list_height)
            .show_viewport(ui, |ui, viewport| {
                let width = ui.available_width();
                // Allocate the full virtual height and lay rows out from the
                // returned area's top. The scroll translation is already
                // baked into `area.top()`; using `ui.max_rect().top()` here
                // drew rows at the wrong vertical offset once scrolled and
                // clipped the active row's controls.
                let (area, _) =
                    ui.allocate_exact_size(vec2(width, total_height), Sense::hover());
                let start = offsets
                    .partition_point(|top| *top <= viewport.min.y)
                    .saturating_sub(1)
                    .min(items.len().saturating_sub(1));
                let end = offsets
                    .partition_point(|top| *top < viewport.max.y)
                    .max(start + 1)
                    .min(items.len());
                let top = area.top() + offsets[start];
                let bottom = area.top() + offsets[end].min(total_height);
                let rect = Rect::from_x_y_ranges(area.x_range(), top..=bottom);
                let viewport_clip = ui.clip_rect();
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |viewport_ui| {
                    // The ScrollArea already clips to the viewport. Keep that
                    // clip intact instead of intersecting it with a row-span
                    // rect, which could cut a partially visible row at a
                    // synthetic horizontal boundary.
                    viewport_ui.set_clip_rect(viewport_clip);
                    // Keep widget ids stable while scrolling, exactly like
                    // ScrollArea::show_rows does.
                    viewport_ui.skip_ahead_auto_ids(start);
                    for index in start..end {
                        match &items[index] {
                            ProfileListItem::Header {
                                group,
                                count,
                                collapsed,
                            } => {
                                viewport_ui.allocate_ui_with_layout(
                                    vec2(width, PROFILE_GROUP_HEADER_HEIGHT),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        group_header(ui, state, files, group, *count, *collapsed);
                                    },
                                );
                                viewport_ui.add_space(PROFILE_GROUP_GAP);
                            }
                            ProfileListItem::Profile(profile) => {
                                viewport_ui.allocate_ui_with_layout(
                                    vec2(width, PROFILE_CARD_HEIGHT),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        // Every row renders the same action
                                        // labels. A per-profile scope keeps
                                        // Ping, Copy, QR, Connect, Edit, and
                                        // Delete widgets from sharing ids and
                                        // firing the wrong row.
                                        let row = ui
                                            .push_id(profile.id, |ui| {
                                                profile_row(ui, state, secondary, files, profile)
                                            })
                                            .inner;
                                        debug_assert!(
                                            !row.identity.intersects(row.actions)
                                                && row.card.contains_rect(row.identity)
                                                && row.card.contains_rect(row.actions),
                                            "profile row geometry escaped its card: card {:?}, identity {:?}, actions {:?}",
                                            row.card,
                                            row.identity,
                                            row.actions
                                        );
                                    },
                                );
                                viewport_ui.add_space(PROFILE_CARD_GAP);
                            }
                        }
                    }
                });
            });
    });
}

/// Group the visible rows, keeping the ungrouped default group first.
fn grouped_rows(rows: &[ProfileRow]) -> Vec<(String, Vec<&ProfileRow>)> {
    let mut groups: BTreeMap<&str, Vec<&ProfileRow>> = BTreeMap::new();
    for row in rows {
        groups.entry(row.group.as_str()).or_default().push(row);
    }
    let mut ordered: Vec<(String, Vec<&ProfileRow>)> = groups
        .into_iter()
        .map(|(group, rows)| (group.to_owned(), rows))
        .collect();
    ordered.sort_by_key(|(group, _)| (group != DEFAULT_PROFILE_GROUP, group.to_ascii_lowercase()));
    ordered
}

/// One collapsible group header with the per-group bulk actions.
fn group_header(
    ui: &mut Ui,
    state: &mut AppState,
    files: &mut super::files::ProfileFilesUi,
    group: &str,
    count: usize,
    collapsed: bool,
) {
    Frame::new()
        .fill(CARD_ALT.gamma_multiply(0.6))
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let caret = if collapsed { CARET_RIGHT } else { CARET_DOWN };
                // Over-long group names are shortened here; the tooltip keeps
                // the full name and the click affordance explains itself.
                let toggle = format!("{caret}  {FOLDER}  {}", short_label(group, 28));
                if ui
                    .add(
                        egui::Button::new(RichText::new(toggle).size(12.5).strong().color(TEXT))
                            .frame(false),
                    )
                    .on_hover_text(format!(
                        "{group}\n\nClick to {} this group",
                        if collapsed { "expand" } else { "collapse" }
                    ))
                    .clicked()
                {
                    if collapsed {
                        state.collapsed_groups.remove(group);
                    } else {
                        state.collapsed_groups.insert(group.to_owned());
                    }
                }
                chip(ui, &format!("{count}"), FAINT);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let group_scope = crate::ui::files::ExportScope::Group(group.to_owned());
                    let group_count =
                        super::files::ProfileFilesUi::scope_count(&state.profiles, &group_scope);
                    if secondary_button(ui, icon_text(ARROW_UP, "Export"))
                        .on_hover_text("Export this group as a .nr file")
                        .clicked()
                        && group_count > 0
                    {
                        files.open_export(&state.profiles, group_scope);
                    }
                    if danger_button(ui, icon_text(TRASH, "Delete"))
                        .on_hover_text(format!("Delete every profile in {group}"))
                        .clicked()
                    {
                        state.group_delete_confirm = Some(group.to_owned());
                    }
                    if secondary_button(ui, icon_text(WRENCH, "Rename"))
                        .on_hover_text(format!("Rename group {group}"))
                        .clicked()
                    {
                        state.group_rename = Some((group.to_owned(), group.to_owned()));
                    }
                    if secondary_button(ui, icon_text(ARROW_CLOCKWISE, "Ping"))
                        .on_hover_text(format!("Ping every profile in {group}"))
                        .clicked()
                    {
                        state.start_ping_group(group);
                    }
                });
            });
        });
}

/// Shorten an over-long label with a trailing ellipsis. Group headers and
/// buttons sit on fixed-width rows next to fixed-size actions, so an
/// unconstrained name would push those actions out of the card.
fn short_label(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let shortened: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{shortened}…")
    } else {
        shortened
    }
}

/// Inner padding of a profile row card (12 horizontal, 12 vertical). The
/// extra vertical padding keeps badges and action buttons clear of the card
/// edge in the active row.
const PROFILE_ROW_PADDING: Margin = Margin::symmetric(12, 12);
/// Height shared by both row zones: two identity lines with the 28 px action
/// zone vertically centred inside. Fixing it on both sides keeps the zones
/// aligned to the same baseline and stops the card from growing.
const PROFILE_ROW_CONTENT_HEIGHT: f32 = 50.0;
/// Height of the card itself: shared content height plus vertical padding and
/// the 1 px frame stroke on both sides.
const PROFILE_CARD_HEIGHT: f32 =
    PROFILE_ROW_CONTENT_HEIGHT + 2.0 * PROFILE_ROW_PADDING.top as f32 + 2.0;
/// Vertical gutter between consecutive profile cards.
const PROFILE_CARD_GAP: f32 = 10.0;
/// Height shared by every row action and the latency pill.
const ROW_ACTION_HEIGHT: f32 = 28.0;
/// Horizontal space reserved for the right-hand action zone.
const PROFILE_ROW_ACTIONS_WIDTH: f32 = 492.0;
/// Minimum width the identity zone keeps before the action zone shrinks.
const PROFILE_ROW_MIN_IDENTITY: f32 = 220.0;
/// Gap between the identity and action zones.
const PROFILE_ROW_GAP: f32 = 12.0;
/// Width reserved for the compact protocol filter in the list header.
const PROFILE_FILTER_WIDTH: f32 = 132.0;
/// Width reserved for the X OF Y SAVED counter chip.
const PROFILE_COUNTER_WIDTH: f32 = 104.0;
/// Height of a group header bar: 34 px controls plus the frame's 6 px margins.
const PROFILE_GROUP_HEADER_HEIGHT: f32 = 46.0;
/// Tight gutter between a group header and its first profile card.
const PROFILE_GROUP_GAP: f32 = 8.0;
/// Gap between the list controls and the first visible row.
const PROFILE_LIST_GAP: f32 = 8.0;
/// Height of the search/filter row inside the saved-profiles card.
const PROFILE_LIST_HEADER_HEIGHT: f32 = 32.0;
/// Fixed card chrome around the virtualized list: inner padding, frame
/// stroke, the search/filter row, its gutter, and a small bottom safety gap.
const PROFILE_LIST_CHROME_HEIGHT: f32 =
    2.0 * (CARD_PADDING as f32 + 1.0) + PROFILE_LIST_HEADER_HEIGHT + PROFILE_LIST_GAP + 4.0;
/// Height of one profile card plus the gutter before the next row.
const PROFILE_ROW_SLOT: f32 = PROFILE_CARD_HEIGHT + PROFILE_CARD_GAP;

/// Height available to the saved-profiles scroll viewport inside the card.
fn profiles_list_height(available_height: f32) -> f32 {
    (available_height - PROFILE_LIST_CHROME_HEIGHT).max(80.0)
}

/// Flattened list item: one collapsible group header or one profile row.
#[derive(Clone)]
enum ProfileListItem {
    Header {
        group: String,
        count: usize,
        collapsed: bool,
    },
    Profile(ProfileRow),
}

impl ProfileListItem {
    /// Vertical slot reserved for this item, including its trailing gutter.
    fn height(&self) -> f32 {
        match self {
            Self::Header { .. } => PROFILE_GROUP_HEADER_HEIGHT + PROFILE_GROUP_GAP,
            Self::Profile(_) => PROFILE_ROW_SLOT,
        }
    }

    /// Gutter after the item; the last row omits it so the list ends flush.
    fn trailing_gap(&self) -> f32 {
        match self {
            Self::Header { .. } => PROFILE_GROUP_GAP,
            Self::Profile(_) => PROFILE_CARD_GAP,
        }
    }
}

/// Cached filtered rows. Rebuilding is keyed by the search text, a monotonic
/// profile revision, and the collapsed-group set, so typing and editing stay
/// O(n) while normal repaints (traffic, hover, ping updates) become O(1).
///
/// Rows hold only the fields the list renders. The full `Profile` (with its
/// credentials, tags, and protocol options) is looked up from the store only
/// when a row action needs it, so a repaint never clones the whole list.
#[derive(Clone)]
struct FilterCache {
    raw_query: String,
    revision: u64,
    protocol_filter: Option<Protocol>,
    collapsed_groups: std::collections::BTreeSet<String>,
    items: Arc<[ProfileListItem]>,
    /// Cumulative top offset of every item plus a final total, so the
    /// viewport can binary-search its visible range with variable row heights.
    offsets: Arc<[f32]>,
    visible_profiles: usize,
}

#[derive(Clone)]
struct ProfileRow {
    id: u64,
    name: String,
    group: String,
    endpoint: String,
    protocol: Protocol,
    security: Security,
    transport: Transport,
    allow_insecure: bool,
    country_code: Option<String>,
    summary: String,
}

impl ProfileRow {
    fn new(profile: &Profile) -> Self {
        Self {
            id: profile.id,
            name: profile.display_name(),
            group: profile.group_name().to_owned(),
            endpoint: profile.endpoint(),
            protocol: profile.protocol,
            security: profile.security,
            transport: profile.transport,
            allow_insecure: profile.allow_insecure,
            country_code: profile.country_code.clone(),
            summary: profile.summary(),
        }
    }
}

fn protocol_filter(ui: &mut Ui, state: &mut AppState) {
    let selected = state.profile_protocol_filter.map_or("All", Protocol::label);
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 32.0;
        egui::ComboBox::from_id_salt("profile_protocol_filter")
            .selected_text(selected)
            .width(PROFILE_FILTER_WIDTH - 8.0)
            .truncate()
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut state.profile_protocol_filter, None, "All");
                for protocol in Protocol::ALL {
                    ui.selectable_value(
                        &mut state.profile_protocol_filter,
                        Some(protocol),
                        protocol.label(),
                    );
                }
            });
    });
}

fn filtered_profiles(ui: &Ui, state: &AppState) -> (Arc<[ProfileListItem]>, Arc<[f32]>, usize) {
    let raw_query = state.profile_search.trim();
    let revision = state.profile_revision();
    let id = Id::unique("profiles_filter_cache");
    ui.data_mut(|data| {
        let cache = data.get_temp_mut_or_insert_with(id, || FilterCache {
            raw_query: String::new(),
            revision: u64::MAX,
            protocol_filter: None,
            collapsed_groups: std::collections::BTreeSet::new(),
            items: Arc::from(Vec::new()),
            offsets: Arc::from(Vec::new()),
            visible_profiles: 0,
        });
        if cache.raw_query != raw_query
            || cache.revision != revision
            || cache.protocol_filter != state.profile_protocol_filter
            || cache.collapsed_groups != state.collapsed_groups
        {
            let rows = matching_profiles(&state.profiles, raw_query, state.profile_protocol_filter)
                .map(ProfileRow::new)
                .collect::<Vec<_>>();
            let mut items = Vec::with_capacity(rows.len() + 1);
            for (group, group_rows) in grouped_rows(&rows) {
                let collapsed = state.collapsed_groups.contains(&group);
                items.push(ProfileListItem::Header {
                    group,
                    count: group_rows.len(),
                    collapsed,
                });
                if !collapsed {
                    items.extend(
                        group_rows
                            .into_iter()
                            .cloned()
                            .map(ProfileListItem::Profile),
                    );
                }
            }
            let mut offsets = Vec::with_capacity(items.len() + 1);
            let mut offset = 0.0;
            for item in &items {
                offsets.push(offset);
                offset += item.height();
            }
            offsets.push(offset);
            cache.raw_query.clear();
            cache.raw_query.push_str(raw_query);
            cache.revision = revision;
            cache.protocol_filter = state.profile_protocol_filter;
            cache.collapsed_groups.clone_from(&state.collapsed_groups);
            cache.visible_profiles = rows.len();
            cache.items = Arc::from(items);
            cache.offsets = Arc::from(offsets);
        }
        (
            Arc::clone(&cache.items),
            Arc::clone(&cache.offsets),
            cache.visible_profiles,
        )
    })
}

fn matching_profiles<'a>(
    profiles: &'a [Profile],
    query: &str,
    protocol_filter: Option<Protocol>,
) -> impl Iterator<Item = &'a Profile> {
    let query = query.trim().to_lowercase();
    profiles.iter().filter(move |profile| {
        protocol_filter.is_none_or(|protocol| profile.protocol == protocol)
            && profile_matches(profile, &query)
    })
}

fn profile_matches(profile: &Profile, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {} {}",
        profile.display_name(),
        profile.group_name(),
        profile.endpoint(),
        profile.protocol.label(),
        profile.transport.label(),
        profile.security.display()
    )
    .to_lowercase();
    haystack.contains(query)
}

/// Geometry of one rendered row, returned so layout tests can assert that the
/// identity zone and the action zone never overlap.
#[derive(Clone, Copy, Debug)]
struct RowLayout {
    card: Rect,
    identity: Rect,
    actions: Rect,
}

impl Default for RowLayout {
    fn default() -> Self {
        Self {
            card: Rect::NOTHING,
            identity: Rect::NOTHING,
            actions: Rect::NOTHING,
        }
    }
}

/// One profile row in two balanced zones: identity on the left, a
/// right-aligned and vertically centred action zone on the right.
fn profile_row(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    files: &mut super::files::ProfileFilesUi,
    profile: &ProfileRow,
) -> RowLayout {
    let active = state.active_profile_id() == Some(profile.id);
    let selected = state.selected_profile_id == Some(profile.id);
    let fill = if active {
        // An opaque tint keeps the active row from letting the card or the
        // panel behind it bleed through; gamma_multiply on GREEN left alpha
        // at 0.07, which looked like an unpainted strip under the row.
        opaque_tint(CARD, GREEN, 0.12)
    } else if selected {
        CARD_ALT
    } else {
        CARD
    };
    let stroke_color = if active { GREEN } else { ACCENT };
    let stroke = if active || selected {
        Stroke::new(1.0, stroke_color.gamma_multiply(0.42))
    } else {
        Stroke::new(1.0, BORDER)
    };

    let mut identity_rect = Rect::NOTHING;
    let mut actions_rect = Rect::NOTHING;
    let frame_response = Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(PROFILE_ROW_PADDING)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let total = ui.available_width();
            // Reserve a fixed action zone so the identity column keeps the same
            // width on every row, and keep a sane minimum for the identity when
            // the window is narrow.
            let actions_width =
                PROFILE_ROW_ACTIONS_WIDTH.min((total - PROFILE_ROW_MIN_IDENTITY).max(200.0));
            let identity_width = (total - actions_width - PROFILE_ROW_GAP).max(120.0);
            ui.horizontal(|ui| {
                // Both zones share one fixed height so they align to the same
                // baseline: the identity column is a top-down stack of two
                // lines, and the action zone fills the remaining width and
                // right-aligns its 28 px buttons, centred vertically.
                let identity = ui.allocate_ui_with_layout(
                    vec2(identity_width, PROFILE_ROW_CONTENT_HEIGHT),
                    Layout::top_down(Align::Min),
                    |ui| identity_zone(ui, profile, active, selected),
                );
                identity_rect = identity.response.rect;
                let actions = ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.set_min_height(PROFILE_ROW_CONTENT_HEIGHT);
                    actions_zone(ui, state, secondary, files, profile, active);
                    ui.min_rect()
                });
                actions_rect = actions.inner;
            });
        });
    let card = frame_response.response.rect;
    let painter = ui.painter();
    // A slim status rail gives the row a scannable left edge (active green,
    // selected accent, neutral otherwise) without spending action width.
    let rail_color = if active {
        GREEN
    } else if selected {
        ACCENT_BRIGHT
    } else {
        BORDER
    };
    let rail = Rect::from_min_size(
        pos2(card.left() + 1.0, card.top() + 10.0),
        vec2(3.0, (card.height() - 20.0).max(0.0)),
    );
    painter.rect_filled(rail, CornerRadius::same(2), rail_color.gamma_multiply(0.9));
    if frame_response.response.hovered() && !active && !selected {
        painter.rect_stroke(
            card,
            CornerRadius::same(10),
            Stroke::new(1.0, ACCENT.gamma_multiply(0.32)),
            StrokeKind::Inside,
        );
    }
    RowLayout {
        card,
        identity: identity_rect,
        actions: actions_rect,
    }
}

/// Blend two opaque surface colors and return an opaque result. Used for the
/// active profile row so its tint never depends on what is painted behind it.
fn opaque_tint(base: Color32, tint: Color32, amount: f32) -> Color32 {
    let mix = |from: u8, to: u8| -> u8 {
        (from as f32 + (to as f32 - from as f32) * amount)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(
        mix(base.r(), tint.r()),
        mix(base.g(), tint.g()),
        mix(base.b(), tint.b()),
    )
}

/// Left zone: protocol pill, title, and state badge on row one; endpoint and
/// transport/security tags on row two. Both rows truncate instead of widening
/// the card.
fn identity_zone(ui: &mut Ui, profile: &ProfileRow, active: bool, selected: bool) {
    // Fill the shared row height so the action zone's vertical centring lines
    // up with this column, and so the card never gains dead bottom space.
    ui.set_min_height(PROFILE_ROW_CONTENT_HEIGHT);
    ui.spacing_mut().item_spacing = vec2(8.0, 5.0);
    ui.horizontal(|ui| {
        protocol_badge(ui, profile.protocol);
        if let Some(code) = profile
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|code| !code.is_empty())
        {
            let (flag_rect, _) =
                ui.allocate_exact_size(vec2(FLAG_WIDTH, FLAG_HEIGHT), Sense::hover());
            paint_country_flag(ui, flag_rect, code);
        }
        ui.add_space(2.0);
        let title = if profile.name.trim().is_empty() {
            profile.endpoint.as_str()
        } else {
            profile.name.as_str()
        };
        ui.add(egui::Label::new(RichText::new(title).size(13.5).strong().color(TEXT)).truncate());
        if active {
            chip(ui, "ACTIVE", GREEN);
        } else if selected {
            chip(ui, "SELECTED", ACCENT_BRIGHT);
        }
    });
    ui.horizontal(|ui| {
        ui.add(
            egui::Label::new(
                RichText::new(profile.endpoint.as_str())
                    .monospace()
                    .size(10.5)
                    .color(MUTED),
            )
            .truncate(),
        )
        .on_hover_text(profile.summary.as_str());
        chip(ui, profile.transport.display(), CYAN);
        chip(
            ui,
            profile.security.display(),
            security_color(profile.security),
        );
        if profile.allow_insecure {
            chip(ui, "INSECURE", AMBER);
        }
    });
}

/// Right zone: latency/ping pill, the `2nd` quick-assign, then the action
/// buttons, right-aligned and vertically centred. Children are added in
/// reverse because the layout runs right-to-left; the on-screen order is
/// latency (click to ping), 2nd, URI, QR, Connect/Edit, Delete.
fn actions_zone(
    ui: &mut Ui,
    state: &mut AppState,
    secondary: &mut SecondaryProxyUi,
    files: &mut super::files::ProfileFilesUi,
    profile: &ProfileRow,
    active: bool,
) {
    ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
    ui.spacing_mut().button_padding = vec2(8.0, 3.0);
    ui.spacing_mut().interact_size.y = ROW_ACTION_HEIGHT;

    if row_action(ui, TRASH, None, "Delete profile", ButtonTone::Danger).clicked() {
        state.delete_confirm = Some(profile.id);
    }
    if row_action(ui, WRENCH, None, "Edit profile", ButtonTone::Neutral).clicked()
        && let Some(full) = state.profiles.iter().find(|entry| entry.id == profile.id)
    {
        state.editor = Some(ProfileEditor::existing(full.clone()));
    }
    // The active row must offer the matching action: a connected profile shows
    // Disconnect, never Connect.
    if active {
        if disconnect_profile_button(ui).clicked() {
            state.stop_connection();
            ui.ctx().request_repaint();
        }
    } else if state.status == ConnectionStatus::Disconnected {
        if connect_profile_button(ui).clicked() {
            state.select_profile(profile.id);
            state.page = Page::Home;
            state.start_connection();
            ui.ctx().request_repaint();
        }
    } else if live_switch_button(ui, state.switching_profile_id.is_some()).clicked() {
        if state.switch_profile_live(profile.id) {
            state.notify(
                crate::models::ToastKind::Success,
                format!("Switching to {}...", profile.name),
            );
        } else {
            state.notify(
                crate::models::ToastKind::Warning,
                "Could not switch profile live",
            );
        }
    }

    let mut copy = false;
    let mut show_qr = false;
    if row_action(
        ui,
        QR_CODE,
        Some("QR"),
        "Show the profile QR code",
        ButtonTone::Neutral,
    )
    .clicked()
    {
        show_qr = true;
    }
    if row_action(ui, COPY, None, "Copy URI", ButtonTone::Neutral).clicked() {
        copy = true;
    }
    if row_action(
        ui,
        ARROW_UP,
        Some(".nr"),
        "Export this server as a .nr file",
        ButtonTone::Neutral,
    )
    .clicked()
    {
        files.open_export(
            &state.profiles,
            crate::ui::files::ExportScope::Profile(profile.id),
        );
    }
    // `2nd` quick-assign: route the independent secondary listener through
    // this profile. Clicking the already-active assignment stops it;
    // clicking any other profile assigns and (hot-)starts it.
    let profile_id_string = profile.id.to_string();
    let assigned =
        state.settings.secondary_profile_id.as_deref() == Some(profile_id_string.as_str());
    let active_this = assigned && secondary.status().active;
    let second_tooltip = if active_this {
        String::from("Stop the secondary proxy (running on this profile)")
    } else if assigned {
        String::from("Start the secondary proxy on this profile")
    } else {
        String::from("Use this profile for the secondary proxy (2nd)")
    };
    let second_button = action_button(
        SHIELD_CHECK,
        Some("2nd"),
        if assigned {
            ButtonTone::Primary
        } else {
            ButtonTone::Neutral
        },
    );
    let second_response = if secondary.is_busy() {
        ui.add_enabled(false, second_button)
    } else {
        ui.add(second_button)
    };
    if second_response.on_hover_text(second_tooltip).clicked() {
        if active_this {
            secondary.spawn_stop();
        } else {
            state.settings.secondary_profile_id = Some(profile_id_string.clone());
            persist_settings(state);
            secondary.spawn_start(profile_id_string, state.settings.secondary_proxy_port);
        }
    }
    // The latency pill doubles as the Ping button: showing the last result
    // and measuring a new one are the same control.
    let probing = state.ping_all.probing.contains(&profile.id);
    let pill = latency_pill(ui, state.ping_all.results.get(&profile.id), probing);
    if pill.clicked() && !probing {
        state.start_ping_profile(profile.id);
    }

    if copy {
        copy_uri(ui, state, profile.id);
    }
    if show_qr {
        open_qr(state, profile.id);
    }
}

/// Inline live-switch control shared by Profiles and Free Nodes rows. The
/// same icon, label, tone, and disabled state guarantee the two pages expose
/// an identical Switch affordance.
pub(crate) fn live_switch_button(ui: &mut Ui, switching: bool) -> Response {
    if switching {
        ui.add_enabled(
            false,
            action_button(POWER, Some("Switching..."), ButtonTone::Neutral),
        )
        .on_disabled_hover_text("A live profile switch is already in progress")
    } else {
        row_action(
            ui,
            POWER,
            Some("Switch"),
            "Switch upstream live without dropping the tunnel",
            ButtonTone::Primary,
        )
    }
}

/// Inline Connect control shared by Profiles and Free Nodes rows.
pub(crate) fn connect_profile_button(ui: &mut Ui) -> Response {
    row_action(
        ui,
        POWER,
        Some("Connect"),
        "Start this profile",
        ButtonTone::Primary,
    )
}

/// Inline Disconnect control shared by Profiles and Free Nodes rows.
pub(crate) fn disconnect_profile_button(ui: &mut Ui) -> Response {
    row_action(
        ui,
        POWER,
        Some("Disconnect"),
        "Stop the tunnel",
        ButtonTone::Stop,
    )
}

/// Fixed-height row action. `label` adds a short caption; without one the
/// button is icon-only and the tooltip carries the meaning.
fn row_action(
    ui: &mut Ui,
    icon: &str,
    label: Option<&str>,
    tooltip: &str,
    tone: ButtonTone,
) -> Response {
    ui.add(action_button(icon, label, tone))
        .on_hover_text(tooltip)
}

fn action_button(icon: &str, label: Option<&str>, tone: ButtonTone) -> egui::Button<'static> {
    let (fill, color, stroke) = tone_colors(tone);
    let text = match label {
        Some(label) => format!("{icon}  {label}"),
        None => icon.to_owned(),
    };
    egui::Button::new(RichText::new(text).size(10.5).strong().color(color))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(
            if label.is_some() { 0.0 } else { 30.0 },
            ROW_ACTION_HEIGHT,
        ))
}

/// Latency pill and Ping button in one: `-- ms` until the first probe, then
/// the measured latency coloured by speed. Clicking it (when not already
/// probing) measures this profile's steady-state tunnel RTT.
fn latency_pill(ui: &mut Ui, outcome: Option<&ProbeOutcome>, testing: bool) -> Response {
    let (text, color, hover) = match (testing, outcome) {
        (true, None) => (String::from("... ms"), FAINT, "Measuring the handshake…"),
        (_, None) => (String::from("-- ms"), FAINT, "Click to ping this profile"),
        (_, Some(ProbeOutcome::Latency(ms))) if *ms < 120 => (
            format!("{ms} ms"),
            GREEN,
            "Fast tunnel response — click to re-ping",
        ),
        (_, Some(ProbeOutcome::Latency(ms))) if *ms < 300 => (
            format!("{ms} ms"),
            AMBER,
            "Moderate tunnel response — click to re-ping",
        ),
        (_, Some(ProbeOutcome::Latency(ms))) => (
            format!("{ms} ms"),
            RED,
            "Slow tunnel response — click to re-ping",
        ),
        (_, Some(ProbeOutcome::Timeout)) => (
            String::from("timeout"),
            AMBER,
            "No response within the 3.5 s handshake + 2.5 s RTT budget — click to retry",
        ),
        (_, Some(ProbeOutcome::Unreachable(message))) => {
            let reason = if message.trim().is_empty() {
                "Probe failed without a reason"
            } else {
                message.as_str()
            };
            (String::from("error"), RED, reason)
        }
    };
    let response = ui.add_enabled(
        !testing,
        egui::Button::new(
            RichText::new(format!("{ARROW_CLOCKWISE} {text}"))
                .monospace()
                .size(10.0)
                .strong()
                .color(color),
        )
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.3)))
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(74.0, ROW_ACTION_HEIGHT)),
    );
    if testing {
        response.on_disabled_hover_text(hover)
    } else {
        response
            .on_hover_text(hover)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
    }
}

/// Open the QR export modal for a profile. The profile is looked up here so
/// the row cache stays free of credentials.
fn open_qr(state: &mut AppState, profile_id: u64) {
    let Some(profile) = state.profiles.iter().find(|entry| entry.id == profile_id) else {
        return;
    };
    let title = profile.display_name();
    match crate::parser::export_uri(profile) {
        Ok(uri) => state.show_qr(profile_id, title, uri),
        Err(error) => state.notify(ToastKind::Warning, error),
    }
}

/// Copy a canonical URI for the profile to the clipboard. The profile is
/// looked up only here, so the list cache never clones credentials.
fn copy_uri(ui: &Ui, state: &mut AppState, profile_id: u64) {
    let Some(profile) = state.profiles.iter().find(|entry| entry.id == profile_id) else {
        return;
    };
    match crate::parser::export_uri(profile) {
        Ok(uri) => {
            ui.ctx().copy_text(uri);
            state.notify(ToastKind::Success, "Profile URI copied to clipboard");
        }
        Err(error) => state.notify(ToastKind::Warning, error),
    }
}

enum ButtonTone {
    Primary,
    Danger,
    Stop,
    Neutral,
}

fn tone_colors(tone: ButtonTone) -> (Color32, Color32, Stroke) {
    match tone {
        ButtonTone::Primary => (ACCENT, Color32::WHITE, Stroke::new(1.0, ACCENT_BRIGHT)),
        ButtonTone::Stop => (
            RED.gamma_multiply(0.14),
            RED,
            Stroke::new(1.0, RED.gamma_multiply(0.4)),
        ),
        ButtonTone::Danger => (
            Color32::TRANSPARENT,
            RED,
            Stroke::new(1.0, RED.gamma_multiply(0.28)),
        ),
        ButtonTone::Neutral => (CARD_ALT, TEXT, Stroke::new(1.0, BORDER)),
    }
}

fn security_color(security: Security) -> Color32 {
    match security {
        Security::None => FAINT,
        Security::Tls => GREEN,
        Security::Reality => PURPLE,
    }
}

/// Modal for creating or editing a profile.
///
/// Layout contract:
/// - the title, live protocol pill, Copy URI, Cancel, and Save stay pinned
///   above the scroll area;
/// - one tab body is built per frame, so inactive sections cost nothing;
/// - every field lives on a two-column grid and protocol/transport-specific
///   rows appear only when the selected protocol uses them.
pub fn show_editor_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(mut editor) = state.editor.take() else {
        return;
    };
    let tab_id = Id::unique(("profile_editor_tab", editor.profile.id, editor.is_new));
    // The form's scroll area remembers its offset by id, so a later visit
    // could otherwise open scrolled to the previous session's position. The
    // flag is cleared whenever the modal closes.
    let first_frame_id = Id::unique("profile_editor_first_frame");
    let first_frame = ctx.data_mut(|data| data.get_temp::<bool>(first_frame_id).is_none());
    if first_frame {
        ctx.data_mut(|data| data.insert_temp(first_frame_id, true));
    }
    let mut tab = if first_frame {
        0u8
    } else {
        ctx.data_mut(|data| data.get_temp::<u8>(tab_id).unwrap_or(0))
    };
    let mut save = false;
    let mut cancel = false;
    let mut copy_uri = false;

    // The modal fills most of the window so the form never gets cut off at
    // the bottom; the body scrolls inside a fixed viewport while the title,
    // identity row, tabs, and actions stay pinned.
    let window_height = ctx.content_rect().height();
    let modal_height = (window_height * 0.88)
        .max(420.0)
        .min((window_height - 24.0).max(420.0));
    let inner_height = (modal_height - 44.0).max(320.0);

    let response = egui::Modal::new(Id::unique("profile_editor_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(720.0);
            ui.set_min_height(inner_height);
            let content_top = ui.cursor().top();

            // Sticky header: identity and every primary action in one place.
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if editor.is_new {
                            icon_text(PLUS, "New Profile")
                        } else {
                            icon_text(WRENCH, "Edit Profile")
                        })
                        .size(21.0)
                        .strong()
                        .color(TEXT),
                    );
                    ui.horizontal(|ui| {
                        protocol_badge(ui, editor.profile.protocol);
                        chip(ui, editor.profile.security.display(), security_color(editor.profile.security));
                        ui.label(
                            RichText::new("Credentials are saved locally in profiles.json.")
                                .size(10.5)
                                .color(MUTED),
                        );
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, icon_text(CHECK, "Save"))
                        .on_hover_text("Validate and save this profile")
                        .clicked()
                    {
                        save = true;
                    }
                    if secondary_button(ui, icon_text(X, "Cancel"))
                        .on_hover_text("Close without saving (Esc)")
                        .clicked()
                    {
                        cancel = true;
                    }
                    if secondary_button(ui, icon_text(COPY, "Copy URI"))
                        .on_hover_text("Validate and copy the share URI for this draft")
                        .clicked()
                    {
                        copy_uri = true;
                    }
                });
            });

            // Compact identity bar: one 30 px input row, no helper paragraph.
            let gap = 12.0;
            let group_width = 200.0;
            let name_width = (ui.available_width() - group_width - gap).max(240.0);
            ui.horizontal_top(|ui| {
                field_col(ui, name_width, |ui| {
                    field_label(ui, "PROFILE NAME");
                    editor_text_input(ui, &mut editor.profile.name, "Tokyo Edge");
                });
                ui.add_space((gap - ui.spacing().item_spacing.x).max(0.0));
                field_col(ui, group_width, |ui| {
                    field_label(ui, "GROUP");
                    editor_text_input(ui, &mut editor.group, DEFAULT_PROFILE_GROUP)
                        .on_hover_text(format!(
                            "Leave empty for {DEFAULT_PROFILE_GROUP}; groups become folders on the Profiles page."
                        ));
                });
            });

            let advanced_label = "Advanced";
            let advanced_hint = "Mux and tuning";
            // Four equal cells fill the modal width, so the bar has no dead
            // space to the right of the last tab.
            let tab_gap = 8.0;
            let tab_width = ((ui.available_width() - tab_gap * 3.0) / 4.0).max(80.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = tab_gap;
                for (index, title, subtitle, hint) in [
                    (
                        0u8,
                        "Connection",
                        "Host, port, credentials",
                        "Endpoint and authentication fields",
                    ),
                    (
                        1,
                        "Transport",
                        "Network and path",
                        "TCP, WebSocket, gRPC, HTTP/2, XHTTP, or QUIC",
                    ),
                    (
                        2,
                        "Security",
                        "TLS, SNI, REALITY",
                        "TLS mode, SNI, fingerprint, ALPN, and REALITY keys",
                    ),
                    (
                        3,
                        advanced_label,
                        advanced_hint,
                        "Multiplexing and protocol-specific tuning",
                    ),
                ] {
                    if editor_tab_button(ui, tab_width, title, subtitle, tab == index)
                        .on_hover_text(hint)
                        .clicked()
                    {
                        tab = index;
                    }
                }
            });

            if let Some(error) = &editor.error {
                Frame::new()
                    .fill(RED.gamma_multiply(0.08))
                    .stroke(Stroke::new(1.0, RED.gamma_multiply(0.3)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.label(RichText::new(error.as_str()).size(11.0).color(RED));
                    });
            }

            let used = ui.cursor().top() - content_top;
            let scroll_height = (inner_height - used - ui.spacing().item_spacing.y).max(180.0);
            let mut scroll = egui::ScrollArea::vertical()
                .id_salt("profile_editor_scroll")
                .max_height(scroll_height)
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible);
            if first_frame {
                scroll = scroll.vertical_scroll_offset(0.0);
            }
            scroll.show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                match tab {
                    0 => editor_connection_tab(ui, &mut editor, gap),
                    1 => editor_transport_tab(ui, &mut editor, gap),
                    2 => editor_security_tab(ui, &mut editor, gap),
                    _ => editor_advanced_tab(ui, &mut editor),
                }
            });
        });

    if response.should_close() {
        cancel = true;
    }

    if copy_uri {
        let mut draft = editor.clone();
        match validate_editor(&mut draft).and_then(|profile| crate::parser::export_uri(&profile)) {
            Ok(uri) => {
                ctx.copy_text(uri);
                state.notify(ToastKind::Success, "Profile URI copied to clipboard");
            }
            Err(error) => editor.error = Some(error),
        }
    }

    let mut keep = false;
    if save {
        match validate_editor(&mut editor) {
            Ok(profile) => {
                state.save_profile(profile, editor.is_new);
                super::persist_profiles(state);
                ctx.data_mut(|data| {
                    data.remove_temp::<bool>(first_frame_id);
                    data.remove_temp::<u8>(tab_id);
                });
            }
            Err(error) => {
                editor.error = Some(error);
                keep = true;
            }
        }
    } else if cancel {
        ctx.data_mut(|data| {
            data.remove_temp::<bool>(first_frame_id);
            data.remove_temp::<u8>(tab_id);
        });
    } else {
        keep = true;
    }

    if keep {
        ctx.data_mut(|data| data.insert_temp(tab_id, tab));
        state.editor = Some(editor);
    }
}

/// One cell of the full-width segmented tab bar: a title, a subtitle hint,
/// and a selected fill that stretches across an equal quarter of the modal.
fn editor_tab_button(
    ui: &mut Ui,
    width: f32,
    title: &str,
    subtitle: &str,
    selected: bool,
) -> Response {
    const HEIGHT: f32 = 44.0;
    let (rect, response) = ui.allocate_exact_size(vec2(width, HEIGHT), Sense::click());
    if ui.is_rect_visible(rect) {
        let (fill, stroke) = if selected {
            (ACCENT.gamma_multiply(0.18), Stroke::new(1.0, ACCENT))
        } else if response.hovered() {
            (CARD_ALT, Stroke::new(1.0, ACCENT.gamma_multiply(0.55)))
        } else {
            (CARD_ALT.gamma_multiply(0.65), Stroke::new(1.0, BORDER))
        };
        ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
        ui.painter()
            .rect_stroke(rect, CornerRadius::same(8), stroke, StrokeKind::Inside);
        ui.painter().text(
            rect.left_top() + vec2(12.0, 8.0),
            Align2::LEFT_TOP,
            title,
            FontId::proportional(12.5),
            if selected { Color32::WHITE } else { TEXT },
        );
        ui.painter().text(
            rect.left_top() + vec2(12.0, 26.0),
            Align2::LEFT_TOP,
            subtitle,
            FontId::proportional(9.5),
            if selected { ACCENT_BRIGHT } else { FAINT },
        );
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, title)
    });
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Compact 30 px single-line input used by the editor's identity row and
/// connection grid, where vertical room matters more than a roomy margin.
fn editor_text_input(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 7))
            .font(egui::TextStyle::Body),
    )
}

fn two_columns(ui: &mut Ui, gap: f32, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui)) {
    // egui inserts item_spacing between the two columns, so the explicit
    // spacer only tops the gap up to `gap`. Without this the right column
    // runs one item_spacing past the available width and gets clipped.
    let spacing = ui.spacing().item_spacing.x;
    let width = ((ui.available_width() - gap) / 2.0).max(160.0);
    ui.horizontal_top(|ui| {
        field_col(ui, width, left);
        ui.add_space((gap - spacing).max(0.0));
        field_col(ui, width, right);
    });
}

fn editor_hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(10.0).color(FAINT));
}

fn secret_field(ui: &mut Ui, label: &str, value: &mut String, hint: &str, visible: &mut bool) {
    ui.horizontal(|ui| {
        field_label(ui, label);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let text = if *visible { "Hide" } else { "Show" };
            if ui
                .add(
                    egui::Button::new(RichText::new(text).size(9.5).color(ACCENT_BRIGHT))
                        .frame(false),
                )
                .on_hover_text(if *visible {
                    "Mask this secret"
                } else {
                    "Reveal this secret"
                })
                .clicked()
            {
                *visible = !*visible;
            }
        });
    });
    secret_input(ui, value, hint, *visible);
}

fn editor_connection_tab(ui: &mut Ui, editor: &mut ProfileEditor, gap: f32) {
    // The essentials fit one compact screen: protocol, address, port, the
    // credential, and the protocol's extra authentication field.
    ui.spacing_mut().item_spacing.y = 6.0;

    let previous = editor.profile.protocol;
    editor_section(ui, GLOBE, "ENDPOINT");
    two_columns(
        ui,
        gap,
        |ui| {
            field_label(ui, "PROTOCOL");
            egui::ComboBox::from_id_salt("profile_protocol")
                .selected_text(editor.profile.protocol.label())
                .width(ui.available_width())
                .truncate()
                .show_ui(ui, |ui| {
                    for protocol in Protocol::ALL {
                        ui.selectable_value(
                            &mut editor.profile.protocol,
                            protocol,
                            protocol.label(),
                        );
                    }
                });
        },
        |ui| {
            field_label(ui, "ADDRESS");
            editor_text_input(ui, &mut editor.profile.address, "server.example.com");
            if editor.profile.address.trim().is_empty() {
                ui.label(
                    RichText::new("Server address is required")
                        .size(10.0)
                        .color(RED),
                );
            }
        },
    );

    // Snapshot the read-only preview fields after the protocol combo has run:
    // the closures above only borrow the fields they mutate, so the profile
    // itself stays available here.
    let protocol = editor.profile.protocol;
    let endpoint_preview = editor.profile.endpoint();
    let default_port = protocol.default_port();
    let transport_label = editor.profile.transport.display();
    two_columns(
        ui,
        gap,
        |ui| {
            field_label(ui, "PORT");
            ui.add(
                egui::DragValue::new(&mut editor.profile.port)
                    .range(1..=65535)
                    .speed(1.0),
            );
            if editor.profile.port == 0 {
                ui.label(RichText::new("Port must be 1-65535").size(10.0).color(RED));
            }
        },
        |ui| {
            field_label(ui, "ENDPOINT PREVIEW");
            ui.label(
                RichText::new(endpoint_preview)
                    .monospace()
                    .size(11.0)
                    .color(TEXT),
            );
            editor_hint(
                ui,
                &format!("Default port {default_port} · {transport_label}"),
            );
        },
    );
    normalize_protocol_change(&mut editor.profile, previous);
    ui.add_space(6.0);

    editor_section(ui, WRENCH, "AUTHENTICATION");
    let protocol = editor.profile.protocol;
    match protocol {
        Protocol::Shadowsocks => {
            let current =
                if crate::models::is_supported_shadowsocks_method(&editor.profile.username) {
                    editor.profile.username.trim().to_ascii_lowercase()
                } else {
                    String::from("aes-256-gcm")
                };
            two_columns(
                ui,
                gap,
                |ui| {
                    field_label(ui, "CIPHER METHOD");
                    egui::ComboBox::from_id_salt("shadowsocks_cipher")
                        .selected_text(current.as_str())
                        .width(ui.available_width())
                        .truncate()
                        .show_ui(ui, |ui| {
                            for method in crate::models::SHADOWSOCKS_METHODS {
                                ui.selectable_value(
                                    &mut editor.profile.username,
                                    method.to_owned(),
                                    method,
                                );
                            }
                        });
                },
                |ui| {
                    secret_field(
                        ui,
                        "PASSWORD",
                        &mut editor.profile.credential,
                        "Shadowsocks password",
                        &mut editor.show_secret,
                    );
                },
            );
            editor.profile.username = if editor.profile.username.trim().is_empty() {
                String::from("aes-256-gcm")
            } else {
                editor.profile.username.trim().to_ascii_lowercase()
            };
            editor_hint(
                ui,
                "AEAD methods only: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, xchacha20-ietf-poly1305, 2022-blake3-*.",
            );
        }
        Protocol::Socks5 | Protocol::Http => {
            two_columns(
                ui,
                gap,
                |ui| {
                    field_label(ui, "PROXY USERNAME");
                    editor_text_input(ui, &mut editor.profile.username, "Optional username");
                },
                |ui| {
                    secret_field(
                        ui,
                        protocol.credential_label(),
                        &mut editor.profile.credential,
                        "Password",
                        &mut editor.show_secret,
                    );
                },
            );
            editor_hint(
                ui,
                "Leave both fields empty when the proxy needs no authentication.",
            );
        }
        Protocol::Ssh => {
            editor_ssh_auth(ui, editor, gap);
        }
        _ => {
            let label = protocol.credential_label();
            if protocol == Protocol::Vless {
                two_columns(
                    ui,
                    gap,
                    |ui| {
                        secret_field(
                            ui,
                            label,
                            &mut editor.profile.credential,
                            "ID, UUID, or password",
                            &mut editor.show_secret,
                        );
                    },
                    |ui| {
                        field_label(ui, "FLOW");
                        editor_text_input(
                            ui,
                            &mut editor.profile.flow,
                            "xtls-rprx-vision (optional)",
                        );
                        editor_hint(ui, "VLESS only. Empty means no XTLS flow.");
                    },
                );
            } else {
                // Trojan and VMess carry only a credential. VMess uses AEAD
                // with a fixed cipher and the model has no alterId column, so
                // the hint names that explicitly.
                secret_field(
                    ui,
                    label,
                    &mut editor.profile.credential,
                    "ID, UUID, or password",
                    &mut editor.show_secret,
                );
                match protocol {
                    Protocol::Vmess => editor_hint(
                        ui,
                        "VMess AEAD (aes-128-gcm); the legacy alterId field is not used.",
                    ),
                    Protocol::Trojan => editor_hint(
                        ui,
                        "TLS is required for Trojan over TCP; set SNI in Security.",
                    ),
                    _ => {}
                }
            }
        }
    }
}

fn editor_ssh_auth(ui: &mut Ui, editor: &mut ProfileEditor, gap: f32) {
    let uses_key = !editor.profile.ssh_private_key_path.trim().is_empty();
    ui.horizontal(|ui| {
        field_label(ui, "AUTH TYPE");
        if editor_choice(ui, "Password", !uses_key).clicked() {
            editor.profile.ssh_private_key_path.clear();
            editor.profile.ssh_key_passphrase.clear();
        }
        if editor_choice(ui, "Private Key", uses_key).clicked() {
            editor.profile.ssh_password.clear();
        }
    });
    ui.add_space(6.0);
    two_columns(
        ui,
        gap,
        |ui| {
            field_label(ui, "SSH USERNAME");
            text_input(ui, &mut editor.profile.ssh_username, "deploy");
        },
        |ui| {
            field_label(ui, "PRIVATE KEY PATH");
            text_input(
                ui,
                &mut editor.profile.ssh_private_key_path,
                "~/.ssh/id_ed25519",
            );
        },
    );
    ui.add_space(6.0);
    two_columns(
        ui,
        gap,
        |ui| {
            secret_field(
                ui,
                "SSH PASSWORD",
                &mut editor.profile.ssh_password,
                "Password",
                &mut editor.show_ssh_password,
            );
        },
        |ui| {
            secret_field(
                ui,
                "KEY PASSPHRASE",
                &mut editor.profile.ssh_key_passphrase,
                "Optional passphrase",
                &mut editor.show_ssh_passphrase,
            );
        },
    );
    editor_hint(
        ui,
        "Use a password or a private key. The passphrase is only used with the key path.",
    );
}

fn editor_transport_tab(ui: &mut Ui, editor: &mut ProfileEditor, gap: f32) {
    editor_section(ui, ARROW_CLOCKWISE, "TRANSPORT");
    let protocol = editor.profile.protocol;
    let transports: &[Transport] = match protocol {
        Protocol::Shadowsocks | Protocol::Ssh | Protocol::Socks5 | Protocol::Http => {
            &[Transport::Tcp]
        }
        Protocol::Trojan => &[Transport::Tcp, Transport::Ws, Transport::Xhttp],
        _ => &Transport::ALL,
    };
    let transport_before = editor.profile.transport;
    two_columns(
        ui,
        gap,
        |ui| {
            field_label(ui, "NETWORK");
            let locked = transports.len() == 1;
            let caption = editor.profile.transport.label();
            ui.add_enabled_ui(!locked, |ui| {
                egui::ComboBox::from_id_salt("profile_transport")
                    .selected_text(caption)
                    .width(ui.available_width())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for transport in transports.iter().copied() {
                            ui.selectable_value(
                                &mut editor.profile.transport,
                                transport,
                                transport.label(),
                            );
                        }
                    });
            });
        },
        |ui| {
            field_label(ui, "TRANSPORT NOTES");
            let note = match transport_before {
                Transport::Tcp => "Plain TCP stream; TLS lives in Security.",
                Transport::Ws => "WebSocket upgrade with host and path headers.",
                Transport::Grpc => "HTTP/2 gRPC; authority and mode below.",
                Transport::Http2 => "HTTP/2 with host and path routing.",
                Transport::Xhttp => "Xray XHTTP; stream mode and extra JSON below.",
            };
            editor_hint(ui, note);
        },
    );
    if transport_before == Transport::Ws && editor.profile.transport != Transport::Ws {
        editor.profile.host.clear();
        editor.profile.path.clear();
        editor.profile.ws_early_data = 0;
    }
    ui.add_space(8.0);

    let transport = editor.profile.transport;
    if matches!(
        transport,
        Transport::Ws | Transport::Http2 | Transport::Xhttp
    ) {
        two_columns(
            ui,
            gap,
            |ui| {
                let label = if transport == Transport::Ws {
                    "WS HOST"
                } else {
                    "HOST HEADER"
                };
                field_label(ui, label);
                text_input(ui, &mut editor.profile.host, "cdn.example.com");
            },
            |ui| {
                let label = if transport == Transport::Ws {
                    "WS PATH"
                } else {
                    "PATH"
                };
                field_label(ui, label);
                text_input(ui, &mut editor.profile.path, "/ws");
            },
        );
        ui.add_space(8.0);
        if transport == Transport::Ws {
            ui.horizontal(|ui| {
                field_label(ui, "WS EARLY DATA (BYTES, 0 = OFF)");
                ui.add(
                    egui::DragValue::new(&mut editor.profile.ws_early_data)
                        .range(0..=crate::models::MAX_WS_EARLY_DATA_BYTES)
                        .speed(16.0),
                );
            });
            editor_hint(
                ui,
                "0 disables early data. Share links with ?ed=<bytes> set this automatically (clamped to 4096); some CDNs drop streams that send early data.",
            );
            ui.add_space(8.0);
        }
    }

    if transport == Transport::Grpc {
        two_columns(
            ui,
            gap,
            |ui| {
                field_label(ui, "SERVICE AUTHORITY");
                text_input(ui, &mut editor.profile.grpc_authority, "grpc.example.com");
            },
            |ui| {
                field_label(ui, "SERVICE MODE");
                let current = if editor.profile.grpc_mode.trim().is_empty() {
                    String::from("gun")
                } else {
                    editor.profile.grpc_mode.trim().to_owned()
                };
                egui::ComboBox::from_id_salt("profile_grpc_mode")
                    .selected_text(current.as_str())
                    .width(ui.available_width())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for mode in ["gun", "multi"] {
                            ui.selectable_value(
                                &mut editor.profile.grpc_mode,
                                String::from(mode),
                                mode,
                            );
                        }
                    });
            },
        );
        field_label(ui, "SERVICE NAME (OPTIONAL)");
        text_input(ui, &mut editor.profile.path, "GunService");
        ui.add_space(8.0);
    }

    if transport == Transport::Xhttp {
        let xhttp_mode = editor.profile.xhttp_mode_value().to_owned();
        two_columns(
            ui,
            gap,
            |ui| {
                field_label(ui, "XHTTP MODE");
                let mut mode = xhttp_mode;
                egui::ComboBox::from_id_salt("profile_xhttp_mode")
                    .selected_text(mode.as_str())
                    .width(ui.available_width())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for candidate in crate::models::XHTTP_MODES {
                            ui.selectable_value(&mut mode, String::from(candidate), candidate);
                        }
                    });
                editor.profile.xhttp_mode = Some(mode);
            },
            |ui| {
                field_label(ui, "XHTTP EXTRA JSON (OPTIONAL)");
                let mut extra = editor.profile.xhttp_extra.clone().unwrap_or_default();
                multiline_input(
                    ui,
                    &mut extra,
                    "{\"xPaddingBytes\":\"100-1000\",\"scMaxEachPostBytes\":1000000}",
                    3,
                );
                editor.profile.xhttp_extra = if extra.trim().is_empty() {
                    None
                } else {
                    Some(extra)
                };
            },
        );
        ui.add_space(8.0);
    }

    if matches!(protocol, Protocol::Vless | Protocol::Vmess) {
        editor_section(ui, WRENCH, "HTTP PAYLOAD");
        field_label(ui, "CUSTOM CONNECT PAYLOAD");
        multiline_input(
            ui,
            &mut editor.profile.custom_payload,
            "CONNECT [host_port] [protocol][crlf]Host: [host][crlf][crlf]",
            4,
        );
        editor_hint(
            ui,
            "Leave empty to use the protocol default. [host_port], [host], and [crlf] expand at dial time.",
        );
    }
}

fn editor_security_tab(ui: &mut Ui, editor: &mut ProfileEditor, gap: f32) {
    if matches!(
        editor.profile.protocol,
        Protocol::Ssh | Protocol::Socks5 | Protocol::Http | Protocol::Shadowsocks
    ) {
        editor_section(ui, CHECK, "SECURITY");
        editor_hint(
            ui,
            "This protocol has no TLS/REALITY layer. Connection security is provided by the protocol itself.",
        );
        return;
    }
    editor_section(ui, CHECK, "TLS / SECURITY");
    let fixed_security =
        editor.profile.protocol == Protocol::Trojan && editor.profile.transport == Transport::Tcp;
    let security = editor.profile.security;
    two_columns(
        ui,
        gap,
        |ui| {
            field_label(ui, "SECURITY MODE");
            ui.add_enabled_ui(!fixed_security, |ui| {
                egui::ComboBox::from_id_salt("profile_security")
                    .selected_text(editor.profile.security.label())
                    .width(ui.available_width())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for security in Security::ALL {
                            ui.selectable_value(
                                &mut editor.profile.security,
                                security,
                                security.label(),
                            );
                        }
                    });
            });
            if fixed_security {
                editor_hint(ui, "Locked by the selected protocol or transport.");
            }
        },
        |ui| {
            if security != Security::None {
                field_label(ui, "SNI / SERVER NAME");
                text_input(ui, &mut editor.profile.sni, "reality.example.com");
            } else {
                editor_hint(ui, "No TLS layer — SNI and certificate options are hidden.");
            }
        },
    );
    if security != Security::None {
        ui.add_space(8.0);
        two_columns(
            ui,
            gap,
            |ui| {
                field_label(ui, "FINGERPRINT");
                text_input(ui, &mut editor.profile.fingerprint, "chrome");
            },
            |ui| {
                field_label(ui, "ALPN (COMMA-SEPARATED)");
                text_input(ui, &mut editor.profile.alpn, "http/1.1");
            },
        );
    }
    ui.add_space(8.0);

    if security == Security::Tls {
        ui.checkbox(
            &mut editor.profile.allow_insecure,
            "Insecure TLS (skip certificate & hostname verification)",
        );
        editor_hint(
            ui,
            "On by default. Turn off to require a trusted certificate and matching hostname/SNI.",
        );
    }

    if security != Security::None {
        ui.add_space(8.0);
        ui.checkbox(
            &mut editor.profile.tls_client_hello_fragment,
            "Fragment TLS ClientHello (anti-DPI)",
        );
        editor_hint(
            ui,
            "Opt-in: splits only the initial TLS ClientHello into small paced chunks. Certificate verification, SNI, and ALPN are unchanged.",
        );
    }

    if security == Security::Reality {
        ui.add_space(6.0);
        editor_section(ui, GLOBE, "REALITY");
        two_columns(
            ui,
            gap,
            |ui| {
                field_label(ui, "PUBLIC KEY");
                secret_input(
                    ui,
                    &mut editor.profile.reality_public_key,
                    "Reality public key",
                    editor.show_secret,
                );
            },
            |ui| {
                field_label(ui, "SHORT ID");
                text_input(ui, &mut editor.profile.reality_short_id, "Short ID");
            },
        );
        ui.add_space(6.0);
        field_label(ui, "SPIDER X / SPX (OPTIONAL)");
        text_input(ui, &mut editor.profile.reality_spider_x, "/");
    }

    if security == Security::None && !fixed_security {
        ui.add_space(8.0);
        editor_hint(
            ui,
            "No TLS layer. WebSocket, gRPC, and XHTTP still work over plain HTTP.",
        );
    }
}

fn editor_advanced_tab(ui: &mut Ui, editor: &mut ProfileEditor) {
    editor_section(ui, ARROW_CLOCKWISE, "MULTIPLEXING (MUX)");
    ui.checkbox(
        &mut editor.profile.mux_enabled,
        "Enable Mux (share one tunnel session across streams)",
    );
    ui.horizontal(|ui| {
        field_label(ui, "MAX CONCURRENCY");
        ui.add_enabled(
            editor.profile.mux_enabled,
            egui::DragValue::new(&mut editor.profile.mux_concurrency)
                .range(1..=crate::models::MAX_MUX_CONCURRENCY)
                .speed(1.0),
        );
        editor_hint(ui, "1-128 concurrent streams");
    });
    editor_hint(
        ui,
        "Opt-in. VLESS, VMess, Trojan, and Shadowsocks over TCP/WS use a sing-mux (h2mux) session that can also carry UDP flows, lowering game-flow setup latency when the server supports Mux. gRPC, HTTP/2, and XHTTP already multiplex and skip this layer; SSH, SOCKS5, and HTTP use single streams.",
    );
}
/// Keep dependent fields consistent when the editor switches protocols.
///
/// The port follows the new protocol's default, and the transport selector
/// is kept in sync when the new protocol only supports a subset.
fn normalize_protocol_change(profile: &mut Profile, previous: Protocol) {
    if previous == profile.protocol {
        return;
    }
    if profile.port == previous.default_port() || profile.port == 0 {
        profile.port = profile.protocol.default_port();
    }
    // Switching protocol preserves only shared identity/endpoint fields and
    // the tolerant-TLS default. Clear every credential and transport field
    // that belonged to the old protocol so stale VMess/Trojan/WS data cannot
    // leak into the new profile JSON.
    profile.credential.clear();
    profile.username.clear();
    profile.flow.clear();
    profile.ssh_username.clear();
    profile.ssh_password.clear();
    profile.ssh_private_key_path.clear();
    profile.ssh_key_passphrase.clear();
    profile.sni.clear();
    profile.host.clear();
    profile.path.clear();
    profile.fingerprint.clear();
    profile.alpn.clear();
    profile.reality_public_key.clear();
    profile.reality_short_id.clear();
    profile.reality_spider_x.clear();
    profile.xhttp_mode = None;
    profile.xhttp_extra = None;
    profile.ws_early_data = 0;
    profile.tls_client_hello_fragment = false;
    profile.grpc_authority.clear();
    profile.grpc_mode.clear();
    profile.custom_payload.clear();
    profile.mux_enabled = false;
    profile.allow_insecure = true;
    profile.transport = Transport::Tcp;
    profile.security = match profile.protocol {
        Protocol::Vless | Protocol::Vmess => Security::None,
        Protocol::Trojan => Security::Tls,
        Protocol::Shadowsocks | Protocol::Ssh | Protocol::Socks5 | Protocol::Http => Security::None,
    };
}

fn validate_editor(editor: &mut ProfileEditor) -> Result<Profile, String> {
    let group = editor.group.clone();
    let profile = &mut editor.profile;
    profile.set_group(&group);
    profile.name = crate::models::sanitize_display_name(&profile.name);
    profile.address = profile.address.trim().to_string();
    if profile.address.is_empty() {
        return Err(String::from("Server address is required"));
    }
    if profile.port == 0 {
        return Err(String::from("Port must be between 1 and 65535"));
    }
    // Shadowsocks is tcp-only. Trojan supports tcp through its adapter and
    // ws/xhttp through the shared chain-backed route; imports and hand-edited
    // JSON must pass the same check as the editor selector.
    if profile.protocol == Protocol::Shadowsocks && profile.transport != Transport::Tcp {
        return Err(String::from("Shadowsocks only supports the tcp transport"));
    }
    if profile.protocol == Protocol::Trojan
        && !matches!(
            profile.transport,
            Transport::Tcp | Transport::Ws | Transport::Xhttp
        )
    {
        return Err(format!(
            "Trojan only supports the tcp, ws, or xhttp transport; {} is not supported",
            profile.transport.label()
        ));
    }
    if profile.transport == Transport::Xhttp {
        profile.path = profile.path.trim().to_owned();
        if profile.path.is_empty() {
            profile.path = String::from("/");
        }
        if !profile.path.starts_with('/') {
            profile.path.insert(0, '/');
        }
        let mode = profile.xhttp_mode_value().trim().to_ascii_lowercase();
        if !crate::models::XHTTP_MODES.contains(&mode.as_str()) {
            return Err(String::from(
                "XHTTP mode must be auto, packet-up, stream-one, or stream-up",
            ));
        }
        profile.xhttp_mode = Some(mode);
        if profile.host.trim().is_empty() {
            profile.host = profile.sni.trim().to_owned();
        }
        if let Some(extra) = profile.xhttp_extra.as_deref()
            && !extra.trim().is_empty()
        {
            let value: serde_json::Value = serde_json::from_str(extra)
                .map_err(|error| format!("XHTTP extra is not valid JSON: {error}"))?;
            if !value.is_object() {
                return Err(String::from("XHTTP extra must be a JSON object"));
            }
            profile.xhttp_extra = Some(value.to_string());
        } else {
            profile.xhttp_extra = None;
        }
    }
    if profile.protocol == Protocol::Shadowsocks {
        let method = profile.username.trim().to_ascii_lowercase();
        if !crate::models::is_supported_shadowsocks_method(&method) {
            return Err(String::from(
                "Shadowsocks needs an AEAD cipher method such as aes-256-gcm",
            ));
        }
        profile.username = method;
        // Shadowsocks owns its cipher and never layers TLS on top.
        profile.security = Security::None;
        if profile.credential.is_empty() {
            return Err(String::from("Shadowsocks requires a password"));
        }
    }
    if profile.protocol == Protocol::Trojan && profile.transport == Transport::Tcp {
        // The Trojan adapter always performs a TLS handshake. WS and XHTTP keep
        // the selected security so plain and TLS transports remain available.
        profile.security = Security::Tls;
    }
    if matches!(profile.protocol, Protocol::Vless | Protocol::Vmess) {
        profile.credential = normalize_connection_id(profile.protocol, &profile.credential)?;
    } else if profile.protocol == Protocol::Trojan && profile.credential.trim().is_empty() {
        return Err(String::from("A password is required for this protocol"));
    } else if profile.protocol == Protocol::Ssh {
        profile.ssh_username = profile.ssh_username.trim().to_owned();
        profile.ssh_private_key_path = profile.ssh_private_key_path.trim().to_owned();
        if profile.ssh_username.is_empty() {
            return Err(String::from("SSH username is required"));
        }
        if profile.ssh_password.is_empty() && profile.ssh_private_key_path.is_empty() {
            return Err(String::from("SSH password or private key path is required"));
        }
        // Keep the pre-SSH-field JSON columns in sync for older builds and
        // for profiles that are exported straight from the model.
        profile.username = profile.ssh_username.clone();
        profile.credential = profile.ssh_password.clone();
    }
    if profile.protocol != Protocol::Ssh {
        // Do not persist SSH-only secrets on a profile that no longer uses
        // them after a protocol change in the editor.
        profile.ssh_username.clear();
        profile.ssh_password.clear();
        profile.ssh_private_key_path.clear();
        profile.ssh_key_passphrase.clear();
    }
    // Drop fields that the selected protocol/transport/security cannot use.
    if matches!(
        profile.protocol,
        Protocol::Shadowsocks | Protocol::Ssh | Protocol::Socks5 | Protocol::Http
    ) {
        profile.transport = Transport::Tcp;
        profile.security = Security::None;
    }
    if profile.security == Security::None {
        profile.sni.clear();
        profile.fingerprint.clear();
        profile.alpn.clear();
        profile.reality_public_key.clear();
        profile.reality_short_id.clear();
        profile.reality_spider_x.clear();
    }
    if profile.security != Security::Reality {
        profile.reality_public_key.clear();
        profile.reality_short_id.clear();
        profile.reality_spider_x.clear();
    }
    if !matches!(
        profile.transport,
        Transport::Ws | Transport::Http2 | Transport::Xhttp
    ) {
        profile.host.clear();
    }
    if !matches!(
        profile.transport,
        Transport::Ws | Transport::Http2 | Transport::Xhttp | Transport::Grpc
    ) {
        profile.path.clear();
    }
    if profile.transport != Transport::Grpc {
        profile.grpc_authority.clear();
        profile.grpc_mode.clear();
    }
    if profile.transport != Transport::Xhttp {
        profile.xhttp_mode = None;
        profile.xhttp_extra = None;
    }
    if profile.protocol != Protocol::Vless {
        profile.flow.clear();
    }
    if !matches!(profile.protocol, Protocol::Vless | Protocol::Vmess) {
        profile.custom_payload.clear();
    }
    if !matches!(
        profile.protocol,
        Protocol::Shadowsocks | Protocol::Socks5 | Protocol::Http | Protocol::Ssh
    ) {
        profile.username.clear();
    }
    profile.mux_concurrency = profile
        .mux_concurrency
        .clamp(1, crate::models::MAX_MUX_CONCURRENCY);
    if profile.name.is_empty() {
        profile.name = format!("{} | {}", profile.protocol.label(), profile.address);
    }
    Ok(profile.clone())
}

/// Confirmation modal for deleting a saved profile.
pub fn show_delete_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(id) = state.delete_confirm else {
        return;
    };
    // Only the two rendered fields are copied; the full profile (with its
    // credentials) is never cloned once per frame while the modal is open.
    let Some((name, endpoint)) = state
        .profiles
        .iter()
        .find(|profile| profile.id == id)
        .map(|profile| (profile.display_name(), profile.endpoint()))
    else {
        state.delete_confirm = None;
        return;
    };
    let mut delete = false;
    let mut cancel = false;
    let response = egui::Modal::new(Id::unique("delete_profile_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(
                RichText::new(format!("{TRASH}  Delete profile?"))
                    .size(19.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "{name} ({endpoint}) will be removed from the saved list."
                ))
                .size(12.0)
                .color(MUTED),
            );
            ui.add_space(5.0);
            ui.label(
                RichText::new(
                    "Deleting the active profile also stops its tunnel; other profiles are untouched.",
                )
                .size(10.5)
                .color(FAINT),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if danger_button(ui, icon_text(TRASH, "Delete Profile")).clicked() {
                        delete = true;
                    }
                });
            });
        });
    if response.should_close() {
        cancel = true;
    }
    if delete {
        state.delete_profile(id);
        super::persist_profiles(state);
        state.delete_confirm = None;
    } else if cancel {
        state.delete_confirm = None;
    }
}

/// Small segmented choice button used inside the profile editor.
fn editor_choice(ui: &mut Ui, label: &str, selected: bool) -> Response {
    let (fill, color, stroke) = if selected {
        (ACCENT, Color32::WHITE, Stroke::new(1.0, ACCENT_BRIGHT))
    } else {
        (CARD_ALT, MUTED, Stroke::new(1.0, BORDER))
    };
    ui.add(
        egui::Button::new(RichText::new(label).size(10.5).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(78.0, 26.0)),
    )
}

/// Grouped section header inside the profile editor.
fn editor_section(ui: &mut Ui, icon: &str, title: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(icon).size(11.0).color(ACCENT_BRIGHT));
        field_label(ui, title);
        ui.add_space(4.0);
        let remaining = ui.available_width();
        ui.add(egui::Separator::default().horizontal().shrink(remaining));
    });
    ui.add_space(4.0);
}

fn field_col<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), add);
}

/// Render the profile QR modal: the exported URI as a crisp scannable matrix plus
/// the profile title and `Copy URI` / `Close` actions.
pub fn show_qr_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(request) = state.qr_request.clone() else {
        return;
    };
    let mut copy = false;
    let mut close = false;
    let response = egui::Modal::new(Id::unique("profile_qr_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(360.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(QR_CODE).size(15.0).color(ACCENT_BRIGHT));
                ui.label(
                    RichText::new("Scan to import")
                        .size(15.0)
                        .strong()
                        .color(TEXT),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    chip(ui, "QR", ACCENT_BRIGHT);
                });
            });
            ui.add_space(2.0);
            ui.label(RichText::new(request.title.as_str()).size(12.0).color(MUTED));
            ui.add_space(12.0);

            qr_matrix(ui, &request.uri, 300.0);

            ui.add_space(12.0);
            ui.label(
                RichText::new(
                    "This code contains the profile credentials. Scan it only with a trusted device.",
                )
                .size(10.0)
                .color(FAINT),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Close")).clicked() {
                    close = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, icon_text(COPY, "Copy URI")).clicked() {
                        copy = true;
                    }
                });
            });
        });
    if response.should_close() {
        close = true;
    }
    if copy {
        ctx.copy_text(request.uri.clone());
        state.notify(ToastKind::Success, "Profile URI copied to clipboard");
    }
    if close {
        state.close_qr();
    }
}

/// Paint the pure black-on-white QR matrix for `uri` into a square of at most
/// `max_size` pixels. Core adds the four-module light quiet zone and enforces
/// the symbol capacity; the cached result is painted directly with egui, so
/// no texture allocation or filtering blurs the module edges.
fn qr_matrix(ui: &mut Ui, uri: &str, max_size: f32) {
    let size = max_size.min(ui.available_width()).max(96.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), size), Sense::hover());
    let side = size.min(rect.width());
    let square = egui::Rect::from_center_size(rect.center(), vec2(side, side));
    let cache_id = Id::unique("profile_qr_matrix");
    let matrix = ui.data_mut(|data| {
        let cached = data.get_temp::<Arc<QrMatrix>>(cache_id);
        if let Some(cached) = cached
            && cached.uri == uri
        {
            return Arc::clone(&cached);
        }
        let encoded = Arc::new(QrMatrix::encode(uri));
        data.insert_temp(cache_id, Arc::clone(&encoded));
        encoded
    });

    let painter = ui.painter();
    // Keep square corners: core's four-module quiet zone must stay pure white
    // all the way to the outer edge, including in dark themes.
    painter.rect_filled(square, CornerRadius::ZERO, Color32::WHITE);
    if let Ok(matrix) = matrix.matrix.as_ref() {
        let cell = side / matrix.width as f32;
        for (index, dark) in matrix.modules.iter().enumerate() {
            if !dark {
                continue;
            }
            let x = square.left() + (index % matrix.width) as f32 * cell;
            let y = square.top() + (index / matrix.width) as f32 * cell;
            painter.rect_filled(
                egui::Rect::from_min_size(pos2(x, y), vec2(cell, cell)),
                0.0,
                Color32::BLACK,
            );
        }
    } else {
        let message = matrix
            .matrix
            .as_ref()
            .err()
            .map(String::as_str)
            .unwrap_or("QR unavailable");
        painter.text(
            square.center(),
            Align2::CENTER_CENTER,
            format!("QR unavailable\n{message}"),
            FontId::proportional(13.0),
            RED,
        );
    }
}

/// Cached QR payload: the encoded URI plus its bounded module matrix.
struct QrMatrix {
    uri: String,
    matrix: Result<crate::core::qr::QrMatrix, String>,
}

impl QrMatrix {
    fn encode(uri: &str) -> Self {
        Self {
            uri: uri.to_owned(),
            matrix: crate::core::qr::generate_qr(uri).map_err(|error| error.to_string()),
        }
    }
}

/// Multi-line import modal: one server URI per line, optional target group.
pub fn show_import_modal(ctx: &egui::Context, state: &mut AppState) {
    if !state.import.open {
        return;
    }
    let mut import = false;
    let mut cancel = false;
    let response = egui::Modal::new(Id::unique("bulk_import_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(640.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(icon_text(ARROW_DOWN, "Import Profiles"))
                            .size(21.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.label(
                        RichText::new(
                            "Paste one server URI per line. Blank lines and # comments are ignored.",
                        )
                        .size(11.0)
                        .color(MUTED),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new(X).size(14.0).color(MUTED))
                                .frame(false)
                                .min_size(vec2(28.0, 28.0)),
                        )
                        .on_hover_text("Close without importing (Esc)")
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            field_label(ui, "GROUP (OPTIONAL)");
            text_input(ui, &mut state.import.group, DEFAULT_PROFILE_GROUP);
            ui.add_space(10.0);
            field_label(ui, "SERVERS");
            multiline_input(
                ui,
                &mut state.import.text,
                "vless://...\nss://...\ntrojan://...\n# comments and blank lines are ignored",
                10,
            );

            if let Some(summary) = state.import.summary.clone() {
                ui.add_space(10.0);
                let failed = summary.contains("failed");
                let color = if failed { AMBER } else { GREEN };
                Frame::new()
                    .fill(color.gamma_multiply(0.08))
                    .stroke(Stroke::new(1.0, color.gamma_multiply(0.3)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.label(RichText::new(summary).size(11.5).color(color));
                    });
            }
            if !state.import.errors.is_empty() {
                Frame::new()
                    .fill(RED.gamma_multiply(0.08))
                    .stroke(Stroke::new(1.0, RED.gamma_multiply(0.3)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        for error in state.import.errors.iter().take(6) {
                            ui.label(RichText::new(error.as_str()).size(11.0).color(RED));
                        }
                        if state.import.errors.len() > 6 {
                            ui.label(
                                RichText::new(format!(
                                    "{} more line(s) failed",
                                    state.import.errors.len() - 6
                                ))
                                .size(10.5)
                                .color(FAINT),
                            );
                        }
                    });
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, icon_text(CHECK, "Import")).clicked() {
                        import = true;
                    }
                });
            });
        });

    if response.should_close() {
        cancel = true;
    }
    if import {
        let text = state.import.text.clone();
        let group = state.import.group.clone();
        let BulkImportSummary { imported, .. } = state.import_profiles(&text, &group);
        if imported > 0 {
            state.import.text.clear();
            super::persist_profiles(state);
        }
    } else if cancel {
        state.close_bulk_import();
    }
}

/// Confirmation modal for removing every profile in one group.
pub fn show_group_delete_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(group) = state.group_delete_confirm.clone() else {
        return;
    };
    let count = state.profiles_in_group(&group);
    let mut delete = false;
    let mut cancel = false;
    let response = egui::Modal::new(Id::unique("delete_group_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(
                RichText::new(format!("{TRASH}  Delete group?"))
                    .size(19.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "{group} contains {count} saved profile(s); every one of them will be removed."
                ))
                .size(12.0)
                .color(MUTED),
            );
            ui.add_space(5.0);
            ui.label(
                RichText::new("Profiles in other groups are untouched.")
                    .size(10.5)
                    .color(FAINT),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if danger_button(ui, icon_text(TRASH, "Delete Group")).clicked() {
                        delete = true;
                    }
                });
            });
        });
    if response.should_close() {
        cancel = true;
    }
    if delete {
        state.delete_group(&group);
        super::persist_profiles(state);
        state.group_delete_confirm = None;
    } else if cancel {
        state.group_delete_confirm = None;
    }
}

/// Rename one group (a folder) for every profile that belongs to it.
pub fn show_group_rename_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some((from, current)) = state.group_rename.clone() else {
        return;
    };
    let mut renamed = current.clone();
    let mut rename = false;
    let mut cancel = false;
    let response = egui::Modal::new(Id::unique("rename_group_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(430.0);
            ui.label(
                RichText::new(format!("{FOLDER}  Rename group"))
                    .size(19.0)
                    .strong()
                    .color(TEXT),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("Every profile in {from} moves to the new name."))
                    .size(11.5)
                    .color(MUTED),
            );
            ui.add_space(10.0);
            field_label(ui, "GROUP NAME");
            let field = text_input(ui, &mut renamed, DEFAULT_PROFILE_GROUP);
            // Focus the field on the first frame, but do not steal focus back
            // after the user tabs to the actions.
            if !field.has_focus() && ui.memory(|memory| memory.focused().is_none()) {
                field.request_focus();
            }
            let enter_pressed =
                field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            let valid = !renamed.trim().is_empty();
            if !valid {
                ui.add_space(6.0);
                ui.label(RichText::new("Enter a group name").size(11.0).color(RED));
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(valid, |ui| {
                        if primary_button(ui, icon_text(CHECK, "Rename"))
                            .on_hover_text("Rename the group for every profile in it")
                            .clicked()
                        {
                            rename = true;
                        }
                    });
                });
            });
            if enter_pressed && valid {
                rename = true;
            }
        });
    if response.should_close() {
        cancel = true;
    }
    if rename && !renamed.trim().is_empty() {
        state.rename_group(&from, &renamed);
        super::persist_profiles(state);
        state.group_rename = None;
    } else if cancel {
        state.group_rename = None;
    } else {
        state.group_rename = Some((from, renamed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_away_from_ssh_clears_ssh_secrets() {
        let mut ssh = Profile::new(9, Protocol::Ssh, "Bastion", "bastion.example.com", 22);
        ssh.ssh_username = String::from("deploy");
        ssh.ssh_password = String::from("secret");
        ssh.ssh_private_key_path = String::from("/home/user/.ssh/id_ed25519");
        ssh.ssh_key_passphrase = String::from("passphrase");
        let mut editor = ProfileEditor::existing(ssh);
        editor.profile.protocol = Protocol::Vless;
        editor.profile.credential = String::from("test");

        let saved = validate_editor(&mut editor).expect("VLESS profile should validate");
        assert_eq!(saved.protocol, Protocol::Vless);
        assert!(saved.ssh_username.is_empty());
        assert!(saved.ssh_password.is_empty());
        assert!(saved.ssh_private_key_path.is_empty());
        assert!(saved.ssh_key_passphrase.is_empty());
    }

    #[test]
    fn switching_to_trojan_drops_vmess_only_fields() {
        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Vmess));
        editor.profile.flow = String::from("xtls-rprx-vision");
        editor.profile.custom_payload = String::from("CONNECT legacy.example:443 HTTP/1.1");
        editor.profile.reality_public_key = String::from("stale-reality-key");
        editor.profile.transport = Transport::Ws;
        editor.profile.host = String::from("cdn.example.com");
        editor.profile.path = String::from("/ws");

        editor.profile.protocol = Protocol::Trojan;
        normalize_protocol_change(&mut editor.profile, Protocol::Vmess);
        editor.profile.credential = String::from("secret");
        let saved = validate_editor(&mut editor).expect("clean Trojan profile should validate");

        assert_eq!(saved.protocol, Protocol::Trojan);
        assert_eq!(saved.security, Security::Tls);
        assert_eq!(saved.transport, Transport::Tcp);
        assert_eq!(saved.credential, "secret");
        assert!(saved.flow.is_empty());
        assert!(saved.custom_payload.is_empty());
        assert!(saved.reality_public_key.is_empty());
        assert!(saved.host.is_empty());
        assert!(saved.path.is_empty());
    }

    fn sample_profile(protocol: Protocol) -> Profile {
        let mut profile = Profile::new(
            9,
            protocol,
            "Sample",
            "example.com",
            protocol.default_port(),
        );
        match protocol {
            Protocol::Vless | Protocol::Vmess => {
                profile.credential = String::from("00000000-0000-4000-8000-000000000002");
                profile.security = Security::Tls;
            }
            Protocol::Trojan => profile.credential = String::from("secret"),
            Protocol::Shadowsocks => {
                profile.username = String::from("aes-256-gcm");
                profile.credential = String::from("secret");
            }
            Protocol::Ssh => {
                profile.ssh_username = String::from("deploy");
                profile.ssh_password = String::from("secret");
            }
            Protocol::Socks5 | Protocol::Http => {
                profile.username = String::from("user");
                profile.credential = String::from("pass");
            }
        }
        profile
    }

    #[test]
    fn editor_validates_every_protocol_and_clamps_mux() {
        for protocol in Protocol::ALL {
            let mut editor = ProfileEditor::existing(sample_profile(protocol));
            editor.profile.mux_enabled = true;
            editor.profile.mux_concurrency = 9_999;
            let saved = validate_editor(&mut editor)
                .unwrap_or_else(|error| panic!("{} should validate: {error}", protocol.label()));
            assert_eq!(saved.protocol, protocol);
            assert!(
                (1..=crate::models::MAX_MUX_CONCURRENCY).contains(&saved.mux_concurrency),
                "{} kept an out-of-range mux concurrency",
                protocol.label()
            );
            assert_eq!(saved.mux_concurrency, crate::models::MAX_MUX_CONCURRENCY);
        }

        // Shadowsocks with a missing method is rejected with a clear message.
        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Shadowsocks));
        editor.profile.username.clear();
        let error = validate_editor(&mut editor).expect_err("missing method");
        assert!(error.contains("AEAD"), "{error}");
    }

    #[test]
    fn editor_saves_and_clears_the_group() {
        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Vless));
        editor.group = String::from(" Work ");
        let saved = validate_editor(&mut editor).expect("profile should validate");
        assert_eq!(saved.group.as_deref(), Some("Work"));

        editor.group = String::from("   ");
        let saved = validate_editor(&mut editor).expect("profile should validate");
        assert!(saved.group.is_none(), "a blank group means ungrouped");
    }

    #[test]
    fn profile_rows_sanitize_embedded_uris() {
        let mut profile = sample_profile(Protocol::Vless);
        profile.name = String::from(
            "YFZ 840 @Outline_Vpnvless://00000000-0000-4000-8000-000000000001@node1.example.com:443#Node1",
        );
        let row = ProfileRow::new(&profile);
        assert_eq!(row.name, "YFZ 840 @Outline_Vpn");
        assert!(!row.name.contains("vless://"));
        assert!(!row.name.contains("00000000-0000-4000-8000-000000000001"));
    }

    #[test]
    fn grouped_rows_put_the_default_group_first() {
        let mut rows = Vec::new();
        for (name, group) in [
            ("work", "Work"),
            ("alpha", "Alpha"),
            ("plain", DEFAULT_PROFILE_GROUP),
            ("beta", "Beta"),
        ] {
            let mut profile = sample_profile(Protocol::Vless);
            profile.name = String::from(name);
            profile.set_group(group);
            rows.push(ProfileRow::new(&profile));
        }
        let groups = grouped_rows(&rows);
        let names: Vec<&str> = groups.iter().map(|(group, _)| group.as_str()).collect();
        assert_eq!(names, [DEFAULT_PROFILE_GROUP, "Alpha", "Beta", "Work"]);
        assert!(groups.iter().all(|(_, rows)| rows.len() == 1));
    }

    #[test]
    fn grouped_profiles_render_at_1024x700() {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(crate::models::AppSettings::default());
        let mut work = sample_profile(Protocol::Vless);
        work.id = 1;
        work.name = String::from("Work Edge");
        work.set_group("Work");
        let mut home = sample_profile(Protocol::Ssh);
        home.id = 2;
        home.set_group("Home");
        let plain = sample_profile(Protocol::Trojan); // ungrouped
        state.profiles = vec![work, home, plain];
        state.collapsed_groups.insert(String::from("Work"));
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(792.0, 676.0),
            )),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    let mut files = crate::ui::files::ProfileFilesUi::default();
                    show_inner(ui, &mut state, &mut secondary, &mut files)
                });
        });
        let mut textures = output.textures_delta;
        textures.clear();
        assert!(
            state.collapsed_groups.contains("Work"),
            "a collapsed group must stay collapsed across repaints"
        );
        assert_eq!(state.profiles.len(), 3, "rendering must not drop profiles");
    }

    #[test]
    fn import_modal_renders_at_1024x700() {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.open_bulk_import();
        state.import.group = String::from("Work");
        state.import.text =
            String::from("vless://00000000-0000-4000-8000-000000000002@one.example.com:443#One");
        state.import.summary = Some(String::from("Imported 1 server(s)"));
        state.import.errors = vec![String::from("line 3: unknown scheme")];
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(1024.0, 700.0),
            )),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| show_import_modal(ctx, &mut state));
        let mut textures = output.textures_delta;
        textures.clear();
        assert!(state.import.open, "the import modal closed while rendering");
        assert_eq!(state.import.group, "Work");
    }

    #[test]
    fn editor_modal_renders_for_every_protocol_at_1024x700() {
        for protocol in Protocol::ALL {
            let ctx = egui::Context::default();
            let mut state = AppState::new();
            state.editor = Some(ProfileEditor::existing(sample_profile(protocol)));
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(1024.0, 700.0),
                )),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ctx| {
                show_editor_modal(ctx, &mut state);
            });
            let mut textures = output.textures_delta;
            textures.clear();
            assert!(
                state.editor.is_some(),
                "the {} editor closed during rendering",
                protocol.label()
            );
            assert!(
                state
                    .editor
                    .as_ref()
                    .is_some_and(|editor| editor.error.is_none()),
                "the {} editor reported an error while rendering",
                protocol.label()
            );
        }
    }

    #[test]
    fn profile_rows_fit_a_1024x700_viewport_without_overlap() {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(crate::models::AppSettings::default());

        let mut active = Profile::new(1, Protocol::Vless, "test-profile", "edge.example.com", 443);
        active.credential = String::from("00000000-0000-4000-8000-000000000002");
        active.transport = Transport::Ws;
        active.security = Security::Tls;
        let mut idle = Profile::new(
            2,
            Protocol::Ssh,
            "Bastion with a deliberately long title that must truncate",
            "bastion.example.com",
            22,
        );
        idle.ssh_username = String::from("deploy");
        idle.ssh_password = String::from("secret");
        state.profiles = vec![active, idle];
        state.selected_profile_id = Some(1);
        state.status = ConnectionStatus::Connected;

        let rows: Vec<ProfileRow> = state.profiles.iter().map(ProfileRow::new).collect();
        // A 1024x700 window: 200 px rail, 32 px page margins, then the card's
        // own 14 px padding on each side leaves 764 px for a row.
        let mut layouts = Vec::new();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(792.0, 676.0),
            )),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    egui::Frame::new()
                        .inner_margin(Margin::symmetric(14, 0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let mut files = crate::ui::files::ProfileFilesUi::default();
                            for row in &rows {
                                layouts.push(profile_row(
                                    ui,
                                    &mut state,
                                    &mut secondary,
                                    &mut files,
                                    row,
                                ));
                                ui.add_space(6.0);
                            }
                        });
                });
        });
        let mut textures = output.textures_delta;
        textures.clear();

        assert_eq!(layouts.len(), 2);
        for layout in &layouts {
            assert!(
                layout.card.width() <= 764.0 + 1.0,
                "a row widened to {} px",
                layout.card.width()
            );
            // The action zone is vertically centred on the identity zone, so
            // the row has no dead space at the bottom, and the card stays a
            // compact two-line height instead of growing with the font.
            assert!(
                (layout.actions.center().y - layout.identity.center().y).abs() <= 1.0,
                "zones are not vertically aligned: identity {:?}, actions {:?}",
                layout.identity,
                layout.actions
            );
            assert!(
                (layout.identity.height() - PROFILE_ROW_CONTENT_HEIGHT).abs() <= 1.0,
                "identity zone height {} does not match the shared row height",
                layout.identity.height()
            );
            // 50 px of content + 12 px padding on both sides + the 1 px border.
            assert!(
                layout.card.height() <= PROFILE_ROW_CONTENT_HEIGHT + 27.0,
                "row card height {} exceeds the compact two-line range",
                layout.card.height()
            );
            assert!(
                layout.identity.width() > 100.0,
                "the identity zone collapsed to {} px",
                layout.identity.width()
            );
            assert!(
                layout.actions.width() > 200.0,
                "the action zone collapsed to {} px",
                layout.actions.width()
            );
            assert!(
                !layout.identity.intersects(layout.actions),
                "zones overlap: identity {:?}, actions {:?}",
                layout.identity,
                layout.actions
            );
            assert!(
                layout.actions.right() <= layout.card.right()
                    && layout.actions.right() >= layout.card.right() - 32.0,
                "actions are not flush with the card's right edge: card {:?}, actions {:?}",
                layout.card,
                layout.actions
            );
            assert!(
                layout.card.contains_rect(layout.identity)
                    && layout.card.contains_rect(layout.actions),
                "row content escaped the card"
            );
        }
        assert!(
            layouts[1].card.top() >= layouts[0].card.bottom() - 1.0,
            "consecutive rows overlap vertically"
        );
        assert!(
            layouts[1].card.bottom() <= 676.0 + 1.0,
            "rows overflow the 700 px window"
        );
    }

    #[test]
    fn profile_qr_matrices_encode_exported_uris_for_every_protocol() {
        let mut profiles = Vec::new();

        let mut vless = Profile::new(31, Protocol::Vless, "V", "v.example.com", 443);
        vless.credential = String::from("00000000-0000-4000-8000-000000000004");
        vless.security = Security::Tls;
        vless.transport = Transport::Ws;
        vless.path = String::from("/ws");
        profiles.push(vless);

        let mut vmess = Profile::new(32, Protocol::Vmess, "M", "m.example.com", 443);
        vmess.credential = String::from("00000000-0000-4000-8000-000000000003");
        profiles.push(vmess);

        let mut trojan = Profile::new(33, Protocol::Trojan, "TJ", "t.example.com", 443);
        trojan.credential = String::from("secret");
        profiles.push(trojan);

        let mut ss = Profile::new(34, Protocol::Shadowsocks, "SS", "s.example.com", 8388);
        ss.username = String::from("aes-256-gcm");
        ss.credential = String::from("secret");
        profiles.push(ss);

        let mut ssh = Profile::new(35, Protocol::Ssh, "SH", "h.example.com", 22);
        ssh.ssh_username = String::from("deploy");
        ssh.ssh_password = String::from("p@ss");
        profiles.push(ssh);

        let mut socks = Profile::new(36, Protocol::Socks5, "S5", "5.example.com", 1080);
        socks.username = String::from("user");
        socks.credential = String::from("pass");
        profiles.push(socks);

        let mut http = Profile::new(37, Protocol::Http, "H", "p.example.com", 8080);
        http.username = String::from("user");
        http.credential = String::from("pass");
        profiles.push(http);

        for profile in &profiles {
            let uri = crate::parser::export_uri(profile).unwrap_or_else(|error| {
                panic!("{} export failed: {error}", profile.protocol.label())
            });
            let matrix = crate::core::qr::generate_qr(&uri).unwrap_or_else(|error| {
                panic!("{} QR encoding failed: {error}", profile.protocol.label())
            });
            assert!(
                matrix.width > 0,
                "{} QR has no modules",
                profile.protocol.label()
            );
            assert_eq!(
                matrix.modules.len(),
                matrix.width * matrix.width,
                "{} QR matrix is not square",
                profile.protocol.label()
            );
            assert!(
                matrix.modules.iter().any(|dark| *dark),
                "{} QR matrix has no dark modules",
                profile.protocol.label()
            );
        }
    }

    #[test]
    fn editor_enforces_trojan_and_shadowsocks_transport_rules() {
        let mut trojan = Profile::new(21, Protocol::Trojan, "T", "t.example.com", 443);
        trojan.credential = String::from("secret");
        trojan.transport = Transport::Grpc;
        let mut editor = ProfileEditor::existing(trojan);
        let error = validate_editor(&mut editor).expect_err("trojan over grpc");
        assert!(error.contains("tcp"), "{error}");

        let mut trojan = Profile::new(22, Protocol::Trojan, "T", "t.example.com", 443);
        trojan.credential = String::from("secret");
        let mut editor = ProfileEditor::existing(trojan);
        let saved = validate_editor(&mut editor).expect("trojan saves");
        assert_eq!(saved.security, Security::Tls, "trojan is always TLS");

        let mut trojan_ws = Profile::new(25, Protocol::Trojan, "T", "t.example.com", 443);
        trojan_ws.credential = String::from("secret");
        trojan_ws.transport = Transport::Ws;
        trojan_ws.security = Security::None;
        trojan_ws.host = String::from("cdn.example.com");
        trojan_ws.path = String::from("/ws?ed=2048");
        let mut editor = ProfileEditor::existing(trojan_ws);
        let saved = validate_editor(&mut editor).expect("trojan over ws saves");
        assert_eq!(saved.security, Security::None, "WS keeps plaintext option");
        assert_eq!(saved.host, "cdn.example.com");
        assert_eq!(saved.path, "/ws?ed=2048");

        let mut trojan_ws_tls = Profile::new(26, Protocol::Trojan, "T", "t.example.com", 443);
        trojan_ws_tls.credential = String::from("secret");
        trojan_ws_tls.transport = Transport::Ws;
        trojan_ws_tls.security = Security::Tls;
        trojan_ws_tls.sni = String::from("cdn.example.com");
        let mut editor = ProfileEditor::existing(trojan_ws_tls);
        let saved = validate_editor(&mut editor).expect("trojan ws tls saves");
        assert_eq!(saved.security, Security::Tls);
        assert!(saved.allow_insecure);

        let mut ss = Profile::new(23, Protocol::Shadowsocks, "S", "s.example.com", 8388);
        ss.username = String::from("AES-256-GCM");
        ss.credential = String::from("secret");
        ss.transport = Transport::Ws;
        let mut editor = ProfileEditor::existing(ss);
        let error = validate_editor(&mut editor).expect_err("shadowsocks over ws");
        assert!(error.contains("tcp"), "{error}");

        let mut ss = Profile::new(24, Protocol::Shadowsocks, "S", "s.example.com", 8388);
        ss.username = String::from("rc4-md5");
        ss.credential = String::from("secret");
        let mut editor = ProfileEditor::existing(ss);
        let error = validate_editor(&mut editor).expect_err("stream cipher");
        assert!(error.contains("AEAD"), "{error}");

        let mut ss = Profile::new(25, Protocol::Shadowsocks, "S", "s.example.com", 8388);
        ss.username = String::from("AES-256-GCM");
        ss.credential = String::from("secret");
        ss.security = Security::Tls;
        let mut editor = ProfileEditor::existing(ss);
        let saved = validate_editor(&mut editor).expect("shadowsocks saves");
        assert_eq!(saved.username, "aes-256-gcm", "method is normalized");
        assert_eq!(saved.security, Security::None, "shadowsocks never uses TLS");
    }

    #[test]
    fn profile_search_is_case_insensitive_and_covers_endpoints() {
        let mut profile = Profile::new(1, Protocol::Vless, "Tokyo Edge", "tokyo.example.com", 443);
        profile.security = Security::Tls;
        let profiles = std::slice::from_ref(&profile);
        assert_eq!(matching_profiles(profiles, "", None).count(), 1);
        assert_eq!(matching_profiles(profiles, "tokyo", None).count(), 1);
        assert_eq!(matching_profiles(profiles, "VLESS", None).count(), 1);
        assert_eq!(
            matching_profiles(profiles, "TOKYO.EXAMPLE.COM", None).count(),
            1
        );
        assert_eq!(matching_profiles(profiles, "443", None).count(), 1);
        assert_eq!(matching_profiles(profiles, "berlin", None).count(), 0);
        assert_eq!(
            matching_profiles(profiles, "", Some(Protocol::Vless)).count(),
            1
        );
        assert_eq!(
            matching_profiles(profiles, "", Some(Protocol::Trojan)).count(),
            0
        );
    }

    #[test]
    fn active_row_fill_is_opaque_and_padded_for_badges() {
        let fill = opaque_tint(CARD, GREEN, 0.12);
        assert_eq!(fill.a(), 255, "active row fill must be fully opaque");
        assert_ne!(fill, CARD, "active row must remain visually distinct");
        assert_eq!(PROFILE_ROW_PADDING.top, 12);
        assert_eq!(PROFILE_ROW_PADDING.bottom, 12);
        let min_height = PROFILE_ROW_CONTENT_HEIGHT + PROFILE_ROW_PADDING.top as f32 * 2.0 + 2.0;
        assert!(
            PROFILE_CARD_HEIGHT >= min_height,
            "card height must include the full vertical padding and stroke"
        );
    }

    #[test]
    fn profiles_list_height_fills_the_card_without_a_dead_band() {
        for available in [240.0_f32, 320.0, 420.0, 520.0, 760.0] {
            let list_height = profiles_list_height(available);
            let card_height = PROFILE_LIST_CHROME_HEIGHT + list_height;
            assert!(
                (card_height - available).abs() <= 0.001,
                "available {available} produced a {card_height} card with a dead band"
            );
            assert!(
                list_height >= 80.0,
                "list viewport collapsed at available {available}"
            );
        }
    }

    #[test]
    fn profile_card_height_matches_the_rendered_frame() {
        let ctx = egui::Context::default();
        let mut state = AppState::new();
        state.apply_settings(crate::models::AppSettings::default());
        let mut selected = Profile::new(1, Protocol::Vless, "selected", "edge.example.com", 443);
        selected.transport = Transport::Ws;
        selected.security = Security::Tls;
        state.profiles = vec![selected];
        state.selected_profile_id = Some(1);
        let row = ProfileRow::new(&state.profiles[0]);

        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(792.0, 676.0),
            )),
            ..Default::default()
        };
        let mut layout = RowLayout::default();
        let output = ctx.run_ui(input, |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    let mut secondary = SecondaryProxyUi::default();
                    let mut files = crate::ui::files::ProfileFilesUi::default();
                    layout = profile_row(ui, &mut state, &mut secondary, &mut files, &row);
                });
        });
        let mut textures = output.textures_delta;
        textures.clear();
        assert!(
            (layout.card.height() - PROFILE_CARD_HEIGHT).abs() <= 1.0,
            "rendered row height {} drifted from slot height {PROFILE_CARD_HEIGHT}",
            layout.card.height()
        );
        assert!(
            layout.card.contains_rect(layout.actions),
            "selected row actions escaped the row card"
        );
    }
}
