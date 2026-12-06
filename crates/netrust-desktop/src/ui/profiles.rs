//! Profiles page: saved list, clipboard import, editor modal, and deletion.

use std::collections::BTreeMap;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Layout, Margin, Rect, Response,
    RichText, Sense, Stroke, Ui, pos2, vec2,
};

use crate::models::{
    AppState, BulkImportSummary, ConnectionStatus, DEFAULT_PROFILE_GROUP, Page, ProbeOutcome,
    Profile, ProfileEditor, Protocol, Security, ToastKind, Transport, normalize_connection_id,
};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, ARROW_DOWN, BORDER, CARD, CARD_ALT, CARET_DOWN,
    CARET_RIGHT, CHECK, CLIPBOARD_TEXT, COPY, CYAN, FAINT, FLAG_HEIGHT, FLAG_WIDTH, FOLDER, GLOBE,
    GREEN, MUTED, PLUS, POWER, PURPLE, QR_CODE, RED, TEXT, TRASH, WRENCH, X, card, chip,
    danger_button, empty_state, field_label, icon_text, multiline_input, page_heading_with_icon,
    paint_country_flag, primary_button, protocol_badge, search_input, secondary_button,
    secret_input, text_input,
};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    egui::ScrollArea::vertical()
        .id_salt("profiles_scroll")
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
        GLOBE,
        "Profiles",
        "Saved endpoints for proxies, tunnels, and local gateways.",
    );
    ui.add_space(12.0);
    // Actions get their own wrapped toolbar row. Sharing one row with the
    // heading clipped the rightmost button at the 1000 px minimum window
    // width, because the subtitle alone is about 330 px wide.
    let busy = state.ping_all.in_progress || state.ping.in_progress;
    ui.horizontal_wrapped(|ui| {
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
                    "Copy a vless, vmess, trojan, ss, ssh, socks5, or http URI and import it, or build a profile by hand.",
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

    let filtered = filtered_profiles(ui, state);
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(GLOBE).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "SAVED PROFILES");
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(
                vec2(250.0, 30.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    search_input(
                        ui,
                        &mut state.profile_search,
                        "Search name, host, or protocol...",
                    );
                },
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(
                    ui,
                    &format!("{} OF {} SAVED", filtered.len(), state.profiles.len()),
                    FAINT,
                );
            });
        });
        ui.add_space(10.0);
        if filtered.is_empty() {
            empty_state(
                ui,
                "No matching profiles",
                "Try a shorter search, or clear the filter to show every saved endpoint.",
            );
        } else {
            // Profiles are listed under collapsible group headers, with the
            // ungrouped "Default" group first and the rest alphabetical.
            let groups = grouped_rows(&filtered);
            for (index, (group, rows)) in groups.iter().enumerate() {
                if index > 0 {
                    ui.add_space(10.0);
                }
                let collapsed = state.collapsed_groups.contains(group);
                group_header(ui, state, group, rows.len(), collapsed);
                if collapsed {
                    continue;
                }
                ui.add_space(6.0);
                for (row_index, profile) in rows.iter().enumerate() {
                    // Every row renders the same action labels. A per-profile
                    // scope keeps Ping, Copy, QR, Connect, Edit, and Delete
                    // widgets from sharing ids and firing the wrong row.
                    let row = ui
                        .push_id(profile.id, |ui| profile_row(ui, state, profile))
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
                    if row_index + 1 < rows.len() {
                        ui.add_space(6.0);
                    }
                }
            }
        }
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
fn group_header(ui: &mut Ui, state: &mut AppState, group: &str, count: usize, collapsed: bool) {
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

/// Inner padding of a profile row card (14 horizontal, 12 vertical).
const PROFILE_ROW_PADDING: Margin = Margin::symmetric(14, 12);
/// Height shared by both row zones: two identity lines with the 28 px action
/// zone vertically centred inside. Fixing it on both sides keeps the zones
/// aligned to the same baseline and stops the card from growing.
const PROFILE_ROW_CONTENT_HEIGHT: f32 = 50.0;
/// Height shared by every row action and the latency pill.
const ROW_ACTION_HEIGHT: f32 = 28.0;
/// Horizontal space reserved for the right-hand action zone.
const PROFILE_ROW_ACTIONS_WIDTH: f32 = 430.0;
/// Minimum width the identity zone keeps before the action zone shrinks.
const PROFILE_ROW_MIN_IDENTITY: f32 = 220.0;
/// Gap between the identity and action zones.
const PROFILE_ROW_GAP: f32 = 12.0;

/// Cached filtered rows. Rebuilding is keyed by the search text and a
/// monotonic profile revision, so typing and editing stay O(n) while normal
/// repaints (traffic, hover, ping updates) become O(1).
///
/// Rows hold only the fields the list renders. The full `Profile` (with its
/// credentials, tags, and protocol options) is looked up from the store only
/// when a row action needs it, so a repaint never clones the whole list.
#[derive(Clone)]
struct FilterCache {
    raw_query: String,
    revision: u64,
    rows: Arc<[ProfileRow]>,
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
            name: profile.name.clone(),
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

fn filtered_profiles(ui: &Ui, state: &AppState) -> Arc<[ProfileRow]> {
    let raw_query = state.profile_search.trim();
    let revision = state.profile_revision();
    let id = Id::unique("profiles_filter_cache");
    ui.data_mut(|data| {
        let cache = data.get_temp_mut_or_insert_with(id, || FilterCache {
            raw_query: String::new(),
            revision: u64::MAX,
            rows: Arc::from(Vec::new()),
        });
        if cache.raw_query != raw_query || cache.revision != revision {
            let rows = matching_profiles(&state.profiles, raw_query)
                .map(ProfileRow::new)
                .collect::<Vec<_>>();
            cache.raw_query.clear();
            cache.raw_query.push_str(raw_query);
            cache.revision = revision;
            cache.rows = Arc::from(rows);
        }
        Arc::clone(&cache.rows)
    })
}

fn matching_profiles<'a>(
    profiles: &'a [Profile],
    query: &str,
) -> impl Iterator<Item = &'a Profile> {
    let query = query.trim().to_lowercase();
    profiles
        .iter()
        .filter(move |profile| profile_matches(profile, &query))
}

fn profile_matches(profile: &Profile, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {} {}",
        profile.name,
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
fn profile_row(ui: &mut Ui, state: &mut AppState, profile: &ProfileRow) -> RowLayout {
    let active = state.active_profile_id() == Some(profile.id);
    let selected = state.selected_profile_id == Some(profile.id);
    let fill = if active {
        GREEN.gamma_multiply(0.07)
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
    let card = Frame::new()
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
                    actions_zone(ui, state, profile, active);
                    ui.min_rect()
                });
                actions_rect = actions.inner;
            });
        })
        .response
        .rect;
    RowLayout {
        card,
        identity: identity_rect,
        actions: actions_rect,
    }
}

/// Left zone: protocol pill, title, and state badge on row one; endpoint and
/// transport/security tags on row two. Both rows truncate instead of widening
/// the card.
fn identity_zone(ui: &mut Ui, profile: &ProfileRow, active: bool, selected: bool) {
    // Fill the shared row height so the action zone's vertical centring lines
    // up with this column, and so the card never gains dead bottom space.
    ui.set_min_height(PROFILE_ROW_CONTENT_HEIGHT);
    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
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
        // Slipstream rows show only SLIPSTREAM + QUIC (+ SSH); the QUIC
        // handshake owns TLS internally, so no TLS/TCP badge is shown.
        chip(ui, profile.transport.display(), CYAN);
        if profile.protocol == Protocol::SlipstreamSsh {
            chip(ui, "SSH", AMBER);
        }
        if !profile.protocol.is_slipstream() {
            chip(
                ui,
                profile.security.display(),
                security_color(profile.security),
            );
            if profile.allow_insecure {
                chip(ui, "INSECURE", AMBER);
            }
        }
    });
}

/// Right zone: latency pill then the action buttons, right-aligned and
/// vertically centred. Children are added in reverse because the layout runs
/// right-to-left; the on-screen order is latency, Ping, URI, QR, Connect/Edit,
/// Delete.
fn actions_zone(ui: &mut Ui, state: &mut AppState, profile: &ProfileRow, active: bool) {
    ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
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
        if row_action(
            ui,
            POWER,
            Some("Disconnect"),
            "Stop the tunnel",
            ButtonTone::Stop,
        )
        .clicked()
        {
            state.stop_connection();
        }
    } else if state.status == ConnectionStatus::Disconnected {
        if row_action(
            ui,
            POWER,
            Some("Connect"),
            "Start this profile",
            ButtonTone::Primary,
        )
        .clicked()
        {
            state.select_profile(profile.id);
            state.page = Page::Home;
            state.start_connection();
        }
    } else {
        ui.add_enabled(
            false,
            action_button(POWER, Some("Connect"), ButtonTone::Neutral),
        )
        .on_disabled_hover_text("Stop the current tunnel before switching profiles");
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
    let probing = state.ping_all.probing.contains(&profile.id);
    let ping = ui.add_enabled(
        !probing,
        action_button(ARROW_CLOCKWISE, Some("Ping"), ButtonTone::Neutral),
    );
    let ping = if probing {
        ping.on_disabled_hover_text("Measuring this profile's tunnel RTT")
    } else {
        ping.on_hover_text("Measure the steady-state tunnel RTT of this profile")
    };
    if ping.clicked() {
        state.start_ping_profile(profile.id);
    }
    latency_pill(ui, state.ping_all.results.get(&profile.id), probing);

    if copy {
        copy_uri(ui, state, profile.id);
    }
    if show_qr {
        open_qr(state, profile.id);
    }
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

/// Latency pill: `-- ms` until the first probe, then the measured latency
/// coloured by speed. Replaces the cramped `PING --` label.
fn latency_pill(ui: &mut Ui, outcome: Option<&ProbeOutcome>, testing: bool) -> Response {
    let (text, color, hover) = match (testing, outcome) {
        (true, None) => (
            String::from("... ms"),
            FAINT,
            Some("Measuring the handshake…"),
        ),
        (_, None) => (
            String::from("-- ms"),
            FAINT,
            Some("No probe yet; press Ping to measure this profile"),
        ),
        (_, Some(ProbeOutcome::Latency(ms))) if *ms < 120 => {
            (format!("{ms} ms"), GREEN, Some("Fast tunnel response"))
        }
        (_, Some(ProbeOutcome::Latency(ms))) if *ms < 300 => {
            (format!("{ms} ms"), AMBER, Some("Moderate tunnel response"))
        }
        (_, Some(ProbeOutcome::Latency(ms))) => {
            (format!("{ms} ms"), RED, Some("Slow tunnel response"))
        }
        (_, Some(ProbeOutcome::Timeout)) => (
            String::from("timeout"),
            AMBER,
            Some("No response within the 3.5 s handshake + 2.5 s RTT budget"),
        ),
        (_, Some(ProbeOutcome::Unreachable(message))) => {
            let reason = if message.trim().is_empty() {
                "Probe failed without a reason"
            } else {
                message.as_str()
            };
            (String::from("error"), RED, Some(reason))
        }
    };
    let response = ui.add(
        egui::Button::new(
            RichText::new(text)
                .monospace()
                .size(10.0)
                .strong()
                .color(color),
        )
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.3)))
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(58.0, ROW_ACTION_HEIGHT)),
    );
    if let Some(hover) = hover {
        response.on_hover_text(hover)
    } else {
        response
    }
}

/// Open the QR export modal for a profile. The profile is looked up here so
/// the row cache stays free of credentials.
fn open_qr(state: &mut AppState, profile_id: u64) {
    let Some(profile) = state.profiles.iter().find(|entry| entry.id == profile_id) else {
        return;
    };
    let title = if profile.name.trim().is_empty() {
        profile.endpoint()
    } else {
        profile.name.clone()
    };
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
pub fn show_editor_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(mut editor) = state.editor.take() else {
        return;
    };
    // egui temp data outlives the modal, so the resolver draft is keyed by
    // this editor session and removed when the modal closes. Otherwise a
    // cancelled edit would reappear the next time the same profile is opened.
    let resolvers_draft_id = Id::unique((
        "slipstream_resolvers_draft",
        editor.profile.id,
        editor.is_new,
    ));
    // The form's scroll area remembers its offset by id, so a later visit
    // could otherwise open scrolled to the previous session's position. The
    // flag is cleared whenever the modal closes.
    let first_frame_id = Id::unique("profile_editor_first_frame");
    let first_frame = ctx.data_mut(|data| data.get_temp::<bool>(first_frame_id).is_none());
    if first_frame {
        ctx.data_mut(|data| data.insert_temp(first_frame_id, true));
    }
    let mut save = false;
    let mut cancel = false;

    let response = egui::Modal::new(Id::unique("profile_editor_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(620.0);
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
                    ui.label(
                        RichText::new("Credentials are saved locally in profiles.json.")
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
                        .on_hover_text("Close without saving (Esc)")
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            let mut scroll = egui::ScrollArea::vertical()
                .id_salt("profile_editor_scroll")
                // Leave room for the header, the footer actions, the error
                // banner, and the outer margins so a 640 px-high window never
                // clips the footer.
                .max_height((ctx.content_rect().height() - 250.0).clamp(220.0, 460.0))
                .auto_shrink([false, false]);
            if first_frame {
                scroll = scroll.vertical_scroll_offset(0.0);
            }
            scroll.show(ui, |ui| {
                    editor_section(ui, PLUS, "GENERAL");
                    field_label(ui, "PROFILE NAME");
                    text_input(ui, &mut editor.profile.name, "Tokyo Edge");
                    ui.add_space(8.0);
                    field_label(ui, "GROUP");
                    text_input(ui, &mut editor.group, DEFAULT_PROFILE_GROUP);
                    ui.label(
                        RichText::new(format!(
                            "Leave empty for {DEFAULT_PROFILE_GROUP}; groups are shown as folders on the profiles page."
                        ))
                        .size(10.0)
                        .color(FAINT),
                    );
                    ui.add_space(8.0);

                    let gap = 12.0;
                    let port_width = 118.0;
                    let address_width = (ui.available_width() - port_width - gap).max(200.0);
                    ui.horizontal_top(|ui| {
                        field_col(ui, address_width, |ui| {
                            field_label(ui, "ADDRESS");
                            text_input(ui, &mut editor.profile.address, "server.example.com");
                        });
                        ui.add_space(gap);
                        field_col(ui, port_width, |ui| {
                            field_label(ui, "PORT");
                            ui.add(
                                egui::DragValue::new(&mut editor.profile.port)
                                    .range(1..=65535)
                                    .speed(1.0),
                            );
                        });
                    });
                    ui.add_space(8.0);

                    editor_section(ui, GLOBE, "TRANSPORT & TLS SECURITY");
                    let ssh = matches!(
                        editor.profile.protocol,
                        Protocol::Ssh | Protocol::SlipstreamSsh
                    );
                    let slipstream = editor.profile.protocol.is_slipstream();
                    let three_width = ((ui.available_width() - gap * 2.0) / 3.0).max(150.0);
                    if ssh {
                        field_label(ui, "PROTOCOL");
                        let previous = editor.profile.protocol;
                        egui::ComboBox::from_id_salt("profile_protocol")
                            .selected_text(editor.profile.protocol.label())
                            .width(ui.available_width())
                            .show_ui(ui, |ui| {
                                for protocol in Protocol::ALL {
                                    ui.selectable_value(
                                        &mut editor.profile.protocol,
                                        protocol,
                                        protocol.label(),
                                    );
                                }
                            });
                        normalize_protocol_change(&mut editor.profile, previous);
                    } else {
                        ui.horizontal_top(|ui| {
                            field_col(ui, three_width, |ui| {
                                field_label(ui, "PROTOCOL");
                                let previous = editor.profile.protocol;
                                egui::ComboBox::from_id_salt("profile_protocol")
                                    .selected_text(editor.profile.protocol.label())
                                    .width(three_width)
                                    .show_ui(ui, |ui| {
                                        for protocol in Protocol::ALL {
                                            ui.selectable_value(
                                                &mut editor.profile.protocol,
                                                protocol,
                                                protocol.label(),
                                            );
                                        }
                                    });
                                normalize_protocol_change(&mut editor.profile, previous);
                            });
                            ui.add_space(gap);
                            // Shadowsocks is tcp-only; Trojan adds XHTTP
                            // through the chain-backed route. Offering the
                            // other transports would be rejected on save.
                            let transports: &[Transport] = match editor.profile.protocol {
                                Protocol::Shadowsocks => &[Transport::Tcp],
                                Protocol::Trojan => &[Transport::Tcp, Transport::Xhttp],
                                _ => &Transport::ALL,
                            };
                            let transport_locked = transports.len() == 1;
                            field_col(ui, three_width, |ui| {
                                field_label(ui, "TRANSPORT");
                                let quic_locked = editor.profile.protocol.is_slipstream();
                                let caption = if quic_locked {
                                    Transport::slipstream_caption(
                                        editor.profile.protocol == Protocol::SlipstreamSsh,
                                    )
                                } else {
                                    editor.profile.transport.label()
                                };
                                ui.add_enabled_ui(!transport_locked && !quic_locked, |ui| {
                                    egui::ComboBox::from_id_salt("profile_transport")
                                        .selected_text(caption)
                                        .width(three_width)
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
                            });
                            ui.add_space(gap);
                            field_col(ui, three_width, |ui| {
                                field_label(ui, "SECURITY");
                                // Trojan always runs TLS and Shadowsocks never
                                // does, so the selector stays informational.
                                let fixed_security = (editor.profile.protocol
                                    == Protocol::Trojan
                                    && editor.profile.transport == Transport::Tcp)
                                    || editor.profile.protocol == Protocol::Shadowsocks
                                    || editor.profile.protocol.is_slipstream();
                                ui.add_enabled_ui(!fixed_security, |ui| {
                                    egui::ComboBox::from_id_salt("profile_security")
                                        .selected_text(editor.profile.security.label())
                                        .width(three_width)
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
                            });
                        });
                    }
                    // Slipstream is DNS-over-QUIC: keep the model converged the
                    // moment the protocol is selected so the locked captions and
                    // saved row agree.
                    editor.profile.normalize_slipstream();

                    if !ssh && editor.profile.security == Security::Tls {
                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut editor.profile.allow_insecure,
                            "Allow Insecure (Skip TLS Certificate Verification)",
                        );
                        ui.label(
                            RichText::new(
                                "Needed for self-signed certificates or custom SNI setups. Only enable this for a server you trust.",
                            )
                            .size(10.5)
                            .color(AMBER),
                        );
                    }
                    ui.add_space(8.0);

                    if slipstream {
                        editor_section(ui, GLOBE, "SLIPSTREAM & TRANSPORT");
                        field_label(ui, "TUNNEL DOMAIN");
                        text_input(
                            ui,
                            &mut editor.profile.slipstream_domain,
                            "tunnel.example.com",
                        );
                        ui.add_space(6.0);
                        field_label(ui, "DNS RESOLVERS (COMMA SEPARATED)");
                        // Keyed per editor session (see `show_editor_modal`):
                        // a shared id would show the previous profile's
                        // resolvers here and then write them into this one.
                        let resolvers_id = resolvers_draft_id;
                        let mut resolvers = ui
                            .data_mut(|data| data.get_temp::<String>(resolvers_id))
                            .unwrap_or_else(|| editor.profile.slipstream_resolvers.join(", "));
                        text_input(ui, &mut resolvers, "8.8.8.8:53, 1.1.1.1:53");
                        editor.profile.slipstream_resolvers = resolvers
                            .split([',', ';', '\n'])
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                            .collect();
                        ui.data_mut(|data| data.insert_temp(resolvers_id, resolvers));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            field_label(ui, "CONGESTION");
                            let cubic =
                                editor.profile.slipstream_congestion.eq_ignore_ascii_case("cubic");
                            if editor_choice(ui, "BBR", !cubic).clicked() {
                                editor.profile.slipstream_congestion =
                                    String::from(crate::models::DEFAULT_SLIPSTREAM_CONGESTION);
                            }
                            if editor_choice(ui, "Cubic", cubic).clicked() {
                                editor.profile.slipstream_congestion = String::from("cubic");
                            }
                            let dcubic = editor
                                .profile
                                .slipstream_congestion
                                .eq_ignore_ascii_case("dcubic");
                            if editor_choice(ui, "DCubic", dcubic).clicked() {
                                editor.profile.slipstream_congestion = String::from("dcubic");
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            field_label(ui, "KEEP-ALIVE (MS)");
                            ui.add(
                                egui::DragValue::new(&mut editor.profile.slipstream_keep_alive_ms)
                                    .range(
                                        crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS
                                            ..=crate::models::MAX_SLIPSTREAM_KEEP_ALIVE_MS,
                                    )
                                    .speed(10.0),
                            );
                            ui.checkbox(
                                &mut editor.profile.slipstream_authoritative,
                                "Authoritative (direct UDP)",
                            );
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            field_label(ui, "MTU");
                            let mut mtu = editor
                                .profile
                                .mtu
                                .unwrap_or(crate::models::DEFAULT_SLIPSTREAM_MTU);
                            if ui
                                .add(
                                    egui::DragValue::new(&mut mtu)
                                        .range(
                                            crate::models::MIN_SLIPSTREAM_MTU
                                                ..=crate::models::MAX_SLIPSTREAM_MTU,
                                        )
                                        .speed(10.0),
                                )
                                .changed()
                            {
                                editor.profile.mtu = Some(mtu);
                            }
                            let mut automatic = editor.profile.mtu.is_none();
                            if ui.checkbox(&mut automatic, "Auto").changed() {
                                editor.profile.mtu = if automatic { None } else { Some(mtu) };
                            }
                        });
                        ui.add_space(6.0);
                        field_label(ui, "CERTIFICATE / SPKI PIN (OPTIONAL)");
                        text_input(
                            ui,
                            &mut editor.profile.slipstream_cert_pin,
                            "sha256:<hex or base64 digest>",
                        );
                        if editor.profile.protocol == Protocol::SlipstreamSsh {
                            ui.add_space(6.0);
                            field_label(ui, "OUTER AUTH TOKEN (OPTIONAL)");
                            secret_input(
                                ui,
                                &mut editor.profile.credential,
                                "Slipstream auth token",
                                editor.show_secret,
                            );
                        }
                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut editor.profile.slipstream_disable_gso,
                            "Disable UDP GSO (-gso)",
                        );
                        ui.add_space(6.0);
                        field_label(ui, "UPSTREAM SOCKS5 USERNAME (OPTIONAL)");
                        text_input(
                            ui,
                            &mut editor.profile.slipstream_socks_username,
                            "socks-user",
                        );
                        ui.add_space(6.0);
                        field_label(ui, "UPSTREAM SOCKS5 PASSWORD (OPTIONAL)");
                        secret_input(
                            ui,
                            &mut editor.profile.slipstream_socks_password,
                            "SOCKS5 password",
                            editor.show_secret,
                        );
                        ui.add_space(6.0);
                    }

                    if ssh {
                        editor_section(ui, WRENCH, "SSH AUTHENTICATION");
                        let uses_key = !editor.profile.ssh_private_key_path.trim().is_empty();
                        ui.horizontal(|ui| {
                            field_label(ui, "AUTH TYPE");
                            let password_active = !uses_key;
                            if editor_choice(ui, "Password", password_active).clicked()
                            {
                                editor.profile.ssh_private_key_path.clear();
                                editor.profile.ssh_key_passphrase.clear();
                            }
                            if editor_choice(ui, "Private Key", uses_key).clicked()
                            {
                                editor.profile.ssh_password.clear();
                            }
                        });
                        ui.add_space(6.0);
                        field_label(ui, "SSH USERNAME");
                        text_input(ui, &mut editor.profile.ssh_username, "deploy");
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            field_label(ui, "SSH PASSWORD");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.checkbox(&mut editor.show_ssh_password, "Show");
                            });
                        });
                        secret_input(
                            ui,
                            &mut editor.profile.ssh_password,
                            "Password",
                            editor.show_ssh_password,
                        );
                        ui.label(
                            RichText::new("Leave empty when authenticating with a private key.")
                                .size(10.5)
                                .color(MUTED),
                        );
                        ui.add_space(8.0);

                        field_label(ui, "PRIVATE KEY PATH");
                        text_input(
                            ui,
                            &mut editor.profile.ssh_private_key_path,
                            "~/.ssh/id_ed25519",
                        );
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            field_label(ui, "KEY PASSPHRASE");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.checkbox(&mut editor.show_ssh_passphrase, "Show");
                            });
                        });
                        secret_input(
                            ui,
                            &mut editor.profile.ssh_key_passphrase,
                            "Optional passphrase",
                            editor.show_ssh_passphrase,
                        );
                        ui.label(
                            RichText::new("Optional, and only used with the private key above.")
                                .size(10.5)
                                .color(MUTED),
                        );
                    } else {
                        editor_section(ui, WRENCH, "AUTHENTICATION");
                        let shadowsocks = editor.profile.protocol == Protocol::Shadowsocks;
                        if shadowsocks {
                            field_label(ui, "CIPHER METHOD");
                            let current = if crate::models::is_supported_shadowsocks_method(
                                &editor.profile.username,
                            ) {
                                editor.profile.username.trim().to_ascii_lowercase()
                            } else {
                                String::from("aes-256-gcm")
                            };
                            egui::ComboBox::from_id_salt("shadowsocks_cipher")
                                .selected_text(current.as_str())
                                .width(ui.available_width().min(260.0))
                                .show_ui(ui, |ui| {
                                    for method in crate::models::SHADOWSOCKS_METHODS {
                                        ui.selectable_value(
                                            &mut editor.profile.username,
                                            method.to_owned(),
                                            method,
                                        );
                                    }
                                });
                            editor.profile.username = if editor.profile.username.trim().is_empty() {
                                String::from("aes-256-gcm")
                            } else {
                                editor.profile.username.trim().to_ascii_lowercase()
                            };
                            ui.label(
                                RichText::new(
                                    "AEAD methods only: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, xchacha20-ietf-poly1305, 2022-blake3-*.",
                                )
                                .size(10.0)
                                .color(FAINT),
                            );
                            ui.add_space(8.0);
                        }
                        if matches!(
                            editor.profile.protocol,
                            Protocol::Socks5 | Protocol::Http
                        ) {
                            field_label(ui, "PROXY USERNAME");
                            text_input(ui, &mut editor.profile.username, "Optional username");
                            ui.label(
                                RichText::new(
                                    "Leave the username and password empty when the proxy needs no authentication.",
                                )
                                .size(10.0)
                                .color(FAINT),
                            );
                            ui.add_space(8.0);
                        }
                        ui.horizontal(|ui| {
                            field_label(ui, editor.profile.protocol.credential_label());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.checkbox(&mut editor.show_secret, "Show");
                            });
                        });
                        secret_input(
                            ui,
                            &mut editor.profile.credential,
                            "ID, UUID, or password",
                            editor.show_secret,
                        );
                        ui.add_space(8.0);

                        // Shadowsocks has no TLS, WebSocket, REALITY, or HTTP
                        // payload settings, and SOCKS5/HTTP proxies only expose
                        // their username/password, so those fields stay hidden.
                        if !shadowsocks
                            && !slipstream
                            && !matches!(
                                editor.profile.protocol,
                                Protocol::Socks5 | Protocol::Http
                            )
                        {
                            let two_width = ((ui.available_width() - gap) / 2.0).max(200.0);
                            ui.horizontal_top(|ui| {
                                field_col(ui, two_width, |ui| {
                                    field_label(ui, "SNI / SERVER NAME");
                                    text_input(ui, &mut editor.profile.sni, "www.microsoft.com");
                                });
                                ui.add_space(gap);
                                field_col(ui, two_width, |ui| {
                                    field_label(ui, "FINGERPRINT");
                                    text_input(ui, &mut editor.profile.fingerprint, "chrome");
                                });
                            });
                            ui.add_space(8.0);

                            field_label(ui, "ALPN (COMMA-SEPARATED)");
                            text_input(ui, &mut editor.profile.alpn, "http/1.1");
                            ui.add_space(8.0);

                            let websocket = editor.profile.transport == Transport::Ws;
                            ui.add_enabled_ui(websocket, |ui| {
                                field_label(ui, "WEBSOCKET HOST / PATH");
                                ui.horizontal_top(|ui| {
                                    field_col(ui, two_width, |ui| {
                                        text_input(ui, &mut editor.profile.host, "cdn.example.com");
                                    });
                                    ui.add_space(gap);
                                    field_col(ui, two_width, |ui| {
                                        text_input(ui, &mut editor.profile.path, "/ws");
                                    });
                                });
                            });
                            ui.add_space(8.0);

                            let xhttp = editor.profile.transport == Transport::Xhttp;
                            ui.add_enabled_ui(xhttp, |ui| {
                                field_label(ui, "XHTTP HOST / PATH");
                                ui.horizontal_top(|ui| {
                                    field_col(ui, two_width, |ui| {
                                        text_input(ui, &mut editor.profile.host, "cdn.example.com");
                                    });
                                    ui.add_space(gap);
                                    field_col(ui, two_width, |ui| {
                                        text_input(ui, &mut editor.profile.path, "/xhttp");
                                    });
                                });
                                ui.add_space(6.0);
                                field_label(ui, "XHTTP MODE");
                                let mut mode = editor.profile.xhttp_mode_value().to_owned();
                                egui::ComboBox::from_id_salt("profile_xhttp_mode")
                                    .selected_text(mode.as_str())
                                    .width(two_width)
                                    .show_ui(ui, |ui| {
                                        for candidate in crate::models::XHTTP_MODES {
                                            ui.selectable_value(
                                                &mut mode,
                                                String::from(candidate),
                                                candidate,
                                            );
                                        }
                                    });
                                editor.profile.xhttp_mode = Some(mode);
                                ui.add_space(6.0);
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
                            });
                            ui.add_space(8.0);

                            let reality = editor.profile.security == Security::Reality;
                            ui.add_enabled_ui(reality, |ui| {
                                field_label(ui, "REALITY PUBLIC KEY / SHORT ID");
                                ui.horizontal_top(|ui| {
                                    field_col(ui, two_width, |ui| {
                                        text_input(
                                            ui,
                                            &mut editor.profile.reality_public_key,
                                            "Reality public key",
                                        );
                                    });
                                    ui.add_space(gap);
                                    field_col(ui, two_width, |ui| {
                                        text_input(ui, &mut editor.profile.reality_short_id, "Short ID");
                                    });
                                });
                            });
                            ui.add_space(8.0);

                            field_label(ui, "CUSTOM HTTP PAYLOAD");
                            multiline_input(
                                ui,
                                &mut editor.profile.custom_payload,
                                "CONNECT [host_port] [protocol][crlf]Host: [host][crlf][crlf]",
                                4,
                            );
                        }
                    }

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
                        ui.label(
                            RichText::new("1-128 concurrent streams")
                                .size(10.0)
                                .color(FAINT),
                        );
                    });
                    ui.label(
                        RichText::new(
                            "gRPC and HTTP/2 already multiplex, so mux is skipped there; SSH, SOCKS5, and HTTP use single streams.",
                        )
                        .size(10.0)
                        .color(FAINT),
                    );
                    ui.add_space(6.0);
                });

            // Validation feedback lives outside the scroll area so it stays
            // visible wherever the form is scrolled to.
            if let Some(error) = &editor.error {
                ui.add_space(10.0);
                Frame::new()
                    .fill(RED.gamma_multiply(0.08))
                    .stroke(Stroke::new(1.0, RED.gamma_multiply(0.3)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.label(RichText::new(error.as_str()).size(11.5).color(RED));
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
                    if primary_button(ui, icon_text(CHECK, "Save Profile"))
                        .on_hover_text("Validate and save this profile")
                        .clicked()
                    {
                        save = true;
                    }
                });
            });
        });

    if response.should_close() {
        cancel = true;
    }

    if save {
        match validate_editor(&mut editor) {
            Ok(profile) => {
                state.save_profile(profile, editor.is_new);
                super::persist_profiles(state);
                ctx.data_mut(|data| {
                    data.remove_temp::<String>(resolvers_draft_id);
                    data.remove_temp::<bool>(first_frame_id);
                });
            }
            Err(error) => {
                editor.error = Some(error);
                state.editor = Some(editor);
            }
        }
    } else if cancel {
        // Discard the draft, including the cached resolver text and the
        // first-frame scroll reset marker.
        ctx.data_mut(|data| {
            data.remove_temp::<String>(resolvers_draft_id);
            data.remove_temp::<bool>(first_frame_id);
        });
    } else {
        state.editor = Some(editor);
    }
}

/// Keep dependent fields consistent when the editor switches protocols.
///
/// The port follows the new protocol's default, and leaving Slipstream must
/// unlock the QUIC transport: `Transport::ALL` does not offer `quic`, so a
/// VLESS profile left on `quic` would fail on save with a confusing error.
/// The forced `allow_insecure` default of a Slipstream profile is also reset,
/// so switching to a TLS profile starts from certificate verification on.
fn normalize_protocol_change(profile: &mut Profile, previous: Protocol) {
    if previous == profile.protocol {
        return;
    }
    if profile.port == previous.default_port() || profile.port == 0 {
        profile.port = profile.protocol.default_port();
    }
    if previous.is_slipstream() && !profile.protocol.is_slipstream() {
        if profile.transport == Transport::Quic {
            profile.transport = Transport::Tcp;
        }
        profile.allow_insecure = false;
    }
    profile.normalize_slipstream();
}

fn validate_editor(editor: &mut ProfileEditor) -> Result<Profile, String> {
    let group = editor.group.clone();
    let profile = &mut editor.profile;
    profile.set_group(&group);
    profile.name = profile.name.trim().to_string();
    profile.address = profile.address.trim().to_string();
    if profile.address.is_empty() {
        return Err(String::from("Server address is required"));
    }
    if profile.port == 0 {
        return Err(String::from("Port must be between 1 and 65535"));
    }
    // Shadowsocks is tcp-only. Trojan supports tcp through its adapter and
    // xhttp through the chain-backed route; imports and hand-edited JSON must
    // pass the same check as the editor selector.
    if profile.protocol == Protocol::Shadowsocks && profile.transport != Transport::Tcp {
        return Err(String::from("Shadowsocks only supports the tcp transport"));
    }
    if profile.protocol == Protocol::Trojan
        && !matches!(profile.transport, Transport::Tcp | Transport::Xhttp)
    {
        return Err(format!(
            "Trojan only supports the tcp or xhttp transport; {} is not supported",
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
        // The Trojan adapter always performs a TLS handshake. XHTTP keeps the
        // selected security so plain HTTP/1.1 and REALITY remain available.
        profile.security = Security::Tls;
    }
    if profile.protocol.is_slipstream() {
        profile.slipstream_domain = profile.slipstream_domain.trim().to_owned();
        crate::core::slipstream::validate_domain(&profile.slipstream_domain)
            .map_err(|error| error.to_string())?;
        for resolver in &profile.slipstream_resolvers {
            crate::core::slipstream::parse_resolver(resolver)?;
        }
        let congestion = profile.slipstream_congestion.trim().to_ascii_lowercase();
        if !matches!(congestion.as_str(), "bbr" | "cubic" | "dcubic") {
            return Err(String::from(
                "Slipstream congestion control must be bbr, cubic, or dcubic",
            ));
        }
        // A password without a username cannot be used by RFC 1929.
        if profile.slipstream_socks_username.trim().is_empty()
            && !profile.slipstream_socks_password.is_empty()
        {
            return Err(String::from(
                "Slipstream upstream SOCKS5 needs a username when a password is set",
            ));
        }
        profile.slipstream_congestion = congestion;
        profile.slipstream_keep_alive_ms = profile.slipstream_keep_alive_ms.clamp(
            crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS,
            crate::models::MAX_SLIPSTREAM_KEEP_ALIVE_MS,
        );
        if let Some(mtu) = profile.mtu
            && !(crate::models::MIN_SLIPSTREAM_MTU..=crate::models::MAX_SLIPSTREAM_MTU)
                .contains(&mtu)
        {
            return Err(format!(
                "Slipstream MTU must be between {} and {}",
                crate::models::MIN_SLIPSTREAM_MTU,
                crate::models::MAX_SLIPSTREAM_MTU
            ));
        }
        // Slipstream owns its QUIC/TLS handshake; the model stays quic + none.
        profile.normalize_slipstream();
    }
    if matches!(profile.protocol, Protocol::Vless | Protocol::Vmess) {
        profile.credential = normalize_connection_id(profile.protocol, &profile.credential)?;
    } else if profile.protocol == Protocol::Trojan && profile.credential.trim().is_empty() {
        return Err(String::from("A password is required for this protocol"));
    } else if matches!(profile.protocol, Protocol::Ssh | Protocol::SlipstreamSsh) {
        profile.ssh_username = profile.ssh_username.trim().to_owned();
        profile.ssh_private_key_path = profile.ssh_private_key_path.trim().to_owned();
        if profile.ssh_username.is_empty() {
            return Err(String::from("SSH username is required"));
        }
        if profile.ssh_password.is_empty() && profile.ssh_private_key_path.is_empty() {
            return Err(String::from("SSH password or private key path is required"));
        }
        if profile.protocol == Protocol::Ssh {
            // Keep the pre-SSH-field JSON columns in sync for older builds and
            // for profiles that are exported straight from the model.
            profile.username = profile.ssh_username.clone();
            profile.credential = profile.ssh_password.clone();
        }
    }
    if !matches!(profile.protocol, Protocol::Ssh | Protocol::SlipstreamSsh) {
        // Do not persist SSH-only secrets on a profile that no longer uses
        // them after a protocol change in the editor.
        profile.ssh_username.clear();
        profile.ssh_password.clear();
        profile.ssh_private_key_path.clear();
        profile.ssh_key_passphrase.clear();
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
        .map(|profile| (profile.name.clone(), profile.endpoint()))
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

/// Render the profile QR modal: the exported URI as a scannable matrix plus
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

/// Paint the QR matrix for `uri` into a square of at most `max_size` pixels.
///
/// The module matrix is cached in egui temp data, so repainting the modal does
/// not re-encode the URI, and it is painted with `ui.painter()` instead of an
/// image texture.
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
    painter.rect_filled(square, CornerRadius::same(10), Color32::WHITE);
    if let Some(matrix) = matrix.matrix.as_ref() {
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
                Color32::from_rgb(12, 16, 24),
            );
        }
    } else {
        painter.text(
            square.center(),
            Align2::CENTER_CENTER,
            "QR unavailable",
            FontId::proportional(13.0),
            RED,
        );
    }
}

/// Cached QR payload: the encoded URI plus its module matrix.
struct QrMatrix {
    uri: String,
    matrix: Option<EncodedMatrix>,
}

struct EncodedMatrix {
    width: usize,
    modules: Vec<bool>,
}

impl QrMatrix {
    fn encode(uri: &str) -> Self {
        Self {
            uri: uri.to_owned(),
            matrix: EncodedMatrix::encode(uri),
        }
    }
}

impl EncodedMatrix {
    /// Encode `data` as a QR matrix. A QR code holds at most ~2.9 KB, so a
    /// long profile URI can legitimately fail; the modal says so instead of
    /// panicking.
    fn encode(data: &str) -> Option<Self> {
        let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
        let width = code.width();
        let colors = code.to_colors();
        Some(Self {
            width,
            modules: colors
                .into_iter()
                .map(|color| color == qrcode::Color::Dark)
                .collect(),
        })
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
                "vless://...\nss://...\ntrojan://...\nslipstream://...\n# comments and blank lines are ignored",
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
    fn switching_away_from_slipstream_unlocks_the_quic_transport() {
        let mut profile = Profile::new(4, Protocol::Slipstream, "S", "198.51.100.7", 53);
        profile.slipstream_domain = String::from("tunnel.example.com");
        profile.credential = String::from("auth-token");
        profile.normalize_slipstream();
        assert_eq!(profile.transport, Transport::Quic);

        profile.protocol = Protocol::Vless;
        normalize_protocol_change(&mut profile, Protocol::Slipstream);
        assert_eq!(
            profile.transport,
            Transport::Tcp,
            "a quic profile must not stay locked to an unavailable transport"
        );
        assert!(
            !profile.allow_insecure,
            "the Slipstream insecure default must not leak into a TLS profile"
        );
        // The default port follows the new protocol.
        assert_eq!(profile.port, Protocol::Vless.default_port());
    }

    #[test]
    fn switching_to_slipstream_normalizes_the_model() {
        let mut profile = Profile::new(5, Protocol::Vless, "V", "198.51.100.8", 443);
        profile.security = Security::Tls;
        profile.transport = Transport::Ws;
        profile.protocol = Protocol::Slipstream;
        profile.slipstream_domain = String::from("tunnel.example.com");
        normalize_protocol_change(&mut profile, Protocol::Vless);
        assert_eq!(profile.transport, Transport::Quic);
        assert_eq!(profile.security, Security::None);
        assert!(profile.allow_insecure);
    }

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
                profile.credential = String::from("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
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
            Protocol::Slipstream => {
                profile.slipstream_domain = String::from("tunnel.example.com");
                profile.credential = String::from("auth-token");
            }
            Protocol::SlipstreamSsh => {
                profile.slipstream_domain = String::from("tunnel.example.com");
                profile.ssh_username = String::from("deploy");
                profile.ssh_password = String::from("secret");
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
            if protocol.is_slipstream() {
                assert_eq!(saved.transport, Transport::Quic);
                assert_eq!(saved.security, Security::None);
                assert!(saved.allow_insecure);
            }
        }

        // Shadowsocks with a missing method is rejected with a clear message.
        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Shadowsocks));
        editor.profile.username.clear();
        let error = validate_editor(&mut editor).expect_err("missing method");
        assert!(error.contains("AEAD"), "{error}");
    }

    #[test]
    fn editor_validates_slipstream_fields() {
        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Slipstream));
        editor.profile.slipstream_domain.clear();
        let error = validate_editor(&mut editor).expect_err("domain is required");
        assert!(error.contains("tunnel domain"), "{error}");

        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Slipstream));
        editor.profile.slipstream_resolvers = vec![String::from("not-a-resolver")];
        let error = validate_editor(&mut editor).expect_err("resolver must be ip:port");
        assert!(error.contains("resolver"), "{error}");

        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Slipstream));
        editor.profile.slipstream_congestion = String::from("reno");
        let error = validate_editor(&mut editor).expect_err("unknown congestion control");
        assert!(error.contains("bbr"), "{error}");

        let mut editor = ProfileEditor::existing(sample_profile(Protocol::Slipstream));
        editor.profile.slipstream_keep_alive_ms = 5_000_000;
        let saved = validate_editor(&mut editor).expect("clamped keep-alive saves");
        assert_eq!(
            saved.slipstream_keep_alive_ms,
            crate::models::MAX_SLIPSTREAM_KEEP_ALIVE_MS
        );
        assert_eq!(saved.transport, Transport::Quic);
        assert_eq!(saved.security, Security::None);
        assert!(
            saved.allow_insecure,
            "QUIC defaults to insecure for the tunnel"
        );

        // Slipstream + SSH needs the inner SSH credentials.
        let mut editor = ProfileEditor::existing(sample_profile(Protocol::SlipstreamSsh));
        editor.profile.ssh_username.clear();
        let error = validate_editor(&mut editor).expect_err("ssh username is required");
        assert!(error.contains("SSH username"), "{error}");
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
                .show(ctx, |ui| show_inner(ui, &mut state));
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
            String::from("vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@one.example.com:443#One");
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

        let mut active = Profile::new(1, Protocol::Vless, "2czt8ytd9o", "www.nagwa.com", 443);
        active.credential = String::from("8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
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
                    egui::Frame::new()
                        .inner_margin(Margin::symmetric(14, 0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for row in &rows {
                                layouts.push(profile_row(ui, &mut state, row));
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
        vless.credential = String::from("b831381d-6324-4d53-ad4f-8cda48b30811");
        vless.security = Security::Tls;
        vless.transport = Transport::Ws;
        vless.path = String::from("/ws");
        profiles.push(vless);

        let mut vmess = Profile::new(32, Protocol::Vmess, "M", "m.example.com", 443);
        vmess.credential = String::from("4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42");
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

        let mut slip = Profile::new(38, Protocol::Slipstream, "SL", "t.example.com", 53);
        slip.slipstream_domain = String::from("tunnel.example.com");
        slip.credential = String::from("token");
        profiles.push(slip);

        let mut slip_ssh = Profile::new(39, Protocol::SlipstreamSsh, "SL+SSH", "t.example.com", 53);
        slip_ssh.slipstream_domain = String::from("tunnel.example.com");
        slip_ssh.ssh_username = String::from("deploy");
        slip_ssh.ssh_password = String::from("secret");
        profiles.push(slip_ssh);

        for profile in &profiles {
            let uri = crate::parser::export_uri(profile).unwrap_or_else(|error| {
                panic!("{} export failed: {error}", profile.protocol.label())
            });
            let matrix = EncodedMatrix::encode(&uri)
                .unwrap_or_else(|| panic!("{} QR encoding failed", profile.protocol.label()));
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
        assert_eq!(matching_profiles(profiles, "").count(), 1);
        assert_eq!(matching_profiles(profiles, "tokyo").count(), 1);
        assert_eq!(matching_profiles(profiles, "VLESS").count(), 1);
        assert_eq!(matching_profiles(profiles, "TOKYO.EXAMPLE.COM").count(), 1);
        assert_eq!(matching_profiles(profiles, "443").count(), 1);
        assert_eq!(matching_profiles(profiles, "berlin").count(), 0);
    }
}
