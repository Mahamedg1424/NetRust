//! Profiles page: saved list, clipboard import, editor modal, and deletion.

use std::sync::Arc;

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Id, Layout, Margin, Response, RichText, Stroke, Ui,
    vec2,
};

use crate::models::{
    AppState, Page, ProbeOutcome, Profile, ProfileEditor, Protocol, Security, Transport,
    normalize_connection_id,
};
use crate::ui::{
    ACCENT, ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, BORDER, CARD, CARD_ALT, CHECK, CLIPBOARD_TEXT,
    CYAN, FAINT, GLOBE, GREEN, MUTED, PLUS, POWER, RED, TEXT, TRASH, WRENCH, X, card, chip,
    danger_button, empty_state, field_label, icon_text, multiline_input, page_heading_with_icon,
    primary_button, protocol_badge, search_input, secondary_button, secret_input, text_input,
};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    ui.horizontal(|ui| {
        page_heading_with_icon(
            ui,
            GLOBE,
            "Profiles",
            "Saved endpoints for proxies, tunnels, and local gateways.",
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if primary_button(ui, icon_text(PLUS, "New Profile")).clicked() {
                let id = state.allocate_profile_id();
                state.editor = Some(ProfileEditor::new(id));
            }
            if secondary_button(ui, icon_text(CLIPBOARD_TEXT, "Import from Clipboard")).clicked() {
                state.request_clipboard_import();
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            }
            let busy = state.ping_all.in_progress || state.ping.in_progress;
            let label = if busy {
                icon_text(X, "Cancel Ping")
            } else {
                icon_text(ARROW_CLOCKWISE, "Test All Ping")
            };
            if secondary_button(ui, label).clicked() {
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

    ui.add_space(18.0);
    if state.profiles.is_empty() {
        card(ui, |ui| {
            empty_state(
                ui,
                "No saved profiles",
                "Create a profile or copy a supported URI and use Import from Clipboard.",
            );
        });
        return;
    }

    let filtered = filtered_profiles(ui, state);
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(GLOBE).size(11.0).color(ACCENT_BRIGHT));
            field_label(ui, "SAVED PROFILES");
            ui.add_space(10.0);
            ui.allocate_ui_with_layout(
                vec2(260.0, 30.0),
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
            for (index, profile) in filtered.iter().enumerate() {
                profile_row(ui, state, profile);
                if index + 1 < filtered.len() {
                    ui.add_space(7.0);
                }
            }
        }
    });
}

/// Cached filtered rows. Rebuilding is keyed by the search text and a
/// monotonic profile revision, so typing and editing stay O(n) while normal
/// repaints (traffic, hover, ping updates) become O(1).
///
/// Rows hold only the fields the list renders. The full `Profile` (with its
/// credentials, tags, and protocol options) is looked up from the store only
/// when the user opens the editor, so a repaint never clones the whole list.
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
    endpoint: String,
    protocol: Protocol,
    security: Security,
    transport: Transport,
    allow_insecure: bool,
    summary: String,
}

impl ProfileRow {
    fn new(profile: &Profile) -> Self {
        Self {
            id: profile.id,
            name: profile.name.clone(),
            endpoint: profile.endpoint(),
            protocol: profile.protocol,
            security: profile.security,
            transport: profile.transport,
            allow_insecure: profile.allow_insecure,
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
        "{} {} {} {} {}",
        profile.name,
        profile.endpoint(),
        profile.protocol.label(),
        profile.transport.label(),
        profile.security.display()
    )
    .to_lowercase();
    haystack.contains(query)
}

fn profile_row(ui: &mut Ui, state: &mut AppState, profile: &ProfileRow) {
    let selected = state.selected_profile_id == Some(profile.id);
    let fill = if selected { CARD_ALT } else { CARD };
    let stroke = if selected {
        Stroke::new(1.0, ACCENT.gamma_multiply(0.45))
    } else {
        Stroke::new(1.0, BORDER)
    };
    Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                protocol_badge(ui, profile.protocol);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal(|ui| {
                        let title = if profile.name.trim().is_empty() {
                            profile.endpoint.as_str()
                        } else {
                            profile.name.as_str()
                        };
                        ui.label(RichText::new(title).size(14.5).strong().color(TEXT));
                        if selected {
                            chip(ui, "SELECTED", GREEN);
                        }
                    });
                    ui.label(
                        RichText::new(profile.endpoint.as_str())
                            .monospace()
                            .size(10.5)
                            .color(MUTED),
                    )
                    .on_hover_text(profile.summary.as_str());
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if row_button(ui, &icon_text(TRASH, "Delete"), false, true).clicked() {
                        state.delete_confirm = Some(profile.id);
                    }
                    if row_button(ui, &icon_text(WRENCH, "Edit"), false, false).clicked() {
                        // Copy the full profile only for the editor, never per frame.
                        if let Some(full) =
                            state.profiles.iter().find(|entry| entry.id == profile.id)
                        {
                            state.editor = Some(ProfileEditor::existing(full.clone()));
                        }
                    }
                    if row_button(ui, &icon_text(POWER, "Connect"), true, false).clicked() {
                        state.select_profile(profile.id);
                        state.page = Page::Home;
                        state.start_connection();
                    }
                    latency_badge(
                        ui,
                        state.ping_all.results.get(&profile.id),
                        state.ping_all.in_progress,
                    );
                    chip(
                        ui,
                        profile.security.display(),
                        security_color(profile.security),
                    );
                    if profile.security == Security::Tls && profile.allow_insecure {
                        chip(ui, "INSECURE", AMBER);
                    }
                    chip(ui, profile.transport.display(), CYAN);
                });
            });
        });
}

fn row_button(ui: &mut Ui, text: &str, primary: bool, danger: bool) -> Response {
    let (fill, color, stroke) = if danger {
        (
            RED.gamma_multiply(0.09),
            RED,
            Stroke::new(1.0, RED.gamma_multiply(0.28)),
        )
    } else if primary {
        (ACCENT, Color32::WHITE, Stroke::new(1.0, ACCENT_BRIGHT))
    } else {
        (CARD_ALT, TEXT, Stroke::new(1.0, BORDER))
    };
    ui.add(
        egui::Button::new(RichText::new(text).size(11.5).strong().color(color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
            .min_size(vec2(68.0, 30.0)),
    )
}

fn latency_badge(ui: &mut Ui, outcome: Option<&ProbeOutcome>, testing: bool) {
    let (text, color, hover) = match (testing, outcome) {
        (true, None) => (String::from("PING ..."), FAINT, None),
        (_, None) => (String::from("PING --"), FAINT, None),
        (_, Some(ProbeOutcome::Latency(ms))) if *ms < 120 => (format!("PING {ms} ms"), GREEN, None),
        (_, Some(ProbeOutcome::Latency(ms))) if *ms < 300 => (format!("PING {ms} ms"), AMBER, None),
        (_, Some(ProbeOutcome::Latency(ms))) => (format!("PING {ms} ms"), RED, None),
        (_, Some(ProbeOutcome::Timeout)) => (
            String::from("PING timeout"),
            AMBER,
            Some("No TCP handshake completed within 5 seconds"),
        ),
        (_, Some(ProbeOutcome::Unreachable(message))) => (
            String::from("PING unreachable"),
            RED,
            Some(message.as_str()),
        ),
    };
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = vec2(7.0, 2.0);
        ui.spacing_mut().interact_size.y = 22.0;
        let response = ui.add(
            egui::Button::new(RichText::new(text).size(9.5).strong().color(color))
                .fill(color.gamma_multiply(0.10))
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.28)))
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(0.0, 22.0)),
        );
        if let Some(hover) = hover {
            response.on_hover_text(hover);
        }
    });
}

fn security_color(security: Security) -> Color32 {
    match security {
        Security::None => FAINT,
        Security::Tls => GREEN,
        Security::Reality => AMBER,
    }
}

/// Modal for creating or editing a profile.
pub fn show_editor_modal(ctx: &egui::Context, state: &mut AppState) {
    let Some(mut editor) = state.editor.take() else {
        return;
    };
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
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            egui::ScrollArea::vertical()
                .id_salt("profile_editor_scroll")
                .max_height(480.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    field_label(ui, "PROFILE NAME");
                    text_input(ui, &mut editor.profile.name, "Tokyo Edge");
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

                    let ssh = editor.profile.protocol == Protocol::Ssh;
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
                        if previous != editor.profile.protocol
                            && (editor.profile.port == previous.default_port()
                                || editor.profile.port == 0)
                        {
                            editor.profile.port = editor.profile.protocol.default_port();
                        }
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
                                if previous != editor.profile.protocol
                                    && (editor.profile.port == previous.default_port()
                                        || editor.profile.port == 0)
                                {
                                    editor.profile.port = editor.profile.protocol.default_port();
                                }
                            });
                            ui.add_space(gap);
                            field_col(ui, three_width, |ui| {
                                field_label(ui, "TRANSPORT");
                                egui::ComboBox::from_id_salt("profile_transport")
                                    .selected_text(editor.profile.transport.label())
                                    .width(three_width)
                                    .show_ui(ui, |ui| {
                                        for transport in Transport::ALL {
                                            ui.selectable_value(
                                                &mut editor.profile.transport,
                                                transport,
                                                transport.label(),
                                            );
                                        }
                                    });
                            });
                            ui.add_space(gap);
                            field_col(ui, three_width, |ui| {
                                field_label(ui, "SECURITY");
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
                    }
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

                    if ssh {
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
                });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                    cancel = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, icon_text(CHECK, "Save Profile")).clicked() {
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
            }
            Err(error) => {
                editor.error = Some(error);
                state.editor = Some(editor);
            }
        }
    } else if !cancel {
        state.editor = Some(editor);
    }
}

fn validate_editor(editor: &mut ProfileEditor) -> Result<Profile, String> {
    let profile = &mut editor.profile;
    profile.name = profile.name.trim().to_string();
    profile.address = profile.address.trim().to_string();
    if profile.address.is_empty() {
        return Err(String::from("Server address is required"));
    }
    if profile.port == 0 {
        return Err(String::from("Port must be between 1 and 65535"));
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
        // Keep the pre-SSH-field JSON columns in sync for older builds and for
        // profiles that are exported straight from the model.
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
    let Some(profile) = state
        .profiles
        .iter()
        .find(|profile| profile.id == id)
        .cloned()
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
                    "{} ({}) will be removed from the saved list.",
                    profile.name,
                    profile.endpoint()
                ))
                .size(12.0)
                .color(MUTED),
            );
            ui.add_space(5.0);
            ui.label(
                RichText::new(
                    "If this profile is active, stopping its tunnel first is recommended.",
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

fn field_col<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), add);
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
