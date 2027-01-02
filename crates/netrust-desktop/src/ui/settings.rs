//! Settings page: network, DNS, platform-appropriate TUN privileges, and
//! local storage cards, plus the Linux-only centered sudo authentication modal.

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Frame, Id, Layout, Margin, Order, Pos2, RichText,
    ScrollArea, Sense, Stroke, Ui, vec2,
};

use crate::models::{
    AppState, ConnectionStatus, DEFAULT_TUN_MTU, LatencyMode, LogLevel, MIN_LOCAL_PORT,
    SplitDnsRule, ToastKind, parse_tun_mtu,
};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, BORDER, CARD, CHECK, COPY, CYAN, EMERALD, FAINT, GEAR,
    GLOBE, GREEN, MAGNIFYING_GLASS, MUTED, RED, SHIELD_CHECK, TEXT, TRASH, X, card, chip,
    detected_lan_addresses, field_label, icon_text, page_heading_with_icon, persist_profiles,
    persist_settings, primary_button, secondary_button, secret_input, text_input,
};

/// Quick-pick resolver pairs offered next to the TUN DNS fields.
const DNS_PRESETS: [(&str, &str, &str); 5] = [
    ("Cloudflare", "1.1.1.1", "1.0.0.1"),
    ("Google", "8.8.8.8", "8.8.4.4"),
    ("Quad9", "9.9.9.9", "149.112.112.112"),
    ("AdGuard", "94.140.14.14", "94.140.15.15"),
    ("Gcore", "95.85.95.85", "2.56.220.2"),
];

pub fn show(ui: &mut Ui, state: &mut AppState, update: &mut crate::updater::UpdateUi) {
    page_heading_with_icon(
        ui,
        GEAR,
        "Settings",
        "Network, DNS, privilege, and storage configuration.",
    );
    ui.add_space(14.0);

    ScrollArea::vertical()
        .id_salt("settings_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            network_card(ui, state);
            ui.add_space(14.0);
            // DNS sits above LAN sharing: the resolvers apply to every TUN
            // session, while LAN sharing only changes who may reach the
            // listener.
            dns_card(ui, state);
            ui.add_space(14.0);
            split_dns_card(ui, state);
            ui.add_space(14.0);
            lan_card(ui, state);
            ui.add_space(14.0);
            // The sudo password card is Linux-only: Windows elevates the whole
            // process through UAC at launch and never stores or replays a
            // password, so it gets its own privilege card instead.
            if cfg!(target_os = "linux") {
                sudo_card(ui, state);
            } else {
                elevation_card(ui);
            }
            ui.add_space(14.0);
            profile_tuning_card(ui, state);
            ui.add_space(14.0);
            behavior_card(ui, state);
            ui.add_space(14.0);
            storage_card(ui);
            ui.add_space(14.0);
            crate::updater::about_card(ui, state, update);
            ui.add_space(18.0);
        });
}

fn card_header(ui: &mut Ui, icon: &str, title: &str, badge: Option<(&str, Color32)>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(icon).size(11.0).color(ACCENT_BRIGHT));
        field_label(ui, title);
        if let Some((text, color)) = badge {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                chip(ui, text, color);
            });
        }
    });
    ui.add_space(3.0);
}

fn network_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        card_header(
            ui,
            GLOBE,
            "NETWORK & PORTS",
            Some(("APPLIES ON NEXT START", FAINT)),
        );
        ui.label(
            RichText::new("Local listener")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "One port serves both the SOCKS5 and the HTTP proxy. Values outside 1024-65535 are rejected; when LAN sharing is on, the LAN port in the next card replaces this loopback port.",
            )
            .size(11.0)
            .color(MUTED),
        );
        ui.add_space(10.0);

        ui.horizontal(|ui| {
            field_label(ui, "SOCKS5 / HTTP PORT");
            ui.add_space(8.0);
            let mut port = state.settings.local_socks_port;
            let response = ui.add(
                egui::DragValue::new(&mut port)
                    .range(MIN_LOCAL_PORT..=u16::MAX)
                    .speed(1.0)
                    .fixed_decimals(0),
            );
            if response.changed() && state.set_local_socks_port(port).is_ok() {
                persist_settings(state);
            }
            ui.add_space(6.0);
            let (host, active_port) = if state.settings.allow_lan {
                ("0.0.0.0", state.settings.validated_lan_port())
            } else {
                ("127.0.0.1", state.settings.listener_port())
            };
            ui.label(
                RichText::new(format!("{host}:{active_port}"))
                    .monospace()
                    .size(10.5)
                    .color(CYAN),
            );
        });

        ui.add_space(12.0);
        let mut bypass_lan = state.settings.bypass_lan;
        if ui
            .checkbox(
                &mut bypass_lan,
                "Bypass LAN ranges (10/8, 172.16/12, 192.168/16)",
            )
            .changed()
        {
            state.set_bypass_lan(bypass_lan);
            persist_settings(state);
        }
        ui.label(
            RichText::new("Off sends private-range traffic through the tunnel as well.")
                .size(10.0)
                .color(FAINT),
        );

        ui.add_space(8.0);
        let mut block_ipv6 = state.settings.block_ipv6_in_tun;
        if ui
            .checkbox(
                &mut block_ipv6,
                "Block IPv6 leaks in TUN mode (::/1 and 8000::/1)",
            )
            .changed()
        {
            state.set_block_ipv6_in_tun(block_ipv6);
            persist_settings(state);
        }
        ui.label(
            RichText::new("Keeps dual-stack hosts from routing around the tunnel.")
                .size(10.0)
                .color(FAINT),
        );

        ui.add_space(8.0);
        let mut block_quic = state.settings.block_quic_udp;
        if ui
            .checkbox(&mut block_quic, "Block QUIC (UDP 443) over TCP tunnels")
            .changed()
        {
            state.set_block_quic_udp(block_quic);
            persist_settings(state);
        }
        ui.label(
            RichText::new(
                "VLESS WS and other TCP outbounds cannot carry QUIC, so dropping it forces browsers onto TLS/TCP instead of ERR_QUIC_PROTOCOL_ERROR. Leave this off for WebRTC or cloud-gaming streams that need UDP 443.",
            )
            .size(10.0)
            .color(FAINT),
        );

        ui.add_space(12.0);
        tun_mtu_row(ui, state);

        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            field_label(ui, "HTTP/2 LATENCY MODE");
            ui.add_space(8.0);
            for mode in LatencyMode::ALL {
                let selected = state.settings.latency_mode == mode;
                if ui
                    .selectable_label(selected, mode.label())
                    .on_hover_text(mode.detail())
                    .clicked()
                    && !selected
                {
                    state.settings.latency_mode = mode;
                    persist_settings(state);
                }
            }
        });
        ui.label(
            RichText::new("Balanced keeps proxy-sized H2 windows; Low Latency uses smaller windows for games and calls.")
                .size(10.0)
                .color(FAINT),
        );

        ui.add_space(12.0);
        let mut failover = state.settings.auto_failover_enabled;
        if ui
            .checkbox(&mut failover, "Ordered Auto-Failover")
            .changed()
        {
            state.settings.auto_failover_enabled = failover;
            persist_settings(state);
        }
        ui.label(
            RichText::new("Rotates to the next selected profile after repeated health-probe failures or rebuild errors.")
                .size(10.0)
                .color(FAINT),
        );
        if state.settings.auto_failover_enabled {
            let mut candidates = state.settings.auto_failover_profile_ids.clone();
            let mut changed = false;
            let names: std::collections::HashMap<u64, String> = state
                .profiles
                .iter()
                .map(|profile| (profile.id, profile.name.clone()))
                .collect();
            let mut remove = None;
            let mut move_up = None;
            let mut move_down = None;
            let len = candidates.len();
            for index in 0..len {
                let id = candidates[index];
                ui.horizontal(|ui| {
                    let label = names
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| format!("Profile {id}"));
                    ui.label(
                        RichText::new(format!("{}. {label}", index + 1))
                            .size(10.5)
                            .color(MUTED),
                    );
                    if index > 0 && ui.small_button("Up").clicked() {
                        move_up = Some(index);
                    }
                    if index + 1 < len && ui.small_button("Down").clicked() {
                        move_down = Some(index);
                    }
                    if ui.small_button("Remove").clicked() {
                        remove = Some(index);
                    }
                });
                if move_up.is_some() || move_down.is_some() || remove.is_some() {
                    break;
                }
            }
            if let Some(index) = move_up {
                candidates.swap(index - 1, index);
                changed = true;
            } else if let Some(index) = move_down {
                candidates.swap(index, index + 1);
                changed = true;
            }
            if let Some(index) = remove {
                candidates.remove(index);
                changed = true;
            }
            if changed {
                state.settings.auto_failover_profile_ids = candidates.clone();
                persist_settings(state);
            }
            let available: Vec<(u64, String)> = state
                .profiles
                .iter()
                .map(|profile| (profile.id, profile.name.clone()))
                .collect();
            ui.horizontal_wrapped(|ui| {
                for (id, name) in available {
                    if candidates.contains(&id) {
                        continue;
                    }
                    if ui.small_button(format!("+ {name}")).clicked() {
                        candidates.push(id);
                        state.settings.auto_failover_profile_ids = candidates.clone();
                        persist_settings(state);
                        break;
                    }
                }
            });
        }
    });
}

#[derive(Clone)]
struct MtuDraft {
    text: String,
    synced_value: u16,
    error: Option<String>,
}

impl MtuDraft {
    fn for_value(value: u16) -> Self {
        Self {
            text: value.to_string(),
            synced_value: value,
            error: None,
        }
    }
}

/// Numeric TUN MTU editor. Invalid drafts stay local to the widget: only a
/// complete value in 1280..=1500 is written to the shared settings state.
fn tun_mtu_row(ui: &mut Ui, state: &mut AppState) {
    const MTU_HELP: &str = "Default 1380. Try 1280 on unstable, PPPoE, or cellular links if packets drop or stall; 1420–1500 on clean Ethernet links.";
    let input_id = Id::unique("settings_tun_mtu_input");
    let draft_id = input_id.with("draft");
    let current = state.settings.tun_mtu;
    let mut draft = ui
        .data(|data| data.get_temp::<MtuDraft>(draft_id))
        .unwrap_or_else(|| MtuDraft::for_value(current));
    if draft.synced_value != current {
        draft = MtuDraft::for_value(current);
    }
    let mut changed = false;
    let mut apply = false;
    let mut reset = false;
    ui.horizontal(|ui| {
        field_label(ui, "TUN MTU");
        ui.add_space(8.0);
        let response = ui
            .add(
                egui::TextEdit::singleline(&mut draft.text)
                    .id(input_id)
                    .hint_text(DEFAULT_TUN_MTU.to_string())
                    .desired_width(62.0)
                    .font(egui::TextStyle::Monospace),
            )
            .on_hover_text(MTU_HELP);
        changed = response.changed();
        ui.data_mut(|data| data.insert_temp(input_id.with("rect"), response.rect));
        if primary_button(ui, "Apply").clicked() {
            apply = true;
        }
        if secondary_button(ui, "Reset (1380)").clicked() {
            reset = true;
        }
    });
    if changed || apply {
        match parse_tun_mtu(&draft.text) {
            Ok(mtu) => {
                draft.error = None;
                draft.text = mtu.to_string();
                draft.synced_value = mtu;
                if mtu != current {
                    state.set_tun_mtu(mtu);
                    persist_settings(state);
                    state.notify(ToastKind::Success, format!("TUN MTU set to {mtu}"));
                }
            }
            Err(message) => {
                draft.error = Some(message.clone());
                if apply {
                    state.notify(ToastKind::Warning, message);
                }
            }
        }
    }
    if reset {
        state.set_tun_mtu(DEFAULT_TUN_MTU);
        persist_settings(state);
        draft = MtuDraft::for_value(DEFAULT_TUN_MTU);
        state.notify(ToastKind::Success, "TUN MTU reset to 1380");
    }
    ui.horizontal_wrapped(|ui| {
        if let Some(error) = &draft.error {
            ui.label(RichText::new(error).size(10.5).strong().color(RED));
        }
        ui.label(RichText::new(MTU_HELP).size(10.0).color(FAINT));
    });
    if state.status != ConnectionStatus::Disconnected
        && state.mode == crate::models::ConnectionMode::Tun
    {
        ui.label(
            RichText::new("Reconnect to apply new MTU")
                .size(10.0)
                .color(AMBER),
        );
    }
    ui.data_mut(|data| data.insert_temp(draft_id, draft));
}

fn profile_tuning_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        card_header(
            ui,
            SHIELD_CHECK,
            "ACTIVE PROFILE TUNING",
            Some(("HOME QUICK CONTROLS", FAINT)),
        );
        let selected = state.selected_profile();
        let Some(profile) = selected else {
            ui.label(
                RichText::new("Select a profile to configure Mux and TLS Fragment.")
                    .size(11.0)
                    .color(MUTED),
            );
            return;
        };
        let profile_name = profile.display_name();
        let mux = profile.mux_enabled;
        let fragment = profile.tls_client_hello_fragment;
        let connected = state.status != ConnectionStatus::Disconnected;
        let mux_tooltip = crate::ui::dashboard::mux_chip_tooltip(Some(profile), mux, connected);
        let fragment_tooltip =
            crate::ui::dashboard::tls_fragment_chip_tooltip(Some(profile), fragment, connected);
        ui.label(
            RichText::new(format!(
                "{profile_name} · {} / {}",
                profile.transport.display(),
                profile.security.label()
            ))
            .size(11.0)
            .strong()
            .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Stored on this profile; Home reads the same Mux and TLS Fragment flags.",
            )
            .size(10.0)
            .color(FAINT),
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if crate::ui::theme::pill_button(
                ui,
                if mux { "Mux On" } else { "Mux Off" },
                mux,
                EMERALD,
            )
            .on_hover_text(mux_tooltip)
            .clicked()
            {
                if let Some(enabled) = state.toggle_selected_profile_mux() {
                    persist_profiles(state);
                    crate::ui::dashboard::notify_profile_toggle(state, "Mux", enabled, connected);
                }
            }
            if crate::ui::theme::pill_button(
                ui,
                if fragment {
                    "TLS Fragment On"
                } else {
                    "TLS Fragment Off"
                },
                fragment,
                EMERALD,
            )
            .on_hover_text(fragment_tooltip)
            .clicked()
            {
                if let Some(enabled) = state.toggle_selected_profile_tls_fragment() {
                    persist_profiles(state);
                    crate::ui::dashboard::notify_profile_toggle(
                        state,
                        "TLS Fragment",
                        enabled,
                        connected,
                    );
                }
            }
        });
    });
}

fn lan_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        card_header(
            ui,
            GLOBE,
            "LAN & HOTSPOT SHARING",
            Some(("NO ADMIN REQUIRED", GREEN)),
        );
        ui.label(
            RichText::new("Share the tunnel with this Wi-Fi network or hotspot")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Binds the same mixed SOCKS5 + HTTP proxy on every interface. Other devices can point their manual proxy at 0.0.0.0 without root or Administrator rights.",
            )
            .size(11.0)
            .color(MUTED),
        );
        ui.add_space(10.0);

        let mut allow_lan = state.settings.allow_lan;
        if ui
            .checkbox(&mut allow_lan, "Allow LAN / Hotspot connections (0.0.0.0)")
            .changed()
        {
            state.set_allow_lan(allow_lan);
            if persist_settings(state) {
                state.notify(
                    ToastKind::Success,
                    if allow_lan {
                        "LAN sharing enabled; reconnect to apply"
                    } else {
                        "LAN sharing disabled; reconnect to apply"
                    },
                );
            }
        }
        if state.status != crate::models::ConnectionStatus::Disconnected {
            ui.horizontal(|ui| {
                chip(ui, "APPLIES ON NEXT CONNECT", AMBER);
                ui.label(
                    RichText::new("Stop and start the tunnel to move the listener.")
                        .size(10.0)
                        .color(FAINT),
                );
            });
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            field_label(ui, "LAN PORT");
            ui.add_space(8.0);
            let mut port = state.settings.validated_lan_port();
            let response = ui.add(
                egui::DragValue::new(&mut port)
                    .range(MIN_LOCAL_PORT..=u16::MAX)
                    .speed(1.0)
                    .fixed_decimals(0),
            );
            if response.changed() && state.set_lan_port(port).is_ok() {
                persist_settings(state);
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("0.0.0.0:{}", state.settings.validated_lan_port()))
                    .monospace()
                    .size(10.5)
                    .color(CYAN),
            );
        });
        ui.label(
            RichText::new("1024-65535. Ports below 1024 need privileges and are rejected.")
                .size(10.0)
                .color(FAINT),
        );
        ui.add_space(10.0);

        field_label(ui, "LAN AUTHENTICATION (OPTIONAL)");
        ui.label(
            RichText::new(
                "When set, non-loopback SOCKS5 and HTTP clients must authenticate. This host and Direct L3 bridge keep using loopback without a password.",
            )
            .size(10.5)
            .color(MUTED),
        );
        ui.add_space(6.0);
        let username_id = Id::unique("settings_lan_username");
        let password_id = Id::unique("settings_lan_password");
        let show_id = Id::unique("settings_lan_password_visible");
        let mut username = ui
            .data_mut(|data| data.get_temp::<String>(username_id))
            .unwrap_or_else(|| state.settings.lan_username.clone().unwrap_or_default());
        let mut password = ui
            .data_mut(|data| data.get_temp::<String>(password_id))
            .unwrap_or_else(|| state.settings.lan_password.clone().unwrap_or_default());
        let mut visible = ui
            .data_mut(|data| data.get_temp::<bool>(show_id))
            .unwrap_or(false);
        let mut apply = false;
        ui.horizontal(|ui| {
            field_label(ui, "USERNAME");
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(
                vec2(160.0, 32.0),
                Layout::left_to_right(Align::Center),
                |ui| text_input(ui, &mut username, "optional"),
            );
            ui.add_space(10.0);
            field_label(ui, "PASSWORD");
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(
                vec2(160.0, 32.0),
                Layout::left_to_right(Align::Center),
                |ui| secret_input(ui, &mut password, "optional", visible),
            );
            ui.add_space(4.0);
            if secondary_button(ui, if visible { "Hide" } else { "Show" }).clicked() {
                visible = !visible;
            }
            ui.add_space(4.0);
            if secondary_button(ui, icon_text(CHECK, "Apply")).clicked() {
                apply = true;
            }
        });
        if apply {
            match state.set_lan_credentials(&username, &password) {
                Ok(()) => {
                    username = state.settings.lan_username.clone().unwrap_or_default();
                    password = state.settings.lan_password.clone().unwrap_or_default();
                    if persist_settings(state) {
                        state.notify(ToastKind::Success, "LAN authentication saved");
                    }
                }
                Err(error) => state.notify(ToastKind::Warning, error),
            }
        }
        ui.data_mut(|data| {
            data.insert_temp(username_id, username);
            data.insert_temp(password_id, password);
            data.insert_temp(show_id, visible);
        });
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            field_label(ui, "DETECTED LOCAL / HOTSPOT ADDRESSES");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if secondary_button(ui, icon_text(ARROW_CLOCKWISE, "Refresh")).clicked() {
                    ui.data_mut(|data| {
                        data.insert_temp(
                            Id::unique("netrust_lan_addresses"),
                            (
                                None::<Instant>,
                                Vec::<crate::models::LanInterfaceInfo>::new(),
                            ),
                        );
                    });
                }
            });
        });
        let addresses = detected_lan_addresses(ui);
        let copy_id = Id::unique("settings_lan_copied");
        let mut copied = ui.data(|data| data.get_temp::<(Instant, String)>(copy_id));
        if addresses.is_empty() {
            ui.label(
                RichText::new(
                    "No active non-loopback IPv4/IPv6 address found. Connect to Wi-Fi or start the hotspot first.",
                )
                .size(11.0)
                .color(FAINT),
            );
        } else {
            let port = state.settings.validated_lan_port();
            for entry in addresses {
                let endpoint = entry.endpoint(port);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:<12}", entry.name))
                            .monospace()
                            .size(10.5)
                            .color(MUTED),
                    );
                    ui.label(RichText::new(&endpoint).monospace().size(11.5).color(CYAN));
                    if secondary_button(ui, icon_text(COPY, "Copy")).clicked() {
                        ui.ctx().copy_text(endpoint.clone());
                        copied = Some((Instant::now(), endpoint.clone()));
                    }
                    if copied.as_ref().is_some_and(|(at, value)| {
                        value == &endpoint && at.elapsed() < Duration::from_secs(2)
                    }) {
                        ui.label(RichText::new("Copied!").size(10.5).color(GREEN));
                    }
                });
            }
        }
        ui.data_mut(|data| {
            if let Some(value) = copied {
                data.insert_temp(copy_id, value);
            }
        });

        ui.add_space(8.0);
        ui.label(
            RichText::new(
                "On another device connected to the same Wi-Fi network or hotspot, set Manual Proxy (HTTP or SOCKS5) to the IP and Port above. No Administrator rights required.",
            )
            .size(10.0)
            .color(FAINT),
        );
    });
}

fn dns_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        card_header(ui, MAGNIFYING_GLASS, "DNS CONFIGURATION", None);
        ui.label(
            RichText::new("Configured DNS resolvers")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Used by TUN DNS interception and by Proxy-mode routing: Direct rules resolve through the configured direct/local DNS, while Proxy rules resolve remotely through the tunnel to these resolvers. Raw UDP :53 from apps that ignore the system proxy still requires TUN mode.",
            )
            .size(11.0)
            .color(MUTED),
        );
        ui.add_space(10.0);

        let primary_id = Id::unique("settings_dns_primary_draft");
        let secondary_id = Id::unique("settings_dns_secondary_draft");
        let mut primary = ui
            .data_mut(|data| data.get_temp::<String>(primary_id))
            .unwrap_or_else(|| state.settings.primary_dns.clone());
        let mut secondary = ui
            .data_mut(|data| data.get_temp::<String>(secondary_id))
            .unwrap_or_else(|| state.settings.secondary_dns.clone());
        let mut commit = false;
        ui.horizontal(|ui| {
            field_label(ui, "PRIMARY");
            ui.add_space(8.0);
            let response = ui
                .allocate_ui_with_layout(
                    vec2(164.0, 32.0),
                    Layout::left_to_right(Align::Center),
                    |ui| text_input(ui, &mut primary, "1.1.1.1"),
                )
                .inner;
            commit |=
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            ui.add_space(12.0);
            field_label(ui, "SECONDARY");
            ui.add_space(8.0);
            let response = ui
                .allocate_ui_with_layout(
                    vec2(164.0, 32.0),
                    Layout::left_to_right(Align::Center),
                    |ui| text_input(ui, &mut secondary, "1.0.0.1"),
                )
                .inner;
            commit |=
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            ui.add_space(8.0);
            if secondary_button(ui, icon_text(CHECK, "Apply")).clicked() {
                commit = true;
            }
        });
        if commit {
            match state.set_dns_servers(&primary, &secondary) {
                Ok(()) => {
                    primary = state.settings.primary_dns.clone();
                    secondary = state.settings.secondary_dns.clone();
                    if persist_settings(state) {
                        state.notify(ToastKind::Success, "DNS resolvers saved");
                    }
                }
                Err(error) => state.notify(ToastKind::Warning, error),
            }
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            field_label(ui, "PRESETS");
            ui.add_space(8.0);
            for (name, preset_primary, preset_secondary) in DNS_PRESETS {
                let selected = state.settings.primary_dns == preset_primary
                    && state.settings.secondary_dns == preset_secondary;
                let color = if selected { ACCENT_BRIGHT } else { MUTED };
                let button = ui.add(
                    egui::Button::new(
                        RichText::new(format!("{name} {preset_primary}"))
                            .monospace()
                            .size(10.5)
                            .color(color),
                    )
                    .fill(if selected {
                        ACCENT_BRIGHT.gamma_multiply(0.14)
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(Stroke::new(
                        1.0,
                        if selected {
                            ACCENT_BRIGHT.gamma_multiply(0.4)
                        } else {
                            BORDER
                        },
                    ))
                    .corner_radius(CornerRadius::same(6))
                    .min_size(vec2(132.0, 26.0)),
                );
                if button
                    .on_hover_text(format!("{preset_primary} / {preset_secondary}"))
                    .clicked()
                    && state
                        .set_dns_servers(preset_primary, preset_secondary)
                        .is_ok()
                {
                    primary = preset_primary.to_owned();
                    secondary = preset_secondary.to_owned();
                    if persist_settings(state) {
                        state.notify(ToastKind::Success, "DNS resolvers saved");
                    }
                }
            }
        });
        ui.data_mut(|data| data.insert_temp(primary_id, primary));
        ui.data_mut(|data| data.insert_temp(secondary_id, secondary));
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "Active resolvers: {} / {}",
                state.settings.primary_dns, state.settings.secondary_dns
            ))
            .monospace()
            .size(10.0)
            .color(CYAN),
        );
    });
}

fn split_dns_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        card_header(
            ui,
            SHIELD_CHECK,
            "SPLIT DNS RULES",
            Some(("MATCHED BEFORE DEFAULT RESOLVER", ACCENT_BRIGHT)),
        );
        ui.label(
            RichText::new("Route specific domain suffixes to a dedicated resolver")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Suffix rules (corp.example.com also matches subdomains) are evaluated top to bottom before the configured DNS pair in both TUN and Proxy modes. IPv4 or IPv6 resolver addresses only; up to 64 rules.",
            )
            .size(10.5)
            .color(MUTED),
        );
        ui.add_space(8.0);
        let mut changed = false;
        let mut remove_index = None;
        for (index, rule) in state.settings.split_dns_rules.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                if ui.checkbox(&mut rule.enabled, "").changed() {
                    changed = true;
                }
                let pattern = ui.add(
                    egui::TextEdit::singleline(&mut rule.pattern)
                        .hint_text("corp.example.com")
                        .desired_width(190.0),
                );
                if pattern.changed() {
                    changed = true;
                }
                ui.label(RichText::new("to").size(10.0).color(FAINT));
                let server = ui.add(
                    egui::TextEdit::singleline(&mut rule.server)
                        .hint_text("203.0.113.53")
                        .desired_width(150.0),
                );
                if server.changed() {
                    changed = true;
                }
                if ui
                    .add(egui::Button::new(RichText::new(X).color(RED)).frame(false))
                    .on_hover_text("Remove this Split DNS rule")
                    .clicked()
                {
                    remove_index = Some(index);
                }
            });
        }
        if let Some(index) = remove_index {
            state.settings.split_dns_rules.remove(index);
            changed = true;
        }
        if state.settings.split_dns_rules.len() < 64
            && ui
                .button(icon_text(crate::ui::PLUS, "Add Split DNS Rule"))
                .clicked()
        {
            state.settings.split_dns_rules.push(SplitDnsRule::default());
            changed = true;
        }
        if changed {
            persist_settings(state);
        }
    });
}

fn sudo_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        let has_saved = state.saved_sudo_password().is_some();
        let badge = if has_saved {
            Some(("SAVED", GREEN))
        } else {
            Some(("NOT SAVED", FAINT))
        };
        card_header(ui, SHIELD_CHECK, "TUN PRIVILEGES & SUDO", badge);
        ui.label(
            RichText::new("Administrator access for TUN mode")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Linux creates the TUN device in a separate privileged worker. Pressing START prompts for sudo unless a password is saved here.",
            )
            .size(11.0)
            .color(MUTED),
        );
        ui.add_space(10.0);

        let mut save_enabled = state.settings.save_sudo_password;
        if ui
            .checkbox(&mut save_enabled, "Save sudo password for TUN mode")
            .on_hover_text(
                "Off asks for the password on every TUN start and keeps no secret on disk",
            )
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
                    "The password is sent to sudo on stdin and stored only in the user-only settings.json.",
                )
                .size(10.0)
                .color(FAINT),
            );
            ui.add_space(8.0);
            let can_save = !state.sudo_password_draft.trim().is_empty()
                && !state.sudo_password_draft.contains('\n')
                && !state.sudo_password_draft.contains('\r');
            ui.horizontal(|ui| {
                ui.add_enabled_ui(can_save, |ui| {
                    if primary_button(ui, icon_text(CHECK, "Save"))
                        .on_hover_text("Store this password in settings.json (mode 0600)")
                        .clicked()
                    {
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
                });
                ui.add_space(8.0);
                ui.add_enabled_ui(has_saved, |ui| {
                    if secondary_button(ui, icon_text(TRASH, "Clear Saved Password"))
                        .on_hover_text(if has_saved {
                            "Forget the saved sudo password"
                        } else {
                            "No saved password to clear"
                        })
                        .clicked()
                    {
                        state.clear_saved_sudo_password();
                        if persist_settings(state) {
                            state.notify(ToastKind::Info, "Saved sudo password cleared");
                        }
                    }
                });
            });
        } else {
            ui.label(
                RichText::new(
                    "Password saving is off. TUN mode asks for the sudo password each time and never passes it in argv.",
                )
                .size(10.5)
                .color(MUTED),
            );
            ui.add_space(8.0);
            ui.add_enabled_ui(has_saved, |ui| {
                if secondary_button(ui, icon_text(TRASH, "Clear Saved Password"))
                    .on_hover_text(if has_saved {
                        "Forget the saved sudo password"
                    } else {
                        "No saved password to clear"
                    })
                    .clicked()
                {
                    state.clear_saved_sudo_password();
                    if persist_settings(state) {
                        state.notify(ToastKind::Info, "Saved sudo password cleared");
                    }
                }
            });
        }
    });
}

/// Windows equivalent of the sudo card.
///
/// Wintun is created inside the app process, so TUN mode needs the process to
/// be elevated once at launch. There is no password to store, no stdin
/// hand-off, and no re-authentication path, so none of the Linux-only controls
/// are rendered here.
fn elevation_card(ui: &mut Ui) {
    card(ui, |ui| {
        card_header(
            ui,
            SHIELD_CHECK,
            "TUN PRIVILEGES",
            Some(("ELEVATED PROCESS", FAINT)),
        );
        ui.label(
            RichText::new("Administrator access for TUN mode")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(
                "Windows creates the Wintun adapter inside this process, so TUN mode needs NetRust to run elevated. Start netrust.exe with Run as administrator (or accept the UAC prompt) before pressing START.",
            )
            .size(11.0)
            .color(MUTED),
        );
        ui.add_space(10.0);
        Frame::new()
            .fill(AMBER.gamma_multiply(0.06))
            .stroke(Stroke::new(1.0, AMBER.gamma_multiply(0.24)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(
                        "wintun.dll must sit next to netrust.exe; the release archive ships it. No password is stored or replayed: elevation happens once through UAC, and settings.json never holds an administrator password on this platform.",
                    )
                    .size(10.0)
                    .color(MUTED),
                );
            });
    });
}

fn behavior_card(ui: &mut Ui, state: &mut AppState) {
    card(ui, |ui| {
        card_header(
            ui,
            GEAR,
            "APP BEHAVIOR",
            Some((
                if state.tray_available {
                    "TRAY ACTIVE"
                } else {
                    "NO TRAY"
                },
                if state.tray_available { GREEN } else { FAINT },
            )),
        );
        ui.label(
            RichText::new("Closing the window")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        let mut minimize = state.settings.minimize_to_tray_on_close;
        if ui
            .checkbox(&mut minimize, "Minimize to tray when closing")
            .changed()
        {
            state.set_minimize_to_tray(minimize);
            persist_settings(state);
        }
        ui.label(
            RichText::new(if state.tray_available {
                "On: closing hides the window and keeps an active tunnel running. Choose Quit in the tray menu to exit completely."
            } else {
                "No system tray was detected, so closing the window exits and stops the tunnel. The preference is kept for the next session."
            })
            .size(10.0)
            .color(FAINT),
        );

        ui.add_space(10.0);
        let mut auto_connect = state.settings.auto_connect_on_startup;
        if ui
            .checkbox(
                &mut auto_connect,
                "Auto-connect to the first saved profile on startup",
            )
            .changed()
        {
            state.settings.auto_connect_on_startup = auto_connect;
            persist_settings(state);
        }
        ui.label(
            RichText::new(format!(
                "Uses the restored {} routing mode and the first saved profile. Nothing is dialed until the app has loaded.",
                state.settings.connection_mode.label()
            ))
            .size(10.0)
            .color(FAINT),
        );

        ui.add_space(10.0);
        let registered = crate::autostart::is_registered();
        let mut launch_on_startup = match &registered {
            Ok(actual) => *actual,
            Err(_) => state.settings.launch_on_startup,
        };
        if ui
            .checkbox(&mut launch_on_startup, "Launch on system startup")
            .changed()
        {
            match crate::autostart::set_enabled(launch_on_startup) {
                Ok(()) => {
                    state.settings.launch_on_startup = launch_on_startup;
                    state.autostart_error = None;
                    persist_settings(state);
                }
                Err(error) => {
                    state.autostart_error = Some(error.clone());
                    state.push_log(
                        LogLevel::Error,
                        "SETTINGS",
                        format!("Could not update launch on system startup: {error}"),
                    );
                }
            }
        }
        if let Err(error) = &registered {
            ui.label(RichText::new(error.as_str()).size(10.0).color(RED));
        } else if let Some(error) = &state.autostart_error {
            ui.label(RichText::new(error.as_str()).size(10.0).color(RED));
        }
        ui.label(
            RichText::new(if cfg!(target_os = "linux") {
                "Adds a per-user XDG autostart entry under $XDG_CONFIG_HOME/autostart (or ~/.config/autostart). AppImage launches use the $APPIMAGE path. No administrator rights are needed."
            } else if cfg!(target_os = "windows") {
                "Adds a per-user HKCU Run registry value. No administrator rights are needed."
            } else {
                "Launch on system startup is only supported on Linux and Windows."
            })
            .size(10.0)
            .color(FAINT),
        );
    });
}

fn storage_card(ui: &mut Ui) {
    card(ui, |ui| {
        // File permissions are a Unix concept; Windows protects the per-user
        // AppData directory with the account ACLs instead. Showing "0600 /
        // 0700" there would describe a mechanism that does not exist.
        let (badge, note) = if cfg!(target_os = "windows") {
            (
                "PER-USER PROFILE",
                "Windows keeps both files in your per-user AppData directory, protected by your account's ACLs. Credentials stay in profiles.json; no administrator password is stored on this platform.",
            )
        } else {
            (
                "0600 / 0700",
                "On Unix both files are mode 0600 inside a 0700 directory. Credentials stay in profiles.json; the sudo password stays in settings.json and is never logged.",
            )
        };
        card_header(ui, GEAR, "LOCAL STORAGE", Some((badge, GREEN)));
        ui.label(
            RichText::new("Configuration files")
                .size(15.0)
                .strong()
                .color(TEXT),
        );
        ui.add_space(8.0);
        let config_dir = crate::storage::config_dir()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|error| error);
        let settings_path = crate::storage::settings_path()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|error| error);
        let profiles_path = crate::storage::profiles_path()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|error| error);
        for (label, value) in [
            ("DIRECTORY", config_dir),
            ("SETTINGS", settings_path),
            ("PROFILES", profiles_path),
        ] {
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    vec2(84.0, 18.0),
                    Layout::left_to_right(Align::Center),
                    |ui| field_label(ui, label),
                );
                // Long APPDATA / XDG paths truncate instead of widening the
                // card or spilling past its border; the full path stays
                // available on hover.
                ui.add(
                    egui::Label::new(
                        RichText::new(value.as_str())
                            .monospace()
                            .size(10.0)
                            .color(CYAN),
                    )
                    .truncate(),
                )
                .on_hover_text(value.as_str());
            });
        }
        ui.add_space(8.0);
        Frame::new()
            .fill(AMBER.gamma_multiply(0.06))
            .stroke(Stroke::new(1.0, AMBER.gamma_multiply(0.24)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new(note).size(10.0).color(MUTED));
            });
    });
}

/// Centered modal shown when TUN mode needs a sudo password.
///
/// Linux-only: the sudo worker is how a non-root Linux process creates the TUN
/// device. Windows elevates the whole process through UAC before setup and
/// never reaches this prompt, so it is not drawn there.
pub fn show_sudo_modal(ctx: &egui::Context, state: &mut AppState) {
    if !cfg!(target_os = "linux") {
        // Defensive: a prompt left over from a restored session must not trap
        // the UI on a platform that has no sudo path.
        if state.sudo_prompt.is_some() {
            state.cancel_sudo_prompt();
        }
        return;
    }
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
                prompt.request.profile.display_name()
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
        // Enter submits from anywhere in the dialog (focus does not have to
        // stay on the field), and Escape cancels it. The window is the only
        // interactive surface while the prompt is open.
        let enter_pressed =
            ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
        let escape_pressed =
            ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        ui.add_space(8.0);
        ui.checkbox(
            &mut prompt.remember,
            "Save sudo password in Settings (don't ask again)",
        )
        .on_hover_text("Reuse this password for later TUN starts; CLEAR it in Settings any time");
        if let Some(error) = &prompt.error {
            ui.add_space(6.0);
            ui.label(RichText::new(error.as_str()).size(11.0).color(RED));
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if secondary_button(ui, icon_text(X, "Cancel"))
                .on_hover_text("Cancel without starting the tunnel (Esc)")
                .clicked()
            {
                cancel = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if primary_button(ui, icon_text(SHIELD_CHECK, "Authenticate & Start"))
                    .on_hover_text("Pass the password to sudo on stdin and start TUN mode (Enter)")
                    .clicked()
                {
                    submit = true;
                }
            });
        });
        if enter_pressed {
            submit = true;
        }
        if escape_pressed {
            cancel = true;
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

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Rect;

    struct SettingsHarness {
        ctx: egui::Context,
        state: AppState,
        window: egui::Vec2,
        painted: Vec<(String, Rect)>,
        page: Rect,
    }

    impl SettingsHarness {
        fn new(window: egui::Vec2) -> Self {
            let mut state = AppState::new();
            state.apply_settings(crate::models::AppSettings::default());
            let mut profile = crate::models::Profile::new(
                1,
                crate::models::Protocol::Vless,
                "Profile A",
                "example.com",
                443,
            );
            profile.credential = String::from("00000000-0000-4000-8000-000000000002");
            state.profiles.push(profile);
            state.selected_profile_id = Some(1);
            let mut harness = Self {
                ctx: egui::Context::default(),
                state,
                window,
                painted: Vec::new(),
                page: Rect::NOTHING,
            };
            harness.render();
            harness.render();
            harness
        }

        fn render(&mut self) {
            self.render_events(Vec::new());
        }

        fn render_events(&mut self, events: Vec<egui::Event>) {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.window)),
                events,
                ..Default::default()
            };
            let mut update = crate::updater::UpdateUi::default();
            let mut painted = Vec::new();
            let mut page = Rect::NOTHING;
            let output = self.ctx.run_ui(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(Frame::NONE)
                    .show(ctx, |ui| {
                        let _ = crate::ui::nav_rail(ui, &mut self.state, false);
                        show(ui, &mut self.state, &mut update);
                        page = ui.min_rect();
                    });
            });
            let mut textures = output.textures_delta;
            textures.clear();
            collect_clipped(&output.shapes, &mut painted);
            self.painted = painted;
            self.page = page;
        }

        fn text_rect(&self, text: &str) -> Rect {
            self.painted
                .iter()
                .find(|(painted, _)| painted == text)
                .map(|(_, rect)| *rect)
                .unwrap_or_else(|| {
                    panic!(
                        "missing painted text {text:?}; painted: {:?}",
                        self.painted
                            .iter()
                            .map(|(text, _)| text)
                            .collect::<Vec<_>>()
                    )
                })
        }

        fn input_rect(&self) -> Rect {
            self.ctx
                .data(|data| {
                    data.get_temp::<Rect>(Id::unique("settings_tun_mtu_input").with("rect"))
                })
                .expect("TUN MTU input rect must be recorded")
        }

        fn click(&mut self, pos: Pos2) {
            self.render_events(vec![egui::Event::PointerMoved(pos)]);
            self.render_events(vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }]);
            self.render_events(vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }]);
            self.render_events(vec![egui::Event::PointerMoved(Pos2::new(-40.0, -40.0))]);
        }

        fn click_text(&mut self, text: &str) {
            let pos = self.text_rect(text).center();
            self.click(pos);
        }

        fn replace_input(&mut self, text: &str) {
            let pos = self.input_rect().center();
            self.click(pos);
            self.render_events(vec![
                egui::Event::Key {
                    key: egui::Key::A,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::COMMAND,
                },
                egui::Event::Key {
                    key: egui::Key::A,
                    physical_key: None,
                    pressed: false,
                    repeat: false,
                    modifiers: egui::Modifiers::COMMAND,
                },
            ]);
            self.render_events(vec![egui::Event::Text(text.to_owned())]);
        }
    }

    fn collect_painted(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
        match shape {
            egui::Shape::Text(text) => {
                let size = text.galley.size();
                let min = match text.galley.job.halign {
                    Align::Center => Pos2::new(text.pos.x - size.x * 0.5, text.pos.y),
                    Align::Max => Pos2::new(text.pos.x - size.x, text.pos.y),
                    _ => text.pos,
                };
                out.push((
                    text.galley.text().to_owned(),
                    Rect::from_min_size(min, size),
                ));
            }
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_painted(shape, out);
                }
            }
            _ => {}
        }
    }

    fn collect_clipped(shapes: &[egui::epaint::ClippedShape], out: &mut Vec<(String, Rect)>) {
        for clipped in shapes {
            collect_painted(&clipped.shape, out);
        }
    }

    #[test]
    fn settings_profile_tuning_uses_same_mux_and_tls_fragment_state_as_home() {
        crate::ui::with_test_persistence_disabled(|| {
            let mut harness = SettingsHarness::new(vec2(1200.0, 2800.0));
            assert!(harness.painted.iter().any(|(text, _)| text == "Mux Off"));
            assert!(
                harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "TLS Fragment Off")
            );

            harness.click_text("Mux Off");
            assert!(
                harness
                    .state
                    .selected_profile()
                    .expect("selected")
                    .mux_enabled
            );
            assert!(harness.painted.iter().any(|(text, _)| text == "Mux On"));
            assert!(!harness.painted.iter().any(|(text, _)| text == "Mux Off"));

            harness.click_text("TLS Fragment Off");
            assert!(
                harness
                    .state
                    .selected_profile()
                    .expect("selected")
                    .tls_client_hello_fragment
            );
            assert!(
                harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "TLS Fragment On")
            );

            harness.click_text("Mux On");
            harness.click_text("TLS Fragment On");
            let profile = harness.state.selected_profile().expect("selected");
            assert!(!profile.mux_enabled);
            assert!(!profile.tls_client_hello_fragment);
        });
    }

    #[test]
    fn settings_tun_mtu_validates_saves_and_resets_without_overflow() {
        crate::ui::with_test_persistence_disabled(|| {
            let mut harness = SettingsHarness::new(vec2(1000.0, 1200.0));
            assert!(harness.painted.iter().any(|(text, _)| text == "TUN MTU"));
            assert!(
                harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "Reset (1380)")
            );
            assert_eq!(harness.state.settings.tun_mtu, DEFAULT_TUN_MTU);

            for invalid in ["1279", "1501", "abc", "576", "9000"] {
                harness.replace_input(invalid);
                assert_eq!(
                    harness.state.settings.tun_mtu, DEFAULT_TUN_MTU,
                    "invalid MTU {invalid:?} must not overwrite saved settings"
                );
                assert!(
                    harness
                        .painted
                        .iter()
                        .any(|(text, _)| text == "Enter 1280–1500"),
                    "invalid MTU {invalid:?} must show inline error"
                );
            }

            harness.replace_input("1501");
            harness.click_text("Apply");
            assert_eq!(harness.state.settings.tun_mtu, DEFAULT_TUN_MTU);
            assert!(
                harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "Enter 1280–1500")
            );

            harness.replace_input("1420");
            assert_eq!(harness.state.settings.tun_mtu, 1420);
            assert!(
                !harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "Enter 1280–1500")
            );

            harness.state.status = ConnectionStatus::Connected;
            harness.state.mode = crate::models::ConnectionMode::Tun;
            harness.render();
            assert!(
                harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "Reconnect to apply new MTU")
            );

            harness.click_text("Reset (1380)");
            assert_eq!(harness.state.settings.tun_mtu, DEFAULT_TUN_MTU);
            assert!(harness.painted.iter().any(|(text, _)| text == "1380"));
            assert!(
                !harness
                    .painted
                    .iter()
                    .any(|(text, _)| text == "Enter 1280–1500")
            );

            for width in [1000.0_f32, 1200.0] {
                harness.window = vec2(width, 1200.0);
                harness.render();
                harness.render();
                assert!(harness.page.width() <= width + 1.0);
                for (text, rect) in &harness.painted {
                    assert!(
                        rect.left() >= -1.0 && rect.right() <= width + 1.0,
                        "settings text {text:?} at {rect:?} overflowed {width} px"
                    );
                    assert!(!text.contains('□'), "settings tofu glyph in {text:?}");
                }
            }
        });
    }
}
