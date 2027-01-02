//! Free Nodes browser: country subscriptions, filters, local latency, and
//! one-tap save/connect.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, ComboBox, Frame, Id, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Ui, vec2,
};

use crate::free_nodes::{
    CompactFreeNode, FREE_NODES_GROUP, FreeNodeCatalogCache, FreeNodeDetails,
    FreeNodeFetchProgress, FreeNodePing, FreeNodeSource, clear_free_node_cache,
    clear_free_node_catalog_cache, default_free_node_sources,
    fetch_free_node_catalog_selected_with_control, free_node_countries, free_node_country_catalog,
    free_node_id, free_node_source_label, free_node_source_name, free_nodes_v2nodes_warning,
    get_free_node_sources, is_curated_free_node_source_url, load_free_node_catalog_cache,
    normalize_free_node_sources, ping_free_nodes_streaming, ping_free_nodes_with_speed,
    save_free_node_sources,
};
use crate::models::{
    AppState, ConnectionStatus, LogLevel, Protocol, Security, ToastKind, Transport,
};
use crate::ui::profiles::{connect_profile_button, disconnect_profile_button, live_switch_button};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, BORDER, CARD, CARD_ALT, CHART_LINE, CYAN, FAINT,
    FLAG_HEIGHT, FLAG_WIDTH, GLOBE, GREEN, INPUT, MUTED, PLUS, RED, TEXT, TRASH, chip, field_label,
    icon_text, page_heading_with_icon, paint_country_flag, primary_button, search_input,
    secondary_button, speed_label,
};

const NODE_ROW_HEIGHT: f32 = 88.0;
const SOURCE_ROW_HEIGHT: f32 = 24.0;
const NODE_CARD_HEIGHT: f32 = 78.0;
const ALL_COUNTRIES: &str = "ALL";
const MAX_FREE_NODE_SOURCES: usize = 1_024;
const AUTO_PROBE_LIMIT: usize = 48;

struct FetchResult {
    key: String,
    nodes: Result<Vec<CompactFreeNode>, String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ProtocolFilter {
    All,
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl ProtocolFilter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::Vless,
        Self::Vmess,
        Self::Trojan,
        Self::Shadowsocks,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "SS",
        }
    }

    fn matches(self, protocol: Protocol) -> bool {
        match self {
            Self::All => true,
            Self::Vless => protocol == Protocol::Vless,
            Self::Vmess => protocol == Protocol::Vmess,
            Self::Trojan => protocol == Protocol::Trojan,
            Self::Shadowsocks => protocol == Protocol::Shadowsocks,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SecurityFilter {
    All,
    Reality,
}

impl SecurityFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All Security",
            Self::Reality => "Reality only",
        }
    }

    fn matches(self, security: Security) -> bool {
        match self {
            Self::All => true,
            Self::Reality => security == Security::Reality,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum HostSniFilter {
    All,
    NoHost,
    NoSni,
    NoHostAndNoSni,
}

impl HostSniFilter {
    const ALL: [Self; 4] = [Self::All, Self::NoHost, Self::NoSni, Self::NoHostAndNoSni];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All Host / SNI",
            Self::NoHost => "No Host",
            Self::NoSni => "No SNI",
            Self::NoHostAndNoSni => "No Host & No SNI",
        }
    }

    fn matches(self, node: &CompactFreeNode) -> bool {
        match self {
            Self::All => true,
            Self::NoHost => !node.has_host,
            Self::NoSni => !node.has_sni,
            Self::NoHostAndNoSni => !node.has_host && !node.has_sni,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum TransportFilter {
    All,
    RealityTcp,
    RealityGrpc,
    TlsTcp,
    TlsWs,
    TlsGrpc,
    TlsXhttp,
    TcpPlain,
    WsPlain,
    Other,
}

impl TransportFilter {
    const ALL: [Self; 10] = [
        Self::All,
        Self::RealityTcp,
        Self::RealityGrpc,
        Self::TlsTcp,
        Self::TlsWs,
        Self::TlsGrpc,
        Self::TlsXhttp,
        Self::TcpPlain,
        Self::WsPlain,
        Self::Other,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All Transports",
            Self::RealityTcp => "Reality + TCP",
            Self::RealityGrpc => "Reality + gRPC",
            Self::TlsTcp => "TLS + TCP",
            Self::TlsWs => "TLS + WS",
            Self::TlsGrpc => "TLS + gRPC",
            Self::TlsXhttp => "TLS + XHTTP",
            Self::TcpPlain => "TCP (Plain)",
            Self::WsPlain => "WS (Plain)",
            Self::Other => "Other",
        }
    }

    fn matches(self, security: Security, transport: Transport) -> bool {
        if self == Self::All {
            return true;
        }
        if self == Self::Other {
            return !Self::is_compound(security, transport);
        }
        let reality = security == Security::Reality;
        let tls = security == Security::Tls;
        match self {
            Self::RealityTcp => reality && transport == Transport::Tcp,
            Self::RealityGrpc => reality && transport == Transport::Grpc,
            Self::TlsTcp => tls && transport == Transport::Tcp,
            Self::TlsWs => tls && transport == Transport::Ws,
            Self::TlsGrpc => tls && transport == Transport::Grpc,
            Self::TlsXhttp => tls && transport == Transport::Xhttp,
            Self::TcpPlain => security == Security::None && transport == Transport::Tcp,
            Self::WsPlain => security == Security::None && transport == Transport::Ws,
            Self::All | Self::Other => false,
        }
    }

    fn is_compound(security: Security, transport: Transport) -> bool {
        matches!(
            (security, transport),
            (Security::Reality, Transport::Tcp | Transport::Grpc)
                | (
                    Security::Tls,
                    Transport::Tcp | Transport::Ws | Transport::Grpc | Transport::Xhttp,
                )
                | (Security::None, Transport::Tcp | Transport::Ws)
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SortMode {
    Recommended,
    FastestPing,
    FastestDownload,
    Protocol,
    Country,
}

impl SortMode {
    fn label(self) -> &'static str {
        match self {
            Self::Recommended => "Recommended",
            Self::FastestPing => "Lowest Ping",
            Self::FastestDownload => "Fastest Speed",
            Self::Protocol => "Protocol",
            Self::Country => "Country",
        }
    }
}

#[derive(Default)]
struct FilterCache {
    fingerprint: Option<u64>,
    indices: Vec<usize>,
    country_counts: HashMap<String, usize>,
}

/// ASCII case-insensitive substring test over the already-lowercased
/// needle, with zero allocation per node (unlike `to_ascii_lowercase` on
/// every haystack). Non-ASCII needle bytes compare exactly.
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Port search against a stack buffer instead of `port.to_string()`.
fn port_contains(port: u16, needle: &str) -> bool {
    let mut buffer = [0u8; 5];
    let mut position = buffer.len();
    let mut value = port;
    loop {
        position -= 1;
        buffer[position] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let digits = std::str::from_utf8(&buffer[position..]).unwrap_or("");
    contains_ascii_ci(digits, needle)
}

/// Local page state: caches, filters, background workers, and the Sources
/// modal draft. Nothing here blocks the UI thread.
pub struct FreeNodesUi {
    nodes: Vec<CompactFreeNode>,
    latencies: HashMap<String, u32>,
    downloads: HashMap<String, u32>,
    country: String,
    selected_sources: HashSet<String>,
    protocol: ProtocolFilter,
    security: SecurityFilter,
    transport: TransportFilter,
    host_sni: HostSniFilter,
    sort: SortMode,
    search: String,
    speed_test: bool,
    hide_dead: bool,
    dead_ids: HashSet<String>,
    loading: bool,
    cache_loading: bool,
    cache_checked: bool,
    started: bool,
    error: Option<String>,
    cache_rx: Option<Receiver<Result<Option<FreeNodeCatalogCache>, String>>>,
    nodes_revision: u64,
    data_revision: u64,
    filter_cache: FilterCache,
    fetch_rx: Option<Receiver<FetchResult>>,
    fetch_progress_rx: Option<Receiver<FreeNodeFetchProgress>>,
    fetch_progress: Option<FreeNodeFetchProgress>,
    fetch_abort: Arc<AtomicBool>,
    fetch_started: Option<Instant>,
    pending_key: String,
    queued_key: Option<String>,
    ping_rx: Option<Receiver<FreeNodePing>>,
    ping_cancel: Arc<AtomicBool>,
    ping_total: usize,
    ping_done: usize,
    ping_alive: usize,
    ping_running: bool,
    ping_stopping: bool,
    connect_after_ping: bool,
    sources: Vec<FreeNodeSource>,
    source_search: String,
    sources_loaded: bool,
    sources_open: bool,
    sources_draft: Vec<FreeNodeSource>,
    sources_error: Option<String>,
    new_source_name: String,
    new_source_url: String,
    sources_rx: Option<Receiver<Result<Vec<FreeNodeSource>, String>>>,
    save_rx: Option<Receiver<(Vec<FreeNodeSource>, Result<(), String>)>>,
    saved_node_ids: HashSet<String>,
    saved_ids_ready: bool,
    details: Option<CompactFreeNode>,
    details_ping_rx: Option<Receiver<Vec<FreeNodePing>>>,
    details_ping_running: bool,
    profile_save_rx: Option<Receiver<(usize, Result<(), String>)>>,
    profile_save_pending: bool,
}

impl Default for FreeNodesUi {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            latencies: HashMap::new(),
            downloads: HashMap::new(),
            country: String::from(ALL_COUNTRIES),
            selected_sources: HashSet::new(),
            protocol: ProtocolFilter::All,
            security: SecurityFilter::All,
            transport: TransportFilter::All,
            host_sni: HostSniFilter::All,
            sort: SortMode::Recommended,
            search: String::new(),
            speed_test: false,
            hide_dead: false,
            dead_ids: HashSet::new(),
            loading: false,
            cache_loading: false,
            cache_checked: false,
            started: false,
            error: None,
            cache_rx: None,
            nodes_revision: 0,
            data_revision: 0,
            filter_cache: FilterCache::default(),
            fetch_rx: None,
            fetch_progress_rx: None,
            fetch_progress: None,
            fetch_abort: Arc::new(AtomicBool::new(false)),
            fetch_started: None,
            pending_key: String::new(),
            queued_key: None,
            ping_rx: None,
            ping_cancel: Arc::new(AtomicBool::new(false)),
            ping_total: 0,
            ping_done: 0,
            ping_alive: 0,
            ping_running: false,
            ping_stopping: false,
            connect_after_ping: false,
            sources: Vec::new(),
            source_search: String::new(),
            sources_loaded: false,
            sources_open: false,
            sources_draft: Vec::new(),
            sources_error: None,
            new_source_name: String::new(),
            new_source_url: String::new(),
            sources_rx: None,
            save_rx: None,
            saved_node_ids: HashSet::new(),
            saved_ids_ready: false,
            details: None,
            details_ping_rx: None,
            details_ping_running: false,
            profile_save_rx: None,
            profile_save_pending: false,
        }
    }
}

enum NodeAction {
    Details,
    Save,
    Connect,
    Disconnect,
    Switch,
}

pub fn show(ui: &mut Ui, state: &mut AppState, this: &mut FreeNodesUi) {
    this.poll(ui.ctx(), state);
    if !this.cache_checked && this.cache_rx.is_none() {
        this.cache_checked = true;
        this.start_cache_load(ui.ctx());
    }
    if !this.started
        && this.cache_checked
        && this.cache_rx.is_none()
        && !this.cache_loading
        && this.fetch_rx.is_none()
        && !this.loading
    {
        let key = this.cache_key(ALL_COUNTRIES);
        this.start_fetch(ui.ctx(), key);
    }
    if !this.sources_loaded && this.sources_rx.is_none() {
        this.load_sources(ui.ctx());
    }

    if !this.saved_ids_ready {
        this.saved_ids_ready = true;
        this.saved_node_ids = state
            .profiles
            .iter()
            .filter(|profile| profile.group.as_deref() == Some(FREE_NODES_GROUP))
            .map(free_node_id)
            .collect();
    }
    this.ensure_filter_cache();

    page_heading_with_icon(
        ui,
        CHART_LINE,
        "Free Nodes",
        "Compare public exits by country and latency, then save or connect in one tap.",
    );
    ui.add_space(10.0);

    let mut refresh = false;
    let mut ping = false;
    let mut connect_fastest = false;
    let mut open_sources = false;
    let mut country_change = None;

    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            // Wrapped rows: at the minimum window width the controls step
            // to a second line instead of ever widening the filter frame
            // past the central panel (which clipped the node cards below).
            ui.horizontal_wrapped(|ui| {
                if this.country == ALL_COUNTRIES {
                    // Neutral globe for the aggregate view instead of any
                    // one country's flag.
                    ui.allocate_ui_with_layout(
                        vec2(FLAG_WIDTH, FLAG_HEIGHT),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.label(RichText::new(GLOBE).size(13.0).color(MUTED))
                                .on_hover_text("All Countries");
                        },
                    );
                } else {
                    let (rect, _) =
                        ui.allocate_exact_size(vec2(FLAG_WIDTH, FLAG_HEIGHT), Sense::hover());
                    paint_country_flag(ui, rect, this.country.as_str());
                }
                ui.add_space(2.0);
                ComboBox::from_id_salt("free_nodes_country")
                    .width(210.0)
                    .height(360.0)
                    .selected_text(this.country_text())
                    .truncate()
                    .show_ui(ui, |ui| {
                        let all_count = this
                            .filter_cache
                            .country_counts
                            .get(ALL_COUNTRIES)
                            .copied()
                            .unwrap_or(0);
                        if ui
                            .selectable_label(
                                this.country == ALL_COUNTRIES,
                                format!("All Countries  ({all_count})"),
                            )
                            .clicked()
                        {
                            country_change = Some(String::from(ALL_COUNTRIES));
                        }
                        let mut known: HashMap<String, String> = free_node_country_catalog()
                            .into_iter()
                            .chain(free_node_countries())
                            .map(|country| (country.code, country.name))
                            .collect();
                        for node in &this.nodes {
                            if node.country_code() != "UN" && node.country_code() != "--" {
                                let code = node.country_code();
                                if !known.contains_key(code) {
                                    known.insert(code.to_owned(), node.country_name().to_owned());
                                }
                            }
                        }
                        let mut countries: Vec<(String, String, usize)> = known
                            .into_iter()
                            .map(|(code, name)| {
                                let count = this
                                    .filter_cache
                                    .country_counts
                                    .get(&code)
                                    .copied()
                                    .unwrap_or(0);
                                (code, name, count)
                            })
                            .collect();
                        countries.sort_by(|left, right| {
                            right
                                .2
                                .cmp(&left.2)
                                .then_with(|| left.1.cmp(&right.1))
                                .then_with(|| left.0.cmp(&right.0))
                        });
                        let mut divider_shown = false;
                        for (code, name, count) in countries {
                            if count == 0 {
                                if !divider_shown {
                                    ui.separator();
                                    divider_shown = true;
                                }
                                country_menu_row(ui, &code, &name, count, false, false);
                            } else if country_menu_row(
                                ui,
                                &code,
                                &name,
                                count,
                                this.country == code,
                                true,
                            ) {
                                country_change = Some(code);
                            }
                        }
                    });
                ui.add_space(8.0);
                let source_summary = this.source_summary();
                ComboBox::from_id_salt("free_nodes_source_filter")
                    .width(156.0)
                    .height(340.0)
                    .selected_text(source_summary)
                    .truncate()
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                    .show_ui(ui, |ui| {
                        ui.set_min_width(320.0);
                        ui.set_max_width(368.0);
                        ui.horizontal_wrapped(|ui| {
                            if secondary_button(ui, "All Sources").clicked() {
                                this.select_all_sources();
                            }
                            let custom = this.custom_source_names();
                            let custom_button = egui::Button::new(
                                RichText::new("Custom Only").size(12.5).color(TEXT),
                            )
                            .fill(CARD_ALT)
                            .stroke(Stroke::new(1.0, BORDER))
                            .corner_radius(egui::CornerRadius::same(8))
                            .min_size(vec2(0.0, 34.0));
                            if ui
                                .add_enabled(!custom.is_empty(), custom_button)
                                .on_disabled_hover_text("No custom sources have been added")
                                .clicked()
                            {
                                this.selected_sources = custom.into_iter().collect();
                            }
                            if secondary_button(ui, "Clear").clicked() {
                                this.select_all_sources();
                            }
                        });
                        ui.separator();
                        let search_width = ui.available_width();
                        ui.allocate_ui_with_layout(
                            vec2(search_width, 32.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                search_input(ui, &mut this.source_search, "Search sources...");
                            },
                        );
                        ui.add_space(4.0);
                        let sources = this.sources.clone();
                        let mut by_source: HashMap<&str, usize> = HashMap::new();
                        for node in &this.nodes {
                            for source_id in node.source_indices.iter() {
                                if let Some(name) = free_node_source_name(*source_id) {
                                    *by_source.entry(name).or_default() += 1;
                                }
                            }
                        }
                        let counts: Vec<usize> = sources
                            .iter()
                            .map(|source| by_source.get(source.name.as_str()).copied().unwrap_or(0))
                            .collect();
                        let custom_names: HashSet<String> =
                            this.custom_source_names().into_iter().collect();
                        let needle = this.source_search.trim().to_ascii_lowercase();
                        let mut ordered: Vec<usize> = sources
                            .iter()
                            .enumerate()
                            .filter(|(_, source)| {
                                needle.is_empty()
                                    || source.name.to_ascii_lowercase().contains(&needle)
                                    || source.url.to_ascii_lowercase().contains(&needle)
                            })
                            .map(|(index, _)| index)
                            .collect();
                        ordered.sort_by(|left, right| {
                            let left_active = counts[*left] > 0;
                            let right_active = counts[*right] > 0;
                            let left_custom = custom_names.contains(&sources[*left].name);
                            let right_custom = custom_names.contains(&sources[*right].name);
                            right_custom
                                .cmp(&left_custom)
                                .then_with(|| right_active.cmp(&left_active))
                                .then_with(|| counts[*right].cmp(&counts[*left]))
                                .then_with(|| sources[*left].name.cmp(&sources[*right].name))
                        });
                        let mut toggled = None;
                        if sources.is_empty() {
                            ui.label(RichText::new("Loading sources...").size(11.5).color(MUTED));
                        } else if ordered.is_empty() {
                            ui.label(
                                RichText::new("No sources match this search.")
                                    .size(11.5)
                                    .color(MUTED),
                            );
                        } else {
                            ScrollArea::vertical()
                                .id_salt("free_nodes_sources_list")
                                .auto_shrink([false, false])
                                .max_height(320.0)
                                .show_rows(ui, SOURCE_ROW_HEIGHT, ordered.len(), |ui, range| {
                                    for offset in range {
                                        let index = ordered[offset];
                                        let source = &sources[index];
                                        let count = counts[index];
                                        let mut checked = if this.selected_sources.is_empty() {
                                            source.enabled
                                        } else {
                                            this.selected_sources.contains(&source.name)
                                        };
                                        ui.horizontal(|ui| {
                                            if ui
                                                .add_enabled(
                                                    source.enabled,
                                                    egui::Checkbox::new(&mut checked, ""),
                                                )
                                                .changed()
                                            {
                                                toggled = Some(source.name.clone());
                                            }
                                            let color = if !source.enabled || count == 0 {
                                                FAINT
                                            } else {
                                                TEXT
                                            };
                                            let text = if source.enabled {
                                                format!("{}  ({count})", source.name)
                                            } else {
                                                format!("{}  (off)", source.name)
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(text).size(12.0).color(color),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(format!(
                                                "{} — {}",
                                                source.name, source.url
                                            ));
                                        });
                                    }
                                });
                        }
                        if let Some(name) = toggled {
                            this.toggle_source(&name);
                        }
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "{} feeds · empty selection means All Sources",
                                sources.len()
                            ))
                            .size(10.5)
                            .color(FAINT),
                        );
                    });
                ui.add_space(8.0);
                if secondary_button(ui, icon_text(ARROW_CLOCKWISE, "Refresh")).clicked() {
                    refresh = true;
                }
                if this.loading {
                    ui.spinner();
                    let elapsed = this
                        .fetch_started
                        .map(|started| started.elapsed().as_secs_f32())
                        .unwrap_or(0.0);
                    let message = if let Some(progress) = &this.fetch_progress {
                        format!(
                            "Fetching {} / {} feeds · {} nodes · {:.1}s / 10s max",
                            progress.completed, progress.total, progress.unique_nodes, elapsed
                        )
                    } else {
                        format!("Fetching feeds · 0 nodes · {elapsed:.1}s / 10s max")
                    };
                    ui.label(RichText::new(message).size(11.0).color(MUTED));
                    if secondary_button(ui, "Stop").clicked() {
                        this.fetch_abort.store(true, Ordering::Relaxed);
                    }
                }
                let ping_button = secondary_button(ui, icon_text(CHART_LINE, "Ping"))
                    .on_hover_text("Ping all visible nodes");
                if ping_button.clicked() && !this.ping_running {
                    ping = true;
                }
                ui.add_enabled(
                    !this.ping_running,
                    egui::Checkbox::new(&mut this.speed_test, "Speed"),
                )
                .on_hover_text("Also measure a 256 KiB download from each visible node");
                ui.add(egui::Checkbox::new(&mut this.hide_dead, "Hide Dead"))
                    .on_hover_text("Hide nodes that failed the last Alive Check");
                if this.ping_running {
                    ui.spinner();
                }
                let fastest_button = primary_button(ui, icon_text(CHART_LINE, "Fastest"))
                    .on_hover_text("Connect the fastest visible node");
                if fastest_button.clicked() {
                    connect_fastest = true;
                }
                if secondary_button(ui, icon_text(PLUS, "Sources")).clicked() {
                    open_sources = true;
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.spacing_mut().button_padding = egui::vec2(6.0, 2.0);
                ui.label(RichText::new("PROTOCOL").size(10.0).strong().color(MUTED));
                for filter in ProtocolFilter::ALL {
                    let mut pill = ui.selectable_label(this.protocol == filter, filter.label());
                    if filter == ProtocolFilter::Shadowsocks {
                        pill = pill.on_hover_text("Shadowsocks");
                    }
                    if pill.clicked() {
                        this.protocol = filter;
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.spacing_mut().button_padding = egui::vec2(6.0, 2.0);
                ComboBox::from_id_salt("free_nodes_transport")
                    .width(138.0)
                    .selected_text(this.transport.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for filter in TransportFilter::ALL {
                            ui.selectable_value(&mut this.transport, filter, filter.label());
                        }
                    });
                ComboBox::from_id_salt("free_nodes_security")
                    .width(116.0)
                    .selected_text(this.security.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for filter in [SecurityFilter::All, SecurityFilter::Reality] {
                            ui.selectable_value(&mut this.security, filter, filter.label());
                        }
                    });
                ComboBox::from_id_salt("free_nodes_host_sni")
                    .width(176.0)
                    .selected_text(this.host_sni.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for filter in HostSniFilter::ALL {
                            ui.selectable_value(&mut this.host_sni, filter, filter.label());
                        }
                    });
                ComboBox::from_id_salt("free_nodes_sort")
                    .width(124.0)
                    .selected_text(this.sort.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for mode in [
                            SortMode::Recommended,
                            SortMode::FastestPing,
                            SortMode::FastestDownload,
                            SortMode::Protocol,
                            SortMode::Country,
                        ] {
                            ui.selectable_value(&mut this.sort, mode, mode.label());
                        }
                    });
                if secondary_button(ui, "Clear Filters").clicked() {
                    this.clear_filters();
                }
                // Search takes only the space left on the current line
                // (wrapped layout moves it whole to the next line when
                // narrow), clamped so it can never widen the frame.
                let search_width = (ui.available_width() - 4.0).clamp(0.0, 280.0);
                ui.allocate_ui_with_layout(
                    vec2(search_width, 32.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        search_input(ui, &mut this.search, "Search name, host, port...");
                    },
                );
            });
        });

    if let Some(code) = country_change {
        this.select_country(ui.ctx(), code);
    }
    this.ensure_country_valid();

    if let Some(error) = &this.error {
        ui.add_space(8.0);
        Frame::new()
            .fill(RED.gamma_multiply(0.08))
            .stroke(Stroke::new(1.0, RED.gamma_multiply(0.35)))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.label(RichText::new(error.as_str()).size(12.0).color(RED));
            });
    }

    let mut stop_ping = false;
    if this.ping_running || this.ping_done > 0 {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if this.ping_running {
                ui.spinner();
            }
            let tested = this.ping_done.min(this.ping_total);
            let status = format!(
                "Tested {tested} / {} · {} Alive",
                this.ping_total, this.ping_alive
            );
            let prefix = if this.ping_stopping {
                "Stopping · "
            } else if this.ping_running {
                ""
            } else {
                "Alive check · "
            };
            ui.label(
                RichText::new(format!("{prefix}{status}"))
                    .size(11.5)
                    .color(MUTED),
            );
            if this.ping_running && secondary_button(ui, "Stop").clicked() {
                stop_ping = true;
            }
        });
    }
    if stop_ping {
        this.stop_ping();
    }

    // Rebuild the memoized view once for the whole frame. `filtered_indices()`
    // below clones it because the row loop mutates `this` through its action
    // handlers, which cannot coexist with a borrow of `this.filter_cache`.
    this.ensure_filter_cache();
    let visible = this.filtered_indices();
    ui.add_space(8.0);
    if (this.loading || this.cache_loading) && this.nodes.is_empty() {
        ui.horizontal(|ui| {
            ui.spinner();
            let message = if this.cache_loading {
                String::from("Loading cached nodes...")
            } else {
                String::from("Loading free nodes...")
            };
            ui.label(RichText::new(message).size(12.0).color(MUTED));
        });
    } else if visible.is_empty() {
        ui.add_space(24.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("No free nodes match these filters.")
                    .size(13.0)
                    .color(MUTED),
            );
            ui.label(
                RichText::new("Try All Countries, another protocol, or Refresh.")
                    .size(11.0)
                    .color(FAINT),
            );
        });
    } else {
        let active_node_id = state
            .active_profile_id()
            .and_then(|id| state.profiles.iter().find(|profile| profile.id == id))
            .map(free_node_id);
        let switching = state.switching_profile_id.is_some();
        let disconnected = state.status == ConnectionStatus::Disconnected;
        let height = ui.available_height().max(160.0);
        ScrollArea::vertical()
            .id_salt("free_nodes_list")
            .auto_shrink([false, false])
            .max_height(height)
            .show_rows(ui, NODE_ROW_HEIGHT, visible.len(), |ui, range| {
                for offset in range {
                    let index = visible[offset];
                    // One clone per *visible* row, only while it is being
                    // painted: an action handler needs `&mut this` (to open the
                    // details modal or mark the row saved), which cannot
                    // coexist with a borrow of `this.nodes`.
                    let node = this.nodes[index].clone();
                    let saved = this.saved_node_ids.contains(&*node.id);
                    let speed = this.downloads.get(&*node.id).copied();
                    let dead = this.dead_ids.contains(&*node.id);
                    let active = active_node_id.as_deref() == Some(node.id.as_ref());
                    if let Some(action) = node_card(
                        ui,
                        &node,
                        saved,
                        speed,
                        dead,
                        active,
                        switching,
                        disconnected,
                    ) {
                        match action {
                            NodeAction::Details => {
                                this.details = Some(node.clone());
                            }
                            NodeAction::Save => {
                                this.mark_saved(state, &node);
                            }
                            NodeAction::Connect => {
                                connect_node(state, &node);
                            }
                            NodeAction::Disconnect => {
                                state.stop_connection();
                                ui.ctx().request_repaint();
                            }
                            NodeAction::Switch => {
                                this.switch_node_live(state, &node);
                            }
                        }
                    }
                }
            });
    }

    if refresh {
        clear_free_node_cache();
        let key = this.cache_key(&this.country.clone());
        this.start_fetch(ui.ctx(), key);
    }
    if ping {
        this.start_ping(ui.ctx());
    }
    if connect_fastest {
        this.connect_fastest(ui.ctx(), state);
    }
    if open_sources {
        this.sources_open = true;
        if !this.sources_loaded {
            this.load_sources(ui.ctx());
        }
    }
    if this.loading || this.cache_loading || this.ping_running {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
    show_details_modal(ui.ctx(), state, this);
}

impl FreeNodesUi {
    fn country_text(&mut self) -> String {
        let count = self.country_node_count();
        if self.country == ALL_COUNTRIES {
            format!("All Countries  ({count})")
        } else {
            format!(
                "{}  ({count})",
                crate::free_nodes::free_node_country_name(&self.country),
            )
        }
    }

    fn country_node_count(&mut self) -> usize {
        self.ensure_filter_cache();
        self.filter_cache
            .country_counts
            .get(self.country.as_str())
            .copied()
            .unwrap_or(0)
    }

    fn cache_key(&self, _country: &str) -> String {
        String::from("catalog")
    }

    fn clear_filters(&mut self) {
        self.search.clear();
        self.protocol = ProtocolFilter::All;
        self.security = SecurityFilter::All;
        self.transport = TransportFilter::All;
        self.host_sni = HostSniFilter::All;
        self.selected_sources.clear();
        self.hide_dead = false;
        self.sort = SortMode::Recommended;
    }

    fn select_country(&mut self, ctx: &egui::Context, key: String) {
        self.country = key;
        if self.nodes.is_empty() && !self.loading && !self.cache_loading && self.fetch_rx.is_none()
        {
            let cache_key = self.cache_key(&self.country.clone());
            self.start_fetch(ctx, cache_key);
        }
    }

    fn all_enabled_source_names(&self) -> Vec<String> {
        self.sources
            .iter()
            .filter(|source| source.enabled)
            .map(|source| source.name.clone())
            .collect()
    }

    fn select_all_sources(&mut self) {
        self.selected_sources.clear();
    }

    fn custom_source_names(&self) -> Vec<String> {
        self.sources
            .iter()
            .filter(|source| source.enabled)
            .filter(|source| !is_curated_free_node_source_url(&source.url))
            .map(|source| source.name.clone())
            .collect()
    }

    fn is_custom_source_name(&self, name: &str) -> bool {
        let Some(source) = self
            .sources
            .iter()
            .find(|source| source.name.as_str() == name)
        else {
            return false;
        };
        !is_curated_free_node_source_url(&source.url)
    }

    fn source_summary(&self) -> String {
        if self.selected_sources.is_empty() {
            return String::from("All Sources");
        }
        let count = self.selected_sources.len();
        if self
            .selected_sources
            .iter()
            .all(|name| self.is_custom_source_name(name))
        {
            return format!("Custom ({count})");
        }
        if count == 1 {
            String::from("1 Source selected")
        } else {
            format!("{count} Sources selected")
        }
    }

    fn toggle_source(&mut self, name: &str) {
        let all_enabled = self.all_enabled_source_names();
        if self.selected_sources.is_empty() {
            self.selected_sources = all_enabled
                .into_iter()
                .filter(|candidate| candidate.as_str() != name)
                .collect();
            return;
        }
        if self.selected_sources.remove(name) {
            return;
        }
        self.selected_sources.insert(name.to_owned());
        if all_enabled
            .iter()
            .all(|candidate| self.selected_sources.contains(candidate))
        {
            self.selected_sources.clear();
        }
    }

    fn poll(&mut self, ctx: &egui::Context, state: &mut AppState) {
        if let Some(rx) = self.cache_rx.take() {
            match rx.try_recv() {
                Ok(result) => {
                    self.cache_loading = false;
                    if !self.loading && self.fetch_rx.is_none() {
                        match result {
                            Ok(Some(cache)) => {
                                self.started = true;
                                self.error = None;
                                self.selected_sources =
                                    cache.selected_sources.into_iter().collect();
                                if self.sources_loaded {
                                    self.prune_selected_sources();
                                }
                                self.nodes = cache.nodes;
                                self.nodes_revision = self.nodes_revision.saturating_add(1);
                                self.apply_latencies();
                                crate::memory::trim_process_working_set();
                            }
                            Ok(None) | Err(_) => {
                                let key = self.cache_key(&self.country.clone());
                                self.start_fetch(ctx, key);
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty) => self.cache_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.cache_loading = false;
                    if !self.loading && self.fetch_rx.is_none() {
                        let key = self.cache_key(&self.country.clone());
                        self.start_fetch(ctx, key);
                    }
                }
            }
        }
        if let Some(rx) = self.fetch_progress_rx.take() {
            loop {
                match rx.try_recv() {
                    Ok(progress) => self.fetch_progress = Some(progress),
                    Err(TryRecvError::Empty) => {
                        self.fetch_progress_rx = Some(rx);
                        break;
                    }
                    Err(TryRecvError::Disconnected) => break,
                }
            }
        }
        if let Some(rx) = self.fetch_rx.take() {
            match rx.try_recv() {
                Ok(result) => {
                    self.loading = false;
                    self.fetch_progress = None;
                    self.fetch_progress_rx = None;
                    self.fetch_started = None;
                    let current_key = self.cache_key(&self.country.clone());
                    let mut fetched_ok = false;
                    if result.key == self.pending_key || result.key == current_key {
                        match result.nodes {
                            Ok(nodes) => {
                                self.error = None;
                                self.nodes = nodes;
                                self.nodes_revision = self.nodes_revision.saturating_add(1);
                                self.dead_ids.clear();
                                self.apply_latencies();
                                if let Some(warning) = free_nodes_v2nodes_warning() {
                                    state.push_log(LogLevel::Warn, "FreeNodes", warning);
                                }
                                fetched_ok = true;
                            }
                            Err(error) => {
                                self.error = Some(error);
                                self.nodes_revision = self.nodes_revision.saturating_add(1);
                                self.apply_latencies();
                            }
                        }
                    }
                    let had_queued = self.queued_key.is_some();
                    if let Some(next) = self.queued_key.take() {
                        self.start_fetch(ctx, next);
                    }
                    if fetched_ok && !had_queued {
                        self.auto_probe_top(ctx);
                    }
                    crate::memory::trim_process_working_set();
                }
                Err(TryRecvError::Empty) => self.fetch_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.loading = false;
                    self.fetch_progress = None;
                    self.fetch_progress_rx = None;
                    self.fetch_started = None;
                    if let Some(next) = self.queued_key.take() {
                        self.start_fetch(ctx, next);
                    }
                    crate::memory::trim_process_working_set();
                }
            }
        }

        if let Some(rx) = self.ping_rx.take() {
            let mut changed = false;
            loop {
                match rx.try_recv() {
                    Ok(ping) => {
                        self.ping_done = self.ping_done.saturating_add(1);
                        if let Some(latency) = ping.latency_ms {
                            self.ping_alive = self.ping_alive.saturating_add(1);
                            self.remember_latency(ping.id.clone(), latency);
                        } else {
                            self.remember_dead(ping.id.clone());
                        }
                        if let Some(speed) = ping.download_kbps {
                            self.remember_download(ping.id, speed);
                        }
                        changed = true;
                    }
                    Err(TryRecvError::Empty) => {
                        self.ping_rx = Some(rx);
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.ping_running = false;
                        self.ping_stopping = false;
                        self.ping_cancel.store(false, Ordering::Relaxed);
                        changed = true;
                        if self.connect_after_ping {
                            self.connect_after_ping = false;
                            if let Some(index) = self.fastest_filtered_index() {
                                let node = self.nodes[index].clone();
                                connect_node(state, &node);
                            }
                        }
                        crate::memory::trim_process_working_set();
                        break;
                    }
                }
            }
            if changed {
                self.apply_latencies();
            }
        }

        self.poll_sources(state);
        self.poll_details_ping(state);
        self.poll_profile_save(state);
        if self.loading || self.ping_running {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    /// Drop the heavy catalog state when the user leaves the page. The disk
    /// snapshot remains, so the next visit reloads it lazily; filters, saved
    /// ids, and source toggles stay lightweight and survive the round trip.
    pub fn unload_nodes(&mut self) {
        if self.loading
            || self.cache_loading
            || self.ping_running
            || self.sources_open
            || self.fetch_rx.is_some()
            || self.cache_rx.is_some()
        {
            return;
        }
        self.nodes.clear();
        self.nodes.shrink_to_fit();
        self.latencies.clear();
        self.latencies.shrink_to_fit();
        self.downloads.clear();
        self.downloads.shrink_to_fit();
        self.dead_ids.clear();
        self.dead_ids.shrink_to_fit();
        self.filter_cache = FilterCache::default();
        self.details = None;
        self.ping_done = 0;
        self.ping_alive = 0;
        self.ping_total = 0;
        self.cache_checked = false;
        self.started = false;
        self.nodes_revision = self.nodes_revision.saturating_add(1);
        self.data_revision = self.data_revision.saturating_add(1);
        clear_free_node_cache();
        crate::memory::trim_process_working_set();
    }

    fn start_cache_load(&mut self, ctx: &egui::Context) {
        if self.cache_rx.is_some() {
            return;
        }
        self.cache_loading = true;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(load_free_node_catalog_cache());
        });
        self.cache_rx = Some(rx);
        ctx.request_repaint();
    }

    fn start_fetch(&mut self, ctx: &egui::Context, key: String) {
        // A queued fetch must observe source edits made while an earlier fetch
        // was in flight, so never let a previous result satisfy it.
        clear_free_node_cache();
        self.started = true;
        if self.loading {
            self.queued_key = Some(key);
            return;
        }
        let selected_sources: Vec<String> = self.selected_sources.iter().cloned().collect();
        self.loading = true;
        self.error = None;
        self.fetch_progress = None;
        self.fetch_abort.store(false, Ordering::SeqCst);
        self.fetch_started = Some(Instant::now());
        self.pending_key = key.clone();
        let (tx, rx) = mpsc::channel();
        let (progress_tx, progress_rx) = mpsc::channel();
        let abort = Arc::clone(&self.fetch_abort);
        std::thread::spawn(move || {
            let nodes = fetch_free_node_catalog_selected_with_control(
                None,
                selected_sources,
                Some(progress_tx),
                Some(abort),
            );
            let _ = tx.send(FetchResult { key, nodes });
        });
        self.fetch_rx = Some(rx);
        self.fetch_progress_rx = Some(progress_rx);
        ctx.request_repaint();
    }

    fn start_ping(&mut self, ctx: &egui::Context) {
        if self.ping_running {
            return;
        }
        let ids: Vec<String> = self
            .filtered_indices()
            .into_iter()
            .map(|index| self.nodes[index].id.to_string())
            .collect();
        let measure_download = self.speed_test;
        self.start_ping_ids(ctx, ids, measure_download);
    }

    fn start_ping_ids(&mut self, ctx: &egui::Context, ids: Vec<String>, measure_download: bool) {
        if self.ping_running || ids.is_empty() {
            return;
        }
        self.downloads.clear();
        for id in &ids {
            self.dead_ids.remove(id);
            self.latencies.remove(id);
        }
        self.data_revision = self.data_revision.saturating_add(1);
        self.apply_latencies();
        self.ping_cancel = Arc::new(AtomicBool::new(false));
        self.ping_total = ids.len();
        self.ping_done = 0;
        self.ping_alive = 0;
        self.ping_stopping = false;
        self.ping_running = true;
        let cancel = Arc::clone(&self.ping_cancel);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            ping_free_nodes_streaming(ids, measure_download, cancel, tx);
        });
        self.ping_rx = Some(rx);
        ctx.request_repaint();
    }

    /// Probe the top heuristic candidates immediately after a feed fetch, so
    /// working low-latency nodes float to the top without a manual Ping.
    fn auto_probe_top(&mut self, ctx: &egui::Context) {
        if self.ping_running || self.nodes.is_empty() {
            return;
        }
        let mut indices: Vec<usize> = (0..self.nodes.len()).collect();
        indices.sort_by(|left, right| {
            self.nodes[*right]
                .liveness_score
                .cmp(&self.nodes[*left].liveness_score)
                .then_with(|| self.nodes[*left].name.cmp(&self.nodes[*right].name))
        });
        indices.truncate(AUTO_PROBE_LIMIT);
        let ids: Vec<String> = indices
            .into_iter()
            .map(|index| self.nodes[index].id.to_string())
            .collect();
        self.start_ping_ids(ctx, ids, false);
    }

    fn stop_ping(&mut self) {
        if !self.ping_running {
            return;
        }
        self.ping_stopping = true;
        self.connect_after_ping = false;
        self.ping_cancel.store(true, Ordering::Relaxed);
    }

    fn remember_latency(&mut self, id: String, latency: u32) {
        // Fetches rotate node ids over a long session; keep this side table in
        // step with the core's bounded node cache instead of growing forever.
        if self.latencies.len() >= 20_000 && !self.latencies.contains_key(&id) {
            self.latencies.clear();
        }
        self.latencies.insert(id.clone(), latency);
        self.dead_ids.remove(&id);
        self.data_revision = self.data_revision.saturating_add(1);
    }

    fn remember_dead(&mut self, id: String) {
        let inserted = self.dead_ids.insert(id.clone());
        let removed = self.latencies.remove(&id).is_some();
        if inserted || removed {
            self.data_revision = self.data_revision.saturating_add(1);
        }
    }

    fn remember_download(&mut self, id: String, speed: u32) {
        if self.downloads.len() >= 20_000 && !self.downloads.contains_key(&id) {
            self.downloads.clear();
        }
        self.downloads.insert(id, speed);
        self.data_revision = self.data_revision.saturating_add(1);
    }

    fn apply_latencies(&mut self) {
        for node in &mut self.nodes {
            node.latency_ms = if self.dead_ids.contains(&*node.id) {
                None
            } else {
                self.latencies.get(&*node.id).copied()
            };
        }
    }

    fn filter_fingerprint(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.nodes_revision.hash(&mut hasher);
        self.data_revision.hash(&mut hasher);
        self.search.hash(&mut hasher);
        self.protocol.hash(&mut hasher);
        self.security.hash(&mut hasher);
        self.transport.hash(&mut hasher);
        self.host_sni.hash(&mut hasher);
        self.country.hash(&mut hasher);
        self.sort.hash(&mut hasher);
        self.hide_dead.hash(&mut hasher);
        let mut source_hash = 0u64;
        for name in &self.selected_sources {
            let mut source_hasher = DefaultHasher::new();
            name.hash(&mut source_hasher);
            source_hash ^= source_hasher.finish();
        }
        source_hash.hash(&mut hasher);
        hasher.finish()
    }

    fn matches_active_filters(&self, node: &CompactFreeNode, needle: &str) -> bool {
        (!self.hide_dead || !self.dead_ids.contains(&*node.id))
            && (self.selected_sources.is_empty()
                || node.source_indices.iter().any(|source_id| {
                    free_node_source_name(*source_id)
                        .is_some_and(|name| self.selected_sources.contains(name))
                }))
            && self.protocol.matches(node.protocol)
            && self.security.matches(node.security)
            && self.transport.matches(node.security, node.transport)
            && self.host_sni.matches(node)
            && (needle.is_empty()
                || contains_ascii_ci(&node.name, needle)
                || contains_ascii_ci(&node.address, needle)
                || port_contains(node.port, needle)
                || contains_ascii_ci(node.country_name(), needle))
    }

    fn ensure_filter_cache(&mut self) {
        let fingerprint = self.filter_fingerprint();
        if self.filter_cache.fingerprint == Some(fingerprint) {
            return;
        }
        let needle = self.search.trim().to_ascii_lowercase();
        let mut country_counts: HashMap<String, usize> = HashMap::new();
        let mut all_count = 0usize;
        for node in &self.nodes {
            if self.matches_active_filters(node, &needle) {
                let code = node.country_code();
                if let Some(count) = country_counts.get_mut(code) {
                    *count += 1;
                } else {
                    country_counts.insert(code.to_owned(), 1);
                }
                all_count += 1;
            }
        }
        country_counts.insert(String::from(ALL_COUNTRIES), all_count);

        let mut indices: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| {
                (self.country == ALL_COUNTRIES || node.country_code() == self.country.as_str())
                    && self.matches_active_filters(node, &needle)
            })
            .map(|(index, _)| index)
            .collect();
        indices.sort_by(|left, right| {
            let left_dead = self.dead_ids.contains(&*self.nodes[*left].id);
            let right_dead = self.dead_ids.contains(&*self.nodes[*right].id);
            left_dead.cmp(&right_dead).then_with(|| match self.sort {
                SortMode::Recommended => self.nodes[*right]
                    .latency_ms
                    .is_some()
                    .cmp(&self.nodes[*left].latency_ms.is_some())
                    .then_with(|| {
                        self.nodes[*left]
                            .latency_ms
                            .unwrap_or(u32::MAX)
                            .cmp(&self.nodes[*right].latency_ms.unwrap_or(u32::MAX))
                    })
                    .then_with(|| {
                        self.nodes[*right]
                            .liveness_score
                            .cmp(&self.nodes[*left].liveness_score)
                    })
                    .then_with(|| self.nodes[*left].name.cmp(&self.nodes[*right].name)),
                SortMode::FastestPing => self.nodes[*left]
                    .latency_ms
                    .unwrap_or(u32::MAX)
                    .cmp(&self.nodes[*right].latency_ms.unwrap_or(u32::MAX))
                    .then_with(|| self.nodes[*left].name.cmp(&self.nodes[*right].name)),
                SortMode::FastestDownload => self
                    .downloads
                    .get(&*self.nodes[*right].id)
                    .copied()
                    .unwrap_or(0)
                    .cmp(
                        &self
                            .downloads
                            .get(&*self.nodes[*left].id)
                            .copied()
                            .unwrap_or(0),
                    )
                    .then_with(|| self.nodes[*left].name.cmp(&self.nodes[*right].name)),
                SortMode::Protocol => self.nodes[*left]
                    .protocol
                    .label()
                    .cmp(self.nodes[*right].protocol.label())
                    .then_with(|| self.nodes[*left].name.cmp(&self.nodes[*right].name)),
                SortMode::Country => self.nodes[*left]
                    .country_name()
                    .cmp(self.nodes[*right].country_name())
                    .then_with(|| self.nodes[*left].name.cmp(&self.nodes[*right].name)),
            })
        });
        self.filter_cache = FilterCache {
            fingerprint: Some(fingerprint),
            indices,
            country_counts,
        };
    }

    fn ensure_country_valid(&mut self) {
        if self.country == ALL_COUNTRIES {
            return;
        }
        self.ensure_filter_cache();
        let count = self
            .filter_cache
            .country_counts
            .get(self.country.as_str())
            .copied()
            .unwrap_or(0);
        if count == 0 {
            self.country = String::from(ALL_COUNTRIES);
        }
    }

    fn filtered_indices(&mut self) -> Vec<usize> {
        self.ensure_filter_cache();
        self.filter_cache.indices.clone()
    }

    fn fastest_filtered_index(&mut self) -> Option<usize> {
        self.filtered_indices()
            .into_iter()
            .filter(|index| self.nodes[*index].latency_ms.is_some())
            .min_by_key(|index| self.nodes[*index].latency_ms)
    }

    fn connect_fastest(&mut self, ctx: &egui::Context, state: &mut AppState) {
        if state.status != ConnectionStatus::Disconnected {
            state.notify(
                ToastKind::Warning,
                "Disconnect the active tunnel before connecting a free node",
            );
            return;
        }
        if let Some(index) = self.fastest_filtered_index() {
            let node = self.nodes[index].clone();
            connect_node(state, &node);
            return;
        }
        if self.filtered_indices().is_empty() {
            state.notify(ToastKind::Warning, "No free nodes match these filters");
            return;
        }
        self.connect_after_ping = true;
        if self.ping_running {
            state.notify(
                ToastKind::Info,
                "Measuring latency; the fastest node connects next",
            );
        } else {
            self.start_ping(ctx);
            state.notify(
                ToastKind::Info,
                "Measuring latency; the fastest node connects next",
            );
        }
    }

    fn prune_selected_sources(&mut self) {
        let names: HashSet<String> = self
            .sources
            .iter()
            .map(|source| source.name.clone())
            .collect();
        self.selected_sources.retain(|name| names.contains(name));
    }

    fn load_sources(&mut self, ctx: &egui::Context) {
        if self.sources_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(get_free_node_sources());
        });
        self.sources_rx = Some(rx);
        ctx.request_repaint();
    }

    fn poll_sources(&mut self, state: &mut AppState) {
        if let Some(rx) = self.sources_rx.take() {
            match rx.try_recv() {
                Ok(Ok(sources)) => {
                    self.sources = sources.clone();
                    self.sources_draft = sources;
                    self.sources_loaded = true;
                    self.sources_error = None;
                    self.prune_selected_sources();
                }
                Ok(Err(error)) => {
                    self.sources = default_free_node_sources();
                    self.sources_draft = self.sources.clone();
                    self.sources_loaded = true;
                    self.sources_error = Some(error);
                    self.prune_selected_sources();
                }
                Err(TryRecvError::Empty) => self.sources_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.sources = default_free_node_sources();
                    self.sources_draft = self.sources.clone();
                    self.sources_loaded = true;
                    self.sources_error =
                        Some(String::from("the source loader stopped unexpectedly"));
                    self.prune_selected_sources();
                }
            }
        }
        if let Some(rx) = self.save_rx.take() {
            match rx.try_recv() {
                Ok((saved, result)) => match result {
                    Ok(()) => {
                        self.sources = saved.clone();
                        self.sources_draft = saved;
                        self.sources_open = false;
                        self.sources_error = None;
                        self.prune_selected_sources();
                        clear_free_node_cache();
                        let _ = clear_free_node_catalog_cache();
                        self.cache_rx = None;
                        self.cache_loading = false;
                        self.nodes.clear();
                        self.nodes.shrink_to_fit();
                        self.nodes_revision = self.nodes_revision.saturating_add(1);
                        self.started = false;
                        state.notify(ToastKind::Success, "Free node sources saved");
                    }
                    Err(error) => self.sources_error = Some(error),
                },
                Err(TryRecvError::Empty) => self.save_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.sources_error =
                        Some(String::from("the source writer stopped unexpectedly"));
                }
            }
        }
    }
}

pub fn show_sources_modal(ctx: &egui::Context, state: &mut AppState, this: &mut FreeNodesUi) {
    if !this.sources_open {
        return;
    }
    this.poll_sources(state);
    let mut close = false;
    let response = egui::Modal::new(Id::unique("free_nodes_sources_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(egui::CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(620.0);
            ui.label(
                RichText::new(format!("{PLUS}  Free Node Sources"))
                    .size(18.0)
                    .strong()
                    .color(TEXT),
            );
            ui.label(
                RichText::new(
                    "The curated GitHub URI feed catalog is built in. Add one or more HTTPS feeds below; labels come from GitHub owner/repo paths unless you name a single URL. Disabled feeds are skipped on Refresh.",
                )
                .size(11.5)
                .color(MUTED),
            );
            ui.add_space(8.0);
            Frame::new()
                .fill(INPUT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    let built_in = if this.sources.is_empty() {
                        String::from("Loading curated feeds...")
                    } else {
                        format!(
                            "{} sources · built-in catalog plus custom HTTPS feeds",
                            this.sources.len()
                        )
                    };
                    ui.label(RichText::new(built_in).size(11.5).color(CYAN));
                });
            ui.add_space(8.0);

            if let Some(error) = &this.sources_error {
                ui.label(RichText::new(error.as_str()).size(11.5).color(RED));
                ui.add_space(6.0);
            }

            let mut remove_source = None;
            ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                for index in 0..this.sources_draft.len() {
                    let source = this.sources_draft[index].clone();
                    let mut enabled = source.enabled;
                    ui.horizontal(|ui| {
                        if ui.checkbox(&mut enabled, "").changed() {
                            this.sources_draft[index].enabled = enabled;
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new(source.name.as_str()).size(12.5).color(TEXT));
                            ui.label(RichText::new(source.url.as_str()).size(10.0).color(FAINT));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(TRASH).size(12.0).color(RED))
                                        .fill(Color32::TRANSPARENT),
                                )
                                .clicked()
                            {
                                remove_source = Some(index);
                            }
                        });
                    });
                    ui.add_space(6.0);
                }
            });
            if let Some(index) = remove_source {
                this.sources_draft.remove(index);
            }

            ui.add_space(6.0);
            field_label(ui, "ADD CUSTOM HTTPS SOURCES");
            ui.horizontal(|ui| {
                ui.add_sized(
                    vec2(160.0, 52.0),
                    egui::TextEdit::singleline(&mut this.new_source_name)
                        .hint_text("Name (optional)")
                        .margin(Margin::symmetric(8, 6)),
                );
                ui.add_sized(
                    vec2(310.0, 52.0),
                    egui::TextEdit::multiline(&mut this.new_source_url)
                        .hint_text("https://example.com/feed.txt\nhttps://example.com/other.txt")
                        .desired_rows(2)
                        .margin(Margin::symmetric(8, 6)),
                );
                if secondary_button(ui, "Add").clicked() {
                    let urls: Vec<String> = this
                        .new_source_url
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(str::to_owned)
                        .collect();
                    if urls.is_empty() {
                        this.sources_error =
                            Some(String::from("Paste at least one HTTPS feed URL"));
                    } else if let Some(invalid) =
                        urls.iter().find(|url| !url.starts_with("https://"))
                    {
                        this.sources_error = Some(format!(
                            "Every custom source URL must start with https:// (got {invalid})"
                        ));
                    } else {
                        let existing: HashSet<String> = this
                            .sources_draft
                            .iter()
                            .map(|source| source.url.to_ascii_lowercase())
                            .collect();
                        let mut fresh = Vec::new();
                        let mut seen = HashSet::new();
                        for url in urls {
                            let key = url.to_ascii_lowercase();
                            if !existing.contains(&key) && seen.insert(key) {
                                fresh.push(url);
                            }
                        }
                        if fresh.is_empty() {
                            this.sources_error =
                                Some(String::from("Those feed URLs are already in the list"));
                        } else if this.sources_draft.len() + fresh.len() > MAX_FREE_NODE_SOURCES {
                            this.sources_error = Some(format!(
                                "At most {MAX_FREE_NODE_SOURCES} free-node sources are supported"
                            ));
                        } else {
                            let single = fresh.len() == 1;
                            let custom_name = this.new_source_name.trim().to_owned();
                            for url in fresh {
                                let name = if single && !custom_name.is_empty() {
                                    custom_name.clone()
                                } else {
                                    free_node_source_label(&url)
                                };
                                this.sources_draft.push(FreeNodeSource {
                                    name,
                                    url,
                                    enabled: true,
                                });
                            }
                            this.new_source_name.clear();
                            this.new_source_url.clear();
                            this.sources_error = None;
                        }
                    }
                }
            });
            ui.label(
                RichText::new(
                    "Paste multiple URLs one per line. Multiple URLs are auto-labeled; a custom name applies only when adding one URL.",
                )
                .size(10.5)
                .color(FAINT),
            );

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, "Reset defaults").clicked() {
                    this.sources_draft = default_free_node_sources();
                    this.sources_error = None;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, "Save").clicked() {
                        match normalize_free_node_sources(this.sources_draft.clone()) {
                            Ok(saved) => {
                                let payload = saved.clone();
                                let (tx, rx) = mpsc::channel();
                                std::thread::spawn(move || {
                                    let result = save_free_node_sources(payload.clone());
                                    let _ = tx.send((payload, result));
                                });
                                this.save_rx = Some(rx);
                                this.sources_error = None;
                            }
                            Err(error) => this.sources_error = Some(error),
                        }
                    }
                    if secondary_button(ui, "Cancel").clicked() {
                        close = true;
                    }
                });
            });
        });
    if response.should_close() || close {
        this.sources_open = false;
        if this.sources_loaded {
            this.sources_draft = this.sources.clone();
        }
    }
}

impl FreeNodesUi {
    fn switch_node_live(&mut self, state: &mut AppState, node: &CompactFreeNode) {
        match switch_free_node_live(state, node) {
            FreeNodeSwitchOutcome::Switched {
                profile_id,
                created,
            } => {
                self.saved_node_ids.insert(node.id.to_string());
                if created {
                    self.persist_profiles_async(state);
                }
                let name = state
                    .profiles
                    .iter()
                    .find(|profile| profile.id == profile_id)
                    .map(|profile| profile.name.clone())
                    .unwrap_or_else(|| node.name.to_string());
                state.notify(ToastKind::Success, format!("Switching to {name}..."));
            }
            FreeNodeSwitchOutcome::NotConnected => state.notify(
                ToastKind::Warning,
                "Connect a tunnel before switching free nodes live",
            ),
            FreeNodeSwitchOutcome::Switching => state.notify(
                ToastKind::Warning,
                "A live profile switch is already in progress",
            ),
            FreeNodeSwitchOutcome::ImportFailed => {
                state.notify(ToastKind::Error, "Could not import this free node");
            }
            FreeNodeSwitchOutcome::Rejected => {
                state.notify(ToastKind::Warning, "Could not switch profile live");
            }
        }
    }

    fn mark_saved(&mut self, state: &mut AppState, node: &CompactFreeNode) {
        let already_saved = self.saved_node_ids.contains(&*node.id);
        let Some((profile_id, created)) = save_node(state, node) else {
            state.notify(ToastKind::Error, "Could not import this free node");
            return;
        };
        self.saved_node_ids.insert(node.id.to_string());
        state.select_profile(profile_id);
        if created {
            self.persist_profiles_async(state);
        }
        state.notify(
            ToastKind::Success,
            if already_saved {
                "Already saved to Profiles / Free Nodes"
            } else {
                "Saved to Profiles / Free Nodes"
            },
        );
    }

    fn persist_profiles_async(&mut self, state: &mut AppState) {
        if self.profile_save_rx.is_some() {
            self.profile_save_pending = true;
            return;
        }
        let profiles = state.profiles.clone();
        let count = profiles.len();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send((count, crate::storage::save_profiles(&profiles)));
        });
        self.profile_save_rx = Some(rx);
    }

    fn poll_profile_save(&mut self, state: &mut AppState) {
        if let Some(rx) = self.profile_save_rx.take() {
            match rx.try_recv() {
                Ok((count, Ok(()))) => {
                    state.push_log(
                        LogLevel::Debug,
                        "PROFILES",
                        format!("Saved {count} profile(s) to profiles.json"),
                    );
                }
                Ok((_, Err(error))) => {
                    state.push_log(
                        LogLevel::Error,
                        "PROFILES",
                        format!("Could not save profiles: {error}"),
                    );
                    state.notify(ToastKind::Error, "Could not save profiles.json");
                }
                Err(TryRecvError::Empty) => self.profile_save_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.profile_save_pending = false;
                    state.notify(ToastKind::Error, "Could not save profiles.json");
                }
            }
        }
        if self.profile_save_pending && self.profile_save_rx.is_none() {
            self.profile_save_pending = false;
            self.persist_profiles_async(state);
        }
    }

    fn start_details_ping(&mut self, ctx: &egui::Context, node_id: &str) {
        if self.details_ping_running {
            return;
        }
        self.details_ping_running = true;
        self.downloads.remove(node_id);
        let node_id = node_id.to_owned();
        let measure_download = self.speed_test;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(ping_free_nodes_with_speed(vec![node_id], measure_download));
        });
        self.details_ping_rx = Some(rx);
        ctx.request_repaint();
    }

    fn poll_details_ping(&mut self, state: &mut AppState) {
        if let Some(rx) = self.details_ping_rx.take() {
            match rx.try_recv() {
                Ok(results) => {
                    self.details_ping_running = false;
                    let mut measured = None;
                    for ping in results {
                        if let Some(latency) = ping.latency_ms {
                            self.remember_latency(ping.id.clone(), latency);
                            measured = Some((ping.id.clone(), latency));
                        } else {
                            self.remember_dead(ping.id.clone());
                        }
                        if let Some(speed) = ping.download_kbps {
                            self.remember_download(ping.id, speed);
                        }
                    }
                    self.apply_latencies();
                    if let Some((id, latency)) = measured {
                        if let Some(details) = &mut self.details
                            && &*details.id == id.as_str()
                        {
                            details.latency_ms = Some(latency);
                        }
                    } else {
                        state.notify(ToastKind::Warning, "The server did not respond in time");
                    }
                }
                Err(TryRecvError::Empty) => self.details_ping_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.details_ping_running = false;
                    state.notify(ToastKind::Error, "The latency probe stopped unexpectedly");
                }
            }
        }
    }
}

pub fn show_details_modal(ctx: &egui::Context, state: &mut AppState, this: &mut FreeNodesUi) {
    this.poll_details_ping(state);
    let Some(node) = this.details.clone() else {
        return;
    };
    let display_name = crate::models::sanitize_display_name(&node.name);
    // Materialize the full profile only while the inspector is open; the
    // fallback renders from compact fields if the URI no longer parses.
    let details = match node.to_profile() {
        Ok(profile) => FreeNodeDetails::from_profile(&profile),
        Err(_) => FreeNodeDetails {
            protocol_type: protocol_label(node.protocol).to_owned(),
            server: node.address.to_string(),
            port: node.port.to_string(),
            credential: String::new(),
            method: String::new(),
            flow: String::new(),
            encryption: String::new(),
            security: node.security.display().to_owned(),
            sni: String::new(),
            alpn: String::new(),
            network: node.transport.display().to_owned(),
            fingerprint: String::new(),
            header_type: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            path: String::new(),
            host_header: String::new(),
            service_name: String::new(),
            mode: String::new(),
            remark: display_name.clone(),
            share_uri: node.raw_uri.to_string(),
        },
    };
    let speed = this.downloads.get(&*node.id).copied();
    let saved = this.saved_node_ids.contains(&*node.id);
    let dead = this.dead_ids.contains(&*node.id);
    let ping_running = this.details_ping_running;
    let mut close = false;
    let mut copy_uri = false;
    let mut ping = false;
    let mut save = false;
    let mut connect = false;

    let response = egui::Modal::new(Id::unique("free_nodes_details_modal"))
        .frame(
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(egui::CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width(680.0);
            ui.horizontal(|ui| {
                let (rect, _) =
                    ui.allocate_exact_size(vec2(FLAG_WIDTH, FLAG_HEIGHT), Sense::hover());
                paint_country_flag(ui, rect, node.country_code());
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(display_name.as_str())
                            .size(17.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {}",
                                node.country_name(),
                                protocol_label(node.protocol),
                                node.transport.display()
                            ))
                            .size(11.0)
                            .color(MUTED),
                        );
                        let source_name = node.source_name().unwrap_or("");
                        let source_color = if source_name == "V2Nodes" {
                            GREEN
                        } else {
                            MUTED
                        };
                        chip(ui, source_name, source_color);
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary_button(ui, "Close").clicked() {
                        close = true;
                    }
                    latency_chip(ui, node.latency_ms, dead);
                    speed_chip(ui, speed);
                });
            });
            ui.add_space(10.0);
            Frame::new()
                .fill(INPUT)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                        egui::Grid::new("free_nodes_details_fields")
                            .num_columns(2)
                            .spacing([16.0, 7.0])
                            .show(ui, |ui| {
                                for (label, value) in [
                                    ("REMARK", details.remark.as_str()),
                                    ("PROTOCOL TYPE", details.protocol_type.as_str()),
                                    ("SERVER", details.server.as_str()),
                                    ("PORT", details.port.as_str()),
                                    ("CREDENTIAL", details.credential.as_str()),
                                    ("METHOD", details.method.as_str()),
                                    ("FLOW", details.flow.as_str()),
                                    ("ENCRYPTION", details.encryption.as_str()),
                                    ("SECURITY", details.security.as_str()),
                                    ("SNI", details.sni.as_str()),
                                    ("ALPN", details.alpn.as_str()),
                                    ("NETWORK", details.network.as_str()),
                                    ("FINGERPRINT", details.fingerprint.as_str()),
                                    ("HEADER TYPE", details.header_type.as_str()),
                                    ("REALITY PUBLIC KEY", details.reality_public_key.as_str()),
                                    ("REALITY SHORT ID", details.reality_short_id.as_str()),
                                    ("PATH", details.path.as_str()),
                                    ("HOST HEADER", details.host_header.as_str()),
                                    ("SERVICE NAME", details.service_name.as_str()),
                                    ("MODE", details.mode.as_str()),
                                    ("SHARE URI", details.share_uri.as_str()),
                                ] {
                                    if value.trim().is_empty() {
                                        continue;
                                    }
                                    ui.label(RichText::new(label).size(10.0).strong().color(MUTED));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(value).monospace().size(11.0).color(TEXT),
                                        )
                                        .wrap(),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
                });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, "Copy URI").clicked() {
                    copy_uri = true;
                }
                if secondary_button(
                    ui,
                    if ping_running {
                        "Pinging..."
                    } else {
                        "Ping Server"
                    },
                )
                .clicked()
                {
                    ping = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, "Connect").clicked() {
                        connect = true;
                    }
                    let save_label = if saved { "Saved" } else { "Save" };
                    if small_button(ui, save_label, if saved { GREEN } else { MUTED }).clicked() {
                        save = true;
                    }
                });
            });
        });

    if copy_uri {
        if node.raw_uri.is_empty() {
            state.notify(
                ToastKind::Warning,
                "This profile cannot be exported as a URI",
            );
        } else {
            // Copy the retained URI directly; no profile is serialized.
            ctx.copy_text(node.raw_uri.to_string());
            state.notify(ToastKind::Success, "Share URI copied to the clipboard");
        }
    }
    if ping && !ping_running {
        this.start_details_ping(ctx, &*node.id);
    }
    if save {
        this.mark_saved(state, &node);
    }
    if connect {
        close = true;
        connect_node(state, &node);
    }
    if response.should_close() || close {
        this.details = None;
    }
}

fn country_menu_row(
    ui: &mut Ui,
    code: &str,
    name: &str,
    count: usize,
    selected: bool,
    enabled: bool,
) -> bool {
    ui.scope(|ui| {
        if !enabled {
            ui.set_opacity(0.45);
        }
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(18.0, 14.0), Sense::hover());
            paint_country_flag(ui, rect, code);
            let text = format!("{name} ({count})");
            if enabled {
                ui.selectable_label(selected, text).clicked()
            } else {
                ui.add_enabled(
                    false,
                    egui::Button::selectable(false, RichText::new(text).size(11.5).color(FAINT)),
                )
                .clicked()
            }
        })
        .inner
    })
    .inner
}

fn node_card(
    ui: &mut Ui,
    node: &CompactFreeNode,
    saved: bool,
    speed: Option<u32>,
    dead: bool,
    active: bool,
    switching: bool,
    disconnected: bool,
) -> Option<NodeAction> {
    let display_name = crate::models::sanitize_display_name(&node.name);
    let mut action = None;
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(egui::CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_min_height(NODE_CARD_HEIGHT - 16.0);
            ui.horizontal(|ui| {
                let (rect, _) =
                    ui.allocate_exact_size(vec2(FLAG_WIDTH, FLAG_HEIGHT), Sense::hover());
                paint_country_flag(ui, rect, node.country_code());
                // Bounded, truncating country label: long country/source
                // names must ellipsize here instead of pushing the latency
                // pill off the card's right edge.
                ui.allocate_ui_with_layout(
                    vec2((ui.available_width() * 0.32).max(72.0), FLAG_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(node.country_name())
                                    .size(12.0)
                                    .strong()
                                    .color(TEXT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(node.country_name());
                    },
                );
                ui.add_space(4.0);
                chip(ui, protocol_label(node.protocol), ACCENT_BRIGHT);
                chip(ui, node.transport.display(), CYAN);
                if node.security == Security::Reality {
                    chip(ui, "REALITY", ACCENT_BRIGHT);
                } else if node.security != Security::None {
                    chip(ui, node.security.display(), AMBER);
                }
                let source_name = node.source_name().unwrap_or("");
                let source_color = if source_name == "V2Nodes" {
                    GREEN
                } else {
                    MUTED
                };
                source_chip(ui, source_name, source_color);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    latency_chip(ui, node.latency_ms, dead);
                    speed_chip(ui, speed);
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                // Reserve the action cluster's width first (3 buttons,
                // including the wider shared Disconnect/Switching label)
                // so a long remark or hostname truncates inside its zone
                // and can never push Details/Save/Connect past the card's
                // right edge.
                let text_width = (ui.available_width() - 252.0).max(120.0);
                ui.allocate_ui_with_layout(
                    vec2(text_width, 36.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        let title = ui.add(
                            egui::Label::new(
                                RichText::new(display_name.as_str()).size(13.0).color(TEXT),
                            )
                            .sense(Sense::click())
                            .truncate(),
                        );
                        if title
                            .on_hover_text(format!("{display_name} — Open Server Details"))
                            .clicked()
                        {
                            action = Some(NodeAction::Details);
                        }
                        let endpoint = format!("{}:{}", &*node.address, node.port);
                        ui.add(
                            egui::Label::new(
                                RichText::new(endpoint.as_str()).size(11.0).color(MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(endpoint.as_str());
                    },
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if active {
                        if disconnect_profile_button(ui).clicked() {
                            action = Some(NodeAction::Disconnect);
                        }
                    } else if disconnected {
                        if connect_profile_button(ui).clicked() {
                            action = Some(NodeAction::Connect);
                        }
                    } else if switching {
                        let _ = live_switch_button(ui, true);
                    } else if live_switch_button(ui, false).clicked() {
                        action = Some(NodeAction::Switch);
                    }
                    let save_label = if saved { "Saved" } else { "Save" };
                    if small_button(ui, save_label, if saved { GREEN } else { MUTED }).clicked() {
                        action = Some(NodeAction::Save);
                    }
                    if small_button(ui, "Details", MUTED).clicked() {
                        action = Some(NodeAction::Details);
                    }
                });
            });
        });
    ui.add_space(8.0);
    action
}

fn small_button(ui: &mut Ui, label: &str, color: Color32) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).size(11.5).color(color))
            .fill(CARD_ALT)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(egui::CornerRadius::same(6))
            .min_size(vec2(64.0, 26.0)),
    )
}

fn source_chip(ui: &mut Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.25)))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.set_max_width(150.0);
            ui.add(egui::Label::new(RichText::new(text).size(10.0).color(color)).truncate())
                .on_hover_text(text);
        });
}

fn latency_chip(ui: &mut Ui, latency: Option<u32>, dead: bool) {
    if dead {
        chip(ui, "Dead", RED);
        return;
    }
    let color = match latency {
        Some(value) if value < 120 => GREEN,
        Some(value) if value <= 250 => AMBER,
        Some(_) => RED,
        None => MUTED,
    };
    chip(ui, &latency_text(latency), color);
}

fn latency_text(latency: Option<u32>) -> String {
    match latency {
        Some(value) => format!("{value} ms"),
        None => String::from("-- ms"),
    }
}

fn speed_chip(ui: &mut Ui, speed: Option<u32>) {
    let color = match speed {
        Some(value) if value >= 4096 => GREEN,
        Some(value) if value >= 128 => CYAN,
        Some(_) => AMBER,
        None => MUTED,
    };
    chip(ui, &speed_label(speed), color);
}

fn protocol_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks => "SS",
        Protocol::Ssh => "SSH",
        Protocol::Socks5 => "SOCKS5",
        Protocol::Http => "HTTP",
    }
}

fn save_node(state: &mut AppState, node: &CompactFreeNode) -> Option<(u64, bool)> {
    // Endpoint fast path on compact fields first; the full profile is
    // materialized lazily exactly once, only for Save/Connect, to compare
    // the credential and to build the new saved profile.
    let has_endpoint_match = state.profiles.iter().any(|profile| {
        profile.group.as_deref() == Some(FREE_NODES_GROUP)
            && profile.protocol == node.protocol
            && profile.address.as_str() == &*node.address
            && profile.port == node.port
    });
    let mut profile = node.to_profile().ok()?;
    if has_endpoint_match {
        if let Some(existing) = state.profiles.iter().find(|saved| {
            saved.group.as_deref() == Some(FREE_NODES_GROUP)
                && saved.protocol == node.protocol
                && saved.address.as_str() == &*node.address
                && saved.port == node.port
                && saved.credential == profile.credential
        }) {
            return Some((existing.id, false));
        }
    }
    profile.id = state.allocate_profile_id();
    profile.group = Some(String::from(FREE_NODES_GROUP));
    profile.country_code = Some(node.country_code().to_owned());
    if profile.name.trim().is_empty() {
        profile.name = profile.address.clone();
    }
    let id = profile.id;
    state.save_profile(profile, true);
    Some((id, true))
}

fn connect_node(state: &mut AppState, node: &CompactFreeNode) {
    if state.status != ConnectionStatus::Disconnected {
        state.notify(
            ToastKind::Warning,
            "Disconnect the active tunnel before connecting a free node",
        );
        return;
    }
    let Some((id, _)) = save_node(state, node) else {
        state.notify(ToastKind::Error, "Could not import this free node");
        return;
    };
    state.select_profile(id);
    state.start_connection();
}

#[derive(Debug, PartialEq, Eq)]
enum FreeNodeSwitchOutcome {
    Switched { profile_id: u64, created: bool },
    NotConnected,
    Switching,
    ImportFailed,
    Rejected,
}

/// Route a Free Nodes row through the same live switch path as Profiles:
/// save the node if needed, then queue a hot upstream swap while keeping the
/// tunnel and session alive. Never starts a fresh connection or reconnects.
fn switch_free_node_live(state: &mut AppState, node: &CompactFreeNode) -> FreeNodeSwitchOutcome {
    if state.status != ConnectionStatus::Connected {
        return FreeNodeSwitchOutcome::NotConnected;
    }
    if state.switching_profile_id.is_some() {
        return FreeNodeSwitchOutcome::Switching;
    }
    let Some((profile_id, created)) = save_node(state, node) else {
        return FreeNodeSwitchOutcome::ImportFailed;
    };
    if state.switch_profile_live(profile_id) {
        FreeNodeSwitchOutcome::Switched {
            profile_id,
            created,
        }
    } else {
        FreeNodeSwitchOutcome::Rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConnectionMode, Profile};

    fn sample_free_node() -> (Profile, CompactFreeNode) {
        let mut profile = Profile::new(2, Protocol::Vless, "Edge DE", "example.com", 443);
        profile.credential = String::from("00000000-0000-4000-8000-000000000002");
        profile.security = Security::Tls;
        profile.set_group(FREE_NODES_GROUP);
        let node = CompactFreeNode::from_profile(&profile, "DE", &[])
            .expect("sample profile must export as a free node");
        (profile, node)
    }

    fn connected_state(active_profile_id: u64) -> AppState {
        let mut state = AppState::new();
        assert_eq!(active_profile_id, state.allocate_profile_id());
        let mut active = Profile::new(
            active_profile_id,
            Protocol::Trojan,
            "Active",
            "active.example.com",
            443,
        );
        active.credential = String::from("secret");
        state.profiles.push(active);
        state.mode = ConnectionMode::Proxy;
        state.select_profile(active_profile_id);
        state.start_connection();
        state.mark_connected_on_port(1080);
        assert!(state.take_pending_connection().is_some());
        state
    }

    #[test]
    fn free_node_switch_uses_live_switch_without_reconnecting() {
        let (profile, node) = sample_free_node();
        let mut state = connected_state(1);
        state.profiles.push(profile);
        let session = state.connected_since;

        let outcome = switch_free_node_live(&mut state, &node);

        assert_eq!(
            outcome,
            FreeNodeSwitchOutcome::Switched {
                profile_id: 2,
                created: false,
            }
        );
        assert_eq!(state.status, ConnectionStatus::Connected);
        assert_eq!(state.connected_since, session);
        assert_eq!(state.active_profile_id(), Some(2));
        assert_eq!(state.switching_profile_id, Some(2));
        assert!(state.take_pending_connection().is_none());
        let request = state
            .take_pending_hot_switch()
            .expect("live switch must queue a hot-swap request");
        assert_eq!(request.profile.id, 2);
        assert_eq!(state.profiles.len(), 2);
    }

    #[test]
    fn free_node_switch_saves_an_unsaved_node_before_switching() {
        let (profile, node) = sample_free_node();
        let mut state = connected_state(1);
        assert!(!state.profiles.iter().any(|entry| entry.id == profile.id));

        let outcome = switch_free_node_live(&mut state, &node);

        assert_eq!(
            outcome,
            FreeNodeSwitchOutcome::Switched {
                profile_id: 2,
                created: true,
            }
        );
        assert!(state.profiles.iter().any(|entry| entry.id == 2));
        assert_eq!(state.status, ConnectionStatus::Connected);
        assert!(state.take_pending_connection().is_none());
        assert!(state.take_pending_hot_switch().is_some());
    }

    #[test]
    fn free_node_switch_requires_a_connected_session_and_no_pending_switch() {
        let (profile, node) = sample_free_node();
        let mut idle = AppState::new();
        idle.profiles.push(profile.clone());
        assert_eq!(
            switch_free_node_live(&mut idle, &node),
            FreeNodeSwitchOutcome::NotConnected
        );
        assert!(idle.take_pending_hot_switch().is_none());
        assert!(idle.switching_profile_id.is_none());

        let mut switching = connected_state(1);
        switching.profiles.push(profile);
        switching.switching_profile_id = Some(9);
        assert_eq!(
            switch_free_node_live(&mut switching, &node),
            FreeNodeSwitchOutcome::Switching
        );
        assert!(switching.take_pending_hot_switch().is_none());
    }
}
