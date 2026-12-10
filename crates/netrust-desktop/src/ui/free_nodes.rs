//! Free Nodes browser: country subscriptions, filters, local latency, and
//! one-tap save/connect.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use eframe::egui::{
    self, Align, Color32, ComboBox, Frame, Id, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Ui, vec2,
};

use crate::free_nodes::{
    FREE_NODES_GROUP, FreeNode, FreeNodeDetails, FreeNodePing, FreeNodeSource,
    FreeNodeSourceFilter, clear_free_node_cache, default_free_node_sources, fetch_free_nodes,
    free_node_countries, free_node_id, get_free_node_sources, ping_free_nodes_with_speed,
    save_free_node_sources,
};
use crate::models::{
    AppState, ConnectionStatus, LogLevel, Protocol, Security, ToastKind, Transport,
};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, ARROW_CLOCKWISE, BORDER, CARD, CARD_ALT, CHART_LINE, CYAN, FAINT,
    FLAG_HEIGHT, FLAG_WIDTH, GLOBE, GREEN, INPUT, MUTED, PLUS, RED, TEXT, TRASH, chip, field_label,
    icon_text, page_heading_with_icon, paint_country_flag, primary_button, search_input,
    secondary_button, speed_label,
};

const NODE_ROW_HEIGHT: f32 = 88.0;
const NODE_CARD_HEIGHT: f32 = 78.0;
const ALL_COUNTRIES: &str = "ALL";

struct FetchResult {
    key: String,
    nodes: Result<Vec<FreeNode>, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransportFilter {
    All,
    Ws,
    Grpc,
    Tcp,
    Tls,
    Reality,
}

impl TransportFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All transports",
            Self::Ws => "WS",
            Self::Grpc => "gRPC",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
            Self::Reality => "Reality",
        }
    }

    fn matches(self, profile: &crate::models::Profile) -> bool {
        match self {
            Self::All => true,
            Self::Ws => profile.transport == Transport::Ws,
            Self::Grpc => profile.transport == Transport::Grpc,
            Self::Tcp => profile.transport == Transport::Tcp,
            Self::Tls => profile.security == Security::Tls,
            Self::Reality => profile.security == Security::Reality,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortMode {
    FastestPing,
    FastestDownload,
    Protocol,
    Country,
    Default,
}

impl SortMode {
    fn label(self) -> &'static str {
        match self {
            Self::FastestPing => "Fastest Ping",
            Self::FastestDownload => "Fastest Speed",
            Self::Protocol => "Protocol",
            Self::Country => "Country",
            Self::Default => "Default",
        }
    }
}

/// Local page state: caches, filters, background workers, and the Sources
/// modal draft. Nothing here blocks the UI thread.
pub struct FreeNodesUi {
    nodes: Vec<FreeNode>,
    cache: HashMap<String, Vec<FreeNode>>,
    latencies: HashMap<String, u32>,
    downloads: HashMap<String, u32>,
    country: String,
    source_filter: FreeNodeSourceFilter,
    protocol: ProtocolFilter,
    transport: TransportFilter,
    sort: SortMode,
    search: String,
    speed_test: bool,
    loading: bool,
    started: bool,
    error: Option<String>,
    fetch_rx: Option<Receiver<FetchResult>>,
    pending_key: String,
    queued_key: Option<String>,
    ping_rx: Option<Receiver<Vec<FreeNodePing>>>,
    ping_running: bool,
    connect_after_ping: bool,
    sources: Vec<FreeNodeSource>,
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
    details: Option<FreeNode>,
    details_ping_rx: Option<Receiver<Vec<FreeNodePing>>>,
    details_ping_running: bool,
    profile_save_rx: Option<Receiver<(usize, Result<(), String>)>>,
    profile_save_pending: bool,
}

impl Default for FreeNodesUi {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            cache: HashMap::new(),
            latencies: HashMap::new(),
            downloads: HashMap::new(),
            country: String::from(ALL_COUNTRIES),
            source_filter: FreeNodeSourceFilter::V2Nodes,
            protocol: ProtocolFilter::All,
            transport: TransportFilter::All,
            sort: SortMode::Default,
            search: String::new(),
            speed_test: false,
            loading: false,
            started: false,
            error: None,
            fetch_rx: None,
            pending_key: String::new(),
            queued_key: None,
            ping_rx: None,
            ping_running: false,
            connect_after_ping: false,
            sources: Vec::new(),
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
}

pub fn show(ui: &mut Ui, state: &mut AppState, this: &mut FreeNodesUi) {
    this.poll(ui.ctx(), state);
    if !this.started && this.fetch_rx.is_none() && !this.loading {
        this.started = true;
        let key = this.cache_key(ALL_COUNTRIES);
        this.start_fetch(ui.ctx(), key);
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
    let mut source_change = None;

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
                    .width(190.0)
                    .selected_text(this.country_text())
                    .truncate()
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                this.country == ALL_COUNTRIES,
                                format!("All Countries  ({})", this.nodes.len()),
                            )
                            .clicked()
                        {
                            country_change = Some(String::from(ALL_COUNTRIES));
                        }
                        for country in free_node_countries() {
                            let label = format!("{}  {}", country.code, country.name);
                            if ui
                                .selectable_label(this.country == country.code, label)
                                .clicked()
                            {
                                country_change = Some(country.code);
                            }
                        }
                    });
                ui.add_space(8.0);
                ComboBox::from_id_salt("free_nodes_source_filter")
                    .width(110.0)
                    .selected_text(this.source_filter.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for filter in [
                            FreeNodeSourceFilter::V2Nodes,
                            FreeNodeSourceFilter::OpenKeys,
                            FreeNodeSourceFilter::All,
                        ] {
                            if ui
                                .selectable_label(this.source_filter == filter, filter.label())
                                .clicked()
                                && this.source_filter != filter
                            {
                                source_change = Some(filter);
                            }
                        }
                    });
                ui.add_space(8.0);
                if secondary_button(ui, icon_text(ARROW_CLOCKWISE, "Refresh")).clicked() {
                    refresh = true;
                }
                if this.loading {
                    ui.spinner();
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
                ui.add_space(6.0);
                ComboBox::from_id_salt("free_nodes_transport")
                    .width(115.0)
                    .selected_text(this.transport.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for filter in [
                            TransportFilter::All,
                            TransportFilter::Ws,
                            TransportFilter::Grpc,
                            TransportFilter::Tcp,
                            TransportFilter::Tls,
                            TransportFilter::Reality,
                        ] {
                            ui.selectable_value(&mut this.transport, filter, filter.label());
                        }
                    });
                ComboBox::from_id_salt("free_nodes_sort")
                    .width(95.0)
                    .selected_text(this.sort.label())
                    .truncate()
                    .show_ui(ui, |ui| {
                        for mode in [
                            SortMode::FastestPing,
                            SortMode::FastestDownload,
                            SortMode::Protocol,
                            SortMode::Country,
                            SortMode::Default,
                        ] {
                            ui.selectable_value(&mut this.sort, mode, mode.label());
                        }
                    });
                // Search takes only the space left on the current line
                // (wrapped layout moves it whole to the next line when
                // narrow), clamped so it can never widen the frame.
                let search_width = (ui.available_width() - 4.0).clamp(140.0, 280.0);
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
    if let Some(filter) = source_change {
        this.select_source(ui.ctx(), filter);
    }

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

    let visible = this.filtered_indices();
    ui.add_space(8.0);
    if this.loading && this.nodes.is_empty() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(
                RichText::new("Resolving subscriptions...")
                    .size(12.0)
                    .color(MUTED),
            );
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
        let height = ui.available_height().max(160.0);
        ScrollArea::vertical()
            .id_salt("free_nodes_list")
            .auto_shrink([false, false])
            .max_height(height)
            .show_rows(ui, NODE_ROW_HEIGHT, visible.len(), |ui, range| {
                for offset in range {
                    let index = visible[offset];
                    let node = this.nodes[index].clone();
                    let saved = this.saved_node_ids.contains(&node.id);
                    let speed = this.downloads.get(&node.id).copied();
                    if let Some(action) = node_card(ui, &node, saved, speed) {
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
                        }
                    }
                }
            });
    }

    if refresh {
        clear_free_node_cache();
        this.cache.clear();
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
    if this.loading || this.ping_running {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
    show_details_modal(ui.ctx(), state, this);
}

impl FreeNodesUi {
    fn country_text(&self) -> String {
        if self.country == ALL_COUNTRIES {
            format!("All Countries  ({})", self.nodes.len())
        } else {
            format!(
                "{}  ({})",
                crate::free_nodes::free_node_country_name(&self.country),
                self.nodes.len()
            )
        }
    }

    fn cache_key(&self, country: &str) -> String {
        format!("{}:{country}", self.source_filter.as_str())
    }

    fn select_country(&mut self, ctx: &egui::Context, key: String) {
        self.country = key;
        let cache_key = self.cache_key(&self.country);
        if self.loading {
            self.queued_key = Some(cache_key);
            return;
        }
        if let Some(nodes) = self.cache.get(&cache_key) {
            self.nodes = nodes.clone();
            self.error = None;
            self.apply_latencies();
        } else {
            self.start_fetch(ctx, cache_key);
        }
    }

    fn select_source(&mut self, ctx: &egui::Context, filter: FreeNodeSourceFilter) {
        if self.source_filter == filter {
            return;
        }
        self.source_filter = filter;
        let cache_key = self.cache_key(&self.country);
        if self.loading {
            self.queued_key = Some(cache_key);
            return;
        }
        if let Some(nodes) = self.cache.get(&cache_key) {
            self.nodes = nodes.clone();
            self.error = None;
            self.apply_latencies();
        } else {
            self.start_fetch(ctx, cache_key);
        }
    }

    fn poll(&mut self, ctx: &egui::Context, state: &mut AppState) {
        if let Some(rx) = self.fetch_rx.take() {
            match rx.try_recv() {
                Ok(result) => {
                    self.loading = false;
                    let current_key = self.cache_key(&self.country.clone());
                    if result.key == self.pending_key || result.key == current_key {
                        match result.nodes {
                            Ok(nodes) => {
                                self.error = None;
                                self.remember_cache(result.key.clone(), nodes.clone());
                                self.nodes = nodes;
                                self.apply_latencies();
                            }
                            Err(error) => {
                                self.error = Some(error);
                                self.nodes =
                                    self.cache.get(&result.key).cloned().unwrap_or_default();
                                self.apply_latencies();
                            }
                        }
                    }
                    if let Some(next) = self.queued_key.take() {
                        self.start_fetch(ctx, next);
                    }
                }
                Err(TryRecvError::Empty) => self.fetch_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.loading = false;
                    if let Some(next) = self.queued_key.take() {
                        self.start_fetch(ctx, next);
                    }
                }
            }
        }

        if let Some(rx) = self.ping_rx.take() {
            match rx.try_recv() {
                Ok(results) => {
                    self.ping_running = false;
                    for ping in results {
                        if let Some(latency) = ping.latency_ms {
                            self.remember_latency(ping.id.clone(), latency);
                        }
                        if let Some(speed) = ping.download_kbps {
                            self.remember_download(ping.id, speed);
                        }
                    }
                    self.apply_latencies();
                    if self.connect_after_ping {
                        self.connect_after_ping = false;
                        if let Some(index) = self.fastest_filtered_index() {
                            let node = self.nodes[index].clone();
                            connect_node(state, &node);
                        }
                    }
                }
                Err(TryRecvError::Empty) => self.ping_rx = Some(rx),
                Err(TryRecvError::Disconnected) => self.ping_running = false,
            }
        }

        self.poll_sources(state);
        self.poll_details_ping(state);
        self.poll_profile_save(state);
        if self.loading || self.ping_running {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn start_fetch(&mut self, ctx: &egui::Context, key: String) {
        if self.loading {
            self.queued_key = Some(key);
            return;
        }
        let (filter, country) = key.split_once(':').unwrap_or(("v2nodes", ALL_COUNTRIES));
        let filter = FreeNodeSourceFilter::parse(filter).unwrap_or_default();
        let country = if country == ALL_COUNTRIES {
            None
        } else {
            Some(country.to_owned())
        };
        self.loading = true;
        self.error = None;
        self.pending_key = key.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let nodes = fetch_free_nodes(country, filter.as_str());
            let _ = tx.send(FetchResult { key, nodes });
        });
        self.fetch_rx = Some(rx);
        ctx.request_repaint();
    }

    fn start_ping(&mut self, ctx: &egui::Context) {
        if self.ping_running {
            return;
        }
        let ids: Vec<String> = self
            .filtered_indices()
            .into_iter()
            .map(|index| self.nodes[index].id.clone())
            .collect();
        if ids.is_empty() {
            return;
        }
        self.ping_running = true;
        self.downloads.clear();
        let measure_download = self.speed_test;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(ping_free_nodes_with_speed(ids, measure_download));
        });
        self.ping_rx = Some(rx);
        ctx.request_repaint();
    }

    fn remember_cache(&mut self, key: String, nodes: Vec<FreeNode>) {
        // Three source variants across every live V2Nodes country can exceed
        // the useful working set. Drop the old buckets instead of retaining one
        // list per country for the entire app lifetime.
        if self.cache.len() >= 512 && !self.cache.contains_key(&key) {
            self.cache.clear();
        }
        self.cache.insert(key, nodes);
    }

    fn remember_latency(&mut self, id: String, latency: u32) {
        // Fetches rotate node ids over a long session; keep this side table in
        // step with the core's bounded node cache instead of growing forever.
        if self.latencies.len() >= 20_000 && !self.latencies.contains_key(&id) {
            self.latencies.clear();
        }
        self.latencies.insert(id, latency);
    }

    fn remember_download(&mut self, id: String, speed: u32) {
        if self.downloads.len() >= 20_000 && !self.downloads.contains_key(&id) {
            self.downloads.clear();
        }
        self.downloads.insert(id, speed);
    }

    fn apply_latencies(&mut self) {
        for node in &mut self.nodes {
            node.latency_ms = self.latencies.get(&node.id).copied();
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let needle = self.search.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| {
                self.protocol.matches(node.profile.protocol)
                    && self.transport.matches(&node.profile)
                    && (needle.is_empty()
                        || node.profile.name.to_ascii_lowercase().contains(&needle)
                        || node.profile.address.to_ascii_lowercase().contains(&needle)
                        || node.profile.port.to_string().contains(&needle)
                        || node.country_name.to_ascii_lowercase().contains(&needle))
            })
            .map(|(index, _)| index)
            .collect();
        match self.sort {
            SortMode::Default => {}
            SortMode::FastestPing => indices.sort_by(|left, right| {
                self.nodes[*left]
                    .latency_ms
                    .unwrap_or(u32::MAX)
                    .cmp(&self.nodes[*right].latency_ms.unwrap_or(u32::MAX))
                    .then_with(|| {
                        self.nodes[*left]
                            .profile
                            .name
                            .cmp(&self.nodes[*right].profile.name)
                    })
            }),
            SortMode::FastestDownload => indices.sort_by(|left, right| {
                self.downloads
                    .get(&self.nodes[*right].id)
                    .copied()
                    .unwrap_or(0)
                    .cmp(
                        &self
                            .downloads
                            .get(&self.nodes[*left].id)
                            .copied()
                            .unwrap_or(0),
                    )
                    .then_with(|| {
                        self.nodes[*left]
                            .profile
                            .name
                            .cmp(&self.nodes[*right].profile.name)
                    })
            }),
            SortMode::Protocol => indices.sort_by(|left, right| {
                self.nodes[*left]
                    .profile
                    .protocol
                    .label()
                    .cmp(self.nodes[*right].profile.protocol.label())
                    .then_with(|| {
                        self.nodes[*left]
                            .profile
                            .name
                            .cmp(&self.nodes[*right].profile.name)
                    })
            }),
            SortMode::Country => indices.sort_by(|left, right| {
                self.nodes[*left]
                    .country_name
                    .cmp(&self.nodes[*right].country_name)
                    .then_with(|| {
                        self.nodes[*left]
                            .profile
                            .name
                            .cmp(&self.nodes[*right].profile.name)
                    })
            }),
        }
        indices
    }

    fn fastest_filtered_index(&self) -> Option<usize> {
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
                }
                Ok(Err(error)) => {
                    self.sources_error = Some(error);
                    self.sources_loaded = true;
                }
                Err(TryRecvError::Empty) => self.sources_rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.sources_error =
                        Some(String::from("the source loader stopped unexpectedly"));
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
                    "V2Nodes is the primary source and always resolves its own country feeds. OpenKeys is the built-in HTML crawler listed below; turn it off to skip it. The HTTPS feeds are fallbacks.",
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
                    ui.label(
                        RichText::new("Built-in: V2Nodes (always enabled) · OpenKeys (toggle below)")
                            .size(11.5)
                            .color(CYAN),
                    );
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
            field_label(ui, "ADD A CUSTOM SOURCE (HTTPS)");
            ui.horizontal(|ui| {
                ui.add_sized(
                    vec2(170.0, 30.0),
                    egui::TextEdit::singleline(&mut this.new_source_name)
                        .hint_text("Name")
                        .margin(Margin::symmetric(8, 6)),
                );
                ui.add_sized(
                    vec2(300.0, 30.0),
                    egui::TextEdit::singleline(&mut this.new_source_url)
                        .hint_text("https://example.com/feed.txt")
                        .margin(Margin::symmetric(8, 6)),
                );
                if secondary_button(ui, "Add").clicked() {
                    let url = this.new_source_url.trim().to_owned();
                    if url.starts_with("https://") {
                        this.sources_draft.push(FreeNodeSource {
                            name: if this.new_source_name.trim().is_empty() {
                                String::from("Custom source")
                            } else {
                                this.new_source_name.trim().to_owned()
                            },
                            url,
                            enabled: true,
                        });
                        this.new_source_name.clear();
                        this.new_source_url.clear();
                    } else {
                        this.sources_error =
                            Some(String::from("A custom source URL must start with https://"));
                    }
                }
            });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, "Reset defaults").clicked() {
                    this.sources_draft = default_free_node_sources();
                    this.sources_error = None;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary_button(ui, "Save").clicked() {
                        if this
                            .sources_draft
                            .iter()
                            .all(|source| source.url.starts_with("https://"))
                        {
                            let saved = this.sources_draft.clone();
                            let payload = saved.clone();
                            let (tx, rx) = mpsc::channel();
                            std::thread::spawn(move || {
                                let result = save_free_node_sources(payload.clone());
                                let _ = tx.send((payload, result));
                            });
                            this.save_rx = Some(rx);
                            this.sources_error = None;
                        } else {
                            this.sources_error =
                                Some(String::from("Every source URL must start with https://"));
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
    fn mark_saved(&mut self, state: &mut AppState, node: &FreeNode) {
        let already_saved = self.saved_node_ids.contains(&node.id);
        self.saved_node_ids.insert(node.id.clone());
        let (profile_id, created) = save_node(state, node);
        state.select_profile(profile_id);
        if created {
            self.persist_profiles_async(state);
        }
        state.notify(
            ToastKind::Success,
            if already_saved {
                "Already saved to Profiles → Free Nodes"
            } else {
                "Saved to Profiles → Free Nodes"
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
                            self.latencies.insert(ping.id.clone(), latency);
                            measured = Some((ping.id.clone(), latency));
                        }
                        if let Some(speed) = ping.download_kbps {
                            self.remember_download(ping.id, speed);
                        }
                    }
                    self.apply_latencies();
                    if let Some((id, latency)) = measured {
                        if let Some(details) = &mut self.details
                            && details.id == id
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
    let details = FreeNodeDetails::from_profile(&node.profile);
    let speed = this.downloads.get(&node.id).copied();
    let saved = this.saved_node_ids.contains(&node.id);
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
                paint_country_flag(ui, rect, &node.country_code);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(node.profile.name.as_str())
                            .size(17.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {}",
                                node.country_name,
                                protocol_label(node.profile.protocol),
                                node.profile.transport.display()
                            ))
                            .size(11.0)
                            .color(MUTED),
                        );
                        let source_color = if node.source_name == "OpenKeys" {
                            GREEN
                        } else {
                            MUTED
                        };
                        chip(ui, node.source_name.as_str(), source_color);
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary_button(ui, "Close").clicked() {
                        close = true;
                    }
                    latency_chip(ui, node.latency_ms);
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
                    let save_label = if saved { "✓ Saved" } else { "Save" };
                    if small_button(ui, save_label, if saved { GREEN } else { MUTED }).clicked() {
                        save = true;
                    }
                });
            });
        });

    if copy_uri {
        if details.share_uri.is_empty() {
            state.notify(
                ToastKind::Warning,
                "This profile cannot be exported as a URI",
            );
        } else {
            ctx.copy_text(details.share_uri.clone());
            state.notify(ToastKind::Success, "Share URI copied to the clipboard");
        }
    }
    if ping && !ping_running {
        this.start_details_ping(ctx, &node.id);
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

fn node_card(ui: &mut Ui, node: &FreeNode, saved: bool, speed: Option<u32>) -> Option<NodeAction> {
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
                paint_country_flag(ui, rect, &node.country_code);
                // Bounded, truncating country label: long country/source
                // names must ellipsize here instead of pushing the latency
                // pill off the card's right edge.
                ui.allocate_ui_with_layout(
                    vec2((ui.available_width() * 0.32).max(72.0), FLAG_HEIGHT),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(node.country_name.as_str())
                                    .size(12.0)
                                    .strong()
                                    .color(TEXT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(node.country_name.as_str());
                    },
                );
                ui.add_space(4.0);
                chip(ui, protocol_label(node.profile.protocol), ACCENT_BRIGHT);
                chip(ui, node.profile.transport.display(), CYAN);
                if node.profile.security != Security::None {
                    chip(ui, node.profile.security.display(), AMBER);
                }
                let source_color = if node.source_name == "OpenKeys" {
                    GREEN
                } else {
                    MUTED
                };
                chip(ui, node.source_name.as_str(), source_color);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    latency_chip(ui, node.latency_ms);
                    speed_chip(ui, speed);
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                // Reserve the action cluster's width first (3 buttons at
                // their 64 px minimums plus spacing) so a long remark or
                // hostname truncates inside its zone and can never push
                // Details/Save/Connect past the card's right edge.
                let text_width = (ui.available_width() - 216.0).max(120.0);
                ui.allocate_ui_with_layout(
                    vec2(text_width, 36.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        let title = ui.add(
                            egui::Label::new(
                                RichText::new(node.profile.name.as_str())
                                    .size(13.0)
                                    .color(TEXT),
                            )
                            .sense(Sense::click())
                            .truncate(),
                        );
                        if title
                            .on_hover_text(format!("{} — Open Server Details", node.profile.name))
                            .clicked()
                        {
                            action = Some(NodeAction::Details);
                        }
                        let endpoint = format!("{}:{}", node.profile.address, node.profile.port);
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
                    if small_button(ui, "Connect", ACCENT_BRIGHT).clicked() {
                        action = Some(NodeAction::Connect);
                    }
                    let save_label = if saved { "✓ Saved" } else { "Save" };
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

fn latency_chip(ui: &mut Ui, latency: Option<u32>) {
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

fn save_node(state: &mut AppState, node: &FreeNode) -> (u64, bool) {
    if let Some(existing) = state.profiles.iter().find(|profile| {
        profile.group.as_deref() == Some(FREE_NODES_GROUP)
            && profile.protocol == node.profile.protocol
            && profile.address == node.profile.address
            && profile.port == node.profile.port
            && profile.credential == node.profile.credential
    }) {
        let id = existing.id;
        state.select_profile(id);
        return (id, false);
    }
    let mut profile = node.profile.clone();
    profile.id = state.allocate_profile_id();
    profile.group = Some(String::from(FREE_NODES_GROUP));
    profile.country_code = Some(node.country_code.clone());
    if profile.name.trim().is_empty() {
        profile.name = profile.address.clone();
    }
    let id = profile.id;
    state.save_profile(profile, true);
    (id, true)
}

fn connect_node(state: &mut AppState, node: &FreeNode) {
    if state.status != ConnectionStatus::Disconnected {
        state.notify(
            ToastKind::Warning,
            "Disconnect the active tunnel before connecting a free node",
        );
        return;
    }
    let (id, _) = save_node(state, node);
    state.select_profile(id);
    state.start_connection();
}
