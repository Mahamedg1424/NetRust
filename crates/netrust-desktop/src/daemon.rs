//! Linux background daemon: owns the single engine, system tray icon, system
//! proxy controller, and long-running supervision. The UI attaches over the
//! owner-only Unix socket and contains no engine, tray, or GL dependencies
//! beyond its own window.
//!
//! `netrust --daemon` starts this loop. `netrust` / `netrust --ui` ensure a
//! daemon exists and then attach a window. Closing the window exits only the
//! UI process; the daemon keeps the tunnel alive and the tray keeps working.
//! `netrust --daemon` on an already-running daemon exits cleanly, and a
//! second UI launch asks the existing window to show itself.

#![cfg(target_os = "linux")]

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use crate::core::lifecycle::LifecycleReason;
use crate::core::system_proxy::{SystemProxyAction, SystemProxyController, SystemProxyEvent};
use crate::core::xray_engine::{EngineEvent, EngineHandle};
use crate::ipc::{
    DaemonCommand, DaemonEvent, RemoteEngineEvent, RemoteSnapshot, RemoteStability,
    ensure_runtime_dir, read_frame, restrict_socket, socket_path, write_frame,
};
use crate::models::{
    AppSettings, CompiledRoutingPolicy, ConnectionMode, NetworkOptions, Profile, RoutingPolicy,
};
use crate::ui::tray::{TrayAction, TraySnapshot, mode_entry};

const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(250);
const STARTUP_CONNECT_GRACE: Duration = Duration::from_millis(1_500);
const RECONNECT_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
];
const MAX_RECONNECT_ATTEMPTS: u32 = 3;
const LOG_RING_CAPACITY: usize = 200;
const CLIENT_QUEUE_CAPACITY: usize = 512;
const PROXY_RESTORE_RETRY: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct SavedConnect {
    profile: Profile,
    failover_profiles: Vec<Profile>,
    mode: ConnectionMode,
    network: NetworkOptions,
    routing: RoutingPolicy,
    network_handle: u64,
}

enum DaemonInput {
    Tray(TrayAction),
    ClientCommand {
        client_id: u64,
        command: DaemonCommand,
    },
    ClientGone {
        client_id: u64,
    },
}

struct Client {
    tx: Option<SyncSender<Vec<u8>>>,
    writer: Option<std::thread::JoinHandle<()>>,
    control: UnixStream,
    pid: i32,
    role: Option<String>,
    is_ui: bool,
}

struct DaemonTray {
    actions: mpsc::Sender<DaemonInput>,
    snapshot: TraySnapshot,
}

impl DaemonTray {
    fn send(&self, action: TrayAction) {
        let _ = self.actions.send(DaemonInput::Tray(action));
    }
}

fn tray_argb(size: u32, status: eframe::egui::Color32) -> Vec<u8> {
    crate::ui::icon::tray_rgba(size, status)
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|rgba| [rgba[3], rgba[0], rgba[1], rgba[2]])
        .collect()
}

fn tray_status_color(snapshot: &TraySnapshot) -> eframe::egui::Color32 {
    if snapshot.connected {
        crate::ui::GREEN
    } else if !snapshot.state.eq_ignore_ascii_case("Disconnected") {
        crate::ui::AMBER
    } else {
        crate::ui::MUTED
    }
}

impl ksni::Tray for DaemonTray {
    fn id(&self) -> String {
        String::from("netrust")
    }

    fn title(&self) -> String {
        String::from("NetRust")
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let size = crate::ui::icon::TRAY_ICON_SIZE;
        vec![ksni::Icon {
            width: size as i32,
            height: size as i32,
            data: tray_argb(size, tray_status_color(&self.snapshot)),
        }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: String::from("NetRust"),
            description: self.snapshot.tooltip(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(TrayAction::ShowWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem, SubMenu};

        let item = |label: String, action: TrayAction| {
            MenuItem::Standard(StandardItem {
                label,
                activate: Box::new(move |tray: &mut Self| tray.send(action)),
                ..Default::default()
            })
        };
        let connect_label = if self.snapshot.connected {
            "Disconnect"
        } else {
            "Connect"
        };
        let mut switch_items = Vec::new();
        if self.snapshot.connected {
            for (id, name) in &self.snapshot.profiles {
                switch_items.push(item(name.clone(), TrayAction::SwitchProfile(*id)));
            }
        }
        let mut menu = vec![
            item(String::from("Show Window"), TrayAction::ShowWindow),
            MenuItem::Separator,
            item(connect_label.to_owned(), TrayAction::ToggleConnection),
            MenuItem::SubMenu(SubMenu {
                label: String::from("Switch Mode"),
                submenu: vec![
                    item(
                        mode_entry("Proxy", &self.snapshot.mode),
                        TrayAction::SetProxyMode,
                    ),
                    item(
                        mode_entry("TUN", &self.snapshot.mode),
                        TrayAction::SetTunMode,
                    ),
                ],
                ..Default::default()
            }),
        ];
        if !switch_items.is_empty() {
            menu.push(MenuItem::Separator);
            menu.push(MenuItem::SubMenu(SubMenu {
                label: String::from("Switch Profile"),
                submenu: switch_items,
                ..Default::default()
            }));
        }
        menu.push(MenuItem::Separator);
        menu.push(item(String::from("Quit"), TrayAction::Quit));
        menu
    }
}

struct DaemonState {
    engine: EngineHandle,
    proxy: Option<SystemProxyController>,
    proxy_desired: bool,
    proxy_port: u16,
    proxy_applied: bool,
    proxy_pending: Option<(u64, SystemProxyAction)>,
    proxy_retry_at: Option<Instant>,
    clients: HashMap<u64, Client>,
    next_client_id: u64,
    active_ui_id: Option<u64>,
    last_status_event: Option<RemoteEngineEvent>,
    log_ring: VecDeque<RemoteEngineEvent>,
    engine_connected: bool,
    listener_port: u16,
    desired_connected: bool,
    last_connect: Option<SavedConnect>,
    reconnect_attempts: u32,
    next_reconnect_at: Option<Instant>,
    startup_due: Option<Instant>,
    startup_attempted: bool,
    tray: Option<ksni::Handle<DaemonTray>>,
    tray_snapshot: TraySnapshot,
    tray_mode: ConnectionMode,
    last_snapshot_at: Instant,
    quitting: bool,
}

impl DaemonState {
    fn new(auto_connect: bool, enable_tray: bool, input_tx: mpsc::Sender<DaemonInput>) -> Self {
        let mut state = Self {
            engine: EngineHandle::spawn(),
            proxy: None,
            proxy_desired: false,
            proxy_port: 10808,
            proxy_applied: false,
            proxy_pending: None,
            proxy_retry_at: None,
            clients: HashMap::new(),
            next_client_id: 1,
            active_ui_id: None,
            last_status_event: None,
            log_ring: VecDeque::with_capacity(LOG_RING_CAPACITY),
            engine_connected: false,
            listener_port: 0,
            desired_connected: false,
            last_connect: None,
            reconnect_attempts: 0,
            next_reconnect_at: None,
            startup_due: None,
            startup_attempted: false,
            tray: None,
            tray_snapshot: TraySnapshot {
                state: String::from("Disconnected"),
                mode: String::from("Proxy"),
                port: 0,
                connected: false,
                profiles: Vec::new(),
            },
            tray_mode: ConnectionMode::Proxy,
            last_snapshot_at: Instant::now(),
            quitting: false,
        };
        if let Ok(Some(settings)) = crate::storage::load_settings() {
            state.proxy_desired = settings.auto_set_system_proxy;
            state.proxy_port = settings.effective_listener_port();
            state.tray_mode = settings.connection_mode;
            state.tray_snapshot.mode = mode_label(settings.connection_mode).to_owned();
            if auto_connect && settings.auto_connect_on_startup {
                state.startup_due = Some(Instant::now() + STARTUP_CONNECT_GRACE);
            }
        }
        state.proxy = match SystemProxyController::new() {
            Ok(controller) => Some(controller),
            Err(error) => {
                eprintln!("[DAEMON] system proxy worker unavailable: {error}");
                None
            }
        };
        if enable_tray && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
            let tray = DaemonTray {
                actions: input_tx,
                snapshot: state.tray_snapshot.clone(),
            };
            let service = ksni::TrayService::new(tray);
            let handle = service.handle();
            service.spawn();
            state.tray = Some(handle);
        }
        state
    }

    fn broadcast(&mut self, event: &DaemonEvent) {
        let Ok(bytes) = encode_frame(event) else {
            return;
        };
        let mut dead = Vec::new();
        for (id, client) in &self.clients {
            if !client.is_ui {
                continue;
            }
            if client
                .tx
                .as_ref()
                .is_none_or(|tx| tx.try_send(bytes.clone()).is_err())
            {
                dead.push(*id);
            }
        }
        for id in dead {
            self.remove_client(id);
        }
    }

    fn send_to(&mut self, id: u64, event: &DaemonEvent) -> bool {
        let Ok(bytes) = encode_frame(event) else {
            return false;
        };
        let ok = self.clients.get(&id).is_some_and(|client| {
            client
                .tx
                .as_ref()
                .is_some_and(|tx| tx.try_send(bytes).is_ok())
        });
        if !ok {
            self.remove_client(id);
        }
        ok
    }

    fn send_and_close(&mut self, id: u64, event: &DaemonEvent) {
        if let Some(client) = self.clients.get(&id)
            && let Ok(mut stream) = client.control.try_clone()
        {
            let _ = write_frame(&mut stream, event);
            let _ = stream.flush();
        }
        self.remove_client(id);
    }

    fn remove_client(&mut self, id: u64) {
        if let Some(client) = self.clients.remove(&id) {
            let _ = client.control.shutdown(std::net::Shutdown::Both);
        }
        if self.active_ui_id == Some(id) {
            self.active_ui_id = None;
        }
    }

    fn emit_status(&mut self, event: RemoteEngineEvent) {
        self.last_status_event = Some(event.clone());
        self.broadcast(&DaemonEvent::Engine(event));
    }

    fn emit_log(&mut self, level: crate::models::LogLevel, message: impl Into<String>) {
        let event = RemoteEngineEvent::Log {
            level,
            target: String::from("DAEMON"),
            message: message.into(),
        };
        self.push_log(event.clone());
        self.broadcast(&DaemonEvent::Engine(event));
    }

    fn push_log(&mut self, event: RemoteEngineEvent) {
        if self.log_ring.len() >= LOG_RING_CAPACITY {
            self.log_ring.pop_front();
        }
        self.log_ring.push_back(event);
    }

    fn snapshot(&self) -> RemoteSnapshot {
        let (uploaded, downloaded) = self.engine.traffic_snapshot();
        let stability: RemoteStability = (&self.engine.stability_snapshot()).into();
        RemoteSnapshot {
            stability,
            uploaded,
            downloaded,
            running: self.engine.is_running(),
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            lifetime: self.engine.lifetime_traffic_snapshot(),
        }
    }

    fn broadcast_snapshot(&mut self) {
        let snapshot = self.snapshot();
        self.last_snapshot_at = Instant::now();
        self.broadcast(&DaemonEvent::Snapshot(snapshot));
    }

    fn sync_tray(&mut self) {
        let state_label = if self.engine_connected {
            "Connected"
        } else if self.desired_connected {
            "Connecting"
        } else {
            "Disconnected"
        };
        let snapshot = TraySnapshot {
            state: state_label.to_owned(),
            mode: mode_label(self.tray_mode).to_owned(),
            port: self.listener_port,
            connected: self.engine_connected,
            profiles: self
                .last_connect
                .as_ref()
                .map(|saved| {
                    std::iter::once(&saved.profile)
                        .chain(saved.failover_profiles.iter())
                        .map(|profile| (profile.id, profile.name.clone()))
                        .collect()
                })
                .unwrap_or_default(),
        };
        if snapshot == self.tray_snapshot {
            return;
        }
        self.tray_snapshot = snapshot.clone();
        if let Some(handle) = self.tray.as_ref() {
            handle.update(|tray: &mut DaemonTray| {
                tray.snapshot = snapshot;
            });
        }
    }

    fn handle_connect_command(&mut self, command: DaemonCommand) {
        let DaemonCommand::Connect {
            profile,
            failover_profiles,
            mode,
            network,
            routing,
            sudo_password,
            network_handle,
            reason,
        } = command
        else {
            return;
        };
        self.tray_mode = mode;
        let saved = SavedConnect {
            profile,
            failover_profiles,
            mode,
            network,
            routing,
            network_handle,
        };
        let password = if saved.mode == ConnectionMode::Tun {
            match sudo_password {
                Some(password) if !password.is_empty() => Some(password),
                _ => crate::storage::load_settings()
                    .ok()
                    .flatten()
                    .filter(|settings| {
                        settings.save_sudo_password && !settings.saved_sudo_password.is_empty()
                    })
                    .map(|settings| settings.saved_sudo_password),
            }
        } else {
            None
        };
        if saved.mode == ConnectionMode::Tun && password.is_none() {
            let message = String::from(
                "TUN mode requires a sudo password (enable saving it or enter it when connecting)",
            );
            self.emit_status(RemoteEngineEvent::Failed(message));
            return;
        }
        self.reconnect_attempts = 0;
        self.next_reconnect_at = None;
        if !self.issue_connect(saved, password, reason) {
            self.emit_status(RemoteEngineEvent::Failed(String::from(
                "Engine command queue is full",
            )));
        }
    }

    fn issue_connect(
        &mut self,
        saved: SavedConnect,
        sudo_password: Option<String>,
        reason: LifecycleReason,
    ) -> bool {
        let plan = Arc::new(CompiledRoutingPolicy::compile(&saved.routing));
        let accepted = self.engine.connect_with_failover(
            saved.profile.clone(),
            saved.failover_profiles.clone(),
            saved.mode,
            saved.network.clone(),
            plan,
            sudo_password,
            saved.network_handle,
            reason,
        );
        if accepted {
            self.desired_connected = true;
            self.last_connect = Some(saved);
            self.next_reconnect_at = None;
        }
        accepted
    }

    fn issue_disconnect(&mut self, reason: LifecycleReason) {
        self.desired_connected = false;
        self.last_connect = None;
        self.next_reconnect_at = None;
        self.reconnect_attempts = 0;
        if !self.engine.disconnect_with_reason(reason) {
            self.emit_log(
                crate::models::LogLevel::Warn,
                "Engine command queue is full; disconnect not queued",
            );
        }
    }

    fn schedule_reconnect(&mut self, why: &str) {
        if self.next_reconnect_at.is_some() || self.quitting {
            return;
        }
        if self.reconnect_attempts >= MAX_RECONNECT_ATTEMPTS {
            self.emit_log(
                crate::models::LogLevel::Error,
                format!("Daemon watchdog stopped after {MAX_RECONNECT_ATTEMPTS} attempts ({why})"),
            );
            self.desired_connected = false;
            self.last_connect = None;
            return;
        }
        let delay =
            RECONNECT_DELAYS[(self.reconnect_attempts as usize).min(RECONNECT_DELAYS.len() - 1)];
        self.next_reconnect_at = Some(Instant::now() + delay);
        self.emit_log(
            crate::models::LogLevel::Warn,
            format!("Route lost ({why}); daemon watchdog scheduled a retry"),
        );
    }

    fn tick_watchdog(&mut self, now: Instant) {
        if !self.desired_connected || self.quitting {
            return;
        }
        if !self.engine.is_running() {
            let traffic = self.engine.traffic_counters();
            self.engine = EngineHandle::spawn_with_traffic(traffic);
            if self.engine_connected {
                self.engine_connected = false;
                self.listener_port = 0;
                self.emit_status(RemoteEngineEvent::Disconnected);
            }
            self.schedule_reconnect("engine thread stopped");
        }
        let Some(saved) = self.last_connect.clone() else {
            return;
        };
        let Some(due) = self.next_reconnect_at else {
            return;
        };
        if now < due {
            return;
        }
        if self.reconnect_attempts >= MAX_RECONNECT_ATTEMPTS {
            self.schedule_reconnect("retry budget exhausted");
            return;
        }
        self.reconnect_attempts += 1;
        self.next_reconnect_at = None;
        self.emit_log(
            crate::models::LogLevel::Info,
            format!(
                "Daemon watchdog reconnecting automatically (attempt {}/{MAX_RECONNECT_ATTEMPTS})",
                self.reconnect_attempts
            ),
        );
        let password = if saved.mode == ConnectionMode::Tun {
            crate::storage::load_settings()
                .ok()
                .flatten()
                .filter(|settings| {
                    settings.save_sudo_password && !settings.saved_sudo_password.is_empty()
                })
                .map(|settings| settings.saved_sudo_password)
        } else {
            None
        };
        if saved.mode == ConnectionMode::Tun && password.is_none() {
            self.emit_log(
                crate::models::LogLevel::Error,
                "Daemon watchdog cannot reconnect TUN without a saved sudo password",
            );
            self.desired_connected = false;
            self.last_connect = None;
            return;
        }
        if !self.issue_connect(saved, password, LifecycleReason::UpstreamReconnected) {
            self.schedule_reconnect("connect queue full");
        }
    }

    fn handle_engine_event(&mut self, event: EngineEvent) {
        match event {
            EngineEvent::Connecting => {
                self.emit_status(RemoteEngineEvent::Connecting);
            }
            EngineEvent::Connected { local_port } => {
                self.engine_connected = true;
                self.listener_port = local_port;
                self.reconnect_attempts = 0;
                self.next_reconnect_at = None;
                self.emit_status(RemoteEngineEvent::Connected { local_port });
                self.broadcast_snapshot();
            }
            EngineEvent::Reconnecting { reason, detail } => {
                self.emit_status(RemoteEngineEvent::Reconnecting { reason, detail });
            }
            EngineEvent::Disconnected => {
                self.engine_connected = false;
                self.listener_port = 0;
                self.emit_status(RemoteEngineEvent::Disconnected);
                if self.desired_connected && self.last_connect.is_some() {
                    self.schedule_reconnect("engine disconnected");
                }
            }
            EngineEvent::SudoAuthFailed => {
                self.engine_connected = false;
                self.desired_connected = false;
                self.last_connect = None;
                self.emit_status(RemoteEngineEvent::SudoAuthFailed);
            }
            EngineEvent::Failed(message) => {
                self.engine_connected = false;
                self.listener_port = 0;
                self.emit_status(RemoteEngineEvent::Failed(message));
                if self.desired_connected && self.last_connect.is_some() {
                    self.schedule_reconnect("engine failed");
                }
            }
            EngineEvent::Lifecycle { reason, detail } => {
                self.broadcast(&DaemonEvent::Engine(RemoteEngineEvent::Lifecycle {
                    reason,
                    detail,
                }));
            }
            EngineEvent::Traffic {
                uploaded,
                downloaded,
                upload_kbps,
                download_kbps,
            } => {
                self.broadcast(&DaemonEvent::Engine(RemoteEngineEvent::Traffic {
                    uploaded,
                    downloaded,
                    upload_kbps,
                    download_kbps,
                }));
            }
            EngineEvent::ProbeResult {
                batch,
                profile_id,
                kind,
                outcome,
            } => {
                self.broadcast(&DaemonEvent::Engine(RemoteEngineEvent::ProbeResult {
                    batch,
                    profile_id,
                    kind,
                    outcome,
                }));
            }
            EngineEvent::ProbeFinished {
                batch,
                kind,
                total,
                completed,
                failed,
                cancelled,
            } => {
                self.broadcast(&DaemonEvent::Engine(RemoteEngineEvent::ProbeFinished {
                    batch,
                    kind,
                    total,
                    completed,
                    failed,
                    cancelled,
                }));
            }
            EngineEvent::HostCheckFinished { batch, result } => {
                self.broadcast(&DaemonEvent::Engine(RemoteEngineEvent::HostCheckFinished {
                    batch,
                    result,
                }));
            }
            EngineEvent::Log {
                level,
                target,
                message,
            } => {
                let event = RemoteEngineEvent::Log {
                    level,
                    target: target.to_owned(),
                    message,
                };
                self.push_log(event.clone());
                self.broadcast(&DaemonEvent::Engine(event));
            }
        }
    }

    fn drain_engine_events(&mut self) {
        let mut budget = 512;
        while budget > 0 {
            let Some(event) = self.engine.try_event() else {
                break;
            };
            budget -= 1;
            self.handle_engine_event(event);
        }
    }

    fn sync_proxy(&mut self) {
        let mut proxy_events = Vec::new();
        if let Some(controller) = self.proxy.as_ref() {
            while let Some(event) = controller.try_event() {
                proxy_events.push(event);
            }
        }
        for event in proxy_events {
            match event {
                SystemProxyEvent::Enabled { id, backend } => {
                    self.proxy_applied = true;
                    self.proxy_retry_at = None;
                    if self.proxy_pending.is_some_and(|(pending, _)| pending == id) {
                        self.proxy_pending = None;
                    }
                    self.emit_log(
                        crate::models::LogLevel::Info,
                        format!("System proxy enabled via {backend}"),
                    );
                }
                SystemProxyEvent::Restored { id } => {
                    self.proxy_applied = false;
                    self.proxy_retry_at = None;
                    if self.proxy_pending.is_some_and(|(pending, _)| pending == id) {
                        self.proxy_pending = None;
                    }
                    self.emit_log(crate::models::LogLevel::Info, "System proxy restored");
                }
                SystemProxyEvent::Failed {
                    id,
                    action,
                    message,
                } => {
                    if self.proxy_pending.is_some_and(|(pending, _)| pending == id) {
                        self.proxy_pending = None;
                    }
                    match action {
                        SystemProxyAction::Enable => {
                            self.proxy_applied = true;
                            self.proxy_desired = false;
                            self.emit_log(
                                crate::models::LogLevel::Error,
                                format!("Could not enable the system proxy: {message}"),
                            );
                        }
                        SystemProxyAction::Restore => {
                            self.proxy_applied = true;
                            self.proxy_retry_at = Some(Instant::now() + PROXY_RESTORE_RETRY);
                            self.emit_log(
                                crate::models::LogLevel::Error,
                                format!("Could not restore the system proxy: {message}"),
                            );
                        }
                    }
                }
            }
        }
        if self.proxy.is_none() {
            return;
        }
        let mode_is_proxy = self
            .last_connect
            .as_ref()
            .is_some_and(|saved| saved.mode == ConnectionMode::Proxy);
        let should_enable = self.proxy_desired && mode_is_proxy && self.engine_connected;
        let now = Instant::now();
        let pending_action = self.proxy_pending.map(|(_, action)| action);
        let mut pending_update: Option<Option<(u64, SystemProxyAction)>> = None;
        let mut enable_worker_stopped = false;
        let mut restore_worker_stopped = false;
        if should_enable {
            self.proxy_retry_at = None;
            if !self.proxy_applied && pending_action != Some(SystemProxyAction::Enable) {
                if let Some(controller) = self.proxy.as_mut() {
                    match controller.enable(self.proxy_port, self.proxy_port) {
                        Some(id) => {
                            pending_update = Some(Some((id, SystemProxyAction::Enable)));
                        }
                        None => enable_worker_stopped = true,
                    }
                }
            }
        } else if (self.proxy_applied || pending_action == Some(SystemProxyAction::Enable))
            && pending_action != Some(SystemProxyAction::Restore)
            && !self.proxy_retry_at.is_some_and(|retry| now < retry)
        {
            if let Some(controller) = self.proxy.as_mut() {
                match controller.restore() {
                    Some(id) => {
                        pending_update = Some(Some((id, SystemProxyAction::Restore)));
                    }
                    None => restore_worker_stopped = true,
                }
            }
        }
        if let Some(pending) = pending_update {
            self.proxy_pending = pending;
        }
        if enable_worker_stopped {
            self.proxy_desired = false;
            self.emit_log(
                crate::models::LogLevel::Error,
                "System proxy worker stopped",
            );
        }
        if restore_worker_stopped {
            self.proxy_retry_at = Some(now + PROXY_RESTORE_RETRY);
            self.emit_log(
                crate::models::LogLevel::Error,
                "System proxy worker stopped; restore will be retried",
            );
        }
    }

    fn handle_client_command(&mut self, client_id: u64, command: DaemonCommand) {
        if let DaemonCommand::Hello { role } = &command {
            let role = role.clone();
            let Some(client) = self.clients.get_mut(&client_id) else {
                return;
            };
            if client.role.is_some() {
                return;
            }
            client.role = Some(role.clone());
            match role.as_str() {
                "ping" => {
                    let snapshot = self.snapshot();
                    self.send_and_close(client_id, &DaemonEvent::Snapshot(snapshot));
                }
                "ui" => {
                    if let Some(existing) = self.active_ui_id {
                        if existing != client_id {
                            self.send_and_close(client_id, &DaemonEvent::UiAlreadyRunning);
                            self.send_to(existing, &DaemonEvent::ShowRequested);
                            return;
                        }
                    }
                    if let Some(client) = self.clients.get_mut(&client_id) {
                        client.is_ui = true;
                    }
                    self.active_ui_id = Some(client_id);
                    let snapshot = self.snapshot();
                    self.send_to(client_id, &DaemonEvent::Snapshot(snapshot));
                    if let Some(status) = self.last_status_event.clone() {
                        self.send_to(client_id, &DaemonEvent::Engine(status));
                    }
                    let logs: Vec<RemoteEngineEvent> = self.log_ring.iter().cloned().collect();
                    for log in logs {
                        self.send_to(client_id, &DaemonEvent::Engine(log));
                    }
                }
                "show" => {
                    if let Some(existing) = self.active_ui_id {
                        self.send_to(existing, &DaemonEvent::ShowRequested);
                        self.send_and_close(client_id, &DaemonEvent::UiAlreadyRunning);
                    } else {
                        self.send_and_close(client_id, &DaemonEvent::NoUiAttached);
                    }
                }
                _ => self.remove_client(client_id),
            }
            return;
        }
        let is_ui = self
            .clients
            .get(&client_id)
            .is_some_and(|client| client.is_ui && client.role.is_some());
        if !is_ui {
            return;
        }
        match command {
            DaemonCommand::Hello { .. } => {}
            other @ DaemonCommand::Connect { .. } => self.handle_connect_command(other),
            DaemonCommand::Disconnect { reason } => self.issue_disconnect(reason),
            DaemonCommand::UpdateRouting { routing } => {
                let plan = Arc::new(CompiledRoutingPolicy::compile(&routing));
                if !self.engine.update_routing(plan) {
                    self.emit_log(
                        crate::models::LogLevel::Warn,
                        "Engine command queue is full; routing update skipped",
                    );
                }
            }
            DaemonCommand::SwitchProfile {
                profile,
                failover_profiles,
                routing,
            } => {
                let plan = Arc::new(CompiledRoutingPolicy::compile(&routing));
                if let Some(saved) = self.last_connect.as_mut() {
                    saved.profile = profile.clone();
                    saved.failover_profiles = failover_profiles.clone();
                    saved.routing = routing;
                }
                if !self
                    .engine
                    .hot_switch_profile(profile, failover_profiles, Arc::clone(&plan))
                {
                    self.emit_log(
                        crate::models::LogLevel::Warn,
                        "Engine command queue is full; profile switch skipped",
                    );
                }
            }
            DaemonCommand::Probe(request) => {
                if !self.engine.probe(request) {
                    self.emit_log(
                        crate::models::LogLevel::Warn,
                        "Engine command queue is full; probe skipped",
                    );
                }
            }
            DaemonCommand::SetSystemProxy { enabled, port } => {
                self.proxy_desired = enabled;
                if port != 0 {
                    self.proxy_port = port;
                }
            }
            DaemonCommand::Quit => {
                self.quitting = true;
            }
        }
    }

    fn show_ui(&mut self) {
        if let Some(existing) = self.active_ui_id {
            self.send_to(existing, &DaemonEvent::ShowRequested);
            return;
        }
        if let Ok(executable) = launch_executable() {
            let mut command = prepare_self_command(executable);
            let _ = command
                .arg("--ui")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }

    fn handle_tray_action(&mut self, action: TrayAction) {
        match action {
            TrayAction::ShowWindow => self.show_ui(),
            TrayAction::ToggleConnection => {
                if self.desired_connected || self.engine_connected {
                    self.issue_disconnect(LifecycleReason::UserStop);
                } else {
                    self.connect_from_settings();
                }
            }
            TrayAction::SetProxyMode => self.set_mode_from_tray(ConnectionMode::Proxy),
            TrayAction::SetTunMode => self.set_mode_from_tray(ConnectionMode::Tun),
            TrayAction::SwitchProfile(id) => {
                let Some(saved) = self.last_connect.as_ref() else {
                    return;
                };
                let Some(profile) = std::iter::once(&saved.profile)
                    .chain(saved.failover_profiles.iter())
                    .find(|profile| profile.id == id)
                    .cloned()
                else {
                    return;
                };
                if saved.profile.id == id {
                    return;
                }
                let failover_profiles = saved
                    .failover_profiles
                    .iter()
                    .filter(|profile| profile.id != id)
                    .cloned()
                    .chain(std::iter::once(saved.profile.clone()))
                    .collect();
                let routing = saved.routing.clone();
                let plan = Arc::new(CompiledRoutingPolicy::compile(&routing));
                let next_profile = profile.clone();
                if self
                    .engine
                    .hot_switch_profile(profile, failover_profiles, plan)
                {
                    if let Some(saved) = self.last_connect.as_mut() {
                        saved.profile = next_profile;
                    }
                }
            }
            TrayAction::Quit => self.quitting = true,
        }
    }

    fn set_mode_from_tray(&mut self, mode: ConnectionMode) {
        let mut settings = match crate::storage::load_settings() {
            Ok(Some(settings)) => settings,
            Ok(None) => AppSettings::default(),
            Err(error) => {
                self.emit_log(
                    crate::models::LogLevel::Error,
                    format!("Could not load settings: {error}"),
                );
                return;
            }
        };
        if settings.connection_mode == mode {
            return;
        }
        settings.connection_mode = mode;
        self.tray_mode = mode;
        if let Err(error) = crate::storage::save_settings(&settings) {
            self.emit_log(
                crate::models::LogLevel::Error,
                format!("Could not save settings: {error}"),
            );
            return;
        }
        self.emit_log(
            crate::models::LogLevel::Info,
            format!("Connection mode switched to {}", mode_label(mode)),
        );
    }

    fn connect_from_settings(&mut self) -> bool {
        let settings = match crate::storage::load_settings() {
            Ok(Some(settings)) => settings,
            Ok(None) => AppSettings::default(),
            Err(error) => {
                self.emit_log(
                    crate::models::LogLevel::Error,
                    format!("Could not load settings: {error}"),
                );
                return false;
            }
        };
        let profiles = match crate::storage::load_profiles() {
            Ok(Some(profiles)) => profiles,
            Ok(None) => Vec::new(),
            Err(error) => {
                self.emit_log(
                    crate::models::LogLevel::Error,
                    format!("Could not load profiles: {error}"),
                );
                return false;
            }
        };
        let profile = settings
            .selected_profile_id
            .or(settings.last_connected_profile_id)
            .and_then(|id| profiles.iter().find(|profile| profile.id == id).cloned())
            .or_else(|| profiles.first().cloned());
        let Some(profile) = profile else {
            self.emit_log(
                crate::models::LogLevel::Warn,
                "No saved profile is available to connect",
            );
            return false;
        };
        let failover_profiles = if settings.auto_failover_enabled {
            settings
                .auto_failover_profile_ids
                .iter()
                .filter(|id| **id != profile.id)
                .filter_map(|id| profiles.iter().find(|item| item.id == *id).cloned())
                .collect()
        } else {
            Vec::new()
        };
        let mode = settings.connection_mode;
        self.tray_mode = mode;
        let password = if mode == ConnectionMode::Tun {
            if settings.save_sudo_password && !settings.saved_sudo_password.is_empty() {
                Some(settings.saved_sudo_password.clone())
            } else {
                None
            }
        } else {
            None
        };
        if mode == ConnectionMode::Tun && password.is_none() {
            self.emit_log(
                crate::models::LogLevel::Warn,
                "TUN mode needs a saved sudo password before connecting from the tray/daemon",
            );
            self.emit_status(RemoteEngineEvent::Failed(String::from(
                "TUN mode needs a saved sudo password before connecting from the tray/daemon",
            )));
            return false;
        }
        let saved = SavedConnect {
            profile,
            failover_profiles,
            mode,
            network: NetworkOptions::from_settings(&settings),
            routing: RoutingPolicy::from_settings(&settings),
            network_handle: 0,
        };
        self.reconnect_attempts = 0;
        self.next_reconnect_at = None;
        if !self.issue_connect(saved, password, LifecycleReason::UserStart) {
            self.emit_log(
                crate::models::LogLevel::Warn,
                "Engine command queue is full; connect not queued",
            );
            return false;
        }
        true
    }

    fn tick_startup(&mut self, now: Instant) {
        if self.startup_attempted {
            return;
        }
        let Some(due) = self.startup_due else {
            return;
        };
        if now < due {
            return;
        }
        self.startup_attempted = true;
        self.startup_due = None;
        if !self.desired_connected {
            self.connect_from_settings();
        }
    }

    fn tick_snapshot(&mut self, now: Instant) {
        if now.duration_since(self.last_snapshot_at) >= SNAPSHOT_INTERVAL {
            self.broadcast_snapshot();
        }
    }

    fn tick_proxy(&mut self) {
        self.sync_proxy();
    }

    fn handle_input(&mut self, input: DaemonInput) {
        match input {
            DaemonInput::Tray(action) => self.handle_tray_action(action),
            DaemonInput::ClientCommand { client_id, command } => {
                self.handle_client_command(client_id, command)
            }
            DaemonInput::ClientGone { client_id } => self.remove_client(client_id),
        }
    }

    fn shutdown(&mut self) {
        self.quitting = true;
        self.desired_connected = false;
        self.last_connect = None;
        if let Some(handle) = self.tray.take() {
            handle.shutdown();
        }
        // Notify every attached UI synchronously before stopping the engine or
        // closing sockets. The writer thread drains the queued Shutdown frame
        // after the sender is dropped, so joining it guarantees delivery.
        let shutdown_frame = encode_frame(&DaemonEvent::Shutdown).ok();
        let clients = std::mem::take(&mut self.clients);
        let ui_pids: Vec<i32> = clients
            .values()
            .filter(|client| client.is_ui)
            .map(|client| client.pid)
            .filter(|pid| *pid > 1 && *pid != std::process::id() as i32)
            .collect();
        for (_, mut client) in clients {
            if let Some(frame) = shutdown_frame.clone()
                && let Some(tx) = client.tx.as_ref()
            {
                let _ = tx.try_send(frame);
            }
            let _ = client.tx.take();
            if let Some(writer) = client.writer.take() {
                let _ = writer.join();
            }
            let _ = client.control.shutdown(std::net::Shutdown::Both);
        }
        // Give attached UI processes a brief chance to exit on their own, then
        // terminate any tracked UI peer that is still wedged. The daemon is
        // exiting, so leaving a ghost Wayland surface behind is never correct.
        wait_for_processes_exit(&ui_pids, Duration::from_millis(250));
        for pid in &ui_pids {
            if process_exists(*pid) {
                send_process_signal(*pid, 15);
            }
        }
        wait_for_processes_exit(&ui_pids, Duration::from_millis(150));
        for pid in &ui_pids {
            if process_exists(*pid) {
                send_process_signal(*pid, 9);
            }
        }
        self.active_ui_id = None;
        self.engine.shutdown();
        self.proxy = None;
    }
}

fn mode_label(mode: ConnectionMode) -> &'static str {
    match mode {
        ConnectionMode::Proxy => "Proxy",
        ConnectionMode::Tun => "TUN",
    }
}

fn encode_frame<T: serde::Serialize>(event: &T) -> std::io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    write_frame(&mut buffer, event)?;
    Ok(buffer)
}

/// Linux `struct ucred` returned by `SO_PEERCRED`.
#[repr(C)]
struct PeerUcred {
    pid: i32,
    uid: u32,
    gid: u32,
}

unsafe extern "C" {
    fn getsockopt(
        fd: i32,
        level: i32,
        option: i32,
        value: *mut std::ffi::c_void,
        length: *mut u32,
    ) -> i32;
}

/// Peer user id of a connected Unix socket. Uses `SO_PEERCRED` directly so
/// the daemon does not depend on the unstable `peer_cred` std API.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    peer_credentials(stream).map(|cred| cred.uid)
}

fn peer_pid(stream: &UnixStream) -> Option<i32> {
    peer_credentials(stream).map(|cred| cred.pid)
}

fn peer_credentials(stream: &UnixStream) -> Option<PeerUcred> {
    use std::os::unix::io::AsRawFd;
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    let mut cred = PeerUcred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<PeerUcred>() as u32;
    // SAFETY: `stream` owns a live Unix socket descriptor, `cred` is a valid
    // writable `struct ucred`, and `length` is initialized to its exact size.
    let result = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut PeerUcred).cast(),
            &mut length,
        )
    };
    (result == 0 && length as usize == std::mem::size_of::<PeerUcred>()).then_some(cred)
}

fn process_exists(pid: i32) -> bool {
    pid > 1 && Path::new("/proc").join(pid.to_string()).exists()
}

fn wait_for_processes_exit(pids: &[i32], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline && pids.iter().any(|pid| process_exists(*pid)) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

fn send_process_signal(pid: i32, signal: i32) {
    if pid <= 1 || pid == std::process::id() as i32 {
        return;
    }
    // SAFETY: kill(2) accepts any pid/signal integers and has no pointer
    // preconditions. PIDs come from SO_PEERCRED of owner-authenticated UI
    // clients and are filtered above to exclude this process and init.
    unsafe {
        let _ = kill(pid, signal);
    }
}

fn choose_launch_executable(
    appimage: Option<&std::ffi::OsStr>,
    current_exe: &Path,
) -> std::path::PathBuf {
    appimage
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| current_exe.to_path_buf())
}

fn launch_executable() -> Result<std::path::PathBuf, String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("Could not locate the NetRust executable: {error}"))?;
    let appimage = std::env::var_os("APPIMAGE");
    let target = choose_launch_executable(appimage.as_deref(), &current);
    if target.is_file() {
        Ok(target)
    } else {
        Err(format!(
            "Could not locate the NetRust executable at {}",
            target.display()
        ))
    }
}

/// True when the updater launched this process to take over from an old daemon.
pub(crate) fn post_update_restart_requested(args: &[String]) -> bool {
    args.iter()
        .any(|argument| argument == "--post-update-restart")
}

/// Wait for a pre-update daemon to finish shutting down before spawning the
/// replacement daemon from the newly installed AppImage.
pub fn wait_for_previous_daemon_exit() -> Result<(), String> {
    let exited = wait_for_daemon_exit_until(
        || crate::ipc::ping_daemon(),
        Duration::from_secs(8),
        Duration::from_millis(50),
    );
    if exited {
        Ok(())
    } else {
        Err(String::from(
            "Timed out waiting for the previous NetRust daemon to exit",
        ))
    }
}

fn wait_for_daemon_exit_until(
    mut running: impl FnMut() -> bool,
    timeout: Duration,
    step: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !running() {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        std::thread::sleep(step.min(deadline.saturating_duration_since(now)));
    }
}

fn request_old_daemon_quit() -> Result<(), String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("Could not locate the running executable: {error}"))?;
    std::process::Command::new(executable)
        .arg("--quit-daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| format!("Could not start the daemon shutdown helper: {error}"))?;
    Ok(())
}

fn prepare_self_command_for(
    executable: std::path::PathBuf,
    appimage_active: bool,
) -> std::process::Command {
    let mut command = std::process::Command::new(executable);
    if appimage_active {
        // Launching the outer AppImage gives the child its own runtime and
        // FUSE mount instead of running from the parent's mount, which is
        // unmounted as soon as the parent UI wrapper exits. Strip inherited
        // AppImage paths so the new runtime cannot resolve libraries from the
        // parent's mount.
        command
            .env_remove("APPIMAGE")
            .env_remove("APPDIR")
            .env_remove("LD_LIBRARY_PATH");
    }
    command
}

fn prepare_self_command(executable: std::path::PathBuf) -> std::process::Command {
    let appimage_active = std::env::var_os("APPIMAGE").is_some_and(|value| !value.is_empty());
    prepare_self_command_for(executable, appimage_active)
}

fn accept_client(
    stream: UnixStream,
    runtime_dir: &Path,
    input_tx: mpsc::Sender<DaemonInput>,
    next_id: &mut u64,
) -> Option<(u64, Client)> {
    let owner_uid = std::fs::metadata(runtime_dir).ok()?.uid();
    let peer_uid = peer_uid(&stream)?;
    if peer_uid != owner_uid {
        return None;
    }
    let pid = peer_pid(&stream).unwrap_or_default();
    let mut reader_stream = stream.try_clone().ok()?;
    let mut writer_stream = stream.try_clone().ok()?;
    let control = stream;
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(CLIENT_QUEUE_CAPACITY);
    let id = *next_id;
    *next_id = next_id.wrapping_add(1).max(1);
    let writer = std::thread::Builder::new()
        .name(format!("netrust-ipc-writer-{id}"))
        .spawn(move || {
            while let Ok(bytes) = rx.recv() {
                if writer_stream.write_all(&bytes).is_err() {
                    break;
                }
                let _ = writer_stream.flush();
            }
        })
        .ok();
    let _ = std::thread::Builder::new()
        .name(format!("netrust-ipc-reader-{id}"))
        .spawn(move || {
            loop {
                match read_frame::<DaemonCommand>(&mut reader_stream) {
                    Ok(Some(command)) => {
                        if input_tx
                            .send(DaemonInput::ClientCommand {
                                client_id: id,
                                command,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            let _ = input_tx.send(DaemonInput::ClientGone { client_id: id });
        });
    Some((
        id,
        Client {
            tx: Some(tx),
            writer,
            control,
            pid,
            role: None,
            is_ui: false,
        },
    ))
}

/// Run the Linux daemon loop. Exits cleanly if another daemon already owns the
/// socket. The caller is expected to be the `--daemon` process.
pub fn run_daemon() -> Result<(), String> {
    let runtime_dir = crate::ipc::runtime_dir();
    ensure_runtime_dir(&runtime_dir)
        .map_err(|error| format!("Could not prepare daemon runtime directory: {error}"))?;
    let path = socket_path();
    if path.exists() {
        if UnixStream::connect(&path).is_ok() {
            println!("netrust: daemon is already running");
            return Ok(());
        }
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path)
        .map_err(|error| format!("Could not bind daemon socket: {error}"))?;
    restrict_socket(&path).map_err(|error| format!("Could not secure daemon socket: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("Could not configure daemon socket: {error}"))?;

    let (input_tx, input_rx) = mpsc::channel::<DaemonInput>();
    let mut state = DaemonState::new(true, true, input_tx.clone());
    let result = run_loop_with_sender(
        &listener,
        &runtime_dir,
        &mut state,
        &input_rx,
        &input_tx,
        None,
    );
    state.shutdown();
    drop(state);
    let _ = std::fs::remove_file(&path);
    result
}

fn run_loop_with_sender(
    listener: &UnixListener,
    runtime_dir: &Path,
    state: &mut DaemonState,
    input_rx: &Receiver<DaemonInput>,
    input_tx: &mpsc::Sender<DaemonInput>,
    stop: Option<&AtomicBool>,
) -> Result<(), String> {
    loop {
        if stop.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            break;
        }
        // Accept all pending clients.
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Some((id, client)) = accept_client(
                        stream,
                        runtime_dir,
                        input_tx.clone(),
                        &mut state.next_client_id,
                    ) {
                        state.clients.insert(id, client);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        // Drain IPC/tray input without blocking so engine events stay prompt.
        loop {
            match input_rx.try_recv() {
                Ok(input) => state.handle_input(input),
                Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
            }
            if state.quitting {
                break;
            }
        }
        if state.quitting {
            break;
        }
        state.drain_engine_events();
        let now = Instant::now();
        state.tick_startup(now);
        state.tick_watchdog(now);
        state.tick_proxy();
        state.sync_tray();
        state.tick_snapshot(now);
        // Stay responsive while connecting/connected, but wake less often in
        // the fully idle disconnected state. IPC/tray input still wakes this
        // channel immediately, and the tray snapshot cadence is 250 ms.
        let idle = !state.desired_connected && !state.engine_connected;
        let poll = if idle {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(20)
        };
        match input_rx.recv_timeout(poll) {
            Ok(input) => state.handle_input(input),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
    }
    Ok(())
}

/// Start the daemon process detached when no live daemon socket exists. Waits
/// briefly for the socket and answers a ping so the UI does not race startup.
pub fn ensure_daemon_running() -> Result<(), String> {
    let runtime_dir = crate::ipc::runtime_dir();
    ensure_runtime_dir(&runtime_dir)
        .map_err(|error| format!("Could not prepare daemon runtime directory: {error}"))?;
    let path = socket_path();
    if let Some(version) = crate::ipc::ping_daemon_version() {
        if version == env!("CARGO_PKG_VERSION") {
            return Ok(());
        }
        // The target AppImage may have been replaced while the old daemon is
        // still shutting down. Give it a moment, then ask it to quit cleanly
        // via a short-lived helper so the replacement daemon is this build.
        if !wait_for_daemon_exit_until(
            || crate::ipc::ping_daemon(),
            Duration::from_millis(400),
            Duration::from_millis(25),
        ) {
            request_old_daemon_quit()?;
            if !wait_for_daemon_exit_until(
                || crate::ipc::ping_daemon(),
                Duration::from_secs(6),
                Duration::from_millis(50),
            ) {
                let label = if version.is_empty() {
                    "unknown version"
                } else {
                    version.as_str()
                };
                return Err(format!(
                    "An older NetRust daemon ({label}) is still running; close its window and try again"
                ));
            }
        }
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let executable = launch_executable()?;
    let mut command = prepare_self_command(executable);
    command
        .arg("--daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| format!("Could not start the NetRust daemon: {error}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if crate::ipc::ping_daemon() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(String::from(
        "Timed out waiting for the NetRust daemon to start",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_socket_path(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "netrust-daemon-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let runtime_dir = base.join("netrust");
        ensure_runtime_dir(&runtime_dir).expect("runtime dir");
        let socket = runtime_dir.join("daemon.sock");
        (runtime_dir, socket)
    }

    fn spawn_test_daemon(
        runtime_dir: PathBuf,
        socket: PathBuf,
    ) -> (Arc<AtomicBool>, std::thread::JoinHandle<Result<(), String>>) {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            if socket.exists() {
                let _ = std::fs::remove_file(&socket);
            }
            let listener = UnixListener::bind(&socket).map_err(|error| error.to_string())?;
            restrict_socket(&socket).map_err(|error| error.to_string())?;
            listener
                .set_nonblocking(true)
                .map_err(|error| error.to_string())?;
            let (input_tx, input_rx) = mpsc::channel::<DaemonInput>();
            let mut state = DaemonState::new(false, false, input_tx.clone());
            let result = run_loop_with_sender(
                &listener,
                &runtime_dir,
                &mut state,
                &input_rx,
                &input_tx,
                Some(stop_thread.as_ref()),
            );
            state.shutdown();
            drop(state);
            let _ = std::fs::remove_file(&socket);
            result
        });
        (stop, handle)
    }

    #[test]
    fn peer_uid_reads_the_connected_socket_owner() {
        use std::os::unix::fs::MetadataExt;
        let (runtime_dir, _socket) = test_socket_path("peer");
        let (first, second) = UnixStream::pair().expect("socketpair");
        let owner = std::fs::metadata(&runtime_dir).expect("metadata").uid();
        assert_eq!(peer_uid(&first), Some(owner));
        assert_eq!(peer_uid(&second), Some(owner));
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn remote_client_reconnects_after_daemon_restart() {
        let (runtime_dir, socket) = test_socket_path("reconnect");
        let (stop, handle) = spawn_test_daemon(runtime_dir.clone(), socket.clone());
        let deadline = Instant::now() + Duration::from_secs(2);
        while UnixStream::connect(&socket).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut client =
            crate::ipc::RemoteEngine::connect_at(socket.clone()).expect("remote client");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !client.is_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(client.is_running(), "initial snapshot should arrive");
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("join").expect("first daemon");
        let mut saw_lost = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !saw_lost {
            if let Some(crate::core::xray_engine::EngineEvent::Log { target, .. }) =
                client.try_event()
            {
                saw_lost |= target == "DAEMON";
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(saw_lost, "client should report the lost daemon connection");
        let (stop2, handle2) = spawn_test_daemon(runtime_dir.clone(), socket.clone());
        let deadline = Instant::now() + Duration::from_secs(4);
        while !client.is_running() && Instant::now() < deadline {
            let _ = client.try_event();
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(
            client.is_running(),
            "client should reconnect to the new daemon"
        );
        drop(client);
        stop2.store(true, Ordering::SeqCst);
        handle2.join().expect("join").expect("second daemon");
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn daemon_show_handshake_reports_no_ui_then_notifies_existing_ui() {
        let (runtime_dir, socket) = test_socket_path("show");
        let (stop, handle) = spawn_test_daemon(runtime_dir.clone(), socket.clone());
        let deadline = Instant::now() + Duration::from_secs(2);
        while UnixStream::connect(&socket).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut probe = UnixStream::connect(&socket).expect("probe connect");
        probe
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        write_frame(
            &mut probe,
            &DaemonCommand::Hello {
                role: String::from("show"),
            },
        )
        .expect("show hello");
        let reply: DaemonEvent = read_frame(&mut probe).expect("read").expect("frame");
        assert!(matches!(reply, DaemonEvent::NoUiAttached));

        let mut ui = UnixStream::connect(&socket).expect("ui connect");
        ui.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        write_frame(
            &mut ui,
            &DaemonCommand::Hello {
                role: String::from("ui"),
            },
        )
        .expect("ui hello");
        let first: DaemonEvent = read_frame(&mut ui).expect("read").expect("frame");
        assert!(matches!(first, DaemonEvent::Snapshot(_)));

        let mut second = UnixStream::connect(&socket).expect("show connect");
        second
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        write_frame(
            &mut second,
            &DaemonCommand::Hello {
                role: String::from("show"),
            },
        )
        .expect("show hello");
        let reply: DaemonEvent = read_frame(&mut second).expect("read").expect("frame");
        assert!(matches!(reply, DaemonEvent::UiAlreadyRunning));
        // Periodic snapshots can be queued ahead of the show notification.
        let mut notified = false;
        for _ in 0..8 {
            let notification: DaemonEvent = read_frame(&mut ui).expect("read").expect("frame");
            if matches!(notification, DaemonEvent::ShowRequested) {
                notified = true;
                break;
            }
        }
        assert!(notified, "existing UI should receive ShowRequested");

        drop(ui);
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("join").expect("daemon");
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn daemon_serves_ping_and_rejects_second_ui() {
        let (runtime_dir, socket) = test_socket_path("ping");
        let (stop, handle) = spawn_test_daemon(runtime_dir.clone(), socket.clone());
        // Wait for the listener.
        let deadline = Instant::now() + Duration::from_secs(2);
        while UnixStream::connect(&socket).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut stream = UnixStream::connect(&socket).expect("connect");
        write_frame(
            &mut stream,
            &DaemonCommand::Hello {
                role: String::from("ping"),
            },
        )
        .expect("hello");
        let event: DaemonEvent = read_frame(&mut stream).expect("read").expect("frame");
        assert!(matches!(event, DaemonEvent::Snapshot(_)));
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("join").expect("daemon");
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn appimage_launch_prefers_the_outer_image_when_available() {
        let current = Path::new("netrust");
        assert_eq!(
            choose_launch_executable(Some(std::ffi::OsStr::new("NetRust.AppImage")), current),
            PathBuf::from("NetRust.AppImage")
        );
        assert_eq!(
            choose_launch_executable(Some(std::ffi::OsStr::new("")), current),
            PathBuf::from("netrust")
        );
        assert_eq!(
            choose_launch_executable(None, current),
            PathBuf::from("netrust")
        );
    }

    #[test]
    fn remote_shutdown_sets_flag_and_wakes_registered_callback_immediately() {
        use std::sync::atomic::AtomicUsize;

        let (runtime_dir, socket) = test_socket_path("wake-shutdown");
        let (stop, handle) = spawn_test_daemon(runtime_dir.clone(), socket.clone());
        let deadline = Instant::now() + Duration::from_secs(2);
        while UnixStream::connect(&socket).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut client =
            crate::ipc::RemoteEngine::connect_at(socket.clone()).expect("remote client");
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_callback = Arc::clone(&wakes);
        client.set_wake_callback(move || {
            wakes_callback.fetch_add(1, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(120));
        assert!(client.quit_daemon(), "quit command should queue");
        let deadline = Instant::now() + Duration::from_secs(2);
        while wakes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // The callback must fire from the IPC thread before any UI polling.
        assert!(
            wakes.load(Ordering::SeqCst) > 0,
            "shutdown must wake the UI immediately"
        );
        assert!(
            client.take_shutdown_request(),
            "shutdown flag must be set before try_event is polled"
        );
        drop(client);
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("join").expect("daemon");
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn remote_transport_eof_sets_flag_and_wakes_registered_callback() {
        use std::sync::atomic::AtomicUsize;

        let (runtime_dir, socket) = test_socket_path("wake-eof");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_frame::<DaemonCommand>(&mut stream);
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let mut client =
            crate::ipc::RemoteEngine::connect_at(socket.clone()).expect("remote client");
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_callback = Arc::clone(&wakes);
        client.set_wake_callback(move || {
            wakes_callback.fetch_add(1, Ordering::SeqCst);
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while wakes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            wakes.load(Ordering::SeqCst) > 0,
            "transport EOF must wake the UI immediately"
        );
        assert!(client.take_shutdown_request());
        drop(client);
        let _ = server.join();
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn close_to_tray_keeps_daemon_alive_while_quit_notifies_ui_and_exits() {
        let (runtime_dir, socket) = test_socket_path("close-to-tray");
        let (stop, handle) = spawn_test_daemon(runtime_dir.clone(), socket.clone());
        let deadline = Instant::now() + Duration::from_secs(2);
        while UnixStream::connect(&socket).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut ui = UnixStream::connect(&socket).expect("ui connect");
        ui.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        write_frame(
            &mut ui,
            &DaemonCommand::Hello {
                role: String::from("ui"),
            },
        )
        .expect("ui hello");
        let first: DaemonEvent = read_frame(&mut ui).expect("read").expect("frame");
        assert!(matches!(first, DaemonEvent::Snapshot(_)));
        // Closing the window (`X` close-to-tray) drops only the UI transport.
        drop(ui);
        std::thread::sleep(Duration::from_millis(120));
        let mut ping = UnixStream::connect(&socket).expect("daemon must stay alive after UI close");
        ping.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        write_frame(
            &mut ping,
            &DaemonCommand::Hello {
                role: String::from("ping"),
            },
        )
        .expect("ping hello");
        let pong: DaemonEvent = read_frame(&mut ping).expect("read").expect("frame");
        assert!(matches!(pong, DaemonEvent::Snapshot(_)));
        drop(ping);

        let mut ui = UnixStream::connect(&socket).expect("ui reconnect");
        ui.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        write_frame(
            &mut ui,
            &DaemonCommand::Hello {
                role: String::from("ui"),
            },
        )
        .expect("ui hello");
        let first: DaemonEvent = read_frame(&mut ui).expect("read").expect("frame");
        assert!(matches!(first, DaemonEvent::Snapshot(_)));
        write_frame(&mut ui, &DaemonCommand::Quit).expect("quit");
        let shutdown: DaemonEvent = read_frame(&mut ui).expect("read").expect("frame");
        assert!(matches!(shutdown, DaemonEvent::Shutdown));
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("join").expect("daemon");
        let _ = std::fs::remove_dir_all(runtime_dir.parent().expect("base"));
    }

    #[test]
    fn post_update_restart_handoff_waits_for_previous_daemon_exit() {
        assert!(post_update_restart_requested(&[
            String::from("netrust"),
            String::from("--post-update-restart"),
        ]));
        assert!(!post_update_restart_requested(&[String::from("netrust")]));

        let mut probes = 0;
        let exited = wait_for_daemon_exit_until(
            || {
                probes += 1;
                probes < 3
            },
            Duration::from_millis(250),
            Duration::from_millis(5),
        );
        assert!(exited);
        assert_eq!(probes, 3);
        assert!(!wait_for_daemon_exit_until(
            || true,
            Duration::from_millis(15),
            Duration::from_millis(5),
        ));
    }

    #[test]
    fn appimage_restart_command_strips_parent_runtime_env() {
        let command = prepare_self_command_for(PathBuf::from("/home/user/NetRust.AppImage"), true);
        let removed: Vec<String> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect();
        for key in ["APPIMAGE", "APPDIR", "LD_LIBRARY_PATH"] {
            assert!(
                removed.iter().any(|removed| removed.as_str() == key),
                "{key} not removed"
            );
        }
    }
}
