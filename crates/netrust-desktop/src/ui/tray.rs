//! Optional system tray: live status, window control, connect/mode actions, quit.
//!
//! The tray is best-effort infrastructure. When no tray host is available (a
//! headless session, no D-Bus, or a platform without a notification area) the
//! service reports `available() == false`, the UI keeps the normal close
//! behaviour, and nothing panics. Tests never need a tray daemon: they only
//! compile this module, while the service is started from the app at runtime.

use std::sync::mpsc::{self, Receiver, Sender};

#[cfg(windows)]
use std::sync::{Arc, Mutex};

use eframe::egui;

/// A menu or icon action the user requested from the tray.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    ToggleConnection,
    SetProxyMode,
    SetTunMode,
    /// Live-switch the connected upstream to a saved profile id.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    SwitchProfile(u64),
    Quit,
}

/// What the tray shows right now. Kept small so it can be copied per frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraySnapshot {
    /// `Connected`, `Connecting`, or `Disconnected`.
    pub state: String,
    /// `Proxy` or `TUN`.
    pub mode: String,
    /// Loopback listener port.
    pub port: u16,
    pub connected: bool,
    /// Saved profile ids and display names for the quick-switch submenu.
    pub profiles: Vec<(u64, String)>,
}

impl TraySnapshot {
    /// Tooltip text, for example `NetRust — Connected (TUN, 127.0.0.1:10808)`.
    pub fn tooltip(&self) -> String {
        format!(
            "NetRust — {} ({}, 127.0.0.1:{})",
            self.state, self.mode, self.port
        )
    }
}

/// A running tray service, or an inert handle when no tray is available.
pub struct TrayService {
    actions: Receiver<TrayAction>,
    last: Option<TraySnapshot>,
    available: bool,
    /// Cloned from the first status update; lets a tray thread wake eframe even
    /// while the compositor throttles frames for a minimized window.
    ctx: Option<egui::Context>,
    #[cfg(target_os = "linux")]
    handle: Option<ksni::Handle<LinuxTray>>,
    #[cfg(windows)]
    windows: Option<WindowsTray>,
}

impl TrayService {
    /// Start the platform tray. Never fails: an unavailable tray leaves an
    /// inert service that simply reports `available() == false`.
    pub fn start() -> Self {
        let (sender, actions) = mpsc::channel();
        #[cfg(target_os = "linux")]
        let (available, handle) = start_linux(sender);
        #[cfg(windows)]
        let (available, windows) = start_windows(sender);
        #[cfg(not(any(target_os = "linux", windows)))]
        let (available, _) = {
            let _ = sender;
            (false, ())
        };
        Self {
            actions,
            last: None,
            available,
            ctx: None,
            #[cfg(target_os = "linux")]
            handle,
            #[cfg(windows)]
            windows,
        }
    }

    /// An inert service: no platform icon, no daemon, no threads. Used by the
    /// Linux remote UI (the daemon owns the tray) and by tests.
    pub fn disabled() -> Self {
        let (_sender, actions) = mpsc::channel();
        Self {
            actions,
            last: None,
            available: false,
            ctx: None,
            #[cfg(target_os = "linux")]
            handle: None,
            #[cfg(windows)]
            windows: None,
        }
    }

    /// Whether a tray icon is actually present.
    pub fn available(&self) -> bool {
        self.available
    }

    /// Actions requested since the last frame.
    pub fn drain(&mut self) -> Vec<TrayAction> {
        let mut drained = Vec::new();
        while let Ok(action) = self.actions.try_recv() {
            drained.push(action);
        }
        drained
    }

    /// Push a new status snapshot to the icon when it changed, and hand the
    /// platform tray a cloned `egui::Context` the first time the UI updates it.
    ///
    /// The clone lets a tray click call `request_repaint()` from the tray
    /// thread, which is what unblocks the UI while the compositor has paused
    /// rendering for a minimized window.
    pub fn update(&mut self, snapshot: TraySnapshot, ctx: &egui::Context) {
        let first_context = self.ctx.is_none();
        if first_context {
            self.ctx = Some(ctx.clone());
        }
        if !self.available || (!first_context && self.last.as_ref() == Some(&snapshot)) {
            return;
        }
        self.last = Some(snapshot.clone());
        #[cfg(target_os = "linux")]
        {
            let context = self.ctx.clone();
            if let Some(handle) = self.handle.as_ref() {
                handle.update(|tray: &mut LinuxTray| {
                    tray.snapshot = snapshot.clone();
                    tray.ctx = context.clone();
                });
            }
        }
        #[cfg(windows)]
        if let Some(windows) = self.windows.as_mut() {
            windows.update(&snapshot, self.ctx.clone());
        }
    }

    /// Remove the icon; called from `on_exit`.
    pub fn shutdown(&mut self) {
        self.available = false;
        #[cfg(target_os = "linux")]
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
        }
        #[cfg(windows)]
        if let Some(mut windows) = self.windows.take() {
            windows.shutdown();
        }
    }
}

/// Connection-state color for the tray badge.
fn tray_status_color(snapshot: &TraySnapshot) -> egui::Color32 {
    if snapshot.connected {
        crate::ui::GREEN
    } else if !snapshot.state.eq_ignore_ascii_case("Disconnected") {
        // Starting / Stopping both render amber; only the idle state is muted.
        crate::ui::AMBER
    } else {
        crate::ui::MUTED
    }
}

/// ARGB32 network-byte-order pixels for the StatusNotifierItem icon.
#[cfg(target_os = "linux")]
fn tray_argb(size: u32, status: egui::Color32) -> Vec<u8> {
    crate::ui::icon::tray_rgba(size, status)
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|rgba| [rgba[3], rgba[0], rgba[1], rgba[2]])
        .collect()
}

#[cfg(target_os = "linux")]
struct LinuxTray {
    actions: Sender<TrayAction>,
    snapshot: TraySnapshot,
    ctx: Option<egui::Context>,
}

#[cfg(target_os = "linux")]
impl LinuxTray {
    /// Queue an action and wake the UI immediately. Without the wake-up a
    /// compositor that throttled rendering for the minimized window would only
    /// apply `SHOW_WINDOW` on the next incidental repaint.
    fn send(&self, action: TrayAction) {
        let _ = self.actions.send(action);
        if let Some(ctx) = self.ctx.as_ref() {
            ctx.request_repaint();
        }
    }
}

#[cfg(target_os = "linux")]
fn start_linux(sender: Sender<TrayAction>) -> (bool, Option<ksni::Handle<LinuxTray>>) {
    // StatusNotifierItem needs a session bus; without one ksni would panic in
    // its worker thread, so skip the tray entirely on headless machines.
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return (false, None);
    }
    let tray = LinuxTray {
        actions: sender,
        snapshot: TraySnapshot::default(),
        ctx: None,
    };
    let service = ksni::TrayService::new(tray);
    let handle = service.handle();
    service.spawn();
    (true, Some(handle))
}

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxTray {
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

    /// Left click on the icon: identical to the **Show Window** menu item.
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
        let mut switch_items: Vec<ksni::MenuItem<Self>> = Vec::new();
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

/// Prefix the active mode with a check mark so the submenu shows the state.
pub(crate) fn mode_entry(mode: &str, active: &str) -> String {
    if mode == active {
        format!("{mode} ✓")
    } else {
        mode.to_owned()
    }
}

/// Restore and foreground the main window through Win32.
///
/// Called synchronously from the tray action so the window appears even while
/// eframe is still draining its viewport command queue. Without a resolved
/// handle the egui viewport commands remain the only restore path.
#[cfg(windows)]
pub fn restore_native_window(hwnd: Option<isize>) {
    use core::ffi::c_void;

    // Win32 constants: restore the window to its normal size and raise it.
    const SW_RESTORE: i32 = 9;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn ShowWindow(window: *mut c_void, command: i32) -> i32;
        fn SetForegroundWindow(window: *mut c_void) -> i32;
    }

    let Some(hwnd) = hwnd else {
        return;
    };
    let window = hwnd as *mut c_void;
    // SAFETY: the handle was captured from the live eframe window and the app
    // calls this on the UI thread, so the window outlives the call.
    unsafe {
        ShowWindow(window, SW_RESTORE);
        SetForegroundWindow(window);
    }
}

#[cfg(windows)]
struct WindowsTray {
    icon: tray_icon::TrayIcon,
    /// Shared with the tray event handlers. They clone the context and wake
    /// the UI the instant an icon click or menu item arrives; nothing waits
    /// for the next incidental eframe frame.
    ctx: Arc<Mutex<Option<egui::Context>>>,
    connect_item: tray_icon::menu::MenuItem,
    proxy_item: tray_icon::menu::MenuItem,
    tun_item: tray_icon::menu::MenuItem,
    /// Last state string, so the status badge is only rebuilt on transitions.
    state: String,
}

/// Wake the UI from a tray callback. Runs on the tray thread; the context is
/// only cloned under a short lock, then request_repaint is safe off-thread.
#[cfg(windows)]
fn wake_tray(ctx: &Arc<Mutex<Option<egui::Context>>>) {
    if let Ok(slot) = ctx.lock()
        && let Some(ctx) = slot.as_ref()
    {
        ctx.request_repaint();
    }
}

#[cfg(windows)]
fn start_windows(sender: Sender<TrayAction>) -> (bool, Option<WindowsTray>) {
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};

    let menu = Menu::new();
    let show = MenuItem::with_id("show", "Show Window", true, None);
    let connect = MenuItem::with_id("connect", "Connect", true, None);
    let proxy = MenuItem::with_id("proxy", "Proxy", true, None);
    let tun = MenuItem::with_id("tun", "TUN", true, None);
    let quit = MenuItem::with_id("quit", "Quit", true, None);
    // One item instance per slot: sharing a single `PredefinedMenuItem`
    // between three positions is fragile in muda, so each separator is its
    // own instance.
    let separator_top = PredefinedMenuItem::separator();
    let separator_modes = PredefinedMenuItem::separator();
    let separator_quit = PredefinedMenuItem::separator();
    // Mirror the Linux StatusNotifierItem menu: one `Switch Mode` submenu with
    // the active entry checked, instead of two flat entries.
    let switch = Submenu::new("Switch Mode", true);
    if switch.append_items(&[&proxy, &tun]).is_err() {
        return (false, None);
    }
    if menu
        .append_items(&[
            &show,
            &separator_top,
            &connect,
            &separator_modes,
            &switch,
            &separator_quit,
            &quit,
        ])
        .is_err()
    {
        return (false, None);
    }

    let size = crate::ui::icon::TRAY_ICON_SIZE;
    let rgba = crate::ui::icon::tray_rgba(size, crate::ui::MUTED);
    let Ok(icon) = tray_icon::Icon::from_rgba(rgba, size, size) else {
        return (false, None);
    };
    let icon = match TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("NetRust")
        .with_icon(icon)
        .build()
    {
        Ok(icon) => icon,
        Err(_) => return (false, None),
    };
    let ids = vec![
        (show.id().clone(), TrayAction::ShowWindow),
        (connect.id().clone(), TrayAction::ToggleConnection),
        (proxy.id().clone(), TrayAction::SetProxyMode),
        (tun.id().clone(), TrayAction::SetTunMode),
        (quit.id().clone(), TrayAction::Quit),
    ];
    let ctx: Arc<Mutex<Option<egui::Context>>> = Arc::new(Mutex::new(None));

    // Install handlers once, before the icon can be clicked. tray-icon routes
    // events exclusively to a handler when one is set, so the old polling
    // pump path is gone.
    {
        let sender = sender.clone();
        let ctx = Arc::clone(&ctx);
        let ids = ids.clone();
        tray_icon::menu::MenuEvent::set_event_handler(Some(
            move |event: tray_icon::menu::MenuEvent| {
                if let Some((_, action)) = ids.iter().find(|(id, _)| id == event.id()) {
                    let _ = sender.send(*action);
                    wake_tray(&ctx);
                }
            },
        ));
    }
    {
        let sender = sender.clone();
        let ctx = Arc::clone(&ctx);
        tray_icon::TrayIconEvent::set_event_handler(Some(
            move |event: tray_icon::TrayIconEvent| {
                if matches!(
                    event,
                    tray_icon::TrayIconEvent::Click {
                        button: tray_icon::MouseButton::Left,
                        button_state: tray_icon::MouseButtonState::Up,
                        ..
                    }
                ) {
                    let _ = sender.send(TrayAction::ShowWindow);
                    wake_tray(&ctx);
                }
            },
        ));
    }

    (
        true,
        Some(WindowsTray {
            icon,
            ctx,
            connect_item: connect,
            proxy_item: proxy,
            tun_item: tun,
            state: String::new(),
        }),
    )
}

#[cfg(windows)]
impl WindowsTray {
    fn update(&mut self, snapshot: &TraySnapshot, ctx: Option<egui::Context>) {
        if let Ok(mut slot) = self.ctx.lock() {
            *slot = ctx;
        }
        let _ = self.icon.set_tooltip(Some(snapshot.tooltip()));
        if self.state != snapshot.state {
            self.state.clone_from(&snapshot.state);
            let size = crate::ui::icon::TRAY_ICON_SIZE;
            if let Ok(icon) = tray_icon::Icon::from_rgba(
                crate::ui::icon::tray_rgba(size, tray_status_color(snapshot)),
                size,
                size,
            ) {
                let _ = self.icon.set_icon(Some(icon));
            }
        }
        self.connect_item.set_text(if snapshot.connected {
            "Disconnect"
        } else {
            "Connect"
        });
        self.proxy_item
            .set_text(mode_entry("Proxy", &snapshot.mode));
        self.tun_item.set_text(mode_entry("TUN", &snapshot.mode));
    }

    fn shutdown(&mut self) {
        let _ = self.icon.set_visible(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_reports_state_mode_and_listener() {
        let snapshot = TraySnapshot {
            state: String::from("Connected"),
            mode: String::from("TUN"),
            port: 10808,
            connected: true,
            profiles: Vec::new(),
        };
        assert_eq!(
            snapshot.tooltip(),
            "NetRust — Connected (TUN, 127.0.0.1:10808)"
        );
        let idle = TraySnapshot {
            state: String::from("Disconnected"),
            mode: String::from("Proxy"),
            port: 10809,
            connected: false,
            profiles: Vec::new(),
        };
        assert_eq!(
            idle.tooltip(),
            "NetRust — Disconnected (Proxy, 127.0.0.1:10809)"
        );
    }

    #[test]
    fn headless_service_is_inert_and_requires_no_daemon() {
        let mut tray = TrayService::disabled();
        assert!(!tray.available());
        assert!(tray.drain().is_empty());
        // Updates and shutdown are no-ops rather than panics without a tray.
        tray.update(TraySnapshot::default(), &egui::Context::default());
        tray.shutdown();
        assert!(!tray.available());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn activating_the_icon_and_the_show_item_emit_show_window() {
        let (sender, receiver) = mpsc::channel();
        let mut tray = LinuxTray {
            actions: sender,
            snapshot: TraySnapshot::default(),
            ctx: Some(egui::Context::default()),
        };

        // Left click on the icon.
        ksni::Tray::activate(&mut tray, 0, 0);
        assert_eq!(receiver.try_recv().ok(), Some(TrayAction::ShowWindow));

        // The menu's first item is **Show Window** and emits the same action.
        let items = ksni::Tray::menu(&tray);
        let ksni::menu::MenuItem::Standard(item) = &items[0] else {
            panic!("the first menu entry must be Show Window");
        };
        assert_eq!(item.label, "Show Window");
        (item.activate)(&mut tray);
        assert_eq!(receiver.try_recv().ok(), Some(TrayAction::ShowWindow));
    }

    #[test]
    fn tray_status_colors_are_green_amber_and_neutral() {
        let connected = TraySnapshot {
            state: String::from("Connected"),
            connected: true,
            ..Default::default()
        };
        let connecting = TraySnapshot {
            state: String::from("Connecting"),
            ..Default::default()
        };
        let idle = TraySnapshot {
            state: String::from("Disconnected"),
            ..Default::default()
        };
        assert_eq!(tray_status_color(&connected), crate::ui::GREEN);
        assert_eq!(tray_status_color(&connecting), crate::ui::AMBER);
        assert_eq!(tray_status_color(&idle), crate::ui::MUTED);
    }
}
