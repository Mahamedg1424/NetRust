//! Optional system tray: live status, window control, connect/mode actions, quit.
//!
//! The tray is best-effort infrastructure. When no tray host is available (a
//! headless session, no D-Bus, or a platform without a notification area) the
//! service reports `available() == false`, the UI keeps the normal close
//! behaviour, and nothing panics. Tests never need a tray daemon: they only
//! compile this module, while the service is started from the app at runtime.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;

/// A menu or icon action the user requested from the tray.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    ToggleConnection,
    SetProxyMode,
    SetTunMode,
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

    /// An inert service: no platform icon, no daemon, no threads. Test-only:
    /// the app's `start()` already degrades to this shape when no tray exists.
    #[cfg(test)]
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
        #[cfg(windows)]
        if let Some(windows) = self.windows.as_mut() {
            windows.pump();
        }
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
            windows.update(&snapshot);
            windows.ctx = self.ctx.clone();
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

/// The brand mark as RGBA pixels, shared by both platform back-ends.
///
/// The glyph is drawn procedurally: a dark slate tile, a blue "N", and the
/// orange accent underline, matching the in-app logo.
pub fn brand_rgba(size: u32) -> Vec<u8> {
    let size = size.max(8);
    let mut pixels = vec![0u8; (size * size * 4) as usize];
    let unit = size as f32;
    let stroke = (unit * 0.11).max(1.0);
    let left = unit * 0.28;
    let right = unit * 0.72;
    let top = unit * 0.22;
    let bottom = unit * 0.70;

    let mut put = |x: u32, y: u32, rgba: [u8; 4]| {
        let index = ((y * size + x) * 4) as usize;
        pixels[index..index + 4].copy_from_slice(&rgba);
    };

    for y in 0..size {
        for x in 0..size {
            // Rounded slate tile background.
            let cx = x as f32 + 0.5;
            let cy = y as f32 + 0.5;
            let inset = unit * 0.06;
            let inside = cx > inset && cy > inset && cx < unit - inset && cy < unit - inset && {
                let radius = unit * 0.18;
                let dx = (cx - inset - radius).max(0.0) + (cx - (unit - inset - radius)).max(0.0);
                let dy = (cy - inset - radius).max(0.0) + (cy - (unit - inset - radius)).max(0.0);
                dx * dx + dy * dy <= radius * radius
            };
            if inside {
                put(x, y, [21, 27, 36, 255]);
            } else {
                put(x, y, [0, 0, 0, 0]);
            }
        }
    }

    // Blue "N": two vertical strokes plus the diagonal.
    for y in 0..size {
        let fy = y as f32 + 0.5;
        if fy < top || fy > bottom {
            continue;
        }
        let t = (fy - top) / (bottom - top);
        let diagonal = left + (right - left) * t;
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let on_left = (fx - left).abs() <= stroke * 0.5;
            let on_right = (fx - right).abs() <= stroke * 0.5;
            let on_diagonal = (fx - diagonal).abs() <= stroke * 0.45;
            if on_left || on_right || on_diagonal {
                put(x, y, [59, 130, 246, 255]);
            }
        }
    }

    // Orange accent bar under the glyph.
    let bar_top = (unit * 0.78) as u32;
    let bar_height = (unit * 0.06).max(1.0) as u32;
    for y in (bar_top + 1)..(bar_top + 1 + bar_height) {
        if y >= size {
            break;
        }
        for x in (left as u32)..(right as u32).min(size) {
            put(x, y, [234, 88, 12, 255]);
        }
    }
    pixels
}

/// ARGB32 network-byte-order pixels for the StatusNotifierItem icon.
#[cfg(target_os = "linux")]
fn brand_argb(size: u32) -> Vec<u8> {
    brand_rgba(size)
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
        vec![ksni::Icon {
            width: 32,
            height: 32,
            data: brand_argb(32),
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
        vec![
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
            MenuItem::Separator,
            item(String::from("Quit"), TrayAction::Quit),
        ]
    }
}

/// Prefix the active mode with a check mark so the submenu shows the state.
fn mode_entry(mode: &str, active: &str) -> String {
    if mode == active {
        format!("{mode} ✓")
    } else {
        mode.to_owned()
    }
}

#[cfg(windows)]
struct WindowsTray {
    icon: tray_icon::TrayIcon,
    ids: Vec<(tray_icon::menu::MenuId, TrayAction)>,
    sender: Sender<TrayAction>,
    ctx: Option<egui::Context>,
    connect_item: tray_icon::menu::MenuItem,
    proxy_item: tray_icon::menu::MenuItem,
    tun_item: tray_icon::menu::MenuItem,
}

#[cfg(windows)]
fn start_windows(sender: Sender<TrayAction>) -> (bool, Option<WindowsTray>) {
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};

    let menu = Menu::new();
    let show = MenuItem::with_id("show", "Show Window", true, None);
    let connect = MenuItem::with_id("connect", "Connect", true, None);
    let proxy = MenuItem::with_id("proxy", "Proxy mode", true, None);
    let tun = MenuItem::with_id("tun", "TUN mode", true, None);
    let quit = MenuItem::with_id("quit", "Quit", true, None);
    let separator = PredefinedMenuItem::separator();
    if menu
        .append_items(&[
            &show, &separator, &connect, &separator, &proxy, &tun, &separator, &quit,
        ])
        .is_err()
    {
        return (false, None);
    }

    let rgba = brand_rgba(32);
    let Ok(icon) = tray_icon::Icon::from_rgba(rgba, 32, 32) else {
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
    (
        true,
        Some(WindowsTray {
            icon,
            ids,
            sender,
            ctx: None,
            connect_item: connect,
            proxy_item: proxy,
            tun_item: tun,
        }),
    )
}

#[cfg(windows)]
impl WindowsTray {
    /// Translate queued Win32 menu and icon events into tray actions.
    fn pump(&mut self) {
        let mut queued = false;
        while let Ok(event) = tray_icon::menu::MenuEvent::receiver().try_recv() {
            if let Some((_, action)) = self.ids.iter().find(|(id, _)| id == event.id()) {
                let _ = self.sender.send(*action);
                queued = true;
            }
        }
        while let Ok(event) = tray_icon::TrayIconEvent::receiver().try_recv() {
            if matches!(
                event,
                tray_icon::TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                }
            ) {
                let _ = self.sender.send(TrayAction::ShowWindow);
                queued = true;
            }
        }
        if queued && let Some(ctx) = self.ctx.as_ref() {
            ctx.request_repaint();
        }
    }

    fn update(&mut self, snapshot: &TraySnapshot) {
        let _ = self.icon.set_tooltip(Some(snapshot.tooltip()));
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
    fn brand_icon_is_a_full_rgba_bitmap_with_visible_pixels() {
        let pixels = brand_rgba(32);
        assert_eq!(pixels.len(), 32 * 32 * 4);
        let opaque = pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|rgba| rgba[3] == 255)
            .count();
        assert!(opaque > 200, "the tile should cover most of the bitmap");
        // The blue "N" and the orange accent must both appear.
        let rgba = pixels.as_chunks::<4>().0;
        assert!(rgba.iter().any(|pixel| pixel == &[59, 130, 246, 255]));
        assert!(rgba.iter().any(|pixel| pixel == &[234, 88, 12, 255]));
    }
}
