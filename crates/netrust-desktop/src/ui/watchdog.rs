//! Long-session supervision for the desktop engine.
//!
//! A proxy can stay connected for hours. Three failures used to be invisible:
//! the engine supervisor thread dying, the local listener task exiting while
//! the UI still showed Connected, and a laptop waking from sleep with a dead
//! upstream session. This watchdog checks the live route every 15 seconds and
//! rebuilds it with bounded backoff without clearing the user's connect
//! intent.

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::core::xray_engine::EngineHandle;
use crate::models::{AppState, ConnectionRequest, LogLevel, ToastKind};

/// Monotonic session identity shared by every watchdog decision.
///
/// Each accepted connect request (including a retry) publishes a new epoch.
/// A stale timer that belongs to an older request can therefore never stop or
/// restart the replacement session.
pub(crate) static SESSION_EPOCH: AtomicU64 = AtomicU64::new(1);

const CHECK_INTERVAL: Duration = Duration::from_secs(15);
/// A wall-clock gap larger than this means the process was suspended, because
/// even the hidden-to-tray timer wakes every 30 seconds.
const SLEEP_DETECTION_THRESHOLD: Duration = Duration::from_secs(45);
const LISTENER_PROBE_TIMEOUT: Duration = Duration::from_millis(150);
/// How long one recovered connect attempt may stay in Connecting.
const RECOVERY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a watchdog stop may stay in Disconnecting before it is forced
/// local. The engine still owns its teardown; this only prevents the UI from
/// being parked forever when the command queue rejected the disconnect.
const RECOVERY_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_RECOVERY_ATTEMPTS: usize = 5;
/// First retry after a stall, then progressively longer waits.
const RECOVERY_DELAYS: [Duration; MAX_RECOVERY_ATTEMPTS] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(15),
    Duration::from_secs(15),
];

#[derive(Default)]
pub(crate) struct SessionWatchdog {
    epoch: u64,
    request: Option<ConnectionRequest>,
    armed: bool,
    recovering: bool,
    attempts: usize,
    last_check: Option<Instant>,
    last_wall: Option<SystemTime>,
    retry_at: Option<Instant>,
    connect_deadline: Option<Instant>,
    disconnect_deadline: Option<Instant>,
}

impl SessionWatchdog {
    pub fn new() -> Self {
        Self {
            last_wall: Some(SystemTime::now()),
            ..Self::default()
        }
    }

    /// Record a connect request that the engine accepted.
    pub fn record_request(&mut self, request: ConnectionRequest) {
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.request = Some(request);
        self.armed = false;
        self.recovering = false;
        self.attempts = 0;
        self.retry_at = None;
        self.connect_deadline = None;
        self.disconnect_deadline = None;
    }

    /// Arm health checks after the engine reports a live listener.
    pub fn on_connected(&mut self) {
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.armed = true;
        self.recovering = false;
        self.attempts = 0;
        self.retry_at = None;
        self.connect_deadline = None;
        self.disconnect_deadline = None;
        self.last_check = Some(Instant::now());
        self.last_wall = Some(SystemTime::now());
    }

    /// Give a native route rebuild a fresh health-check window.
    ///
    /// The engine supervisor tears down the old listener before emitting this
    /// event and can take a moment to bring up its replacement. Keep the user's
    /// session intent armed; if the rebuild does not report Connected within
    /// the normal check interval, the desktop watchdog takes over recovery.
    pub fn on_route_rebuilding(&mut self) {
        if !self.armed || self.recovering {
            return;
        }
        self.last_check = Some(Instant::now());
        self.last_wall = Some(SystemTime::now());
    }

    /// An explicit stop ends recovery. The user's choice wins over liveness.
    pub fn cancel(&mut self) {
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.request = None;
        self.armed = false;
        self.recovering = false;
        self.attempts = 0;
        self.retry_at = None;
        self.connect_deadline = None;
        self.disconnect_deadline = None;
    }

    pub fn is_recovering(&self) -> bool {
        self.recovering
    }

    /// Next instant the UI must wake for a health check or retry. Waiting for
    /// traffic-driven frames would stretch a 2-second retry to 30 seconds
    /// while the window is hidden in the tray.
    pub fn next_wake(&self) -> Option<Instant> {
        if self.recovering {
            self.retry_at
                .or(self.connect_deadline)
                .or(self.disconnect_deadline)
        } else if self.armed {
            self.last_check
                .and_then(|last| last.checked_add(CHECK_INTERVAL))
        } else {
            None
        }
    }

    /// An armed session received `Disconnected` without a user stop.
    pub fn on_disconnected(&mut self, state: &mut AppState, engine: &mut EngineHandle) -> bool {
        if !self.armed || self.request.is_none() || !state.session_recovery_allowed() {
            return false;
        }
        self.begin_recovery(
            state,
            "[Watchdog] Session dropped — recovering connection...",
        );
        self.ensure_engine(engine);
        true
    }

    /// The engine reported that a live route died (listener task or TUN).
    pub fn on_route_failed(&mut self, state: &mut AppState, engine: &mut EngineHandle) {
        if self.request.is_none() || !state.session_recovery_allowed() {
            return;
        }
        if self.recovering {
            // The replacement attempt failed too; queue the next bounded
            // backoff instead of leaving the watchdog without a timer.
            let now = Instant::now();
            self.schedule_retry(state, now);
        } else if self.armed {
            self.begin_recovery(
                state,
                "[Watchdog] Engine route failed — recovering connection...",
            );
        } else {
            return;
        }
        self.ensure_engine(engine);
        engine.disconnect();
    }

    /// Advance one UI frame.
    pub fn tick(&mut self, state: &mut AppState, engine: &mut EngineHandle) {
        if self.epoch == 0 {
            return;
        }
        let now = Instant::now();
        let wall = SystemTime::now();
        let wall_gap = self
            .last_wall
            .and_then(|previous| wall.duration_since(previous).ok())
            .unwrap_or_default();
        self.last_wall = Some(wall);

        if !state.session_recovery_allowed() {
            if self.recovering || self.armed {
                self.cancel();
            }
            return;
        }

        if self.recovering {
            self.service_recovery(state, engine, now);
            return;
        }

        if !self.armed || state.status != crate::models::ConnectionStatus::Connected {
            return;
        }

        let due = self
            .last_check
            .is_none_or(|last| now.saturating_duration_since(last) >= CHECK_INTERVAL);
        if !due && wall_gap < SLEEP_DETECTION_THRESHOLD {
            return;
        }
        self.last_check = Some(now);

        let listener_alive = listener_alive(state.active_listener_port());
        if wall_gap >= SLEEP_DETECTION_THRESHOLD || !engine.is_running() || !listener_alive {
            self.begin_recovery(
                state,
                "[Watchdog] Session stalled/woke from sleep — recovering connection...",
            );
            self.ensure_engine(engine);
            engine.disconnect();
            if wall_gap >= SLEEP_DETECTION_THRESHOLD {
                state.push_log(
                    LogLevel::Debug,
                    "WATCHDOG",
                    format!(
                        "Watchdog resumed after a {}s wall-clock gap.",
                        wall_gap.as_secs()
                    ),
                );
            }
        }
    }

    fn begin_recovery(&mut self, state: &mut AppState, message: &str) {
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.recovering = true;
        self.armed = false;
        self.attempts = 0;
        self.connect_deadline = None;
        self.retry_at = Some(Instant::now() + RECOVERY_DELAYS[0]);
        state.push_log(LogLevel::Warn, "WATCHDOG", message);
        state.notify(ToastKind::Warning, "Session stalled; reconnecting");
        crate::core::power::set_system_required(false);
        state.interrupt_connection_for_recovery();
    }

    fn service_recovery(&mut self, state: &mut AppState, engine: &mut EngineHandle, now: Instant) {
        self.ensure_engine(engine);

        match state.status {
            crate::models::ConnectionStatus::Connected => {
                // A Connected event without `on_connected` means the stale
                // route survived (the watchdog disconnect was rejected). Keep
                // stopping it instead of accepting it as a healthy session.
                state.interrupt_connection_for_recovery();
                engine.disconnect();
                self.disconnect_deadline = Some(now + RECOVERY_DISCONNECT_TIMEOUT);
                return;
            }
            crate::models::ConnectionStatus::Disconnecting => {
                let deadline = *self
                    .disconnect_deadline
                    .get_or_insert(now + RECOVERY_DISCONNECT_TIMEOUT);
                if now >= deadline {
                    state.mark_disconnected();
                    self.disconnect_deadline = None;
                } else {
                    return;
                }
            }
            crate::models::ConnectionStatus::Connecting => {
                let deadline = *self
                    .connect_deadline
                    .get_or_insert(now + RECOVERY_CONNECT_TIMEOUT);
                if now < deadline {
                    return;
                }
                state.push_log(
                    LogLevel::Warn,
                    "WATCHDOG",
                    "Recovered connection attempt timed out; retrying",
                );
                engine.disconnect();
                state.mark_disconnected();
                self.connect_deadline = None;
                self.schedule_retry(state, now);
                return;
            }
            crate::models::ConnectionStatus::Disconnected => {}
        }

        let Some(due) = self.retry_at else {
            return;
        };
        if now < due {
            return;
        }
        if self.attempts >= MAX_RECOVERY_ATTEMPTS {
            self.give_up(state);
            return;
        }
        if self.request.is_none() {
            self.give_up(state);
            return;
        }
        self.attempts += 1;
        self.retry_at = None;
        self.disconnect_deadline = None;
        let Some(request) = self.request.clone() else {
            self.give_up(state);
            return;
        };
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        state.push_log(
            LogLevel::Info,
            "WATCHDOG",
            format!(
                "Reconnecting automatically (attempt {}/{MAX_RECOVERY_ATTEMPTS}).",
                self.attempts
            ),
        );
        if !state.resume_connection(request) {
            self.give_up(state);
            return;
        }
        self.connect_deadline = Some(now + RECOVERY_CONNECT_TIMEOUT);
    }

    fn schedule_retry(&mut self, state: &mut AppState, now: Instant) {
        if self.attempts >= MAX_RECOVERY_ATTEMPTS {
            self.give_up(state);
            return;
        }
        let delay = RECOVERY_DELAYS[self.attempts];
        self.retry_at = Some(now + delay);
    }

    fn give_up(&mut self, state: &mut AppState) {
        self.recovering = false;
        self.armed = false;
        self.retry_at = None;
        self.connect_deadline = None;
        self.disconnect_deadline = None;
        self.request = None;
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        state.push_log(
            LogLevel::Error,
            "WATCHDOG",
            format!(
                "Automatic recovery stopped after {MAX_RECOVERY_ATTEMPTS} attempts. Reconnect manually."
            ),
        );
        state.notify(ToastKind::Error, "Session recovery failed");
    }

    fn ensure_engine(&self, engine: &mut EngineHandle) {
        if !engine.is_running() {
            *engine = EngineHandle::spawn();
        }
    }
}

fn listener_alive(port: u16) -> bool {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&address, LISTENER_PROBE_TIMEOUT).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_delays_are_bounded_and_ordered() {
        assert_eq!(RECOVERY_DELAYS[0], Duration::from_secs(2));
        assert_eq!(RECOVERY_DELAYS[1], Duration::from_secs(5));
        assert_eq!(RECOVERY_DELAYS[2], Duration::from_secs(15));
        assert_eq!(RECOVERY_DELAYS.len(), MAX_RECOVERY_ATTEMPTS);
        assert_eq!(MAX_RECOVERY_ATTEMPTS, 5);
    }

    #[test]
    fn a_closed_listener_is_unhealthy() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        assert!(listener_alive(port));
        drop(listener);
        assert!(!listener_alive(port));
    }

    #[test]
    fn cancel_invalidates_the_session_epoch() {
        let mut watchdog = SessionWatchdog::new();
        watchdog.epoch = SESSION_EPOCH.load(Ordering::SeqCst);
        let before = watchdog.epoch;
        watchdog.cancel();
        assert_ne!(watchdog.epoch, before);
        assert!(!watchdog.armed);
        assert!(!watchdog.recovering);
    }
}
