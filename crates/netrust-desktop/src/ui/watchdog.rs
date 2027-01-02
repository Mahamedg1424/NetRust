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
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use crate::ipc::EngineClient;
use crate::models::{AppState, ConnectionRequest, LogLevel, ToastKind};

/// Monotonic session identity shared by every watchdog decision.
///
/// Each accepted connect request (including a retry) publishes a new epoch.
/// A stale timer that belongs to an older request can therefore never stop or
/// restart the replacement session.
pub(crate) static SESSION_EPOCH: AtomicU64 = AtomicU64::new(1);

const CHECK_INTERVAL: Duration = Duration::from_secs(15);
const LISTENER_PROBE_TIMEOUT: Duration = Duration::from_millis(150);
/// While a background listener probe is in flight the UI polls its bounded
/// result channel at this cadence. It never waits on the socket itself.
const LISTENER_PROBE_POLL: Duration = Duration::from_millis(100);
/// A detached probe thread normally answers within its 150 ms connect
/// timeout. If no result arrives by this bound, forget it and let the next
/// health interval try again rather than polling forever.
const LISTENER_PROBE_RESULT_DEADLINE: Duration = Duration::from_secs(1);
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

struct ListenerProbeResult {
    epoch: u64,
    port: u16,
    alive: bool,
}

struct PendingListenerProbe {
    epoch: u64,
    port: u16,
    started_at: Instant,
}

pub(crate) struct SessionWatchdog {
    epoch: u64,
    request: Option<ConnectionRequest>,
    armed: bool,
    recovering: bool,
    attempts: usize,
    last_check: Option<Instant>,
    retry_at: Option<Instant>,
    connect_deadline: Option<Instant>,
    disconnect_deadline: Option<Instant>,
    probe_tx: Sender<ListenerProbeResult>,
    probe_rx: Receiver<ListenerProbeResult>,
    pending_probe: Option<PendingListenerProbe>,
}

impl SessionWatchdog {
    pub fn new() -> Self {
        let (probe_tx, probe_rx) = channel();
        Self {
            epoch: 0,
            request: None,
            armed: false,
            recovering: false,
            attempts: 0,
            last_check: None,
            retry_at: None,
            connect_deadline: None,
            disconnect_deadline: None,
            probe_tx,
            probe_rx,
            pending_probe: None,
        }
    }

    fn invalidate_probe(&mut self) {
        self.pending_probe = None;
        while self.probe_rx.try_recv().is_ok() {}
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
        self.invalidate_probe();
    }

    /// Update the recovery request after a live profile switch without
    /// disarming supervision or resetting the current session epoch.
    pub fn update_request(&mut self, request: ConnectionRequest) {
        self.request = Some(request);
        if self.armed {
            self.last_check = Some(Instant::now());
            self.invalidate_probe();
        }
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
        self.invalidate_probe();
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
        self.invalidate_probe();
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
        self.invalidate_probe();
    }

    pub fn is_recovering(&self) -> bool {
        self.recovering
    }

    /// Whether an unexpected engine `Disconnected` would start automatic
    /// recovery. The UI checks this before tearing down the session view so
    /// the monotonic SESSION TIME anchor survives the hand-off to recovery.
    pub fn would_recover_disconnect(&self, state: &AppState) -> bool {
        self.armed && self.request.is_some() && state.session_recovery_allowed()
    }

    /// Whether an engine `Failed` event will be followed by a watchdog retry.
    pub fn would_recover_failure(&self, state: &AppState) -> bool {
        self.request.is_some()
            && state.session_recovery_allowed()
            && (self.recovering || self.armed)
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
            let health = self
                .last_check
                .and_then(|last| last.checked_add(CHECK_INTERVAL));
            match (&self.pending_probe, health) {
                (Some(probe), Some(health)) => Some(
                    health.min(
                        probe
                            .started_at
                            .checked_add(LISTENER_PROBE_POLL)
                            .unwrap_or(health),
                    ),
                ),
                (Some(probe), None) => probe.started_at.checked_add(LISTENER_PROBE_POLL),
                (None, health) => health,
            }
        } else {
            None
        }
    }

    /// An armed session received `Disconnected` without a user stop.
    pub fn on_disconnected(&mut self, state: &mut AppState, engine: &mut EngineClient) -> bool {
        if engine.is_remote()
            || !self.armed
            || self.request.is_none()
            || !state.session_recovery_allowed()
        {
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
    pub fn on_route_failed(&mut self, state: &mut AppState, engine: &mut EngineClient) {
        if engine.is_remote() || self.request.is_none() || !state.session_recovery_allowed() {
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
    pub fn tick(&mut self, state: &mut AppState, engine: &mut EngineClient) {
        if engine.is_remote() || self.epoch == 0 {
            return;
        }
        let now = Instant::now();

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

        // Drain the bounded result channel. A result from an older session
        // epoch (or for a replaced listener port) is discarded.
        let mut probe_result = None;
        loop {
            match self.probe_rx.try_recv() {
                Ok(result) => probe_result = Some(result),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        if let Some(result) = probe_result
            && self
                .pending_probe
                .as_ref()
                .is_some_and(|pending| pending.epoch == result.epoch && pending.port == result.port)
        {
            self.pending_probe = None;
            if !result.alive && result.epoch == self.epoch && self.armed {
                self.begin_recovery(
                    state,
                    "[Watchdog] Local listener stopped — recovering connection...",
                );
                self.ensure_engine(engine);
                engine.disconnect();
                return;
            }
        }
        if self.pending_probe.as_ref().is_some_and(|pending| {
            now.saturating_duration_since(pending.started_at) >= LISTENER_PROBE_RESULT_DEADLINE
        }) {
            self.pending_probe = None;
        }

        let due = self
            .last_check
            .is_none_or(|last| now.saturating_duration_since(last) >= CHECK_INTERVAL);
        if !due || self.pending_probe.is_some() {
            return;
        }
        self.last_check = Some(now);

        // A wall-clock gap is not evidence of a dead tunnel: the OS may suspend
        // the process or coalesce timers while the upstream route is healthy.
        // Only the native engine supervisor decides upstream health, with an
        // active probe and a wake grace period. The desktop watchdog owns only
        // local supervisor/listener failures, which are immediately observable.
        if !engine.is_running() {
            self.begin_recovery(
                state,
                "[Watchdog] Engine supervisor stopped — recovering connection...",
            );
            self.ensure_engine(engine);
            engine.disconnect();
            return;
        }
        let port = state.active_listener_port();
        let epoch = self.epoch;
        let tx = self.probe_tx.clone();
        let spawn = std::thread::Builder::new()
            .name(String::from("netrust-listener-probe"))
            .spawn(move || {
                let alive = listener_alive(port);
                let _ = tx.send(ListenerProbeResult { epoch, port, alive });
            });
        if spawn.is_ok() {
            self.pending_probe = Some(PendingListenerProbe {
                epoch,
                port,
                started_at: now,
            });
        }
    }

    fn begin_recovery(&mut self, state: &mut AppState, message: &str) {
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.recovering = true;
        self.armed = false;
        self.attempts = 0;
        self.connect_deadline = None;
        self.retry_at = Some(Instant::now() + RECOVERY_DELAYS[0]);
        self.invalidate_probe();
        state.push_log(LogLevel::Warn, "WATCHDOG", message);
        state.notify(ToastKind::Warning, "Session stalled; reconnecting");
        crate::core::power::set_system_required(false);
        state.interrupt_connection_for_recovery();
    }

    fn service_recovery(&mut self, state: &mut AppState, engine: &mut EngineClient, now: Instant) {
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
        self.invalidate_probe();
        self.epoch = SESSION_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        // Recovery is over: this is now a real terminal disconnect, so the
        // user-session clock must stop instead of displaying stale uptime.
        state.mark_disconnected();
        state.push_log(
            LogLevel::Error,
            "WATCHDOG",
            format!(
                "Automatic recovery stopped after {MAX_RECOVERY_ATTEMPTS} attempts. Reconnect manually."
            ),
        );
        state.notify(ToastKind::Error, "Session recovery failed");
    }

    fn ensure_engine(&self, engine: &mut EngineClient) {
        if !engine.is_running() {
            engine.replace_local_engine();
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

    #[test]
    fn terminal_give_up_clears_the_session_clock() {
        let mut watchdog = SessionWatchdog::new();
        let mut state = AppState::new();
        state.mark_connected_on_port(1080);
        assert!(state.connected_since.is_some());
        watchdog.armed = true;
        watchdog.recovering = true;
        watchdog.give_up(&mut state);
        assert!(!watchdog.recovering);
        assert!(state.connected_since.is_none());
        assert_eq!(state.status, crate::models::ConnectionStatus::Disconnected);
        assert_eq!(state.session_duration(), Duration::ZERO);
    }
}
