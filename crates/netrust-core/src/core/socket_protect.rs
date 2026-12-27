//! Outbound socket protection hook for mobile VPN hosts.
//!
//! A desktop tunnel reaches the physical network directly, so every socket the
//! engine opens is already outside the TUN. Android is different: once
//! `VpnService` installs the VPN, an unguarded engine socket can be routed back
//! into the VPN and loop through the tunnel that owns it. The host must call
//! `VpnService.protect(fd)` on each outbound descriptor before `connect`.
//!
//! This module keeps that platform call injectable without a JNI dependency in
//! the engine: an embedder installs one [`SocketProtector`] at startup and the
//! engine consults it around every socket it creates itself (direct dials,
//! proxy-control connections, host checks, and the QUIC/DNS socket). Protocol
//! transports that own their sockets internally stay outside this hook and are
//! documented at their call sites.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

/// Protects an outbound socket from the VPN routing table.
///
/// The implementation is expected to forward to `VpnService.protect(fd)` and
/// report whether the platform accepted the descriptor.
pub trait SocketProtector: Send + Sync {
    /// Protect `fd`; `false` means the platform refused it.
    fn protect_fd(&self, fd: i32) -> bool;

    /// Best-effort bind to the live physical `Network`. Hosts that do not
    /// implement per-network binding keep the default success result.
    fn bind_fd(&self, _fd: i32) -> bool {
        true
    }
}

/// Desktop default: sockets are already outside any tunnel.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSocketProtector;

impl SocketProtector for NoopSocketProtector {
    fn protect_fd(&self, _fd: i32) -> bool {
        true
    }
}

static PROTECTOR: OnceLock<Arc<dyn SocketProtector>> = OnceLock::new();
static PROTECT_FAILURES: AtomicU64 = AtomicU64::new(0);
static BIND_FAILURES: AtomicU64 = AtomicU64::new(0);
/// 0 = not attempted/skipped, 1 = bound, 2 = bind failed.
static LAST_BIND: AtomicU8 = AtomicU8::new(0);

tokio::task_local! {
    /// Per-dial bind outcome so concurrent dials do not overwrite each
    /// other's diagnostic state.
    static DIAL_BIND_OUTCOME: Arc<AtomicU8>;
}

/// Run `future` with a fresh per-dial bind-outcome slot.
pub(crate) async fn with_dial_bind_outcome<F: std::future::Future>(future: F) -> F::Output {
    DIAL_BIND_OUTCOME
        .scope(Arc::new(AtomicU8::new(0)), future)
        .await
}

/// Capture the current per-dial slot for a spawned child task.
pub(crate) fn current_dial_bind_outcome() -> Option<Arc<AtomicU8>> {
    DIAL_BIND_OUTCOME
        .try_with(|outcome| Arc::clone(outcome))
        .ok()
}

/// Run `future` with an inherited per-dial slot, or without one.
pub(crate) async fn scope_dial_bind_outcome<F: std::future::Future>(
    outcome: Option<Arc<AtomicU8>>,
    future: F,
) -> F::Output {
    match outcome {
        Some(outcome) => DIAL_BIND_OUTCOME.scope(outcome, future).await,
        None => future.await,
    }
}

fn record_bind_outcome(value: u8) {
    if DIAL_BIND_OUTCOME
        .try_with(|outcome| outcome.store(value, Ordering::Relaxed))
        .is_err()
    {
        LAST_BIND.store(value, Ordering::Relaxed);
    }
}

/// Install the process-wide protector.
///
/// Returns `false` when a protector is already installed; the first one wins so
/// an embedder cannot swap the hook while connections are in flight.
pub fn install_socket_protector(protector: Arc<dyn SocketProtector>) -> bool {
    PROTECTOR.set(protector).is_ok()
}

/// The installed protector, if the host installed one.
pub fn socket_protector() -> Option<&'static Arc<dyn SocketProtector>> {
    PROTECTOR.get()
}

/// Whether an injected protector is active.
pub fn protection_enabled() -> bool {
    PROTECTOR.get().is_some()
}

/// Protect one raw descriptor before it starts routing traffic.
///
/// Without an installed protector this is a no-op success; the no-op
/// [`NoopSocketProtector`] is equivalent to leaving the socket alone.
pub fn protect_fd(fd: i32) -> std::io::Result<()> {
    let result = protect_with(PROTECTOR.get().map(|protector| protector.as_ref()), fd);
    if result.is_err() {
        PROTECT_FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    result
}

/// Count of host protector rejections in this process (diagnostics only).
pub fn protect_failure_count() -> u64 {
    PROTECT_FAILURES.load(Ordering::Relaxed)
}

/// Count of best-effort physical-network bind rejections (diagnostics only).
pub fn bind_failure_count() -> u64 {
    BIND_FAILURES.load(Ordering::Relaxed)
}

/// Reset per-session socket-protection diagnostics on route start.
pub(crate) fn reset_session_counters() {
    PROTECT_FAILURES.store(0, Ordering::Relaxed);
    BIND_FAILURES.store(0, Ordering::Relaxed);
    LAST_BIND.store(0, Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn seed_session_counters_for_test() {
    PROTECT_FAILURES.fetch_add(1, Ordering::Relaxed);
    BIND_FAILURES.fetch_add(1, Ordering::Relaxed);
    LAST_BIND.store(1, Ordering::Relaxed);
}

/// Outcome of the most recent best-effort physical-network bind attempt.
pub fn last_bind_outcome() -> &'static str {
    let value = DIAL_BIND_OUTCOME
        .try_with(|outcome| outcome.load(Ordering::Relaxed))
        .unwrap_or_else(|_| LAST_BIND.load(Ordering::Relaxed));
    match value {
        1 => "ok",
        2 => "fail",
        _ => "skip",
    }
}

/// Apply one protector decision. Keeping this pure lets the fail-closed
/// contract be tested without installing a process-wide hook.
fn protect_with(protector: Option<&dyn SocketProtector>, fd: i32) -> std::io::Result<()> {
    match protector {
        Some(protector) if !protector.protect_fd(fd) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("the socket protector rejected file descriptor {fd}"),
        )),
        _ => Ok(()),
    }
}

/// Protect a socket that has not started connecting yet.
///
/// Fails closed: on Android an unprotected socket would loop back into the
/// TUN, so a rejected descriptor is an error rather than a silent bypass.
#[cfg(unix)]
pub(crate) fn guard_socket<S: std::os::fd::AsRawFd + ?Sized>(socket: &S) -> std::io::Result<()> {
    let fd = socket.as_raw_fd();
    if let Err(error) = protect_fd(fd) {
        record_bind_outcome(0);
        return Err(error);
    }
    // Protection only bypasses the VPN routing table. On dual-SIM / VoLTE
    // devices the descriptor can still inherit a stale interface without a
    // route, so pin it to the live physical Network as a best-effort step.
    match PROTECTOR.get() {
        Some(protector) if protector.bind_fd(fd) => {
            record_bind_outcome(1);
        }
        Some(_) => {
            record_bind_outcome(2);
            BIND_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        None => {
            record_bind_outcome(0);
        }
    }
    Ok(())
}

/// Non-Unix platforms have no file descriptors to protect.
#[cfg(not(unix))]
pub(crate) fn guard_socket<S: ?Sized>(_socket: &S) -> std::io::Result<()> {
    record_bind_outcome(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_protector_accepts_every_descriptor() {
        let protector = NoopSocketProtector;
        assert!(protector.protect_fd(-1));
        assert!(protector.protect_fd(0));
        assert!(protector.protect_fd(i32::MAX));
    }

    #[test]
    fn unprotected_fd_is_accepted() {
        // No host installed a protector in this test binary.
        assert!(protect_fd(7).is_ok());
        assert!(protect_with(None, 7).is_ok());
    }

    /// Rejects one descriptor, accepting everything else.
    struct Rejecting(i32);

    impl SocketProtector for Rejecting {
        fn protect_fd(&self, fd: i32) -> bool {
            fd != self.0
        }
    }

    #[test]
    fn a_rejected_descriptor_fails_closed() {
        let protector = Rejecting(9);
        assert!(super::protect_with(Some(&protector), 8).is_ok());
        let error = super::protect_with(Some(&protector), 9).expect_err("rejected fd");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains('9'));
    }

    #[test]
    fn an_accepting_protector_leaves_the_socket_alone() {
        assert!(super::protect_with(Some(&NoopSocketProtector), 5).is_ok());
    }

    struct BindRecorder {
        protected: std::sync::atomic::AtomicUsize,
        bound: std::sync::atomic::AtomicUsize,
    }

    impl SocketProtector for BindRecorder {
        fn protect_fd(&self, _fd: i32) -> bool {
            self.protected.fetch_add(1, Ordering::Relaxed);
            true
        }

        fn bind_fd(&self, _fd: i32) -> bool {
            self.bound.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    #[test]
    fn default_bind_is_best_effort_and_custom_bind_is_reported() {
        let recorder = BindRecorder {
            protected: std::sync::atomic::AtomicUsize::new(0),
            bound: std::sync::atomic::AtomicUsize::new(0),
        };
        assert!(recorder.protect_fd(3));
        assert!(recorder.bind_fd(3));
        assert_eq!(recorder.protected.load(Ordering::Relaxed), 1);
        assert_eq!(recorder.bound.load(Ordering::Relaxed), 1);
        assert!(NoopSocketProtector.bind_fd(3));
    }

    #[cfg(unix)]
    #[test]
    fn guard_without_protector_reports_skipped_bind() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("unix socket pair");
        assert!(guard_socket(&socket).is_ok());
        assert_eq!(last_bind_outcome(), "skip");
    }

    #[tokio::test]
    async fn per_dial_bind_outcome_is_task_local_and_inheritable() {
        let (outcome, inherited) = with_dial_bind_outcome(async {
            record_bind_outcome(2);
            (last_bind_outcome(), current_dial_bind_outcome())
        })
        .await;
        assert_eq!(outcome, "fail");
        let inherited = inherited.expect("task-local slot present");
        let child = scope_dial_bind_outcome(Some(inherited), async {
            record_bind_outcome(1);
            last_bind_outcome()
        })
        .await;
        assert_eq!(child, "ok");
    }

    #[tokio::test]
    async fn interleaved_dials_and_spawned_legs_keep_bind_outcomes_isolated() {
        let first = async {
            record_bind_outcome(1);
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            last_bind_outcome()
        };
        let second = async {
            record_bind_outcome(2);
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            last_bind_outcome()
        };
        let (one, two) = tokio::join!(
            with_dial_bind_outcome(first),
            with_dial_bind_outcome(second)
        );
        assert_eq!(one, "ok");
        assert_eq!(two, "fail");

        // Mirror race_addresses: spawned JoinSet legs inherit the parent slot
        // explicitly via scope_dial_bind_outcome.
        let raced = with_dial_bind_outcome(async {
            assert_eq!(last_bind_outcome(), "skip");
            let slot = current_dial_bind_outcome();
            let mut legs = tokio::task::JoinSet::new();
            for index in 0..4 {
                let inherited = slot.clone();
                legs.spawn(scope_dial_bind_outcome(inherited, async move {
                    tokio::time::sleep(std::time::Duration::from_millis(4 * (index + 1))).await;
                    record_bind_outcome(2);
                }));
            }
            while let Some(joined) = legs.join_next().await {
                joined.expect("race leg");
            }
            last_bind_outcome()
        })
        .await;
        assert_eq!(raced, "fail");
        assert_eq!(
            with_dial_bind_outcome(async { last_bind_outcome() }).await,
            "skip"
        );
    }
}
