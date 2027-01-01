//! Reset-safe application-lifetime traffic accumulator.
//!
//! The active route exposes monotonic session/worker counters. This module
//! folds those cumulative counters into an app-lifetime total plus a
//! per-profile breakdown on the existing traffic telemetry tick, so no extra
//! polling thread or timer is introduced.
//!
//! Lifetime totals survive disconnect, reconnect, profile hot-switching, and
//! UI close-to-tray; only a full process exit starts a fresh accumulator.

use std::collections::BTreeMap;

use crate::models::{LifetimeTrafficSnapshot, ProfileTraffic};

/// Pure accumulator for app-lifetime RX/TX bytes and per-profile usage.
#[derive(Clone, Debug, Default)]
pub struct LifetimeTrafficAccumulator {
    rx_bytes: u64,
    tx_bytes: u64,
    profiles: BTreeMap<u64, (u64, u64)>,
    active_profile_id: Option<u64>,
    baseline_rx: u64,
    baseline_tx: u64,
}

impl LifetimeTrafficAccumulator {
    /// Start a new session or reconnect for `profile_id`.
    ///
    /// The route counters restart with a new session, so the delta baseline is
    /// reset to zero while the lifetime totals and per-profile entries stay.
    pub fn start_session(&mut self, profile_id: u64) {
        self.active_profile_id = Some(profile_id);
        self.reset_baseline();
    }

    /// Bind the accumulator to the replacement profile after a hot switch.
    ///
    /// Callers flush the final counters of the previous profile with
    /// [`Self::observe`] (or `end_session`) before switching; the new route's
    /// counters start from zero, so the new profile's baseline resets too.
    pub fn switch_profile(&mut self, profile_id: u64) {
        self.active_profile_id = Some(profile_id);
        self.reset_baseline();
    }

    /// End the active session (clean disconnect or route teardown).
    ///
    /// Only the delta baseline and active profile binding are cleared. The
    /// lifetime total and every per-profile entry are preserved.
    pub fn end_session(&mut self) {
        self.active_profile_id = None;
        self.reset_baseline();
    }

    /// Drop the delta baseline without touching lifetime totals.
    pub fn reset_baseline(&mut self) {
        self.baseline_rx = 0;
        self.baseline_tx = 0;
    }

    /// Fold one cumulative route counter sample into the lifetime totals.
    ///
    /// `new_rx` is downloaded bytes and `new_tx` is uploaded bytes. When a
    /// worker or connection restarts and reports a smaller counter than the
    /// previous sample, the fresh counter value is treated as the delta so an
    /// unsigned underflow, subtraction, or double-count is impossible.
    pub fn observe(&mut self, new_rx: u64, new_tx: u64) {
        let Some(profile_id) = self.active_profile_id else {
            return;
        };
        let delta_rx = if new_rx >= self.baseline_rx {
            new_rx - self.baseline_rx
        } else {
            new_rx
        };
        let delta_tx = if new_tx >= self.baseline_tx {
            new_tx - self.baseline_tx
        } else {
            new_tx
        };
        self.rx_bytes = self.rx_bytes.saturating_add(delta_rx);
        self.tx_bytes = self.tx_bytes.saturating_add(delta_tx);
        let entry = self.profiles.entry(profile_id).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(delta_rx);
        entry.1 = entry.1.saturating_add(delta_tx);
        self.baseline_rx = new_rx;
        self.baseline_tx = new_tx;
    }

    /// Serializable snapshot ordered deterministically by profile id.
    pub fn snapshot(&self) -> LifetimeTrafficSnapshot {
        LifetimeTrafficSnapshot {
            rx_bytes: self.rx_bytes,
            tx_bytes: self.tx_bytes,
            profiles: self
                .profiles
                .iter()
                .map(|(&profile_id, &(rx_bytes, tx_bytes))| ProfileTraffic {
                    profile_id,
                    rx_bytes,
                    tx_bytes,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetime_accumulator_preserves_totals_across_switch_disconnect_and_counter_reset() {
        let mut lifetime = LifetimeTrafficAccumulator::default();

        // Connect on Profile A and accrue traffic.
        lifetime.start_session(1);
        lifetime.observe(0, 0);
        lifetime.observe(1_000, 200);

        // Last sample before a hot switch still belongs to Profile A.
        lifetime.observe(1_500, 300);
        lifetime.switch_profile(2);
        // The replacement route starts with fresh zeroed counters.
        lifetime.observe(0, 0);
        lifetime.observe(800, 100);
        lifetime.observe(1_000, 150);

        // Clean disconnect keeps every byte in the app-lifetime totals.
        lifetime.end_session();
        let after_disconnect = lifetime.snapshot();
        assert_eq!(after_disconnect.rx_bytes, 2_500);
        assert_eq!(after_disconnect.tx_bytes, 450);

        // Reconnect on Profile A; route counters restart from zero.
        lifetime.start_session(1);
        lifetime.observe(0, 0);
        lifetime.observe(400, 50);

        // A worker/connection restarts and reports a smaller counter. The
        // fresh value is the delta, never a subtraction or a dropped sample.
        lifetime.observe(250, 10);
        lifetime.end_session();

        let snapshot = lifetime.snapshot();
        assert_eq!(snapshot.rx_bytes, 3_150);
        assert_eq!(snapshot.tx_bytes, 510);
        assert_eq!(
            snapshot.profiles,
            vec![
                ProfileTraffic {
                    profile_id: 1,
                    rx_bytes: 2_150,
                    tx_bytes: 360,
                },
                ProfileTraffic {
                    profile_id: 2,
                    rx_bytes: 1_000,
                    tx_bytes: 150,
                },
            ]
        );
        // Repeating the snapshot never mutates or double-counts totals.
        assert_eq!(lifetime.snapshot(), snapshot);
    }

    #[test]
    fn hot_switch_attributes_post_switch_bytes_only_to_the_new_profile() {
        let mut lifetime = LifetimeTrafficAccumulator::default();
        lifetime.start_session(10);
        lifetime.observe(128, 32);
        // Flush the old profile at the switch boundary and reset counters.
        lifetime.observe(192, 64);
        lifetime.switch_profile(20);
        lifetime.observe(64, 16);

        let snapshot = lifetime.snapshot();
        assert_eq!(snapshot.rx_bytes, 256);
        assert_eq!(snapshot.tx_bytes, 80);
        assert_eq!(snapshot.profiles.len(), 2);
        assert_eq!(
            snapshot.profiles[0],
            ProfileTraffic {
                profile_id: 10,
                rx_bytes: 192,
                tx_bytes: 64,
            }
        );
        assert_eq!(
            snapshot.profiles[1],
            ProfileTraffic {
                profile_id: 20,
                rx_bytes: 64,
                tx_bytes: 16,
            }
        );
    }

    #[test]
    fn zero_counter_reset_adds_zero_and_keeps_prior_usage() {
        let mut lifetime = LifetimeTrafficAccumulator::default();
        lifetime.start_session(7);
        lifetime.observe(500, 40);
        // A sudden reservation of the counter to zero is a reset with 0 new bytes.
        lifetime.observe(0, 0);
        // Later progress under the restarted worker accumulates normally.
        lifetime.observe(300, 25);
        let snapshot = lifetime.snapshot();
        assert_eq!(snapshot.rx_bytes, 800);
        assert_eq!(snapshot.tx_bytes, 65);
        assert_eq!(
            snapshot.profiles,
            vec![ProfileTraffic {
                profile_id: 7,
                rx_bytes: 800,
                tx_bytes: 65,
            }]
        );
    }

    #[test]
    fn snapshot_serde_roundtrip_preserves_totals_and_profiles() {
        let snapshot = LifetimeTrafficSnapshot {
            rx_bytes: 70_100_000,
            tx_bytes: 64_100_000,
            profiles: vec![
                ProfileTraffic {
                    profile_id: 1,
                    rx_bytes: 40_000_000,
                    tx_bytes: 34_000_000,
                },
                ProfileTraffic {
                    profile_id: 2,
                    rx_bytes: 30_100_000,
                    tx_bytes: 30_100_000,
                },
            ],
        };
        let json = serde_json::to_string(&snapshot).expect("serialize");
        let decoded: LifetimeTrafficSnapshot = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.combined_bytes(), 134_200_000);
    }
}
