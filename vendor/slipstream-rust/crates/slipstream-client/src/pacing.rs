use slipstream_ffi::picoquic::picoquic_path_quality_t;

// Pacing gain tuning for the poll-based pacing loop.
const PACING_GAIN_BASE: f64 = 1.0;
const PACING_GAIN_PROBE: f64 = 1.25;
const PACING_GAIN_EPSILON: f64 = 0.05;

/// DNS query window used before any response or loss has been observed.
pub(crate) const DNS_AIMD_INITIAL_WINDOW: usize = 8;
/// Never stop polling entirely: two queries keep the resolver path warm.
pub(crate) const DNS_AIMD_MIN_WINDOW: usize = 2;
/// Cap burst-driven growth so a fast resolver is not flooded either.
pub(crate) const DNS_AIMD_MAX_WINDOW: usize = 32;

/// Additive-increase / multiplicative-decrease window for poll queries that
/// are in flight on one resolver path.
///
/// A recursive resolver rate-limits when it sees too many simultaneous
/// queries. Growing by one query per window of clean responses is deliberately
/// gentle; halving on a timeout backs off in one step. The window is also the
/// hard ceiling for response-triggered follow-up polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsAimdWindow {
    window: usize,
    responses_since_increase: usize,
}

impl Default for DnsAimdWindow {
    fn default() -> Self {
        Self {
            window: DNS_AIMD_INITIAL_WINDOW,
            responses_since_increase: 0,
        }
    }
}

impl DnsAimdWindow {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn window(self) -> usize {
        self.window
    }

    /// Record one clean DNS response and grow the window by one query after a
    /// full window of successes (roughly one additive increase per RTT).
    pub(crate) fn on_response(&mut self) -> usize {
        self.responses_since_increase = self.responses_since_increase.saturating_add(1);
        if self.responses_since_increase >= self.window {
            self.responses_since_increase = 0;
            self.window = (self.window + 1).min(DNS_AIMD_MAX_WINDOW);
        }
        self.window
    }

    /// Halve the window after a timeout or path loss, never below the floor.
    pub(crate) fn on_loss(&mut self) -> usize {
        self.responses_since_increase = 0;
        self.window = (self.window / 2).max(DNS_AIMD_MIN_WINDOW);
        self.window
    }

    /// Queries this path may still send before it reaches the window.
    pub(crate) fn available(self, in_flight: usize) -> usize {
        self.window.saturating_sub(in_flight)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PacingBudgetSnapshot {
    pub(crate) pacing_rate: u64,
    pub(crate) qps: f64,
    pub(crate) gain: f64,
    pub(crate) target_inflight: usize,
}

pub(crate) struct PacingPollBudget {
    payload_bytes: f64,
    mtu: u32,
    last_pacing_rate: u64,
}

impl PacingPollBudget {
    pub(crate) fn new(mtu: u32) -> Self {
        debug_assert!(mtu > 0, "PacingPollBudget::new expects MTU > 0");
        Self {
            payload_bytes: mtu.max(1) as f64,
            mtu,
            last_pacing_rate: 0,
        }
    }

    pub(crate) fn target_inflight(
        &mut self,
        quality: &picoquic_path_quality_t,
        rtt_proxy_us: u64,
    ) -> PacingBudgetSnapshot {
        let pacing_rate = quality.pacing_rate;
        let rtt_seconds = (self.derive_rtt_us(quality.rtt, rtt_proxy_us) as f64) / 1_000_000.0;
        if pacing_rate == 0 {
            let target_inflight = cwnd_target_polls(quality.cwin, self.mtu);
            let qps = target_inflight as f64 / rtt_seconds;
            self.last_pacing_rate = 0;
            return PacingBudgetSnapshot {
                pacing_rate,
                qps,
                gain: PACING_GAIN_BASE,
                target_inflight,
            };
        }

        let gain = self.next_gain(pacing_rate);
        let qps = (pacing_rate as f64 / self.payload_bytes) * gain;
        let target_inflight = (qps * rtt_seconds).ceil().min(usize::MAX as f64) as usize;

        PacingBudgetSnapshot {
            pacing_rate,
            qps,
            gain,
            target_inflight,
        }
    }

    fn derive_rtt_us(&self, rtt_us: u64, rtt_proxy_us: u64) -> u64 {
        let candidate = if rtt_us > 0 { rtt_us } else { rtt_proxy_us };
        // Clamp to 1us to avoid divide-by-zero when RTT is unknown.
        candidate.max(1)
    }

    fn next_gain(&mut self, pacing_rate: u64) -> f64 {
        let gain =
            if pacing_rate as f64 > (self.last_pacing_rate as f64) * (1.0 + PACING_GAIN_EPSILON) {
                PACING_GAIN_PROBE
            } else {
                PACING_GAIN_BASE
            };
        self.last_pacing_rate = pacing_rate;
        gain
    }
}

pub(crate) fn cwnd_target_polls(cwin: u64, mtu: u32) -> usize {
    debug_assert!(mtu > 0, "mtu must be > 0");
    let mtu = mtu as u64;
    if mtu == 0 {
        return 0;
    }
    let target = cwin.saturating_add(mtu - 1) / mtu;
    usize::try_from(target).unwrap_or(usize::MAX)
}

pub(crate) fn inflight_packet_estimate(bytes_in_transit: u64, mtu: u32) -> usize {
    debug_assert!(mtu > 0, "mtu must be > 0");
    let mtu = mtu as u64;
    if mtu == 0 {
        return 0;
    }
    let packets = bytes_in_transit.saturating_add(mtu - 1) / mtu;
    if packets > usize::MAX as u64 {
        usize::MAX
    } else {
        packets as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimd_grows_additively_per_window_of_responses() {
        let mut window = DnsAimdWindow::new();
        assert_eq!(window.window(), DNS_AIMD_INITIAL_WINDOW);
        for _ in 1..DNS_AIMD_INITIAL_WINDOW {
            assert_eq!(window.on_response(), DNS_AIMD_INITIAL_WINDOW);
        }
        assert_eq!(window.on_response(), DNS_AIMD_INITIAL_WINDOW + 1);
        assert_eq!(window.window(), DNS_AIMD_INITIAL_WINDOW + 1);
    }

    #[test]
    fn aimd_halves_on_loss_and_respects_the_floor() {
        let mut window = DnsAimdWindow::new();
        assert_eq!(window.on_loss(), DNS_AIMD_INITIAL_WINDOW / 2);
        while window.window() > DNS_AIMD_MIN_WINDOW {
            window.on_loss();
        }
        assert_eq!(window.on_loss(), DNS_AIMD_MIN_WINDOW);
        assert_eq!(window.on_loss(), DNS_AIMD_MIN_WINDOW);
    }

    #[test]
    fn aimd_never_exceeds_the_maximum_and_counts_available_capacity() {
        let mut window = DnsAimdWindow::new();
        for _ in 0..(DNS_AIMD_MAX_WINDOW * DNS_AIMD_MAX_WINDOW) {
            window.on_response();
        }
        assert_eq!(window.window(), DNS_AIMD_MAX_WINDOW);
        assert_eq!(window.available(0), DNS_AIMD_MAX_WINDOW);
        assert_eq!(window.available(DNS_AIMD_MAX_WINDOW - 1), 1);
        assert_eq!(window.available(DNS_AIMD_MAX_WINDOW), 0);
        assert_eq!(window.available(usize::MAX), 0);
    }
}
