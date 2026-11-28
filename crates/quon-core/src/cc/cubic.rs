//! Pure-Rust `#![no_std]` RFC 9438 CUBIC congestion controller with integer arithmetic and pacing.

use quon_buf::{DurationNs, InstantNs, PacingTime};

use super::{CongestionController, DEFAULT_MSS, mul_ratio};

const MIN_CWND_PACKETS: u64 = 2;
const INITIAL_CWND_PACKETS: u64 = 10;
const INITIAL_RTT_NS: u64 = 333_000_000;
const MAX_DT_MS: i128 = 3_600_000;

/// RFC 9438 CUBIC congestion controller (`#![no_std]`, zero floats, built-in EDT pacing).
#[derive(Debug, Clone)]
pub struct Cubic {
    mss: u64,
    cwnd: u64,
    ssthresh: u64,
    w_max: u64,
    w_last_max: u64,
    w_est: u64,
    k_ms: u64,
    epoch_start: Option<InstantNs>,
    recovery_end_time: Option<InstantNs>,
    srtt: DurationNs,
    reno_rem: u64,
    next_pacing_time: InstantNs,
    pacing_rate_bps: u64,
}

impl Default for Cubic {
    fn default() -> Self {
        Self::new(DEFAULT_MSS, InstantNs::ZERO)
    }
}

impl Cubic {
    /// Creates a new RFC 9438 CUBIC controller starting in Slow Start.
    #[must_use]
    pub fn new(mss: u64, now: InstantNs) -> Self {
        let mss = mss.max(1200);
        let cwnd = INITIAL_CWND_PACKETS * mss;
        let pacing_rate_bps = mul_ratio(cwnd * 2, 1_000_000_000, INITIAL_RTT_NS).max(mss * 10);
        Self {
            mss,
            cwnd,
            ssthresh: u64::MAX,
            w_max: cwnd,
            w_last_max: cwnd,
            w_est: cwnd,
            k_ms: 0,
            epoch_start: None,
            recovery_end_time: None,
            srtt: DurationNs::from_nanos(INITIAL_RTT_NS),
            reno_rem: 0,
            next_pacing_time: now,
            pacing_rate_bps,
        }
    }

    #[inline]
    fn min_cwnd(&self) -> u64 {
        MIN_CWND_PACKETS * self.mss
    }

    fn recompute_pacing(&mut self) {
        let srtt_ns = self.srtt.as_nanos().max(50_000);
        let gain_num = if self.cwnd < self.ssthresh { 200 } else { 125 };
        let scaled = mul_ratio(self.cwnd, gain_num, 100);
        self.pacing_rate_bps = mul_ratio(scaled, 1_000_000_000, srtt_ns).max(self.mss * 10);
    }

    fn enter_congestion_reduction(&mut self, now: InstantNs, bytes_in_flight: u64) {
        let _ = bytes_in_flight;
        if let Some(until) = self.recovery_end_time
            && now < until
        {
            return;
        }
        // RFC 9438 §4.7 fast convergence: if cwnd didn't even reach prior W_max, scale W_max down.
        if self.cwnd < self.w_last_max {
            self.w_last_max = self.cwnd;
            self.w_max = mul_ratio(self.cwnd, 85, 100).max(self.min_cwnd());
        } else {
            self.w_last_max = self.cwnd;
            self.w_max = self.cwnd;
        }
        self.ssthresh = mul_ratio(self.cwnd, 70, 100).max(self.min_cwnd());
        self.cwnd = self.ssthresh;
        self.w_est = self.cwnd;
        self.epoch_start = None;
        self.reno_rem = 0;
        self.recovery_end_time = Some(now.saturating_add(self.srtt));
        self.recompute_pacing();
    }

    fn cubic_window_at(&self, t_ms: u64) -> u64 {
        let dt_ms = ((t_ms as i128) - (self.k_ms as i128)).clamp(-MAX_DT_MS, MAX_DT_MS);
        let dt3 = dt_ms * dt_ms * dt_ms;
        // W_cubic(t) = W_max + 0.4 * MSS * ((t - K)^3 / 1000^3)
        let offset_bytes = (4i128 * i128::from(self.mss) * dt3) / 10_000_000_000i128;
        let target = i128::from(self.w_max).saturating_add(offset_bytes);
        if target <= i128::from(self.min_cwnd()) {
            self.min_cwnd()
        } else if target >= i128::from(u64::MAX) {
            u64::MAX
        } else {
            target as u64
        }
    }
}

impl CongestionController for Cubic {
    fn new_path(mss: u64, now: InstantNs) -> Self {
        Self::new(mss, now)
    }

    fn on_packet_sent(&mut self, _now: InstantNs, _bytes: u64) {}

    fn on_ack(
        &mut self,
        now: InstantNs,
        acked_bytes: u64,
        _bytes_in_flight: u64,
        rtt: DurationNs,
        _delivered_at_send: u64,
        _delivered_time_at_send: InstantNs,
    ) {
        if acked_bytes == 0 {
            return;
        }
        if !rtt.is_zero() {
            self.srtt = rtt;
        }

        if let Some(until) = self.recovery_end_time
            && now >= until
        {
            self.recovery_end_time = None;
        }

        if self.cwnd < self.ssthresh {
            self.cwnd = self.cwnd.saturating_add(acked_bytes);
            self.recompute_pacing();
            return;
        }

        let epoch = match self.epoch_start {
            Some(t) => t,
            None => {
                self.epoch_start = Some(now);
                self.w_est = self.cwnd;
                self.reno_rem = 0;
                self.k_ms = if self.cwnd < self.w_max {
                    let delta = self.w_max - self.cwnd;
                    let arg = (2_500_000_000u128 * u128::from(delta)) / u128::from(self.mss);
                    icbrt_u64(arg)
                } else {
                    self.w_max = self.cwnd;
                    0
                };
                now
            }
        };

        let elapsed_ms = now.saturating_duration_since(epoch).as_nanos() / 1_000_000;
        let rtt_ms = self.srtt.as_nanos() / 1_000_000;
        let w_cubic_next = self.cubic_window_at(elapsed_ms.saturating_add(rtt_ms));

        // RFC 9438 §4.3 TCP-friendly window estimate with remainder preservation.
        let den = u128::from(17u64) * u128::from(self.cwnd.max(self.mss));
        let num = u128::from(9u64) * u128::from(acked_bytes) * u128::from(self.mss)
            + u128::from(self.reno_rem);
        self.w_est = self.w_est.saturating_add((num / den) as u64);
        self.reno_rem = (num % den) as u64;

        let target = w_cubic_next.max(self.w_est);
        if target > self.cwnd {
            let gap = target - self.cwnd;
            let step = ((u128::from(gap) * u128::from(acked_bytes)) / u128::from(self.cwnd))
                .max(1)
                .min(u128::from(acked_bytes)) as u64;
            self.cwnd = self.cwnd.saturating_add(step);
        }
        self.recompute_pacing();
    }

    fn on_loss(&mut self, now: InstantNs, lost_bytes: u64, bytes_in_flight: u64) {
        if lost_bytes > 0 {
            self.enter_congestion_reduction(now, bytes_in_flight);
        }
    }

    fn on_ecn_ce(&mut self, now: InstantNs, ce_delta: u64, bytes_in_flight: u64) {
        if ce_delta > 0 {
            self.enter_congestion_reduction(now, bytes_in_flight);
        }
    }

    fn cwnd(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate_bps
    }

    fn schedule_tx_time(&mut self, now: InstantNs, packet_bytes: u64) -> PacingTime {
        let tx_time = self.next_pacing_time.max(now);
        let serialization_ns = if self.pacing_rate_bps == 0 {
            0
        } else {
            ((u128::from(packet_bytes) * 1_000_000_000u128) / u128::from(self.pacing_rate_bps))
                .min(u128::from(u64::MAX)) as u64
        };
        let next = tx_time.saturating_add(DurationNs::from_nanos(serialization_ns));
        self.next_pacing_time = if tx_time > now {
            next
        } else {
            now.saturating_add(DurationNs::from_nanos(serialization_ns))
        };
        PacingTime::at(tx_time)
    }
}

/// Exact integer floor cube root $\lfloor \sqrt[3]{n} \rfloor$ in `#![no_std]` with zero floats.
#[must_use]
pub(crate) fn icbrt_u64(n: u128) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut lo = 0u128;
    let mut hi = (1u128 << 42).min(n);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let cube = mid.saturating_mul(mid).saturating_mul(mid);
        if cube <= n {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icbrt_exact_and_large_values() {
        assert_eq!(icbrt_u64(0), 0);
        assert_eq!(icbrt_u64(1), 1);
        assert_eq!(icbrt_u64(27), 3);
        assert_eq!(icbrt_u64(26), 2);
        assert_eq!(icbrt_u64(250_000_000_000), 6299);
    }

    #[test]
    fn cubic_slow_start_loss_reduction_and_concave_recovery() {
        let mut cubic = Cubic::new(1200, InstantNs::ZERO);
        let initial = cubic.cwnd();
        cubic.on_ack(
            InstantNs::from_millis(20),
            2400,
            initial,
            DurationNs::from_millis(20),
            0,
            InstantNs::ZERO,
        );
        assert_eq!(cubic.cwnd(), initial + 2400);

        // Loss event reduces cwnd to 0.7 * W_max and suppresses duplicate reduction within 1 RTT.
        let before_loss = cubic.cwnd();
        cubic.on_loss(InstantNs::from_millis(21), 1200, before_loss);
        let reduced = cubic.cwnd();
        assert_eq!(reduced, (before_loss * 70) / 100);

        cubic.on_ecn_ce(InstantNs::from_millis(25), 1, reduced);
        assert_eq!(cubic.cwnd(), reduced);

        // Recovery across RTTs expands cwnd back toward W_max.
        for i in 1..=20u64 {
            cubic.on_ack(
                InstantNs::from_millis(45 + i * 20),
                12_000,
                reduced,
                DurationNs::from_millis(20),
                0,
                InstantNs::ZERO,
            );
        }
        assert!(cubic.cwnd() > reduced);
    }
}
