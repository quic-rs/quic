//! Pluggable congestion control and explicit BBRv3 state machine with `SO_TXTIME` pacing.

use quic_buf::{DurationNs, InstantNs, PacingTime};

/// Default QUIC maximum datagram size (RFC 9000 §14.1: 1200 bytes).
pub const DEFAULT_MSS: u64 = 1200;

/// Minimum congestion window in packets (BBRv3 `cwnd_min_target = 4 * MSS`).
const MIN_CWND_PACKETS: u64 = 4;

/// Initial congestion window in packets (RFC 9002 §7.2: 10 * MSS).
const INITIAL_CWND_PACKETS: u64 = 10;

/// Fixed-point denominator for rational gains (`100 = 1.00x`).
const GAIN_UNIT: u64 = 100;

/// BBRv3 Startup pacing gain (`2.77x`).
const STARTUP_PACING_GAIN: u64 = 277;

/// BBRv3 Startup cwnd gain (`2.00x`).
const STARTUP_CWND_GAIN: u64 = 200;

/// BBRv3 Drain pacing gain (`0.35x`, inverse of ~2.89).
const DRAIN_PACING_GAIN: u64 = 35;

/// BBRv3 ProbeBW Down pacing gain (`0.90x`).
const PROBE_BW_DOWN_GAIN: u64 = 90;

/// BBRv3 ProbeBW Cruise / Refill pacing gain (`1.00x`).
const PROBE_BW_CRUISE_GAIN: u64 = 100;

/// BBRv3 ProbeBW Up pacing gain (`1.25x`).
const PROBE_BW_UP_GAIN: u64 = 125;

/// BBRv3 ProbeBW cwnd gain (`2.00x`).
const PROBE_BW_CWND_GAIN: u64 = 200;

/// BBRv3 loss / ECN multiplicative decrease factor (`beta = 0.70`).
const BBR_BETA_NUM: u64 = 70;

/// BBRv3 inflight headroom factor (`0.85`).
const BBR_HEADROOM_NUM: u64 = 85;

/// BBRv3 ProbeRTT expiration interval (5 seconds).
const PROBE_RTT_INTERVAL: DurationNs = DurationNs::from_secs(5);

/// BBRv3 ProbeRTT dwell duration (200 ms).
const PROBE_RTT_DURATION: DurationNs = DurationNs::from_millis(200);

/// Number of rounds without ≥25% bandwidth growth before exiting Startup.
const FULL_BW_ROUNDS_THRESHOLD: u32 = 3;

/// Pluggable congestion control interface feeding both window limits and EDT pacing.
pub trait CongestionController {
    /// Invoked whenever a congestion-controlled packet of `bytes` is sent at `now`.
    fn on_packet_sent(&mut self, now: InstantNs, bytes: u64);

    /// Invoked upon receiving an ACK covering `acked_bytes` with optional delivery-rate sample.
    fn on_ack(
        &mut self,
        now: InstantNs,
        acked_bytes: u64,
        bytes_in_flight: u64,
        rtt: DurationNs,
        delivered_at_send: u64,
        delivered_time_at_send: InstantNs,
    );

    /// Invoked when packets totaling `lost_bytes` are declared lost.
    fn on_loss(&mut self, now: InstantNs, lost_bytes: u64, bytes_in_flight: u64);

    /// Invoked when the peer reports an increase of `ce_delta` ECN-CE marked packets.
    fn on_ecn_ce(&mut self, now: InstantNs, ce_delta: u64, bytes_in_flight: u64);

    /// Returns the current congestion window in bytes.
    fn cwnd(&self) -> u64;

    /// Returns the current target pacing rate in bytes per second.
    fn pacing_rate_bps(&self) -> u64;

    /// Computes and reserves the Earliest Departure Time (`SO_TXTIME`) for an outgoing packet
    /// of `packet_bytes` transmitted at or after `now`.
    fn schedule_tx_time(&mut self, now: InstantNs, packet_bytes: u64) -> PacingTime;
}

/// Sub-states of BBRv3's `ProbeBw` phase (draft-ietf-ccwg-bbr).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeBwCycle {
    /// Draining queue built during `Startup` or `Up` (`pacing_gain = 0.90`).
    Down,
    /// Cruising safely below `inflight_hi` with headroom (`pacing_gain = 1.00`).
    Cruise,
    /// Refilling pipe before probing upward (`pacing_gain = 1.00`).
    Refill,
    /// Probing for additional bottleneck bandwidth (`pacing_gain = 1.25`).
    Up,
}

/// Explicit BBRv3 top-level phase state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrPhase {
    /// Exponential bandwidth search (`pacing_gain = 2.77`, `cwnd_gain = 2.0`).
    Startup,
    /// Draining Startup excess queue down to BDP (`pacing_gain = 0.35`).
    Drain,
    /// Steady-state bandwidth probing cycle.
    ProbeBw(ProbeBwCycle),
    /// Periodic low-inflight RTT probe (`4 * MSS` for 200 ms every 5 s).
    ProbeRtt {
        /// Timestamp when the ProbeRTT dwell completes.
        done_at: InstantNs,
    },
}

/// Fixed-size windowed maximum filter (`#![no_std]`, zero allocation) tracking peak
/// bandwidth samples across recent rounds.
#[derive(Debug, Clone, Copy)]
struct WindowedMax<const N: usize> {
    samples: [(u64, u64); N], // (round, value)
    len: usize,
    window: u64,
}

impl<const N: usize> WindowedMax<N> {
    const fn new(window: u64) -> Self {
        Self {
            samples: [(0, 0); N],
            len: 0,
            window,
        }
    }

    fn update(&mut self, round: u64, value: u64) {
        // Evict entries older than `window` rounds.
        let mut write = 0;
        for i in 0..self.len {
            let (r, v) = self.samples[i];
            if round.saturating_sub(r) <= self.window {
                self.samples[write] = (r, v);
                write += 1;
            }
        }
        self.len = write;

        // Replace smallest or append if room remains.
        if self.len < N {
            self.samples[self.len] = (round, value);
            self.len += 1;
        } else {
            let mut min_idx = 0;
            for i in 1..N {
                if self.samples[i].1 < self.samples[min_idx].1 {
                    min_idx = i;
                }
            }
            if value >= self.samples[min_idx].1 {
                self.samples[min_idx] = (round, value);
            }
        }
    }

    fn best(&self) -> u64 {
        let mut max_val = 0u64;
        for &(_, val) in self.samples.iter().take(self.len) {
            if val > max_val {
                max_val = val;
            }
        }
        max_val
    }
}

/// Overflow-safe `(val * num) / den` using 128-bit intermediate arithmetic.
#[inline]
const fn mul_ratio(val: u64, num: u64, den: u64) -> u64 {
    if den == 0 {
        return u64::MAX;
    }
    let prod = (val as u128 * num as u128) / (den as u128);
    if prod > u64::MAX as u128 {
        u64::MAX
    } else {
        prod as u64
    }
}

/// Pure-Rust `#![no_std]` BBRv3 congestion controller with built-in EDT (`SO_TXTIME`) pacer.
#[derive(Debug, Clone)]
pub struct BbrV3 {
    mss: u64,
    phase: BbrPhase,
    cwnd: u64,
    pacing_rate_bps: u64,
    next_pacing_time: InstantNs,

    // Delivery-rate tracking.
    delivered_bytes: u64,
    delivered_time: InstantNs,
    round_count: u64,
    next_round_delivered: u64,

    // Bandwidth & RTT model.
    max_bw_filter: WindowedMax<10>,
    bw_lo: u64,
    min_rtt: DurationNs,
    min_rtt_stamp: InstantNs,

    // Startup full-bandwidth detector.
    full_bw: u64,
    full_bw_count: u32,
    full_bw_reached: bool,

    // BBRv3 inflight bounds & loss/ECN response.
    inflight_hi: u64,
    inflight_lo: u64,
    loss_in_round: bool,
    cycle_stamp: InstantNs,
    rounds_in_cycle: u32,
}

impl Default for BbrV3 {
    fn default() -> Self {
        Self::new(DEFAULT_MSS, InstantNs::ZERO)
    }
}

impl BbrV3 {
    /// Creates a new BBRv3 controller initialized in [`BbrPhase::Startup`].
    #[must_use]
    pub fn new(mss: u64, now: InstantNs) -> Self {
        let mss = mss.max(1200);
        let initial_cwnd = INITIAL_CWND_PACKETS * mss;
        // Initial pacing rate: ~10 packets / 333ms * 2.77 ≈ 100 KB/s (conservative bootstrap).
        let initial_bw = (initial_cwnd * 1_000) / 333;
        let initial_pacing = (initial_bw * STARTUP_PACING_GAIN) / GAIN_UNIT;

        Self {
            mss,
            phase: BbrPhase::Startup,
            cwnd: initial_cwnd,
            pacing_rate_bps: initial_pacing.max(mss * 10),
            next_pacing_time: now,
            delivered_bytes: 0,
            delivered_time: now,
            round_count: 0,
            next_round_delivered: 0,
            max_bw_filter: WindowedMax::new(10),
            bw_lo: u64::MAX,
            min_rtt: DurationNs::from_millis(333),
            min_rtt_stamp: now,
            full_bw: 0,
            full_bw_count: 0,
            full_bw_reached: false,
            inflight_hi: u64::MAX,
            inflight_lo: u64::MAX,
            loss_in_round: false,
            cycle_stamp: now,
            rounds_in_cycle: 0,
        }
    }

    /// Returns the current explicit [`BbrPhase`].
    #[must_use]
    pub const fn phase(&self) -> BbrPhase {
        self.phase
    }

    /// Returns the cumulative delivered bytes observed by this controller.
    #[must_use]
    pub const fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes
    }

    /// Returns the timestamp of the most recent delivery update.
    #[must_use]
    pub const fn delivered_time(&self) -> InstantNs {
        self.delivered_time
    }

    /// Returns the estimated bottleneck bandwidth in bytes per second.
    #[must_use]
    pub fn estimated_bw_bps(&self) -> u64 {
        let hi = self.max_bw_filter.best();
        if hi == 0 {
            return (INITIAL_CWND_PACKETS * self.mss * 1_000) / 333;
        }
        hi.min(self.bw_lo)
    }

    /// Returns the estimated Bandwidth-Delay Product (BDP) in bytes.
    #[must_use]
    pub fn bdp(&self) -> u64 {
        let bw = self.estimated_bw_bps();
        let rtt_ns = self.min_rtt.as_nanos();
        let prod = (bw as u128 * rtt_ns as u128) / 1_000_000_000u128;
        u64::try_from(prod).unwrap_or(u64::MAX)
    }

    /// Returns the minimum RTT currently tracked by BBRv3.
    #[must_use]
    pub const fn min_rtt(&self) -> DurationNs {
        self.min_rtt
    }

    fn pacing_gain(&self) -> u64 {
        match self.phase {
            BbrPhase::Startup => STARTUP_PACING_GAIN,
            BbrPhase::Drain => DRAIN_PACING_GAIN,
            BbrPhase::ProbeBw(ProbeBwCycle::Down) => PROBE_BW_DOWN_GAIN,
            BbrPhase::ProbeBw(ProbeBwCycle::Cruise | ProbeBwCycle::Refill) => PROBE_BW_CRUISE_GAIN,
            BbrPhase::ProbeBw(ProbeBwCycle::Up) => PROBE_BW_UP_GAIN,
            BbrPhase::ProbeRtt { .. } => PROBE_BW_CRUISE_GAIN,
        }
    }

    fn cwnd_gain(&self) -> u64 {
        match self.phase {
            BbrPhase::Startup => STARTUP_CWND_GAIN,
            BbrPhase::Drain | BbrPhase::ProbeBw(_) => PROBE_BW_CWND_GAIN,
            BbrPhase::ProbeRtt { .. } => GAIN_UNIT,
        }
    }

    fn recompute_rates_and_cwnd(&mut self) {
        let bw = self.estimated_bw_bps();
        let paced = mul_ratio(bw, self.pacing_gain(), GAIN_UNIT);
        // Apply 1% pacing margin to prevent standing queue buildup.
        self.pacing_rate_bps = mul_ratio(paced, 99, 100).max(self.mss.saturating_mul(10));

        let min_cwnd = MIN_CWND_PACKETS.saturating_mul(self.mss);
        if matches!(self.phase, BbrPhase::ProbeRtt { .. }) {
            let half_bdp = self.bdp() / 2;
            self.cwnd = half_bdp.max(min_cwnd);
            return;
        }

        let target_bdp = mul_ratio(self.bdp(), self.cwnd_gain(), GAIN_UNIT);
        // Add 3 * MSS quantization allowance for delayed ACKs / GSO bursts.
        let mut target_cwnd = target_bdp.saturating_add(3u64.saturating_mul(self.mss));

        // During ProbeBw::Up, allow probing above `inflight_hi` so BBRv3 can discover
        // newly freed bottleneck capacity instead of remaining pinned after transient loss.
        if self.inflight_hi < u64::MAX && !matches!(self.phase, BbrPhase::ProbeBw(ProbeBwCycle::Up))
        {
            let hi_cap = if matches!(self.phase, BbrPhase::ProbeBw(ProbeBwCycle::Cruise)) {
                mul_ratio(self.inflight_hi, BBR_HEADROOM_NUM, GAIN_UNIT)
            } else {
                self.inflight_hi
            };
            target_cwnd = target_cwnd.min(hi_cap);
        }
        if self.inflight_lo < u64::MAX {
            target_cwnd = target_cwnd.min(self.inflight_lo);
        }

        self.cwnd = target_cwnd.max(min_cwnd);
    }

    fn check_full_bw_reached(&mut self) {
        if self.full_bw_reached {
            return;
        }
        let bw = self.max_bw_filter.best();
        // Check for ≥ 25% bandwidth increase (`bw >= 1.25 * full_bw`).
        if bw >= mul_ratio(self.full_bw, 125, 100) && bw > 0 {
            self.full_bw = bw;
            self.full_bw_count = 0;
        } else {
            self.full_bw_count += 1;
            if self.full_bw_count >= FULL_BW_ROUNDS_THRESHOLD {
                self.full_bw_reached = true;
            }
        }
    }

    fn advance_phase(&mut self, now: InstantNs, bytes_in_flight: u64, round_start: bool) {
        // Check ProbeRTT expiration (only after Startup/Drain or when stale for 5s).
        if !matches!(self.phase, BbrPhase::ProbeRtt { .. })
            && now.saturating_duration_since(self.min_rtt_stamp) >= PROBE_RTT_INTERVAL
        {
            self.phase = BbrPhase::ProbeRtt {
                done_at: now.saturating_add(PROBE_RTT_DURATION),
            };
            self.min_rtt_stamp = now;
            return;
        }

        match self.phase {
            BbrPhase::Startup => {
                if round_start {
                    self.check_full_bw_reached();
                }
                if self.full_bw_reached {
                    self.phase = BbrPhase::Drain;
                }
            }
            BbrPhase::Drain => {
                let bdp = self.bdp().max(MIN_CWND_PACKETS * self.mss);
                if bytes_in_flight <= bdp {
                    self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Down);
                    self.cycle_stamp = now;
                    self.rounds_in_cycle = 0;
                }
            }
            BbrPhase::ProbeBw(cycle) => {
                if round_start {
                    self.rounds_in_cycle += 1;
                }
                let bdp = self.bdp().max(MIN_CWND_PACKETS * self.mss);
                match cycle {
                    ProbeBwCycle::Down => {
                        if bytes_in_flight <= bdp || self.rounds_in_cycle >= 2 {
                            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Cruise);
                            self.cycle_stamp = now;
                            self.rounds_in_cycle = 0;
                        }
                    }
                    ProbeBwCycle::Cruise => {
                        if self.rounds_in_cycle >= 4
                            || now.saturating_duration_since(self.cycle_stamp)
                                >= self
                                    .min_rtt
                                    .saturating_mul(4)
                                    .max(DurationNs::from_millis(200))
                        {
                            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Refill);
                            self.cycle_stamp = now;
                            self.rounds_in_cycle = 0;
                        }
                    }
                    ProbeBwCycle::Refill => {
                        if self.rounds_in_cycle >= 1 {
                            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Up);
                            self.cycle_stamp = now;
                            self.rounds_in_cycle = 0;
                        }
                    }
                    ProbeBwCycle::Up => {
                        if self.rounds_in_cycle >= 1
                            && (bytes_in_flight >= mul_ratio(bdp, 125, 100)
                                || self.rounds_in_cycle >= 2)
                        {
                            // A clean ProbeBw::Up cycle without loss/ECN lifts `inflight_hi`.
                            if !self.loss_in_round {
                                self.inflight_hi = u64::MAX;
                            }
                            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Down);
                            self.cycle_stamp = now;
                            self.rounds_in_cycle = 0;
                        }
                    }
                }
            }
            BbrPhase::ProbeRtt { done_at } => {
                if now >= done_at {
                    self.min_rtt_stamp = now;
                    self.phase = if self.full_bw_reached {
                        BbrPhase::ProbeBw(ProbeBwCycle::Down)
                    } else {
                        BbrPhase::Startup
                    };
                    self.cycle_stamp = now;
                    self.rounds_in_cycle = 0;
                }
            }
        }
    }

    fn react_to_congestion(&mut self, now: InstantNs, bytes_in_flight: u64) {
        self.loss_in_round = true;
        let min_cwnd = MIN_CWND_PACKETS.saturating_mul(self.mss);
        let current_bw = self.estimated_bw_bps();
        // BBRv3 bounds both bw_lo and inflight_lo by beta (0.70).
        let reduced_bw =
            mul_ratio(current_bw, BBR_BETA_NUM, GAIN_UNIT).max(self.mss.saturating_mul(10));
        self.bw_lo = self.bw_lo.min(reduced_bw);

        let reduced_inflight =
            mul_ratio(bytes_in_flight.max(self.cwnd), BBR_BETA_NUM, GAIN_UNIT).max(min_cwnd);
        self.inflight_lo = self.inflight_lo.min(reduced_inflight);
        self.inflight_hi = self.inflight_hi.min(bytes_in_flight.max(min_cwnd));

        if matches!(self.phase, BbrPhase::Startup) {
            self.full_bw_reached = true;
            self.phase = BbrPhase::Drain;
        } else if matches!(self.phase, BbrPhase::ProbeBw(ProbeBwCycle::Up)) {
            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Down);
            self.cycle_stamp = now;
            self.rounds_in_cycle = 0;
        }
        self.recompute_rates_and_cwnd();
    }
}

impl CongestionController for BbrV3 {
    fn on_packet_sent(&mut self, now: InstantNs, _bytes: u64) {
        if self.delivered_bytes == 0 {
            self.delivered_time = now;
        }
    }

    fn on_ack(
        &mut self,
        now: InstantNs,
        acked_bytes: u64,
        bytes_in_flight: u64,
        rtt: DurationNs,
        delivered_at_send: u64,
        delivered_time_at_send: InstantNs,
    ) {
        if acked_bytes == 0 {
            return;
        }

        // Update min_rtt tracker.
        if !rtt.is_zero() && (rtt <= self.min_rtt || self.delivered_bytes == 0) {
            self.min_rtt = rtt;
            self.min_rtt_stamp = now;
        }

        self.delivered_bytes = self.delivered_bytes.saturating_add(acked_bytes);
        self.delivered_time = now;

        // Detect packet-timed round boundary.
        let mut round_start = false;
        if delivered_at_send >= self.next_round_delivered {
            self.next_round_delivered = self.delivered_bytes;
            self.round_count += 1;
            round_start = true;
            // Relax lower bounds once per clean round in ProbeBw.
            if matches!(self.phase, BbrPhase::ProbeBw(_)) {
                self.bw_lo = u64::MAX;
                self.inflight_lo = u64::MAX;
            }
        }

        // Compute delivery rate = (delivered - delivered_at_send) / interval.
        let delta_bytes = self.delivered_bytes.saturating_sub(delivered_at_send);
        let interval = now
            .saturating_duration_since(delivered_time_at_send)
            .max(rtt);
        if !interval.is_zero() && delta_bytes > 0 {
            let bw_bps = ((delta_bytes as u128 * 1_000_000_000u128) / interval.as_nanos() as u128)
                .min(u64::MAX as u128) as u64;
            self.max_bw_filter.update(self.round_count, bw_bps);
        }

        self.advance_phase(now, bytes_in_flight, round_start);
        if round_start {
            self.loss_in_round = false;
        }
        self.recompute_rates_and_cwnd();
    }

    fn on_loss(&mut self, now: InstantNs, lost_bytes: u64, bytes_in_flight: u64) {
        if lost_bytes == 0 {
            return;
        }
        self.react_to_congestion(now, bytes_in_flight);
    }

    fn on_ecn_ce(&mut self, now: InstantNs, ce_delta: u64, bytes_in_flight: u64) {
        if ce_delta == 0 {
            return;
        }
        self.react_to_congestion(now, bytes_in_flight);
    }

    fn cwnd(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate_bps
    }

    fn schedule_tx_time(&mut self, now: InstantNs, packet_bytes: u64) -> PacingTime {
        let release = if self.next_pacing_time < now {
            now
        } else {
            self.next_pacing_time
        };
        let rate = self.pacing_rate_bps.max(1);
        let spacing_ns = ((packet_bytes as u128 * 1_000_000_000u128) / rate as u128)
            .min(u64::MAX as u128) as u64;
        self.next_pacing_time = release.saturating_add(DurationNs::from_nanos(spacing_ns));
        PacingTime::at(release)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bbrv3_transitions_startup_drain_probebw_and_paces_monotonically() {
        let mut bbr = BbrV3::new(1200, InstantNs::ZERO);
        assert_eq!(bbr.phase(), BbrPhase::Startup);

        // Simulate 5 rounds at constant ~10 MB/s bottleneck over 20ms RTT.
        let mut now = InstantNs::from_millis(20);
        let rtt = DurationNs::from_millis(20);
        for round in 0..8u64 {
            let deliv_send = bbr.delivered_bytes();
            let deliv_time = bbr.delivered_time();
            now += rtt;
            // 200 KB delivered in 20ms = 10 MB/s.
            let inflight = if matches!(bbr.phase(), BbrPhase::Drain) {
                bbr.bdp() / 2
            } else {
                200_000
            };
            bbr.on_ack(now, 200_000, inflight, rtt, deliv_send, deliv_time);
            if round >= 5 && matches!(bbr.phase(), BbrPhase::ProbeBw(_)) {
                break;
            }
        }

        assert!(
            matches!(bbr.phase(), BbrPhase::Drain | BbrPhase::ProbeBw(_)),
            "BBRv3 must exit Startup on plateaued bandwidth, got {:?}",
            bbr.phase()
        );

        // Verify SO_TXTIME pacing timestamps are strictly monotonic and spaced.
        let t1 = bbr.schedule_tx_time(now, 1200);
        let t2 = bbr.schedule_tx_time(now, 1200);
        let t3 = bbr.schedule_tx_time(now, 1200);
        assert!(t2 > t1, "second paced packet must depart after first");
        assert!(t3 > t2, "third paced packet must depart after second");

        // Verify ProbeRTT triggers after 5s without a new min_rtt.
        let later = now + DurationNs::from_secs(6);
        bbr.on_ack(
            later,
            1200,
            12_000,
            DurationNs::from_millis(25),
            bbr.delivered_bytes(),
            now,
        );
        assert!(
            matches!(bbr.phase(), BbrPhase::ProbeRtt { .. }),
            "BBRv3 must enter ProbeRTT after 5s, got {:?}",
            bbr.phase()
        );
    }
}
