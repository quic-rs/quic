//! Pure-Rust `#![no_std]` BBRv3 congestion controller implementation (`draft-ietf-ccwg-bbr`).

use quic_buf::{DurationNs, InstantNs, PacingTime};

use super::{BbrPhase, CongestionController, DEFAULT_MSS, ProbeBwCycle, WindowedMax, mul_ratio};

const MIN_CWND_PACKETS: u64 = 4;
const INITIAL_CWND_PACKETS: u64 = 10;
const GAIN_UNIT: u64 = 100;
const STARTUP_PACING_GAIN: u64 = 277;
const STARTUP_CWND_GAIN: u64 = 200;
const DRAIN_PACING_GAIN: u64 = 35;
const PROBE_BW_DOWN_GAIN: u64 = 90;
const PROBE_BW_CRUISE_GAIN: u64 = 100;
const PROBE_BW_UP_GAIN: u64 = 125;
const PROBE_BW_CWND_GAIN: u64 = 200;
const PROBE_BW_UP_CWND_GAIN: u64 = 225;
const BBR_BETA_NUM: u64 = 70;
const BBR_HEADROOM_NUM: u64 = 85;
const BBR_LOSS_THRESH_PCT: u64 = 2;
const BBR_STARTUP_FULL_LOSS_CNT: u32 = 6;
const PROBE_RTT_INTERVAL: DurationNs = DurationNs::from_secs(5);
const PROBE_RTT_DURATION: DurationNs = DurationNs::from_millis(200);
const FULL_BW_ROUNDS_THRESHOLD: u32 = 3;

#[cfg(feature = "alloc")]
const BBR_FILTER_SLOTS: usize = 10;
#[cfg(not(feature = "alloc"))]
const BBR_FILTER_SLOTS: usize = 3;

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
    max_bw_filter: WindowedMax<BBR_FILTER_SLOTS>,
    bw_lo: u64,
    min_rtt: DurationNs,
    min_rtt_stamp: InstantNs,
    extra_acked_filter: WindowedMax<BBR_FILTER_SLOTS>,
    ack_epoch_time: InstantNs,
    ack_epoch_acked: u64,

    // Startup full-bandwidth detector.
    full_bw: u64,
    full_bw_count: u32,
    full_bw_reached: bool,

    // BBRv3 inflight bounds & loss/ECN response.
    inflight_hi: u64,
    inflight_lo: u64,
    loss_in_round: bool,
    loss_reacted_in_round: bool,
    acked_in_round: u64,
    lost_in_round: u64,
    loss_events_in_round: u32,
    round_inflight_peak: u64,
    bw_latest: u64,
    inflight_latest: u64,
    last_ack_time: InstantNs,
    last_ack_bytes: u64,
    probe_up_rounds: u32,
    probe_up_bw: u64,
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
            extra_acked_filter: WindowedMax::new(10),
            ack_epoch_time: now,
            ack_epoch_acked: 0,
            full_bw: 0,
            full_bw_count: 0,
            full_bw_reached: false,
            inflight_hi: u64::MAX,
            inflight_lo: u64::MAX,
            loss_in_round: false,
            loss_reacted_in_round: false,
            acked_in_round: 0,
            lost_in_round: 0,
            loss_events_in_round: 0,
            round_inflight_peak: initial_cwnd,
            bw_latest: 0,
            inflight_latest: 0,
            last_ack_time: now,
            last_ack_bytes: 0,
            probe_up_rounds: 0,
            probe_up_bw: 0,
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
            let rtt_ns = self.min_rtt.as_nanos().max(1_000_000);
            let num = u128::from(INITIAL_CWND_PACKETS.saturating_mul(self.mss)) * 1_000_000_000u128;
            return (num / u128::from(rtt_ns)).min(u128::from(u64::MAX)) as u64;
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
            BbrPhase::ProbeBw(ProbeBwCycle::Up) => PROBE_BW_UP_CWND_GAIN,
            BbrPhase::Drain | BbrPhase::ProbeBw(_) => PROBE_BW_CWND_GAIN,
            BbrPhase::ProbeRtt { .. } => GAIN_UNIT,
        }
    }

    fn update_extra_acked(&mut self, now: InstantNs, acked_bytes: u64) {
        let bw = self.estimated_bw_bps();
        let epoch_ns = now
            .saturating_duration_since(self.ack_epoch_time)
            .as_nanos();
        let expected = ((u128::from(bw) * u128::from(epoch_ns)) / 1_000_000_000u128)
            .min(u128::from(u64::MAX)) as u64;
        if self.ack_epoch_acked <= expected || epoch_ns > self.min_rtt.as_nanos().saturating_mul(2)
        {
            self.ack_epoch_time = now;
            self.ack_epoch_acked = acked_bytes;
        } else {
            self.ack_epoch_acked = self.ack_epoch_acked.saturating_add(acked_bytes);
        }
        let extra = self
            .ack_epoch_acked
            .saturating_sub(expected)
            .min(self.bdp());
        self.extra_acked_filter.update(self.round_count, extra);
    }

    fn recompute_rates_and_cwnd(&mut self) {
        let bw = self.estimated_bw_bps();
        let paced = mul_ratio(bw, self.pacing_gain(), GAIN_UNIT);
        self.pacing_rate_bps = mul_ratio(paced, 99, 100).max(self.mss.saturating_mul(10));

        let min_cwnd = MIN_CWND_PACKETS.saturating_mul(self.mss);
        if matches!(self.phase, BbrPhase::ProbeRtt { .. }) {
            let half_bdp = self.bdp() / 2;
            self.cwnd = half_bdp.max(min_cwnd);
            return;
        }

        let target_bdp = mul_ratio(self.bdp(), self.cwnd_gain(), GAIN_UNIT);
        let extra_acked = if self.full_bw_reached {
            self.extra_acked_filter.best().min(self.bdp())
        } else {
            0
        };
        let mut target_cwnd = target_bdp
            .saturating_add(extra_acked)
            .saturating_add(3u64.saturating_mul(self.mss));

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
                            self.probe_up_rounds = 0;
                            self.probe_up_bw = self.max_bw_filter.best();
                        }
                    }
                    ProbeBwCycle::Up => {
                        if round_start && !self.loss_in_round {
                            if self.inflight_hi < u64::MAX {
                                let step = self
                                    .mss
                                    .saturating_mul(1u64 << self.probe_up_rounds.min(10));
                                self.inflight_hi = self.inflight_hi.saturating_add(step);
                                self.probe_up_rounds = self.probe_up_rounds.saturating_add(1);
                            }
                            let cur_bw = self.max_bw_filter.best();
                            if cur_bw >= mul_ratio(self.probe_up_bw, 115, 100) && cur_bw > 0 {
                                self.probe_up_bw = cur_bw;
                                self.rounds_in_cycle = 1;
                            }
                        }
                        let reached_target = bytes_in_flight >= mul_ratio(bdp, 125, 100);
                        let max_up_rounds = if self.inflight_hi < u64::MAX { 4 } else { 3 };
                        if self.rounds_in_cycle >= 2
                            && (reached_target || self.rounds_in_cycle >= max_up_rounds)
                        {
                            if !self.loss_in_round {
                                self.inflight_hi = u64::MAX;
                            }
                            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Down);
                            self.cycle_stamp = now;
                            self.rounds_in_cycle = 0;
                            self.probe_up_rounds = 0;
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

    fn loss_rate_exceeds_thresh(&self) -> bool {
        let denom = self
            .acked_in_round
            .saturating_add(self.lost_in_round)
            .max(self.round_inflight_peak)
            .max(self.cwnd);
        self.lost_in_round.saturating_mul(100) > denom.saturating_mul(BBR_LOSS_THRESH_PCT)
    }

    fn is_startup_loss_too_high(&self) -> bool {
        self.loss_rate_exceeds_thresh()
            && (self.loss_events_in_round >= BBR_STARTUP_FULL_LOSS_CNT
                || self.lost_in_round >= u64::from(BBR_STARTUP_FULL_LOSS_CNT) * self.mss)
    }

    fn is_probe_loss_too_high(&self) -> bool {
        self.loss_rate_exceeds_thresh()
    }

    fn react_to_congestion(&mut self, now: InstantNs, prior_inflight: u64, explicit_ecn: bool) {
        self.loss_in_round = true;
        let min_cwnd = MIN_CWND_PACKETS.saturating_mul(self.mss);

        if !self.loss_reacted_in_round {
            self.loss_reacted_in_round = true;
            let base_bw = if self.bw_lo < u64::MAX {
                self.bw_lo
            } else {
                self.estimated_bw_bps()
            };
            let reduced_bw = mul_ratio(base_bw, BBR_BETA_NUM, GAIN_UNIT)
                .max(self.bw_latest)
                .max(self.mss.saturating_mul(10));
            self.bw_lo = self.bw_lo.min(reduced_bw);

            let base_inflight = if self.inflight_lo < u64::MAX {
                self.inflight_lo
            } else {
                prior_inflight.max(self.cwnd)
            };
            let reduced_inflight = mul_ratio(base_inflight, BBR_BETA_NUM, GAIN_UNIT)
                .max(self.inflight_latest)
                .max(min_cwnd);
            self.inflight_lo = self.inflight_lo.min(reduced_inflight);
        }

        // Per `draft-ietf-ccwg-bbr` §4.3.3.3, only tighten `inflight_hi` during active probing
        // or explicit ECN so buffer-filling competitors cannot ratchet BBRv3 down during Cruise.
        let target_hi = prior_inflight.max(min_cwnd);
        if explicit_ecn
            || matches!(
                self.phase,
                BbrPhase::Startup | BbrPhase::ProbeBw(ProbeBwCycle::Refill | ProbeBwCycle::Up)
            )
        {
            self.inflight_hi = self.inflight_hi.min(target_hi);
        }

        if matches!(self.phase, BbrPhase::Startup) {
            self.full_bw_reached = true;
            self.phase = BbrPhase::Drain;
        } else if matches!(self.phase, BbrPhase::ProbeBw(ProbeBwCycle::Up)) {
            self.phase = BbrPhase::ProbeBw(ProbeBwCycle::Down);
            self.cycle_stamp = now;
            self.rounds_in_cycle = 0;
            self.probe_up_rounds = 0;
        }
        self.recompute_rates_and_cwnd();
    }
}

impl CongestionController for BbrV3 {
    fn new_path(mss: u64, now: InstantNs) -> Self {
        Self::new(mss, now)
    }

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

        if !rtt.is_zero() && (rtt <= self.min_rtt || self.delivered_bytes == 0) {
            self.min_rtt = rtt;
            self.min_rtt_stamp = now;
        }

        self.delivered_bytes = self.delivered_bytes.saturating_add(acked_bytes);
        self.delivered_time = now;
        self.last_ack_time = now;
        self.last_ack_bytes = acked_bytes;

        let mut round_start = false;
        if delivered_at_send >= self.next_round_delivered {
            self.next_round_delivered = self.delivered_bytes;
            self.round_count += 1;
            round_start = true;
            if matches!(self.phase, BbrPhase::ProbeBw(_)) {
                self.bw_lo = u64::MAX;
                self.inflight_lo = u64::MAX;
            }
            self.acked_in_round = 0;
            self.lost_in_round = 0;
            self.loss_events_in_round = 0;
            self.round_inflight_peak = bytes_in_flight.saturating_add(acked_bytes);
            self.bw_latest = 0;
            self.inflight_latest = 0;
            self.loss_reacted_in_round = false;
        }
        self.acked_in_round = self.acked_in_round.saturating_add(acked_bytes);
        self.round_inflight_peak = self
            .round_inflight_peak
            .max(bytes_in_flight.saturating_add(acked_bytes));

        let delta_bytes = self.delivered_bytes.saturating_sub(delivered_at_send);
        let interval = now
            .saturating_duration_since(delivered_time_at_send)
            .max(rtt);
        if !interval.is_zero() && delta_bytes > 0 {
            let bw_bps = ((delta_bytes as u128 * 1_000_000_000u128) / interval.as_nanos() as u128)
                .min(u64::MAX as u128) as u64;
            self.max_bw_filter.update(self.round_count, bw_bps);
            self.bw_latest = self.bw_latest.max(bw_bps);
            self.inflight_latest = self.inflight_latest.max(delta_bytes);
        }

        self.update_extra_acked(now, acked_bytes);
        self.advance_phase(now, bytes_in_flight, round_start);
        if round_start {
            self.loss_in_round = false;
        }
        let prev_rate = self.pacing_rate_bps;
        self.recompute_rates_and_cwnd();
        if self.pacing_rate_bps > prev_rate {
            let max_horizon = now.saturating_add(DurationNs::from_millis(2));
            if self.next_pacing_time > max_horizon {
                self.next_pacing_time = max_horizon;
            }
        }
    }

    fn on_loss(&mut self, now: InstantNs, lost_bytes: u64, bytes_in_flight: u64) {
        if lost_bytes == 0 {
            return;
        }
        self.lost_in_round = self.lost_in_round.saturating_add(lost_bytes);
        self.loss_events_in_round = self.loss_events_in_round.saturating_add(1);

        let acked_with_loss = if self.last_ack_time == now {
            self.last_ack_bytes
        } else {
            0
        };
        let prior_inflight = bytes_in_flight
            .saturating_add(lost_bytes)
            .saturating_add(acked_with_loss);
        self.round_inflight_peak = self.round_inflight_peak.max(prior_inflight);

        match self.phase {
            BbrPhase::Startup => {
                if self.is_startup_loss_too_high() {
                    self.react_to_congestion(now, prior_inflight, false);
                }
            }
            _ => {
                if self.is_probe_loss_too_high() {
                    self.react_to_congestion(now, prior_inflight, false);
                }
            }
        }
    }

    fn on_ecn_ce(&mut self, now: InstantNs, ce_delta: u64, bytes_in_flight: u64) {
        if ce_delta == 0 {
            return;
        }
        let acked_with_ecn = if self.last_ack_time == now {
            self.last_ack_bytes
        } else {
            0
        };
        let prior_inflight = bytes_in_flight.saturating_add(acked_with_ecn);
        self.react_to_congestion(now, prior_inflight, true);
    }

    fn cwnd(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate_bps
    }

    fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes
    }

    fn delivered_time(&self) -> InstantNs {
        self.delivered_time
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

        let mut now = InstantNs::from_millis(20);
        let rtt = DurationNs::from_millis(20);
        for round in 0..8u64 {
            let deliv_send = bbr.delivered_bytes();
            let deliv_time = bbr.delivered_time();
            now += rtt;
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

        let t1 = bbr.schedule_tx_time(now, 1200);
        let t2 = bbr.schedule_tx_time(now, 1200);
        let t3 = bbr.schedule_tx_time(now, 1200);
        assert!(t2 > t1, "second paced packet must depart after first");
        assert!(t3 > t2, "third paced packet must depart after second");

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

    #[test]
    fn bbrv3_reacts_to_single_packet_high_loss_rate_on_low_bdp_link() {
        let mut bbr = BbrV3::new(1200, InstantNs::ZERO);
        let mut now = InstantNs::from_millis(20);
        let rtt = DurationNs::from_millis(20);

        // Drive into ProbeBw(Up) on a small 10-MSS BDP link (cwnd << 50 * MSS).
        for _ in 0..24 {
            let deliv_send = bbr.delivered_bytes();
            let deliv_time = bbr.delivered_time();
            now += rtt;
            let inflight = bbr.bdp().min(12_000);
            bbr.on_ack(now, 12_000, inflight, rtt, deliv_send, deliv_time);
            if matches!(bbr.phase(), BbrPhase::ProbeBw(ProbeBwCycle::Up)) {
                break;
            }
        }
        assert_eq!(
            bbr.phase(),
            BbrPhase::ProbeBw(ProbeBwCycle::Up),
            "expected ProbeBw(Up) on low-BDP link"
        );

        // 1 lost packet out of 10 MSS (~10% loss >> 2% threshold) MUST trigger congestion response,
        // tighten inflight_hi, and exit ProbeBw(Up) into ProbeBw(Down).
        let cwnd_before = bbr.cwnd();
        bbr.on_loss(now, 1200, 10_800);
        assert_eq!(
            bbr.phase(),
            BbrPhase::ProbeBw(ProbeBwCycle::Down),
            "10% loss during ProbeBw(Up) must transition to ProbeBw(Down)"
        );
        assert!(
            bbr.cwnd() < cwnd_before,
            "10% loss must reduce cwnd (before={cwnd_before}, after={})",
            bbr.cwnd()
        );
    }
}
