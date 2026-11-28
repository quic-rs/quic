//! Pluggable congestion control and explicit BBRv3 state machine with `SO_TXTIME` pacing.

mod bbr;
mod cubic;

use quon_buf::{DurationNs, InstantNs, PacingTime};

pub use bbr::BbrV3;
pub use cubic::Cubic;

/// Default QUIC maximum datagram size (RFC 9000 §14.1: 1200 bytes).
pub const DEFAULT_MSS: u64 = 1200;

/// Pluggable congestion control interface feeding both window limits and EDT pacing.
pub trait CongestionController {
    /// Constructs a new congestion controller instance for a QUIC path with `mss` and start time `now`.
    fn new_path(mss: u64, now: InstantNs) -> Self
    where
        Self: Sized;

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

    /// Returns the cumulative delivered bytes tracked for delivery-rate sampling (zero if unused).
    fn delivered_bytes(&self) -> u64 {
        0
    }

    /// Returns the timestamp of the most recent delivery update (`InstantNs::ZERO` if unused).
    fn delivered_time(&self) -> InstantNs {
        InstantNs::ZERO
    }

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
pub(super) struct WindowedMax<const N: usize> {
    samples: [(u64, u64); N],
    len: usize,
    window: u64,
}

impl<const N: usize> WindowedMax<N> {
    pub(super) const fn new(window: u64) -> Self {
        Self {
            samples: [(0, 0); N],
            len: 0,
            window,
        }
    }

    pub(super) fn update(&mut self, round: u64, value: u64) {
        let mut write = 0;
        for i in 0..self.len {
            let (r, v) = self.samples[i];
            if round.saturating_sub(r) <= self.window {
                self.samples[write] = (r, v);
                write += 1;
            }
        }
        self.len = write;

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

    pub(super) fn best(&self) -> u64 {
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
pub(super) const fn mul_ratio(val: u64, num: u64, den: u64) -> u64 {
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
