//! RFC 9002 RTT estimation and loss detection.

mod tracker;

use quon_buf::DurationNs;
use quon_buf::InstantNs;

use crate::multipath::PathId;

pub use tracker::SentPacketTracker;

/// RFC 9002 §6.2.2 default initial RTT (333 ms).
pub const INITIAL_RTT: DurationNs = DurationNs::from_millis(333);

/// RFC 9002 §6.1.1 packet reordering threshold (`kPacketThreshold = 3`).
pub const PACKET_THRESHOLD: u64 = 3;

/// RFC 9002 §6.1.2 timer granularity (`kGranularity = 1 ms`).
pub const TIMER_GRANULARITY: DurationNs = DurationNs::from_millis(1);

/// RFC 9000 §12.3 QUIC packet number spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum PacketNumberSpace {
    /// Initial packet number space (0).
    Initial = 0,
    /// Handshake packet number space (1).
    Handshake = 1,
    /// 0-RTT and 1-RTT Application Data packet number space (2).
    ApplicationData = 2,
}

impl PacketNumberSpace {
    /// All three QUIC packet number spaces in order.
    pub const ALL: [Self; 3] = [Self::Initial, Self::Handshake, Self::ApplicationData];

    /// Returns the array index (`0..=2`).
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// RFC 9002 §5 RTT estimator with smoothed RTT, variance, and minimum RTT tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttEstimator {
    latest_rtt: DurationNs,
    smoothed_rtt: DurationNs,
    rttvar: DurationNs,
    min_rtt: DurationNs,
    max_ack_delay: DurationNs,
    has_sample: bool,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new(DurationNs::from_millis(25))
    }
}

impl RttEstimator {
    /// Creates an RTT estimator initialized per RFC 9002 §5.3 (`smoothed = 333ms`, `rttvar = 166.5ms`).
    #[must_use]
    pub const fn new(max_ack_delay: DurationNs) -> Self {
        Self {
            latest_rtt: INITIAL_RTT,
            smoothed_rtt: INITIAL_RTT,
            rttvar: DurationNs::from_nanos(INITIAL_RTT.as_nanos() / 2),
            min_rtt: DurationNs::MAX,
            max_ack_delay,
            has_sample: false,
        }
    }

    /// Updates RTT statistics with a newly measured sample and peer-reported `ack_delay`
    /// per RFC 9002 §5.3.
    pub fn update(
        &mut self,
        latest_rtt: DurationNs,
        ack_delay: DurationNs,
        handshake_confirmed: bool,
    ) {
        self.latest_rtt = latest_rtt;
        if !self.has_sample {
            self.min_rtt = latest_rtt;
            self.smoothed_rtt = latest_rtt;
            self.rttvar = DurationNs::from_nanos(latest_rtt.as_nanos() / 2);
            self.has_sample = true;
            return;
        }

        if latest_rtt < self.min_rtt {
            self.min_rtt = latest_rtt;
        }

        let effective_delay = if handshake_confirmed {
            ack_delay.min(self.max_ack_delay)
        } else {
            ack_delay
        };

        let adjusted_rtt = if latest_rtt >= self.min_rtt.saturating_add(effective_delay) {
            latest_rtt.saturating_sub(effective_delay)
        } else {
            latest_rtt
        };

        let rttvar_sample = self.smoothed_rtt.abs_diff(adjusted_rtt);
        // rttvar = 3/4 * rttvar + 1/4 * |smoothed_rtt - adjusted_rtt|
        let next_rttvar =
            (3u128 * u128::from(self.rttvar.as_nanos()) + u128::from(rttvar_sample.as_nanos())) / 4;
        self.rttvar = DurationNs::from_nanos(next_rttvar.min(u128::from(u64::MAX)) as u64);
        // smoothed_rtt = 7/8 * smoothed_rtt + 1/8 * adjusted_rtt
        let next_srtt = (7u128 * u128::from(self.smoothed_rtt.as_nanos())
            + u128::from(adjusted_rtt.as_nanos()))
            / 8;
        self.smoothed_rtt = DurationNs::from_nanos(next_srtt.min(u128::from(u64::MAX)) as u64);
    }

    /// Returns the most recent RTT sample.
    #[must_use]
    pub const fn latest_rtt(&self) -> DurationNs {
        self.latest_rtt
    }

    /// Returns the EWMA smoothed RTT.
    #[must_use]
    pub const fn smoothed_rtt(&self) -> DurationNs {
        self.smoothed_rtt
    }

    /// Returns the RTT variance estimate.
    #[must_use]
    pub const fn rttvar(&self) -> DurationNs {
        self.rttvar
    }

    /// Returns the minimum observed RTT (or [`INITIAL_RTT`] before the first sample).
    #[must_use]
    pub const fn min_rtt(&self) -> DurationNs {
        if self.has_sample {
            self.min_rtt
        } else {
            INITIAL_RTT
        }
    }

    /// Returns `true` once at least one real RTT sample has been recorded.
    #[must_use]
    pub const fn has_sample(&self) -> bool {
        self.has_sample
    }

    /// Computes RFC 9002 §6.1.2 time-threshold loss delay:
    /// `max(9/8 * max(latest_rtt, smoothed_rtt), kGranularity)`.
    #[must_use]
    pub fn loss_delay(&self) -> DurationNs {
        let base = self.latest_rtt.max(self.smoothed_rtt);
        base.scale_ratio(9, 8).max(TIMER_GRANULARITY)
    }

    /// Computes RFC 9002 §6.2.1 Probe Timeout (PTO) duration with exponential backoff:
    /// `(smoothed_rtt + max(4 * rttvar, kGranularity) + max_ack_delay) * 2^pto_count`.
    #[must_use]
    pub fn pto(&self, pto_count: u32, include_max_ack_delay: bool) -> DurationNs {
        let var_term = self.rttvar.saturating_mul(4).max(TIMER_GRANULARITY);
        let delay = if include_max_ack_delay {
            self.max_ack_delay
        } else {
            DurationNs::ZERO
        };
        let base = self
            .smoothed_rtt
            .saturating_add(var_term)
            .saturating_add(delay);
        let shift = pto_count.min(10);
        base.saturating_mul(1u64 << shift)
    }
}

/// Metadata retained for each in-flight packet awaiting acknowledgement or loss declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentPacket {
    /// Full packet number.
    pub packet_number: u64,
    /// Transmission timestamp.
    pub sent_time: InstantNs,
    /// Total datagram bytes accounted toward congestion control.
    pub sent_bytes: u32,
    /// Whether this packet contained any ACK-eliciting frame.
    pub ack_eliciting: bool,
    /// Multipath path on which this packet was transmitted.
    pub path_id: PathId,
    /// Cumulative delivered bytes on this path at the moment of transmission (for BBRv3).
    pub delivered_at_send: u64,
    /// Delivery-rate reference timestamp at the moment of transmission (for BBRv3).
    pub delivered_time_at_send: InstantNs,
}

/// Summary returned after processing an incoming [`AckFrame`](crate::frame::AckFrame) against sent packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AckOutcome {
    /// Number of newly acknowledged packets.
    pub acked_packets: u32,
    /// Total bytes across newly acknowledged packets.
    pub acked_bytes: u64,
    /// Number of packets newly declared lost.
    pub lost_packets: u32,
    /// Total bytes across newly declared lost packets.
    pub lost_bytes: u64,
    /// Send time of the newly acknowledged largest packet (for RTT sampling).
    pub newly_acked_largest_sent_time: Option<InstantNs>,
    /// Path ID of the newly acknowledged largest packet.
    pub newly_acked_largest_path: Option<PathId>,
    /// BBRv3 delivery-rate sample metadata from the newly acknowledged largest packet.
    pub largest_acked_delivered_at_send: u64,
    /// BBRv3 delivery-rate timestamp from the newly acknowledged largest packet.
    pub largest_acked_delivered_time_at_send: InstantNs,
    /// Highest packet number newly acknowledged in this ACK frame.
    pub largest_newly_acked_pn: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_estimator_ewma_and_pto() {
        let mut rtt = RttEstimator::new(DurationNs::from_millis(25));
        assert!(!rtt.has_sample());
        assert_eq!(rtt.smoothed_rtt(), INITIAL_RTT);

        rtt.update(DurationNs::from_millis(40), DurationNs::ZERO, true);
        assert!(rtt.has_sample());
        assert_eq!(rtt.smoothed_rtt(), DurationNs::from_millis(40));
        assert_eq!(rtt.min_rtt(), DurationNs::from_millis(40));
        assert_eq!(rtt.rttvar(), DurationNs::from_millis(20));

        // Second sample with 10ms ack delay on 50ms total -> adjusted = 40ms.
        rtt.update(
            DurationNs::from_millis(50),
            DurationNs::from_millis(10),
            true,
        );
        assert_eq!(rtt.smoothed_rtt(), DurationNs::from_millis(40));
        assert!(rtt.pto(1, true) > rtt.pto(0, true));
    }
}
