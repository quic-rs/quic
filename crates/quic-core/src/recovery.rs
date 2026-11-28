//! RFC 9002 RTT estimation and fixed-capacity `#![no_std]` loss detection.

use quic_buf::{DurationNs, InstantNs};

use crate::error::CoreError;
use crate::frame::AckFrame;
use crate::multipath::PathId;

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

    /// Computes RFC 9002 §6.1.2 time-based loss threshold:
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

/// Summary returned after processing an incoming [`AckFrame`] against sent packets.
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

/// Fixed-capacity, `#![no_std]` in-flight packet tracker for a single [`PacketNumberSpace`].
#[derive(Debug)]
pub struct SentPacketTracker<const MAX_INFLIGHT: usize> {
    slots: [Option<SentPacket>; MAX_INFLIGHT],
    count: usize,
    bytes_in_flight: u64,
    ack_eliciting_in_flight: usize,
    largest_acked: Option<u64>,
    last_ack_eliciting_sent_time: Option<InstantNs>,
    loss_time: Option<InstantNs>,
}

impl<const MAX_INFLIGHT: usize> Default for SentPacketTracker<MAX_INFLIGHT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_INFLIGHT: usize> SentPacketTracker<MAX_INFLIGHT> {
    /// Creates an empty tracker with capacity for `MAX_INFLIGHT` unacknowledged packets.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_INFLIGHT],
            count: 0,
            bytes_in_flight: 0,
            ack_eliciting_in_flight: 0,
            largest_acked: None,
            last_ack_eliciting_sent_time: None,
            loss_time: None,
        }
    }

    /// Records a newly transmitted packet in the in-flight table.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CapacityExceeded`] if `MAX_INFLIGHT` packets are already tracked.
    pub fn on_packet_sent(&mut self, pkt: SentPacket) -> Result<(), CoreError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(CoreError::CapacityExceeded)?;
        *slot = Some(pkt);
        self.count += 1;
        self.bytes_in_flight = self
            .bytes_in_flight
            .saturating_add(u64::from(pkt.sent_bytes));
        if pkt.ack_eliciting {
            self.ack_eliciting_in_flight += 1;
            self.last_ack_eliciting_sent_time = Some(pkt.sent_time);
        }
        Ok(())
    }

    /// Processes an [`AckFrame`] at timestamp `now`, acknowledging covered packets and
    /// declaring losses per RFC 9002 §6.1.
    pub fn on_ack_received(
        &mut self,
        ack: &AckFrame,
        now: InstantNs,
        rtt: &RttEstimator,
    ) -> AckOutcome {
        self.on_ack_received_with(ack, now, rtt, |_, _| {})
    }

    /// Processes an [`AckFrame`] at timestamp `now`, invoking `on_resolved(pkt, true)` for
    /// each newly acknowledged packet and `on_resolved(pkt, false)` for each newly lost packet.
    ///
    /// This enables exact per-path congestion and `bytes_in_flight` accounting across multipath
    /// connections without heap allocation.
    pub fn on_ack_received_with<F>(
        &mut self,
        ack: &AckFrame,
        now: InstantNs,
        rtt: &RttEstimator,
        mut on_resolved: F,
    ) -> AckOutcome
    where
        F: FnMut(SentPacket, bool),
    {
        let mut outcome = AckOutcome::default();

        // Update largest acknowledged packet number in this space.
        self.largest_acked = Some(match self.largest_acked {
            Some(prev) => prev.max(ack.largest_acked),
            None => ack.largest_acked,
        });

        // 1. Acknowledge matching packets.
        for slot in &mut self.slots {
            if let Some(pkt) = *slot
                && ack.acknowledges(pkt.packet_number)
            {
                *slot = None;
                self.count -= 1;
                self.bytes_in_flight = self
                    .bytes_in_flight
                    .saturating_sub(u64::from(pkt.sent_bytes));
                if pkt.ack_eliciting {
                    self.ack_eliciting_in_flight = self.ack_eliciting_in_flight.saturating_sub(1);
                }

                outcome.acked_packets += 1;
                outcome.acked_bytes += u64::from(pkt.sent_bytes);
                on_resolved(pkt, true);

                let is_new_largest = match outcome.largest_newly_acked_pn {
                    Some(prev) => pkt.packet_number > prev,
                    None => true,
                };
                if is_new_largest {
                    outcome.largest_newly_acked_pn = Some(pkt.packet_number);
                    outcome.largest_acked_delivered_at_send = pkt.delivered_at_send;
                    outcome.largest_acked_delivered_time_at_send = pkt.delivered_time_at_send;
                    if pkt.packet_number == ack.largest_acked {
                        outcome.newly_acked_largest_sent_time = Some(pkt.sent_time);
                        outcome.newly_acked_largest_path = Some(pkt.path_id);
                    }
                }
            }
        }

        // 2. Detect lost packets (packet threshold & time threshold).
        let (lost_pkts, lost_bytes) =
            self.detect_lost_packets_with(now, rtt, |pkt| on_resolved(pkt, false));
        outcome.lost_packets = lost_pkts;
        outcome.lost_bytes = lost_bytes;
        outcome
    }

    /// Evaluates RFC 9002 §6.1 loss thresholds at `now` and returns `(lost_packets, lost_bytes)`.
    pub fn detect_lost_packets(&mut self, now: InstantNs, rtt: &RttEstimator) -> (u32, u64) {
        self.detect_lost_packets_with(now, rtt, |_| {})
    }

    /// Evaluates RFC 9002 §6.1 loss thresholds at `now`, invoking `on_lost(pkt)` for each
    /// packet newly declared lost.
    pub fn detect_lost_packets_with<F>(
        &mut self,
        now: InstantNs,
        rtt: &RttEstimator,
        mut on_lost: F,
    ) -> (u32, u64)
    where
        F: FnMut(SentPacket),
    {
        let Some(largest_acked) = self.largest_acked else {
            self.loss_time = None;
            return (0, 0);
        };

        let loss_delay = rtt.loss_delay();
        let lost_send_time = now.saturating_sub(loss_delay);
        let mut next_loss_time: Option<InstantNs> = None;
        let mut lost_packets = 0u32;
        let mut lost_bytes = 0u64;

        for slot in &mut self.slots {
            if let Some(pkt) = *slot {
                if pkt.packet_number > largest_acked {
                    continue;
                }
                let packet_thresh_lost =
                    largest_acked.saturating_sub(pkt.packet_number) >= PACKET_THRESHOLD;
                let time_thresh_lost = pkt.sent_time <= lost_send_time;

                if packet_thresh_lost || time_thresh_lost {
                    *slot = None;
                    self.count -= 1;
                    self.bytes_in_flight = self
                        .bytes_in_flight
                        .saturating_sub(u64::from(pkt.sent_bytes));
                    if pkt.ack_eliciting {
                        self.ack_eliciting_in_flight =
                            self.ack_eliciting_in_flight.saturating_sub(1);
                    }
                    lost_packets += 1;
                    lost_bytes += u64::from(pkt.sent_bytes);
                    on_lost(pkt);
                } else {
                    let pkt_loss_time = pkt.sent_time.saturating_add(loss_delay);
                    next_loss_time = Some(match next_loss_time {
                        Some(cur) => cur.min(pkt_loss_time),
                        None => pkt_loss_time,
                    });
                }
            }
        }

        self.loss_time = next_loss_time;
        (lost_packets, lost_bytes)
    }

    /// Returns `true` if all `MAX_INFLIGHT` slots in this tracker are currently occupied.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.count >= MAX_INFLIGHT
    }

    /// Returns the most recent send timestamp of an in-flight ack-eliciting packet on `path_id`.
    #[must_use]
    pub fn last_ack_eliciting_sent_time_on_path(&self, path_id: PathId) -> Option<InstantNs> {
        let mut latest: Option<InstantNs> = None;
        for pkt in self.slots.iter().flatten() {
            if pkt.ack_eliciting && pkt.path_id == path_id {
                latest = Some(match latest {
                    Some(cur) => cur.max(pkt.sent_time),
                    None => pkt.sent_time,
                });
            }
        }
        latest
    }

    /// Returns the path ID of the most recently transmitted in-flight ack-eliciting packet, if any.
    #[must_use]
    pub fn latest_ack_eliciting_path(&self) -> Option<PathId> {
        let mut best: Option<(InstantNs, PathId)> = None;
        for pkt in self.slots.iter().flatten() {
            if pkt.ack_eliciting {
                let replace = match best {
                    Some((t, _)) => pkt.sent_time >= t,
                    None => true,
                };
                if replace {
                    best = Some((pkt.sent_time, pkt.path_id));
                }
            }
        }
        best.map(|(_, pid)| pid)
    }

    /// Returns the RFC 9002 §6.2 loss-detection or PTO timer deadline for this space.
    #[must_use]
    pub fn next_timer(
        &self,
        rtt: &RttEstimator,
        pto_count: u32,
        include_max_ack_delay: bool,
    ) -> Option<InstantNs> {
        if let Some(t) = self.loss_time {
            return Some(t);
        }
        if self.ack_eliciting_in_flight == 0 {
            return None;
        }
        self.last_ack_eliciting_sent_time
            .map(|t| t.saturating_add(rtt.pto(pto_count, include_max_ack_delay)))
    }

    /// Returns total tracked bytes currently in flight in this space.
    #[must_use]
    pub const fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    /// Returns number of tracked in-flight packets in this space.
    #[must_use]
    pub const fn in_flight_count(&self) -> usize {
        self.count
    }

    /// Returns the largest acknowledged packet number in this space, if any.
    #[must_use]
    pub const fn largest_acked(&self) -> Option<u64> {
        self.largest_acked
    }

    /// Discards all tracked packets in this space (RFC 9002 §6.4, e.g. when discarding
    /// Initial/Handshake keys), invoking `on_discard(pkt)` for each removed packet so
    /// callers can subtract its bytes from per-path `bytes_in_flight`.
    pub fn discard_all_with<F>(&mut self, mut on_discard: F)
    where
        F: FnMut(SentPacket),
    {
        for slot in &mut self.slots {
            if let Some(pkt) = slot.take() {
                on_discard(pkt);
            }
        }
        self.count = 0;
        self.bytes_in_flight = 0;
        self.ack_eliciting_in_flight = 0;
        self.last_ack_eliciting_sent_time = None;
        self.loss_time = None;
    }

    /// Discards all tracked packets with `packet_number <= max_pn` (e.g., rejected 0-RTT packets
    /// per RFC 9002 §6.4), invoking `on_discard(pkt)` for each removed packet without counting
    /// them as congestion loss.
    pub fn discard_up_to_with<F>(&mut self, max_pn: u64, mut on_discard: F)
    where
        F: FnMut(SentPacket),
    {
        let mut latest_ae: Option<InstantNs> = None;
        for slot in &mut self.slots {
            if let Some(pkt) = *slot {
                if pkt.packet_number <= max_pn {
                    *slot = None;
                    self.count = self.count.saturating_sub(1);
                    self.bytes_in_flight = self
                        .bytes_in_flight
                        .saturating_sub(u64::from(pkt.sent_bytes));
                    if pkt.ack_eliciting {
                        self.ack_eliciting_in_flight =
                            self.ack_eliciting_in_flight.saturating_sub(1);
                    }
                    on_discard(pkt);
                } else if pkt.ack_eliciting {
                    latest_ae =
                        Some(latest_ae.map_or(pkt.sent_time, |prev| prev.max(pkt.sent_time)));
                }
            }
        }
        self.last_ack_eliciting_sent_time = latest_ae;
        if self.count == 0 {
            self.loss_time = None;
        }
    }

    /// Returns the earliest time-threshold loss deadline, if armed.
    #[must_use]
    pub const fn loss_time(&self) -> Option<InstantNs> {
        self.loss_time
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_estimator_converges_and_computes_pto() {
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

    #[test]
    fn packet_threshold_and_time_threshold_loss_detection() {
        let mut rtt = RttEstimator::default();
        rtt.update(DurationNs::from_millis(20), DurationNs::ZERO, true);
        let mut tracker: SentPacketTracker<16> = SentPacketTracker::new();

        for pn in 0..5u64 {
            tracker
                .on_packet_sent(SentPacket {
                    packet_number: pn,
                    sent_time: InstantNs::from_millis(pn * 2),
                    sent_bytes: 1200,
                    ack_eliciting: true,
                    path_id: PathId::PRIMARY,
                    delivered_at_send: 0,
                    delivered_time_at_send: InstantNs::ZERO,
                })
                .expect("track packet");
        }
        assert_eq!(tracker.bytes_in_flight(), 6000);

        // ACK packet 4 only: packets 0 and 1 satisfy `4 - pn >= 3` -> declared lost!
        // Packets 2 and 3 remain in-flight until loss_time expires.
        let ack = AckFrame::single_range(4, 4, 0, None);
        let out = tracker.on_ack_received(&ack, InstantNs::from_millis(20), &rtt);
        assert_eq!(out.acked_packets, 1);
        assert_eq!(out.lost_packets, 2);
        assert_eq!(out.lost_bytes, 2400);
        assert_eq!(tracker.in_flight_count(), 2);
        assert!(tracker.loss_time().is_some());

        // Advance time past loss_delay (22.5ms) -> packets 2 & 3 become time-threshold lost.
        let (time_lost, time_lost_bytes) =
            tracker.detect_lost_packets(InstantNs::from_millis(50), &rtt);
        assert_eq!(time_lost, 2);
        assert_eq!(time_lost_bytes, 2400);
        assert_eq!(tracker.bytes_in_flight(), 0);
    }
}
