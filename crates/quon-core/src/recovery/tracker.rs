//! In-flight packet tracker (`#![no_std]` fixed arrays + `alloc` O(1) `VecDeque` ring).

#[cfg(feature = "alloc")]
use alloc::{collections::VecDeque, vec::Vec};

use quon_buf::{DurationNs, InstantNs};

use super::{AckOutcome, PACKET_THRESHOLD, RttEstimator, SentPacket};
use crate::error::CoreError;
use crate::frame::AckFrame;
use crate::multipath::PathId;

/// In-flight packet tracker for a single [`PacketNumberSpace`](super::PacketNumberSpace).
///
/// Uses fixed arrays `[Option<SentPacket>; MAX_INFLIGHT]` in zero-`alloc` `#![no_std]` builds to
/// guarantee a deterministic `< 32 KiB` `Connection<2, 32>` footprint, and upgrades to an O(1)
/// `VecDeque` ring (plus sparse PN overflow) up to runtime `max_cap` when `alloc` is enabled.
#[derive(Debug)]
pub struct SentPacketTracker<const MAX_INFLIGHT: usize> {
    #[cfg(not(feature = "alloc"))]
    slots: [Option<SentPacket>; MAX_INFLIGHT],
    #[cfg(feature = "alloc")]
    ring: VecDeque<Option<SentPacket>>,
    #[cfg(feature = "alloc")]
    base_pn: u64,
    #[cfg(feature = "alloc")]
    overflow: Vec<SentPacket>,
    #[cfg(feature = "alloc")]
    max_cap: usize,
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
    /// Creates an empty tracker with default capacity `MAX_INFLIGHT`.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity(MAX_INFLIGHT)
    }

    /// Creates an empty tracker configured to hold up to `max_inflight` unacknowledged packets
    /// when `alloc` is enabled (clamped to `MAX_INFLIGHT` in zero-`alloc` builds).
    #[must_use]
    pub const fn with_capacity(max_inflight: usize) -> Self {
        #[cfg(not(feature = "alloc"))]
        let _ = max_inflight;
        Self {
            #[cfg(not(feature = "alloc"))]
            slots: [None; MAX_INFLIGHT],
            #[cfg(feature = "alloc")]
            ring: VecDeque::new(),
            #[cfg(feature = "alloc")]
            base_pn: 0,
            #[cfg(feature = "alloc")]
            overflow: Vec::new(),
            #[cfg(feature = "alloc")]
            max_cap: if max_inflight == 0 { 1 } else { max_inflight },
            count: 0,
            bytes_in_flight: 0,
            ack_eliciting_in_flight: 0,
            largest_acked: None,
            last_ack_eliciting_sent_time: None,
            loss_time: None,
        }
    }

    #[cfg(feature = "alloc")]
    #[inline]
    fn trim_front(&mut self) {
        while matches!(self.ring.front(), Some(None)) {
            let _ = self.ring.pop_front();
            self.base_pn = self.base_pn.saturating_add(1);
        }
    }

    #[inline]
    fn record_acked_pkt<F>(
        &mut self,
        pkt: SentPacket,
        outcome: &mut AckOutcome,
        on_resolved: &mut F,
    ) where
        F: FnMut(SentPacket, bool),
    {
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
            // Recorded unconditionally; caller compares with `ack.largest_acked`.
            outcome.newly_acked_largest_sent_time = Some(pkt.sent_time);
            outcome.newly_acked_largest_path = Some(pkt.path_id);
        }
    }

    /// Records a newly transmitted packet in the in-flight table.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CapacityExceeded`] if the tracker capacity is already full.
    pub fn on_packet_sent(&mut self, pkt: SentPacket) -> Result<(), CoreError> {
        #[cfg(not(feature = "alloc"))]
        {
            let slot = self
                .slots
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(CoreError::CapacityExceeded)?;
            *slot = Some(pkt);
        }
        #[cfg(feature = "alloc")]
        {
            if self.count >= self.max_cap {
                return Err(CoreError::CapacityExceeded);
            }
            self.trim_front();
            if self.ring.is_empty() {
                self.base_pn = pkt.packet_number;
                self.ring.push_back(Some(pkt));
            } else if let Some(off_u64) = pkt.packet_number.checked_sub(self.base_pn) {
                let gap_limit = self.max_cap.saturating_mul(2).max(64);
                if let Ok(off) = usize::try_from(off_u64)
                    && off <= gap_limit
                {
                    if off < self.ring.len() {
                        if self.ring[off].is_none() {
                            self.ring[off] = Some(pkt);
                        } else {
                            self.overflow.push(pkt);
                        }
                    } else {
                        while self.ring.len() < off {
                            self.ring.push_back(None);
                        }
                        self.ring.push_back(Some(pkt));
                    }
                } else {
                    self.overflow.push(pkt);
                }
            } else {
                self.overflow.push(pkt);
            }
        }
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

        self.largest_acked = Some(match self.largest_acked {
            Some(prev) => prev.max(ack.largest_acked),
            None => ack.largest_acked,
        });

        #[cfg(not(feature = "alloc"))]
        {
            for idx in 0..self.slots.len() {
                if let Some(pkt) = self.slots[idx]
                    && ack.acknowledges(pkt.packet_number)
                {
                    self.slots[idx] = None;
                    self.record_acked_pkt(pkt, &mut outcome, &mut on_resolved);
                }
            }
        }

        #[cfg(feature = "alloc")]
        {
            if !self.ring.is_empty() {
                let ring_end = self.base_pn.saturating_add(self.ring.len() as u64 - 1);
                for range in ack.active_ranges() {
                    if range.end < self.base_pn || range.start > ring_end {
                        continue;
                    }
                    let lo = range.start.max(self.base_pn);
                    let hi = range.end.min(ring_end);
                    for pn in lo..=hi {
                        let idx = (pn - self.base_pn) as usize;
                        if let Some(pkt) = self.ring[idx].take() {
                            self.record_acked_pkt(pkt, &mut outcome, &mut on_resolved);
                        }
                    }
                }
            }
            if !self.overflow.is_empty() {
                let mut i = 0;
                while i < self.overflow.len() {
                    if ack.acknowledges(self.overflow[i].packet_number) {
                        let pkt = self.overflow.swap_remove(i);
                        self.record_acked_pkt(pkt, &mut outcome, &mut on_resolved);
                    } else {
                        i += 1;
                    }
                }
            }
            self.trim_front();
        }

        if outcome.largest_newly_acked_pn != Some(ack.largest_acked) {
            outcome.newly_acked_largest_sent_time = None;
            outcome.newly_acked_largest_path = None;
        }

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

    #[inline]
    fn eval_loss_candidate<F>(
        &mut self,
        pkt: SentPacket,
        scan: &mut LossScan,
        on_lost: &mut F,
    ) -> bool
    where
        F: FnMut(SentPacket),
    {
        let packet_thresh_lost =
            scan.largest_acked.saturating_sub(pkt.packet_number) >= PACKET_THRESHOLD;
        let time_thresh_lost = pkt.sent_time <= scan.lost_send_time;

        if packet_thresh_lost || time_thresh_lost {
            self.count -= 1;
            self.bytes_in_flight = self
                .bytes_in_flight
                .saturating_sub(u64::from(pkt.sent_bytes));
            if pkt.ack_eliciting {
                self.ack_eliciting_in_flight = self.ack_eliciting_in_flight.saturating_sub(1);
            }
            scan.lost_packets += 1;
            scan.lost_bytes += u64::from(pkt.sent_bytes);
            on_lost(pkt);
            true
        } else {
            let pkt_loss_time = pkt.sent_time.saturating_add(scan.loss_delay);
            scan.next_loss_time = Some(match scan.next_loss_time {
                Some(cur) => cur.min(pkt_loss_time),
                None => pkt_loss_time,
            });
            false
        }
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
        let mut scan = LossScan {
            largest_acked,
            lost_send_time: now.saturating_sub(loss_delay),
            loss_delay,
            next_loss_time: None,
            lost_packets: 0,
            lost_bytes: 0,
        };

        #[cfg(not(feature = "alloc"))]
        {
            for idx in 0..self.slots.len() {
                if let Some(pkt) = self.slots[idx]
                    && pkt.packet_number <= largest_acked
                    && self.eval_loss_candidate(pkt, &mut scan, &mut on_lost)
                {
                    self.slots[idx] = None;
                }
            }
        }

        #[cfg(feature = "alloc")]
        {
            let limit = if !self.ring.is_empty() && largest_acked >= self.base_pn {
                usize::try_from(largest_acked - self.base_pn)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1)
                    .min(self.ring.len())
            } else {
                0
            };
            for idx in 0..limit {
                if let Some(pkt) = self.ring[idx]
                    && self.eval_loss_candidate(pkt, &mut scan, &mut on_lost)
                {
                    self.ring[idx] = None;
                }
            }
            if !self.overflow.is_empty() {
                let mut i = 0;
                while i < self.overflow.len() {
                    let pkt = self.overflow[i];
                    if pkt.packet_number <= largest_acked
                        && self.eval_loss_candidate(pkt, &mut scan, &mut on_lost)
                    {
                        let _ = self.overflow.swap_remove(i);
                    } else {
                        i += 1;
                    }
                }
            }
            self.trim_front();
        }

        self.loss_time = scan.next_loss_time;
        (scan.lost_packets, scan.lost_bytes)
    }

    /// Returns `true` if all slots in this tracker are currently occupied.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        #[cfg(not(feature = "alloc"))]
        {
            self.count >= MAX_INFLIGHT
        }
        #[cfg(feature = "alloc")]
        {
            self.count >= self.max_cap
        }
    }

    #[cfg(not(feature = "alloc"))]
    fn iter_in_flight(&self) -> impl Iterator<Item = &SentPacket> {
        self.slots.iter().flatten()
    }

    #[cfg(feature = "alloc")]
    fn iter_in_flight(&self) -> impl Iterator<Item = &SentPacket> {
        self.ring.iter().flatten().chain(self.overflow.iter())
    }

    /// Returns the most recent send timestamp of an in-flight ack-eliciting packet on `path_id`.
    #[must_use]
    pub fn last_ack_eliciting_sent_time_on_path(&self, path_id: PathId) -> Option<InstantNs> {
        let mut latest: Option<InstantNs> = None;
        for pkt in self.iter_in_flight() {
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
        for pkt in self.iter_in_flight() {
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

    /// Discards all tracked packets in this space (RFC 9002 §6.4).
    pub fn discard_all_with<F>(&mut self, mut on_discard: F)
    where
        F: FnMut(SentPacket),
    {
        #[cfg(not(feature = "alloc"))]
        for slot in &mut self.slots {
            if let Some(pkt) = slot.take() {
                on_discard(pkt);
            }
        }
        #[cfg(feature = "alloc")]
        {
            for pkt in self.ring.drain(..).flatten() {
                on_discard(pkt);
            }
            for pkt in self.overflow.drain(..) {
                on_discard(pkt);
            }
            self.base_pn = 0;
        }
        self.count = 0;
        self.bytes_in_flight = 0;
        self.ack_eliciting_in_flight = 0;
        self.last_ack_eliciting_sent_time = None;
        self.loss_time = None;
    }

    /// Discards all tracked packets with `packet_number <= max_pn` without counting them as loss.
    pub fn discard_up_to_with<F>(&mut self, max_pn: u64, mut on_discard: F)
    where
        F: FnMut(SentPacket),
    {
        let mut latest_ae: Option<InstantNs> = None;
        #[cfg(not(feature = "alloc"))]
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
        #[cfg(feature = "alloc")]
        {
            for slot in &mut self.ring {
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
            let mut i = 0;
            while i < self.overflow.len() {
                let pkt = self.overflow[i];
                if pkt.packet_number <= max_pn {
                    let _ = self.overflow.swap_remove(i);
                    self.count = self.count.saturating_sub(1);
                    self.bytes_in_flight = self
                        .bytes_in_flight
                        .saturating_sub(u64::from(pkt.sent_bytes));
                    if pkt.ack_eliciting {
                        self.ack_eliciting_in_flight =
                            self.ack_eliciting_in_flight.saturating_sub(1);
                    }
                    on_discard(pkt);
                } else {
                    if pkt.ack_eliciting {
                        latest_ae =
                            Some(latest_ae.map_or(pkt.sent_time, |prev| prev.max(pkt.sent_time)));
                    }
                    i += 1;
                }
            }
            self.trim_front();
        }
        self.last_ack_eliciting_sent_time = latest_ae;
        if self.count == 0 {
            self.loss_time = None;
        }
    }

    pub(crate) const fn loss_time(&self) -> Option<InstantNs> {
        self.loss_time
    }
}

struct LossScan {
    largest_acked: u64,
    lost_send_time: InstantNs,
    loss_delay: DurationNs,
    next_loss_time: Option<InstantNs>,
    lost_packets: u32,
    lost_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let ack = AckFrame::single_range(4, 4, 0, None);
        let out = tracker.on_ack_received(&ack, InstantNs::from_millis(20), &rtt);
        assert_eq!(out.acked_packets, 1);
        assert_eq!(out.lost_packets, 2);
        assert_eq!(out.lost_bytes, 2400);
        assert_eq!(tracker.in_flight_count(), 2);
        assert!(tracker.loss_time().is_some());

        let (time_lost, time_lost_bytes) =
            tracker.detect_lost_packets(InstantNs::from_millis(50), &rtt);
        assert_eq!(time_lost, 2);
        assert_eq!(time_lost_bytes, 2400);
        assert_eq!(tracker.bytes_in_flight(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn dynamic_ring_scales_past_compile_time_const_cap() {
        let mut rtt = RttEstimator::default();
        rtt.update(DurationNs::from_millis(20), DurationNs::ZERO, true);
        let mut tracker: SentPacketTracker<64> = SentPacketTracker::with_capacity(4096);

        for pn in 0..2048u64 {
            tracker
                .on_packet_sent(SentPacket {
                    packet_number: pn,
                    sent_time: InstantNs::from_millis(pn / 64),
                    sent_bytes: 1200,
                    ack_eliciting: true,
                    path_id: PathId::PRIMARY,
                    delivered_at_send: 0,
                    delivered_time_at_send: InstantNs::ZERO,
                })
                .expect("track 2048 packets on MAX_INFLIGHT=64");
        }
        assert_eq!(tracker.in_flight_count(), 2048);
        assert!(!tracker.is_full());

        let ack = AckFrame::single_range(0, 1999, 0, None);
        let out = tracker.on_ack_received(&ack, InstantNs::from_millis(20), &rtt);
        assert_eq!(out.acked_packets, 2000);
        assert_eq!(tracker.in_flight_count(), 48);
    }
}
