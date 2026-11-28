//! Internal fixed-capacity `#![no_std]` queues and received-packet ACK range tracking.

use quic_buf::EcnCodepoint;

use crate::error::CoreError;
use crate::frame::{AckFrame, AckRange, EcnCounts, MAX_ACK_RANGES};

/// Compact fixed-capacity tracker for received packet numbers in one space.
///
/// Maintains sorted descending disjoint ranges so real multi-range RFC 9000 `ACK`
/// (and `ACK_ECN`) frames are produced under loss and reordering without allocating.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct RxAckTracker {
    ranges: [AckRange; MAX_ACK_RANGES],
    count: usize,
    pub(super) ack_needed: bool,
    ecn: EcnCounts,
    saw_ecn: bool,
}

impl RxAckTracker {
    pub(super) const fn new() -> Self {
        Self {
            ranges: [AckRange { start: 0, end: 0 }; MAX_ACK_RANGES],
            count: 0,
            ack_needed: false,
            ecn: EcnCounts {
                ect0: 0,
                ect1: 0,
                ce: 0,
            },
            saw_ecn: false,
        }
    }

    pub(super) fn contains(&self, pn: u64) -> bool {
        self.ranges
            .iter()
            .take(self.count)
            .any(|r| pn >= r.start && pn <= r.end)
    }

    pub(super) fn record(&mut self, pn: u64, ack_eliciting: bool, ecn: EcnCodepoint) {
        if self.contains(pn) {
            return;
        }

        match ecn {
            EcnCodepoint::NotEct => {}
            EcnCodepoint::Ect0 => {
                self.ecn.ect0 += 1;
                self.saw_ecn = true;
            }
            EcnCodepoint::Ect1 => {
                self.ecn.ect1 += 1;
                self.saw_ecn = true;
            }
            EcnCodepoint::Ce => {
                self.ecn.ce += 1;
                self.saw_ecn = true;
            }
        }
        if ack_eliciting {
            self.ack_needed = true;
        }

        if self.count == 0 {
            self.ranges[0] = AckRange { start: pn, end: pn };
            self.count = 1;
            return;
        }

        for i in 0..self.count {
            let r = &mut self.ranges[i];
            if pn >= r.start && pn <= r.end {
                return;
            }
            if pn.checked_add(1) == Some(r.start) {
                r.start = pn;
                self.merge_adjacent();
                return;
            }
            if r.end.checked_add(1) == Some(pn) {
                r.end = pn;
                self.merge_adjacent();
                return;
            }
        }

        let mut insert_idx = self.count;
        for (i, r) in self.ranges.iter().enumerate().take(self.count) {
            if pn > r.end {
                insert_idx = i;
                break;
            }
        }
        if insert_idx >= MAX_ACK_RANGES {
            return;
        }
        let end_idx = self.count.min(MAX_ACK_RANGES - 1);
        for i in (insert_idx..end_idx).rev() {
            self.ranges[i + 1] = self.ranges[i];
        }
        self.ranges[insert_idx] = AckRange { start: pn, end: pn };
        if self.count < MAX_ACK_RANGES {
            self.count += 1;
        }
        self.merge_adjacent();
    }

    fn merge_adjacent(&mut self) {
        let mut i = 0;
        while i + 1 < self.count {
            if self.ranges[i].start <= self.ranges[i + 1].end.saturating_add(1) {
                self.ranges[i].start = self.ranges[i].start.min(self.ranges[i + 1].start);
                self.ranges[i].end = self.ranges[i].end.max(self.ranges[i + 1].end);
                for j in (i + 1)..(self.count - 1) {
                    self.ranges[j] = self.ranges[j + 1];
                }
                self.count -= 1;
            } else {
                i += 1;
            }
        }
    }

    pub(super) const fn has_received(&self) -> bool {
        self.count > 0
    }

    pub(super) fn largest_received(&self) -> u64 {
        if self.count == 0 {
            0
        } else {
            self.ranges[0].end
        }
    }

    pub(super) fn build_ack(&self) -> Option<AckFrame> {
        if self.count == 0 {
            return None;
        }
        Some(AckFrame {
            largest_acked: self.ranges[0].end,
            ack_delay: 0,
            ranges: self.ranges,
            range_count: self.count,
            ecn: if self.saw_ecn { Some(self.ecn) } else { None },
        })
    }
}

/// Fixed-capacity inline FIFO ring buffer (`#![no_std]`, zero `alloc`).
#[derive(Debug)]
pub(super) struct InlineQueue<T, const N: usize> {
    items: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> InlineQueue<T, N> {
    pub(super) const fn new() -> Self {
        Self {
            items: [const { None }; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    pub(super) fn push(&mut self, item: T) -> Result<(), CoreError> {
        if self.len == N {
            return Err(CoreError::CapacityExceeded);
        }
        self.items[self.tail] = Some(item);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        Ok(())
    }

    pub(super) fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.items[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }

    #[cfg_attr(
        feature = "alloc",
        allow(dead_code, reason = "used by BoundedQueue in zero-alloc no_std builds")
    )]
    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) const fn remaining_capacity(&self) -> usize {
        N - self.len
    }
}
