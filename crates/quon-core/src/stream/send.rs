//! Fixed-capacity sliding-window reliable send buffer for `CRYPTO` and `STREAM` frames.

use crate::error::CoreError;

use super::ranges::{
    ByteRange, insert_range_coalesce, insert_range_prefer_lowest, ring_read, ring_write,
    subtract_range,
};

/// Fixed-capacity sliding-window reliable send buffer for `CRYPTO` or `STREAM` data.
///
/// Tracks acknowledged byte ranges so the ring slides forward immediately as packets are
/// acknowledged, and prioritizes exact retransmission of lost ranges before fresh data.
#[derive(Debug, Clone)]
pub struct SendStreamBuf<const CAP: usize, const MAX_RANGES: usize> {
    buf: [u8; CAP],
    acked_offset: u64,
    send_offset: u64,
    write_offset: u64,
    fin_offset: Option<u64>,
    fin_sent: bool,
    fin_acked: bool,
    fin_retransmit: bool,
    acked_count: u8,
    retransmit_count: u8,
    acked_ranges: [ByteRange; MAX_RANGES],
    retransmit: [ByteRange; MAX_RANGES],
}

impl<const CAP: usize, const MAX_RANGES: usize> Default for SendStreamBuf<CAP, MAX_RANGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize, const MAX_RANGES: usize> SendStreamBuf<CAP, MAX_RANGES> {
    /// Creates an empty send buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; CAP],
            acked_offset: 0,
            send_offset: 0,
            write_offset: 0,
            fin_offset: None,
            fin_sent: false,
            fin_acked: false,
            fin_retransmit: false,
            acked_ranges: [ByteRange { start: 0, end: 0 }; MAX_RANGES],
            acked_count: 0,
            retransmit: [ByteRange { start: 0, end: 0 }; MAX_RANGES],
            retransmit_count: 0,
        }
    }

    /// Returns the number of free bytes currently available in the sliding send window.
    #[must_use]
    pub const fn available_capacity(&self) -> usize {
        let used = self.write_offset.saturating_sub(self.acked_offset) as usize;
        CAP.saturating_sub(used)
    }

    /// Returns the total number of bytes written by the local caller so far.
    #[must_use]
    pub const fn write_offset(&self) -> u64 {
        self.write_offset
    }

    /// Returns the highest contiguous offset acknowledged by the peer.
    #[must_use]
    pub const fn acked_offset(&self) -> u64 {
        self.acked_offset
    }

    /// Returns the highest new byte offset ever transmitted so far.
    #[must_use]
    pub const fn send_offset(&self) -> u64 {
        self.send_offset
    }

    /// Returns `true` if `FIN` was set and all bytes (including `FIN`) have been acknowledged.
    #[must_use]
    pub const fn is_all_acked(&self) -> bool {
        match self.fin_offset {
            Some(fin_off) => self.acked_offset >= fin_off && self.fin_acked,
            None => self.acked_offset >= self.write_offset,
        }
    }

    /// Appends `data` (and optional `fin`) into the send buffer, returning how many bytes were
    /// accepted. If the buffer cannot accept all bytes, `fin` is deferred until a subsequent write.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if `FIN` was already queued.
    pub fn write(&mut self, data: &[u8], fin: bool) -> Result<usize, CoreError> {
        if self.fin_offset.is_some() {
            return Err(CoreError::InvalidStateTransition);
        }
        let avail = self.available_capacity();
        let to_write = data.len().min(avail);
        if to_write > 0 {
            ring_write(&mut self.buf, self.write_offset, &data[..to_write]);
            self.write_offset = self.write_offset.saturating_add(to_write as u64);
        }
        if fin && to_write == data.len() {
            self.fin_offset = Some(self.write_offset);
        }
        Ok(to_write)
    }

    /// Returns `true` if there is retransmission data, unsent fresh data within `peer_limit`,
    /// or an unsent/lost `FIN` ready to transmit.
    #[must_use]
    pub fn has_pending(&self, peer_limit: u64) -> bool {
        if self.retransmit_count > 0 || self.fin_retransmit {
            return true;
        }
        let capped_write = self.write_offset.min(peer_limit);
        if capped_write > self.send_offset {
            return true;
        }
        self.fin_offset == Some(self.send_offset) && !self.fin_sent
    }

    /// Extracts the next chunk `(offset, len, fin)` to transmit into `dst` (up to `max_len`),
    /// respecting `peer_limit` for fresh bytes and prioritizing lost retransmissions first.
    pub fn next_chunk(
        &mut self,
        max_len: usize,
        peer_limit: u64,
        dst: &mut [u8],
    ) -> Option<(u64, usize, bool)> {
        let cap = max_len.min(dst.len());

        // 1. Prioritize lost byte ranges needing retransmission.
        while self.retransmit_count > 0 {
            let mut r = self.retransmit[0];
            if r.end <= self.acked_offset {
                let rc = usize::from(self.retransmit_count);
                for j in 0..(rc - 1) {
                    self.retransmit[j] = self.retransmit[j + 1];
                }
                self.retransmit_count -= 1;
                continue;
            }
            if r.start < self.acked_offset {
                r.start = self.acked_offset;
            }
            if cap == 0 {
                return None;
            }
            let take = ((r.end - r.start) as usize).min(cap);
            ring_read(&self.buf, r.start, &mut dst[..take]);
            let chunk_end = r.start + take as u64;
            if chunk_end >= r.end {
                let rc = usize::from(self.retransmit_count);
                for j in 0..(rc - 1) {
                    self.retransmit[j] = self.retransmit[j + 1];
                }
                self.retransmit_count -= 1;
            } else {
                self.retransmit[0].start = chunk_end;
            }
            let fin = if self.fin_retransmit && self.fin_offset == Some(chunk_end) {
                self.fin_retransmit = false;
                true
            } else {
                false
            };
            return Some((r.start, take, fin));
        }

        // 2. Retransmit pure FIN if its carrying packet was lost.
        if self.fin_retransmit
            && let Some(fin_off) = self.fin_offset
        {
            self.fin_retransmit = false;
            return Some((fin_off, 0, true));
        }

        // 3. Emit fresh unsent data within `peer_limit`.
        let allowed_end = self.write_offset.min(peer_limit);
        if allowed_end > self.send_offset && cap > 0 {
            let start = self.send_offset;
            let take = ((allowed_end - start) as usize).min(cap);
            ring_read(&self.buf, start, &mut dst[..take]);
            self.send_offset = start + take as u64;
            let fin = if self.fin_offset == Some(self.send_offset) && !self.fin_sent {
                self.fin_sent = true;
                true
            } else {
                false
            };
            return Some((start, take, fin));
        }

        // 4. Emit zero-length FIN frame once all data up to `fin_offset` has been sent.
        if self.fin_offset == Some(self.send_offset) && !self.fin_sent {
            self.fin_sent = true;
            return Some((self.send_offset, 0, true));
        }

        None
    }

    /// Marks `[offset, offset + len)` (and optional `fin`) as acknowledged by the peer,
    /// sliding `acked_offset` forward whenever the front of the window becomes contiguous.
    pub fn on_ack(&mut self, offset: u64, len: usize, fin: bool) {
        if fin {
            self.fin_acked = true;
            self.fin_retransmit = false;
        }
        let end = offset.saturating_add(len as u64);
        if end > offset {
            let range = ByteRange { start: offset, end };
            let mut rc = usize::from(self.retransmit_count);
            subtract_range(&mut self.retransmit, &mut rc, range);
            self.retransmit_count = rc as u8;
            if end > self.acked_offset {
                let clamped = ByteRange {
                    start: offset.max(self.acked_offset),
                    end,
                };
                let mut ac = usize::from(self.acked_count);
                insert_range_prefer_lowest(&mut self.acked_ranges, &mut ac, clamped);
                while ac > 0 && self.acked_ranges[0].start <= self.acked_offset {
                    self.acked_offset = self.acked_offset.max(self.acked_ranges[0].end);
                    for j in 0..(ac - 1) {
                        self.acked_ranges[j] = self.acked_ranges[j + 1];
                    }
                    ac -= 1;
                }
                self.acked_count = ac as u8;
            }
        }
    }

    /// Marks `[offset, offset + len)` (and optional `fin`) as lost, queuing any still-unacked
    /// subranges for immediate retransmission.
    pub fn on_loss(&mut self, offset: u64, len: usize, fin: bool) {
        if fin && !self.fin_acked {
            self.fin_retransmit = true;
        }
        let end = offset.saturating_add(len as u64);
        if end <= self.acked_offset || end <= offset {
            return;
        }
        // Build unacked subrange(s) excluding `acked_ranges`.
        let mut cursor = offset.max(self.acked_offset);
        let mut rc = usize::from(self.retransmit_count);
        for i in 0..usize::from(self.acked_count) {
            let acked = self.acked_ranges[i];
            if acked.end <= cursor {
                continue;
            }
            if acked.start >= end {
                break;
            }
            if acked.start > cursor {
                insert_range_coalesce(
                    &mut self.retransmit,
                    &mut rc,
                    ByteRange {
                        start: cursor,
                        end: acked.start,
                    },
                );
            }
            cursor = cursor.max(acked.end);
        }
        if cursor < end {
            insert_range_coalesce(
                &mut self.retransmit,
                &mut rc,
                ByteRange { start: cursor, end },
            );
        }
        self.retransmit_count = rc as u8;
    }

    /// Queues all currently sent-but-unacknowledged bytes for PTO probe retransmission.
    pub fn requeue_unacked_for_pto(&mut self) {
        if self.send_offset > self.acked_offset {
            let len = (self.send_offset - self.acked_offset) as usize;
            self.on_loss(self.acked_offset, len, self.fin_sent && !self.fin_acked);
        } else if self.fin_sent && !self.fin_acked {
            self.fin_retransmit = true;
        }
    }
}
