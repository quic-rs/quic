//! Configurable application stream buffer backend.
//!
//! - Without `alloc`: wraps fixed-capacity [`SendStreamBuf`] / [`RecvStreamBuf`] (`STREAM_BUF_CAP`
//!   = 400 B) so bare-metal `#![no_std]` `Connection<2, 32>` remains strictly `< 32 KiB` with zero
//!   heap allocations.
//! - With `alloc`: backs each application stream with heap-allocated sliding ring buffers sized
//!   from `ConnectionConfig` (e.g. `64 KiB`–`4 MiB`) and dynamic range lists for high-BDP
//!   throughput under packet loss and reordering.

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
use super::ranges::ByteRange;
#[cfg(not(feature = "alloc"))]
use super::{MAX_STREAM_RANGES, RecvStreamBuf, STREAM_BUF_CAP, SendStreamBuf};
use crate::error::CoreError;

#[cfg(feature = "alloc")]
fn ring_write_slice(ring: &mut [u8], offset: u64, src: &[u8]) {
    let cap = ring.len();
    if cap == 0 || src.is_empty() {
        return;
    }
    let start = (offset % cap as u64) as usize;
    let first = (cap - start).min(src.len());
    ring[start..start + first].copy_from_slice(&src[..first]);
    if first < src.len() {
        ring[..src.len() - first].copy_from_slice(&src[first..]);
    }
}

#[cfg(feature = "alloc")]
fn ring_read_slice(ring: &[u8], offset: u64, dst: &mut [u8]) {
    let cap = ring.len();
    if cap == 0 || dst.is_empty() {
        return;
    }
    let dst_len = dst.len();
    let start = (offset % cap as u64) as usize;
    let first = (cap - start).min(dst_len);
    dst[..first].copy_from_slice(&ring[start..start + first]);
    if first < dst_len {
        dst[first..].copy_from_slice(&ring[..dst_len - first]);
    }
}

#[cfg(feature = "alloc")]
fn vec_insert_coalesce(ranges: &mut Vec<ByteRange>, incoming: ByteRange) {
    if incoming.is_empty() {
        return;
    }
    let pos = ranges.partition_point(|r| r.start < incoming.start);
    ranges.insert(pos, incoming);
    let mut write = 0usize;
    for read in 0..ranges.len() {
        let cur = ranges[read];
        if write > 0 && cur.start <= ranges[write - 1].end {
            ranges[write - 1].end = ranges[write - 1].end.max(cur.end);
        } else {
            ranges[write] = cur;
            write += 1;
        }
    }
    ranges.truncate(write);
}

#[cfg(feature = "alloc")]
fn vec_subtract_range(ranges: &mut Vec<ByteRange>, remove: ByteRange) {
    if remove.is_empty() {
        return;
    }
    let mut i = 0;
    while i < ranges.len() {
        let r = ranges[i];
        if r.end <= remove.start || r.start >= remove.end {
            i += 1;
            continue;
        }
        if remove.start <= r.start && remove.end >= r.end {
            ranges.remove(i);
        } else if remove.start <= r.start {
            ranges[i].start = remove.end;
            i += 1;
        } else if remove.end >= r.end {
            ranges[i].end = remove.start;
            i += 1;
        } else {
            let tail = ByteRange {
                start: remove.end,
                end: r.end,
            };
            ranges[i].end = remove.start;
            ranges.insert(i + 1, tail);
            i += 2;
        }
    }
}

/// Application stream send buffer (`no_std` fixed ring or `alloc` dynamically sized ring).
#[derive(Debug, Clone)]
pub(crate) struct AppSendBuf {
    #[cfg(not(feature = "alloc"))]
    inner: SendStreamBuf<STREAM_BUF_CAP, MAX_STREAM_RANGES>,
    #[cfg(feature = "alloc")]
    buf: Box<[u8]>,
    #[cfg(feature = "alloc")]
    acked_offset: u64,
    #[cfg(feature = "alloc")]
    send_offset: u64,
    #[cfg(feature = "alloc")]
    write_offset: u64,
    #[cfg(feature = "alloc")]
    fin_offset: Option<u64>,
    #[cfg(feature = "alloc")]
    fin_sent: bool,
    #[cfg(feature = "alloc")]
    fin_acked: bool,
    #[cfg(feature = "alloc")]
    fin_retransmit: bool,
    #[cfg(feature = "alloc")]
    acked_ranges: Vec<ByteRange>,
    #[cfg(feature = "alloc")]
    retransmit: Vec<ByteRange>,
}

impl AppSendBuf {
    #[must_use]
    pub(crate) fn with_capacity(cap: usize) -> Self {
        #[cfg(not(feature = "alloc"))]
        {
            let _ = cap;
            Self {
                inner: SendStreamBuf::new(),
            }
        }
        #[cfg(feature = "alloc")]
        {
            let actual = cap.max(1);
            Self {
                buf: vec![0u8; actual].into_boxed_slice(),
                acked_offset: 0,
                send_offset: 0,
                write_offset: 0,
                fin_offset: None,
                fin_sent: false,
                fin_acked: false,
                fin_retransmit: false,
                acked_ranges: Vec::new(),
                retransmit: Vec::new(),
            }
        }
    }

    #[must_use]
    #[allow(dead_code, reason = "used for capacity queries and diagnostics")]
    pub(crate) fn capacity(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            STREAM_BUF_CAP
        }
        #[cfg(feature = "alloc")]
        {
            self.buf.len()
        }
    }

    #[must_use]
    pub(crate) fn available_capacity(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.available_capacity()
        }
        #[cfg(feature = "alloc")]
        {
            let used = self.write_offset.saturating_sub(self.acked_offset) as usize;
            self.buf.len().saturating_sub(used)
        }
    }

    #[must_use]
    pub(crate) fn write_offset(&self) -> u64 {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.write_offset()
        }
        #[cfg(feature = "alloc")]
        {
            self.write_offset
        }
    }

    #[must_use]
    pub(crate) fn send_offset(&self) -> u64 {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.send_offset()
        }
        #[cfg(feature = "alloc")]
        {
            self.send_offset
        }
    }

    #[must_use]
    pub(crate) fn is_all_acked(&self) -> bool {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.is_all_acked()
        }
        #[cfg(feature = "alloc")]
        {
            match self.fin_offset {
                Some(fin_off) => self.acked_offset >= fin_off && self.fin_acked,
                None => self.acked_offset >= self.write_offset,
            }
        }
    }

    pub(crate) fn write(&mut self, data: &[u8], fin: bool) -> Result<usize, CoreError> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.write(data, fin)
        }
        #[cfg(feature = "alloc")]
        {
            if self.fin_offset.is_some() {
                return Err(CoreError::InvalidStateTransition);
            }
            let avail = self.available_capacity();
            let to_write = data.len().min(avail);
            if to_write > 0 {
                ring_write_slice(&mut self.buf, self.write_offset, &data[..to_write]);
                self.write_offset = self.write_offset.saturating_add(to_write as u64);
            }
            if fin && to_write == data.len() {
                self.fin_offset = Some(self.write_offset);
            }
            Ok(to_write)
        }
    }

    #[must_use]
    pub(crate) fn has_pending(&self, peer_limit: u64) -> bool {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.has_pending(peer_limit)
        }
        #[cfg(feature = "alloc")]
        {
            if !self.retransmit.is_empty() || self.fin_retransmit {
                return true;
            }
            let capped_write = self.write_offset.min(peer_limit);
            if capped_write > self.send_offset {
                return true;
            }
            self.fin_offset == Some(self.send_offset) && !self.fin_sent
        }
    }

    pub(crate) fn next_chunk(
        &mut self,
        max_len: usize,
        peer_limit: u64,
        dst: &mut [u8],
    ) -> Option<(u64, usize, bool)> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.next_chunk(max_len, peer_limit, dst)
        }
        #[cfg(feature = "alloc")]
        {
            let cap = max_len.min(dst.len());
            while !self.retransmit.is_empty() {
                let mut r = self.retransmit[0];
                if r.end <= self.acked_offset {
                    self.retransmit.remove(0);
                    continue;
                }
                if r.start < self.acked_offset {
                    r.start = self.acked_offset;
                }
                if cap == 0 {
                    return None;
                }
                let take = ((r.end - r.start) as usize).min(cap);
                ring_read_slice(&self.buf, r.start, &mut dst[..take]);
                let chunk_end = r.start + take as u64;
                if chunk_end >= r.end {
                    self.retransmit.remove(0);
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
            if self.fin_retransmit
                && let Some(fin_off) = self.fin_offset
            {
                self.fin_retransmit = false;
                return Some((fin_off, 0, true));
            }
            let allowed_end = self.write_offset.min(peer_limit);
            if allowed_end > self.send_offset && cap > 0 {
                let start = self.send_offset;
                let take = ((allowed_end - start) as usize).min(cap);
                ring_read_slice(&self.buf, start, &mut dst[..take]);
                self.send_offset = start + take as u64;
                let fin = if self.fin_offset == Some(self.send_offset) && !self.fin_sent {
                    self.fin_sent = true;
                    true
                } else {
                    false
                };
                return Some((start, take, fin));
            }
            if self.fin_offset == Some(self.send_offset) && !self.fin_sent {
                self.fin_sent = true;
                return Some((self.send_offset, 0, true));
            }
            None
        }
    }

    pub(crate) fn on_ack(&mut self, offset: u64, len: usize, fin: bool) {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.on_ack(offset, len, fin);
        }
        #[cfg(feature = "alloc")]
        {
            if fin {
                self.fin_acked = true;
                self.fin_retransmit = false;
            }
            let end = offset.saturating_add(len as u64);
            if end > offset {
                let range = ByteRange { start: offset, end };
                vec_subtract_range(&mut self.retransmit, range);
                if end > self.acked_offset {
                    let clamped = ByteRange {
                        start: offset.max(self.acked_offset),
                        end,
                    };
                    vec_insert_coalesce(&mut self.acked_ranges, clamped);
                    while let Some(first) = self.acked_ranges.first().copied() {
                        if first.start <= self.acked_offset {
                            self.acked_offset = self.acked_offset.max(first.end);
                            self.acked_ranges.remove(0);
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn on_loss(&mut self, offset: u64, len: usize, fin: bool) {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.on_loss(offset, len, fin);
        }
        #[cfg(feature = "alloc")]
        {
            if fin && !self.fin_acked {
                self.fin_retransmit = true;
            }
            let end = offset.saturating_add(len as u64);
            if end <= self.acked_offset || end <= offset {
                return;
            }
            let mut cursor = offset.max(self.acked_offset);
            for acked in &self.acked_ranges {
                if acked.end <= cursor {
                    continue;
                }
                if acked.start >= end {
                    break;
                }
                if acked.start > cursor {
                    vec_insert_coalesce(
                        &mut self.retransmit,
                        ByteRange {
                            start: cursor,
                            end: acked.start,
                        },
                    );
                }
                cursor = cursor.max(acked.end);
            }
            if cursor < end {
                vec_insert_coalesce(&mut self.retransmit, ByteRange { start: cursor, end });
            }
        }
    }

    pub(crate) fn requeue_unacked_for_pto(&mut self) {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.requeue_unacked_for_pto();
        }
        #[cfg(feature = "alloc")]
        {
            if self.send_offset > self.acked_offset {
                let len = (self.send_offset - self.acked_offset) as usize;
                self.on_loss(self.acked_offset, len, self.fin_sent && !self.fin_acked);
            } else if self.fin_sent && !self.fin_acked {
                self.fin_retransmit = true;
            }
        }
    }
}

/// Application stream receive reassembly buffer (`no_std` fixed ring or `alloc` dynamic ring).
#[derive(Debug, Clone)]
pub(crate) struct AppRecvBuf {
    #[cfg(not(feature = "alloc"))]
    inner: RecvStreamBuf<STREAM_BUF_CAP, MAX_STREAM_RANGES>,
    #[cfg(feature = "alloc")]
    buf: Box<[u8]>,
    #[cfg(feature = "alloc")]
    read_offset: u64,
    #[cfg(feature = "alloc")]
    highest_offset: u64,
    #[cfg(feature = "alloc")]
    final_size: Option<u64>,
    #[cfg(feature = "alloc")]
    ranges: Vec<ByteRange>,
}

impl AppRecvBuf {
    #[must_use]
    pub(crate) fn with_capacity(cap: usize) -> Self {
        #[cfg(not(feature = "alloc"))]
        {
            let _ = cap;
            Self {
                inner: RecvStreamBuf::new(),
            }
        }
        #[cfg(feature = "alloc")]
        {
            let actual = cap.max(1);
            Self {
                buf: vec![0u8; actual].into_boxed_slice(),
                read_offset: 0,
                highest_offset: 0,
                final_size: None,
                ranges: Vec::new(),
            }
        }
    }

    #[must_use]
    pub(crate) fn capacity(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            STREAM_BUF_CAP
        }
        #[cfg(feature = "alloc")]
        {
            self.buf.len()
        }
    }

    #[must_use]
    pub(crate) fn read_offset(&self) -> u64 {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.read_offset()
        }
        #[cfg(feature = "alloc")]
        {
            self.read_offset
        }
    }

    #[must_use]
    pub(crate) fn highest_offset(&self) -> u64 {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.highest_offset()
        }
        #[cfg(feature = "alloc")]
        {
            self.highest_offset
        }
    }

    #[must_use]
    pub(crate) fn final_size(&self) -> Option<u64> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.final_size()
        }
        #[cfg(feature = "alloc")]
        {
            self.final_size
        }
    }

    #[must_use]
    pub(crate) fn contiguous_readable_len(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.contiguous_readable_len()
        }
        #[cfg(feature = "alloc")]
        {
            if let Some(first) = self.ranges.first()
                && first.start == self.read_offset
            {
                (first.end - self.read_offset) as usize
            } else {
                0
            }
        }
    }

    #[must_use]
    pub(crate) fn is_fin_ready(&self) -> bool {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.is_fin_ready()
        }
        #[cfg(feature = "alloc")]
        {
            let contiguous_end = self.read_offset + self.contiguous_readable_len() as u64;
            self.final_size == Some(contiguous_end)
        }
    }

    pub(crate) fn on_frame(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        max_stream_data: u64,
    ) -> Result<u64, CoreError> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.on_frame(offset, data, fin, max_stream_data)
        }
        #[cfg(feature = "alloc")]
        {
            let end = offset
                .checked_add(data.len() as u64)
                .ok_or(CoreError::FlowControlError)?;
            if end > max_stream_data {
                return Err(CoreError::FlowControlError);
            }
            if end > self.read_offset.saturating_add(self.buf.len() as u64) {
                return Err(CoreError::FlowControlError);
            }
            if let Some(fs) = self.final_size {
                if end > fs {
                    return Err(CoreError::FinalSizeError);
                }
                if fin && end != fs {
                    return Err(CoreError::FinalSizeError);
                }
            } else if fin {
                if end < self.highest_offset {
                    return Err(CoreError::FinalSizeError);
                }
                self.final_size = Some(end);
            }

            let start = offset.max(self.read_offset);
            if start < end {
                let slice_start = (start - offset) as usize;
                ring_write_slice(&mut self.buf, start, &data[slice_start..]);
                vec_insert_coalesce(&mut self.ranges, ByteRange { start, end });
            }

            let old_highest = self.highest_offset;
            if end > self.highest_offset {
                self.highest_offset = end;
            }
            Ok(self.highest_offset - old_highest)
        }
    }

    pub(crate) fn on_reset(&mut self, final_size: u64) {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.on_reset(final_size);
        }
        #[cfg(feature = "alloc")]
        {
            self.final_size = Some(final_size);
            if final_size > self.highest_offset {
                self.highest_offset = final_size;
            }
            self.read_offset = final_size;
            self.ranges.clear();
        }
    }

    pub(crate) fn read(&mut self, dst: &mut [u8]) -> (usize, bool) {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.read(dst)
        }
        #[cfg(feature = "alloc")]
        {
            let avail = self.contiguous_readable_len();
            let n = avail.min(dst.len());
            if n > 0 {
                ring_read_slice(&self.buf, self.read_offset, &mut dst[..n]);
                self.read_offset = self.read_offset.saturating_add(n as u64);
                if self.read_offset >= self.ranges[0].end {
                    self.ranges.remove(0);
                } else {
                    self.ranges[0].start = self.read_offset;
                }
            }
            let fin_reached = matches!(self.final_size, Some(fs) if self.read_offset >= fs);
            (n, fin_reached)
        }
    }
}
