//! Fixed-capacity sliding-window ordered receive reassembly buffer.

use crate::error::CoreError;

use super::ranges::{ByteRange, can_insert_recv_range, insert_recv_range, ring_read, ring_write};

/// Fixed-capacity sliding-window ordered receive reassembly buffer for `CRYPTO` or `STREAM`.
#[derive(Debug, Clone)]
pub struct RecvStreamBuf<const CAP: usize, const MAX_RANGES: usize> {
    buf: [u8; CAP],
    read_offset: u64,
    highest_offset: u64,
    final_size: Option<u64>,
    ranges: [ByteRange; MAX_RANGES],
    range_count: usize,
}

impl<const CAP: usize, const MAX_RANGES: usize> Default for RecvStreamBuf<CAP, MAX_RANGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize, const MAX_RANGES: usize> RecvStreamBuf<CAP, MAX_RANGES> {
    /// Creates an empty receive reassembly buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; CAP],
            read_offset: 0,
            highest_offset: 0,
            final_size: None,
            ranges: [ByteRange { start: 0, end: 0 }; MAX_RANGES],
            range_count: 0,
        }
    }

    /// Returns the next unread contiguous stream byte offset.
    #[must_use]
    pub const fn read_offset(&self) -> u64 {
        self.read_offset
    }

    /// Returns the highest byte offset ever received on this stream.
    #[must_use]
    pub const fn highest_offset(&self) -> u64 {
        self.highest_offset
    }

    /// Returns the final size if a `FIN` frame has been received.
    #[must_use]
    pub const fn final_size(&self) -> Option<u64> {
        self.final_size
    }

    /// Returns the number of contiguous in-order bytes ready for immediate reading.
    #[must_use]
    pub fn contiguous_readable_len(&self) -> usize {
        if self.range_count > 0 && self.ranges[0].start == self.read_offset {
            (self.ranges[0].end - self.read_offset) as usize
        } else {
            0
        }
    }

    /// Returns `true` if `FIN` has been received and all preceding bytes have been received
    /// (either ready to read or already read).
    #[must_use]
    pub fn is_fin_ready(&self) -> bool {
        let contiguous_end = self.read_offset + self.contiguous_readable_len() as u64;
        self.final_size == Some(contiguous_end)
    }

    /// Returns `true` if all bytes up to `FIN` have already been read by the caller.
    #[must_use]
    pub const fn is_read_complete(&self) -> bool {
        matches!(self.final_size, Some(fs) if self.read_offset >= fs)
    }

    /// Ingests an incoming `CRYPTO` or `STREAM` frame at `offset`, enforcing `max_stream_data`
    /// and RFC 9000 §4.5 final-size invariants.
    ///
    /// Returns the increase in `highest_offset` (`>= 0`) for connection-level `MAX_DATA` tracking.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::FlowControlError`] if the frame exceeds `max_stream_data` or the
    /// sliding window, or [`CoreError::FinalSizeError`] if `FIN` conflicts with prior state.
    pub fn on_frame(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        max_stream_data: u64,
    ) -> Result<u64, CoreError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(CoreError::FlowControlError)?;

        if end > max_stream_data {
            return Err(CoreError::FlowControlError);
        }

        if end > self.read_offset.saturating_add(CAP as u64) {
            return Err(CoreError::FlowControlError);
        }

        let start = offset.max(self.read_offset);
        if start < end {
            let range = ByteRange { start, end };
            if !can_insert_recv_range(&self.ranges, self.range_count, self.read_offset, range) {
                return Err(CoreError::CapacityExceeded);
            }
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

        if start < end {
            let slice_start = (start - offset) as usize;
            let slice = &data[slice_start..];
            ring_write(&mut self.buf, start, slice);
            insert_recv_range(
                &mut self.ranges,
                &mut self.range_count,
                ByteRange { start, end },
            );
        }

        let old_highest = self.highest_offset;
        if end > self.highest_offset {
            self.highest_offset = end;
        }
        Ok(self.highest_offset - old_highest)
    }

    /// Records a peer `RESET_STREAM` `final_size` so `highest_offset` and `final_size` stay
    /// consistent for duplicate `RESET_STREAM` frames and connection flow-control accounting.
    #[cfg_attr(
        feature = "alloc",
        allow(dead_code, reason = "used by AppRecvBuf in zero-alloc no_std builds")
    )]
    pub(crate) fn on_reset(&mut self, final_size: u64) {
        self.final_size = Some(final_size);
        if final_size > self.highest_offset {
            self.highest_offset = final_size;
        }
        self.read_offset = final_size;
        self.range_count = 0;
    }

    /// Reads contiguous in-order bytes into `dst`, returning `(bytes_read, fin_reached)`.
    pub fn read(&mut self, dst: &mut [u8]) -> (usize, bool) {
        let avail = self.contiguous_readable_len();
        let n = avail.min(dst.len());
        if n > 0 {
            ring_read(&self.buf, self.read_offset, &mut dst[..n]);
            self.read_offset = self.read_offset.saturating_add(n as u64);
            if self.read_offset >= self.ranges[0].end {
                for j in 0..(self.range_count - 1) {
                    self.ranges[j] = self.ranges[j + 1];
                }
                self.range_count -= 1;
            } else {
                self.ranges[0].start = self.read_offset;
            }
        }
        let fin_reached = matches!(self.final_size, Some(fs) if self.read_offset >= fs);
        (n, fin_reached)
    }
}
