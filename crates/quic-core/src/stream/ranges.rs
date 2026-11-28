//! Fixed-capacity sorted byte-range set operations and sliding ring-buffer helpers.

/// Inclusive-exclusive byte range `[start, end)` within a QUIC `CRYPTO` or `STREAM` byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ByteRange {
    /// Starting byte offset (inclusive).
    pub start: u64,
    /// Ending byte offset (exclusive).
    pub end: u64,
}

impl ByteRange {
    /// Returns the number of bytes in this range.
    #[must_use]
    pub const fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if `start >= end`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// Coalesces overlapping or contiguous ranges in a sorted ascending array.
pub(super) fn coalesce_ranges<const N: usize>(ranges: &mut [ByteRange; N], count: &mut usize) {
    let mut i = 0;
    while i + 1 < *count {
        if ranges[i].end >= ranges[i + 1].start {
            ranges[i].end = ranges[i].end.max(ranges[i + 1].end);
            for j in (i + 1)..(*count - 1) {
                ranges[j] = ranges[j + 1];
            }
            *count -= 1;
        } else {
            i += 1;
        }
    }
}

/// Inserts `[start, end)` into a sorted ascending array of disjoint [`ByteRange`]s.
///
/// When full and non-adjacent, keeps the lowest-offset ranges (evicting the highest-offset entry
/// if `range` lies earlier), which is ideal for SACK tracking so `acked_offset` never stalls.
pub(super) fn insert_range_prefer_lowest<const N: usize>(
    ranges: &mut [ByteRange; N],
    count: &mut usize,
    range: ByteRange,
) {
    if range.is_empty() {
        return;
    }

    let mut pos = *count;
    for (i, r) in ranges.iter().enumerate().take(*count) {
        if range.start <= r.start {
            pos = i;
            break;
        }
    }

    if *count < N {
        for i in (pos..*count).rev() {
            ranges[i + 1] = ranges[i];
        }
        ranges[pos] = range;
        *count += 1;
    } else if pos > 0 && ranges[pos - 1].end >= range.start {
        ranges[pos - 1].end = ranges[pos - 1].end.max(range.end);
    } else if pos < *count && range.end >= ranges[pos].start {
        ranges[pos].start = ranges[pos].start.min(range.start);
        ranges[pos].end = ranges[pos].end.max(range.end);
    } else if pos < *count {
        // Evict highest-offset range so earlier SACK progress is preserved.
        for i in (pos..(*count - 1)).rev() {
            ranges[i + 1] = ranges[i];
        }
        ranges[pos] = range;
    } else {
        return;
    }

    coalesce_ranges(ranges, count);
}

/// Inserts `[start, end)` into a retransmission range list without EVER losing a byte range:
/// if full and disjoint, bridges the smallest gap between two adjacent ranges (minimal spurious
/// retransmission, 100% RFC 9000 legal) so zero lost bytes are forgotten.
pub(super) fn insert_range_coalesce<const N: usize>(
    ranges: &mut [ByteRange; N],
    count: &mut usize,
    range: ByteRange,
) {
    if range.is_empty() {
        return;
    }

    let mut pos = *count;
    for (i, r) in ranges.iter().enumerate().take(*count) {
        if range.start <= r.start {
            pos = i;
            break;
        }
    }

    if *count < N {
        for i in (pos..*count).rev() {
            ranges[i + 1] = ranges[i];
        }
        ranges[pos] = range;
        *count += 1;
    } else if pos > 0 && ranges[pos - 1].end >= range.start {
        ranges[pos - 1].end = ranges[pos - 1].end.max(range.end);
    } else if pos < *count && range.end >= ranges[pos].start {
        ranges[pos].start = ranges[pos].start.min(range.start);
        ranges[pos].end = ranges[pos].end.max(range.end);
    } else if N >= 2 {
        // Merge the closest existing neighbor pair to free a slot, then insert `range`.
        let mut best_idx = 0usize;
        let mut best_gap = u64::MAX;
        for i in 0..(*count - 1) {
            let gap = ranges[i + 1].start.saturating_sub(ranges[i].end);
            if gap < best_gap {
                best_gap = gap;
                best_idx = i;
            }
        }
        ranges[best_idx].end = ranges[best_idx].end.max(ranges[best_idx + 1].end);
        for j in (best_idx + 1)..(*count - 1) {
            ranges[j] = ranges[j + 1];
        }
        *count -= 1;
        insert_range_coalesce(ranges, count, range);
        return;
    } else if N == 1 {
        ranges[0].start = ranges[0].start.min(range.start);
        ranges[0].end = ranges[0].end.max(range.end);
    }

    coalesce_ranges(ranges, count);
}

/// Checks whether a received byte range can be stored in `RecvStreamBuf::ranges` without
/// silently dropping any ACKed bytes. Reserves one slot for the contiguous front (`read_offset`)
/// when out-of-order gaps are present so forward progress is never deadlocked.
pub(super) fn can_insert_recv_range<const N: usize>(
    ranges: &[ByteRange; N],
    count: usize,
    read_offset: u64,
    range: ByteRange,
) -> bool {
    if range.is_empty() {
        return true;
    }
    let mut pos = count;
    for (i, r) in ranges.iter().enumerate().take(count) {
        if range.start <= r.start {
            pos = i;
            break;
        }
    }
    // Always fits if it overlaps or touches an existing range.
    if pos > 0 && ranges[pos - 1].end >= range.start {
        return true;
    }
    if pos < count && range.end >= ranges[pos].start {
        return true;
    }
    if count >= N {
        return false;
    }
    // Reserve the last free slot for the contiguous front (`start == read_offset`) when the
    // front is currently missing so in-order arrival can never be blocked by future gaps.
    let front_missing = count == 0 || ranges[0].start > read_offset;
    !(count + 1 == N && front_missing && range.start > read_offset)
}

/// Inserts a pre-validated received byte range into `RecvStreamBuf::ranges`.
pub(super) fn insert_recv_range<const N: usize>(
    ranges: &mut [ByteRange; N],
    count: &mut usize,
    range: ByteRange,
) {
    if range.is_empty() {
        return;
    }
    let mut pos = *count;
    for (i, r) in ranges.iter().enumerate().take(*count) {
        if range.start <= r.start {
            pos = i;
            break;
        }
    }
    if pos > 0 && ranges[pos - 1].end >= range.start {
        ranges[pos - 1].end = ranges[pos - 1].end.max(range.end);
    } else if pos < *count && range.end >= ranges[pos].start {
        ranges[pos].start = ranges[pos].start.min(range.start);
        ranges[pos].end = ranges[pos].end.max(range.end);
    } else if *count < N {
        for i in (pos..*count).rev() {
            ranges[i + 1] = ranges[i];
        }
        ranges[pos] = range;
        *count += 1;
    }
    coalesce_ranges(ranges, count);
}

/// Removes `[start, end)` from a sorted ascending list of disjoint [`ByteRange`]s.
pub(super) fn subtract_range<const N: usize>(
    ranges: &mut [ByteRange; N],
    count: &mut usize,
    sub: ByteRange,
) {
    if sub.is_empty() {
        return;
    }

    let mut i = 0;
    while i < *count {
        let r = ranges[i];
        if r.end <= sub.start || r.start >= sub.end {
            i += 1;
            continue;
        }
        if sub.start <= r.start && sub.end >= r.end {
            // Entire range removed.
            for j in i..(*count - 1) {
                ranges[j] = ranges[j + 1];
            }
            *count -= 1;
        } else if sub.start <= r.start {
            // Trim prefix.
            ranges[i].start = sub.end;
            i += 1;
        } else if sub.end >= r.end {
            // Trim suffix.
            ranges[i].end = sub.start;
            i += 1;
        } else {
            // Split in the middle: `[r.start, sub.start)` and `[sub.end, r.end)`.
            ranges[i].end = sub.start;
            let right = ByteRange {
                start: sub.end,
                end: r.end,
            };
            if *count < N {
                for j in ((i + 1)..*count).rev() {
                    ranges[j + 1] = ranges[j];
                }
                ranges[i + 1] = right;
                *count += 1;
                i += 2;
            } else {
                i += 1;
            }
        }
    }
}

/// Copies `src` into a ring buffer `ring` of length `CAP` starting at logical stream `offset`.
pub(super) fn ring_write<const CAP: usize>(ring: &mut [u8; CAP], offset: u64, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    let start = (offset as usize) % CAP;
    let first = src.len().min(CAP - start);
    ring[start..start + first].copy_from_slice(&src[..first]);
    let rem = src.len() - first;
    if rem > 0 {
        ring[..rem].copy_from_slice(&src[first..]);
    }
}

/// Copies `dst.len()` bytes from ring buffer `ring` starting at logical stream `offset` into `dst`.
pub(super) fn ring_read<const CAP: usize>(ring: &[u8; CAP], offset: u64, dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    let start = (offset as usize) % CAP;
    let first = dst.len().min(CAP - start);
    dst[..first].copy_from_slice(&ring[start..start + first]);
    let rem = dst.len() - first;
    if rem > 0 {
        dst[first..].copy_from_slice(&ring[..rem]);
    }
}
