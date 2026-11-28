//! Linux `IORING_REGISTER_PBUF_RING` + `IORING_OP_RECVMSG_MULTISHOT` zero-copy RX support.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::os::fd::RawFd;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU16, Ordering};

use io_uring::types::RecvMsgOut;
use io_uring::{IoUring, opcode, types};
use quon_buf::{BufId, InstantNs, SlabPool};

use crate::udp_opts::{decode_rx_cmsg_bytes, name_bytes_to_socket_addr};
use crate::{IoCompletion, split_gro_payload_at};

/// Buffer group ID registered with `IORING_REGISTER_PBUF_RING`.
pub(crate) const PBUF_BGID: u16 = 0;

/// SQE/CQE `user_data` op tag for `IORING_OP_RECVMSG_MULTISHOT`.
pub(crate) const OP_RECV_MULTI: u64 = 5;

const fn multi_user_data() -> u64 {
    OP_RECV_MULTI << 48
}

/// Control buffer size (`msg_controllen`) passed to `IORING_OP_RECVMSG_MULTISHOT`.
const PBUF_CONTROL_LEN: usize = 64;

/// Name buffer size (`msg_namelen`) passed to `IORING_OP_RECVMSG_MULTISHOT`.
const PBUF_NAME_LEN: usize = size_of::<libc::sockaddr_in6>();

/// Minimum `SLOT_SIZE` needed to fit a 1472 B QUIC MTU plus `RecvMsgMulti` header overhead.
pub(crate) const MIN_PBUF_SLOT_SIZE: usize = 1600;

/// Page-aligned `struct io_uring_buf` entry (16 bytes, Linux UAPI `io_uring.h`).
#[repr(C)]
struct IoUringBufEntry {
    addr: u64,
    len: u32,
    bid: u16,
    resv: u16,
}

const _: () = assert!(size_of::<IoUringBufEntry>() == 16);
const _: () = assert!(align_of::<IoUringBufEntry>() == 8);

/// Page-aligned kernel-shared provided buffer ring (`IORING_REGISTER_PBUF_RING`).
///
/// In Linux UAPI, `bufs[0].resv` (byte offset `14..16` of the ring base) is aliased with the
/// atomic producer `tail` field. [`Self::push`] therefore writes only `addr`, `len`, and `bid`
/// (bytes `0..14` of each 16-byte entry), leaving byte offset `14` untouched until
/// [`Self::commit`] publishes the new tail with `Ordering::Release`.
pub(crate) struct PbufRing {
    ptr: NonNull<u8>,
    layout: Layout,
    ring_entries: u16,
    mask: u16,
    local_tail: u16,
}

impl PbufRing {
    pub(crate) fn new(min_entries: usize) -> Self {
        let ring_entries = min_entries.next_power_of_two().clamp(16, 32_768) as u16;
        let byte_len = usize::from(ring_entries) * size_of::<IoUringBufEntry>();
        let layout = Layout::from_size_align(byte_len, 4096).expect("valid pbuf ring layout");
        // SAFETY: `byte_len` is non-zero (`>= 256` bytes) and `4096`-aligned.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).expect("pbuf ring allocation failed");
        Self {
            ptr,
            layout,
            ring_entries,
            mask: ring_entries - 1,
            local_tail: 0,
        }
    }

    #[must_use]
    pub(crate) fn ring_addr(&self) -> u64 {
        self.ptr.as_ptr() as u64
    }

    #[must_use]
    pub(crate) const fn ring_entries(&self) -> u16 {
        self.ring_entries
    }

    /// Writes a buffer entry at `local_tail & mask` without modifying the ring `tail` at offset 14.
    pub(crate) fn push(&mut self, addr: u64, len: u32, bid: u16) {
        let idx = usize::from(self.local_tail & self.mask);
        let entry_byte_off = idx * size_of::<IoUringBufEntry>();
        // SAFETY: `idx < self.ring_entries`, so `entry_byte_off + 14 <= layout.size()`. Writing
        // bytes `0..14` leaves `bufs[0].resv` (atomic `tail` at byte offset 14) untouched.
        unsafe {
            let base = self.ptr.as_ptr().add(entry_byte_off);
            ptr::write(base.cast::<u64>(), addr);
            ptr::write(base.add(8).cast::<u32>(), len);
            ptr::write(base.add(12).cast::<u16>(), bid);
        }
        self.local_tail = self.local_tail.wrapping_add(1);
    }

    /// Publishes `local_tail` to the kernel via `AtomicU16::store(..., Ordering::Release)`.
    pub(crate) fn commit(&self) {
        // SAFETY: Ring base is 4096-byte aligned, so `base + 14` is 2-byte aligned within the
        // `>= 256`-byte allocation and matches `io_uring_buf_ring::tail`.
        let tail_atomic = unsafe { &*(self.ptr.as_ptr().add(14).cast::<AtomicU16>()) };
        tail_atomic.store(self.local_tail, Ordering::Release);
    }
}

impl Drop for PbufRing {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `alloc_zeroed(self.layout)` and is freed only
        // after `unregister_buf_ring` (or leaked on kernel cancel timeout in `UringDriver::drop`).
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

/// Complete multishot RX provided-buffer state owned by [`UringDriver`](super::uring::UringDriver).
pub(crate) struct PbufRxState {
    ring: PbufRing,
    msghdr: Box<libc::msghdr>,
    armed: bool,
}

impl PbufRxState {
    /// Attempts to allocate and register `IORING_REGISTER_PBUF_RING` on `io_uring`.
    pub(crate) fn try_register(io: &IoUring, min_entries: usize) -> Option<Self> {
        let candidate = PbufRing::new(min_entries);
        // SAFETY: `candidate` is page-aligned and stays pinned until `unregister_buf_ring`.
        unsafe {
            io.submitter().register_buf_ring_with_flags(
                candidate.ring_addr(),
                candidate.ring_entries(),
                PBUF_BGID,
                0,
            )
        }
        .ok()?;
        // SAFETY: `libc::msghdr` is a plain C POD struct valid when zeroed.
        let mut msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
        msghdr.msg_namelen = PBUF_NAME_LEN as libc::socklen_t;
        msghdr.msg_controllen = PBUF_CONTROL_LEN;
        Some(Self {
            ring: candidate,
            msghdr,
            armed: false,
        })
    }

    #[must_use]
    pub(crate) const fn is_armed(&self) -> bool {
        self.armed
    }

    /// Refills `SlabPool` slots into the provided buffer ring and arms `RecvMsgMulti` if needed.
    pub(crate) fn replenish<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        io: &mut IoUring,
        fd: RawFd,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        in_flight: &mut [Option<BufId>],
        rx_in_flight: &mut usize,
        rx_target_depth: usize,
    ) {
        let mut pushed_any = false;
        while *rx_in_flight < rx_target_depth {
            let Ok(buf) = pool.alloc() else {
                break;
            };
            let slot_idx = usize::from(buf.slot_index());
            if in_flight.get(slot_idx).is_none_or(Option::is_some) {
                let _ = pool.release(buf);
                break;
            }
            let Some(slot_ptr) = pool.slot_ptr(slot_idx) else {
                let _ = pool.release(buf);
                break;
            };
            if pool.pin_in_flight(buf).is_err() {
                let _ = pool.release(buf);
                break;
            }
            self.ring
                .push(slot_ptr as u64, SLOT_SIZE as u32, buf.slot_index());
            in_flight[slot_idx] = Some(buf);
            *rx_in_flight += 1;
            pushed_any = true;
        }
        if pushed_any {
            self.ring.commit();
        }
        if !self.armed && *rx_in_flight > 0 {
            let sqe = opcode::RecvMsgMulti::new(types::Fd(fd), &raw const *self.msghdr, PBUF_BGID)
                .build()
                .user_data(multi_user_data());
            // SAFETY: `self.msghdr` and registered `PBUF_BGID` slots remain pinned until cancelled.
            if unsafe { io.submission().push(&sqe) }.is_ok() {
                self.armed = true;
            }
        }
    }

    /// Processes a live `RecvMsgMulti` CQE in place, releasing or delivering the selected slot.
    pub(crate) fn on_cqe<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        in_flight: &mut [Option<BufId>],
        rx_in_flight: &mut usize,
        cqe: (i32, u32),
        now: InstantNs,
        out: &mut Vec<IoCompletion>,
    ) -> usize {
        let (res, flags) = cqe;
        if !io_uring::cqueue::more(flags) {
            self.armed = false;
        }
        let Some(bid) = io_uring::cqueue::buffer_select(flags) else {
            return 0;
        };
        let Some(slot) = in_flight.get_mut(usize::from(bid)) else {
            return 0;
        };
        let Some(buf) = slot.take() else {
            return 0;
        };
        *rx_in_flight = rx_in_flight.saturating_sub(1);
        let _ = pool.unpin_in_flight(buf);
        handle_recv_multi_cqe(pool, buf, res, &self.msghdr, now, out)
    }

    /// Handles a `RecvMsgMulti` CQE during `Drop` cancellation reaping.
    pub(crate) fn on_drop_cqe<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        in_flight: &mut [Option<BufId>],
        rx_in_flight: &mut usize,
        flags: u32,
    ) {
        if !io_uring::cqueue::more(flags) {
            self.armed = false;
        }
        if let Some(bid) = io_uring::cqueue::buffer_select(flags)
            && let Some(slot) = in_flight.get_mut(usize::from(bid))
            && let Some(buf) = slot.take()
        {
            let _ = pool.unpin_in_flight(buf);
            let _ = pool.release(buf);
            *rx_in_flight = rx_in_flight.saturating_sub(1);
        }
    }
}

/// Parses one `IORING_OP_RECVMSG_MULTISHOT` completion in place inside `pool` (`SlabPool` offset
/// adjustment only — zero payload copy unless `UDP_GRO` trailing segments exist).
pub(crate) fn handle_recv_multi_cqe<const SLOTS: usize, const SLOT_SIZE: usize>(
    pool: &SlabPool<SLOTS, SLOT_SIZE>,
    buf: BufId,
    res: i32,
    msghdr: &libc::msghdr,
    now: InstantNs,
    out: &mut Vec<IoCompletion>,
) -> usize {
    if res <= 0 {
        let _ = pool.release(buf);
        return 0;
    }
    if pool.set_slot_range(buf, 0, SLOT_SIZE).is_err() {
        let _ = pool.release(buf);
        return 0;
    }

    let parsed = {
        let Ok(view) = pool.view(buf) else {
            let _ = pool.release(buf);
            return 0;
        };
        let base_addr = view.as_ptr() as usize;
        RecvMsgOut::parse(&view, msghdr).ok().and_then(|msg_out| {
            let peer = name_bytes_to_socket_addr(msg_out.name_data())?;
            let meta = decode_rx_cmsg_bytes(msg_out.control_data());
            let payload = msg_out.payload_data();
            let payload_offset = (payload.as_ptr() as usize).checked_sub(base_addr)?;
            Some((peer, meta, payload_offset, payload.len()))
        })
    };

    if let Some((peer, meta, payload_offset, payload_len)) = parsed {
        split_gro_payload_at(
            pool,
            buf,
            payload_offset,
            payload_len,
            meta.gro_segment_size,
            peer,
            now,
            meta.ecn,
            out,
        )
    } else {
        let _ = pool.release(buf);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbuf_ring_preserves_tail_at_offset_14_and_wraps_cleanly() {
        let mut ring = PbufRing::new(16);
        assert_eq!(ring.ring_entries(), 16);

        for i in 0..17u16 {
            ring.push(0x1000 + u64::from(i) * 64, 2048, i);
        }
        // SAFETY: Reading atomic tail inside allocated `PbufRing`.
        let tail_before =
            unsafe { &*(ring.ptr.as_ptr().add(14).cast::<AtomicU16>()) }.load(Ordering::Acquire);
        assert_eq!(tail_before, 0);

        ring.commit();
        // SAFETY: Reading atomic tail inside allocated `PbufRing`.
        let tail_after =
            unsafe { &*(ring.ptr.as_ptr().add(14).cast::<AtomicU16>()) }.load(Ordering::Acquire);
        assert_eq!(tail_after, 17);

        // SAFETY: Entry 0 lies inside allocated `PbufRing`.
        let (addr0, len0, bid0) = unsafe {
            (
                ptr::read(ring.ptr.as_ptr().cast::<u64>()),
                ptr::read(ring.ptr.as_ptr().add(8).cast::<u32>()),
                ptr::read(ring.ptr.as_ptr().add(12).cast::<u16>()),
            )
        };
        assert_eq!(addr0, 0x1000 + 16 * 64);
        assert_eq!(len0, 2048);
        assert_eq!(bid0, 16);
    }
}
