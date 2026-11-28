//! Heap-pinned per-slot `io_uring` I/O control blocks accessed via disjoint raw pointers.

use std::cell::UnsafeCell;
use std::ptr::{self, NonNull};

use quic_buf::BufId;

use crate::pbuf_ring::OP_RECV_MULTI;
use crate::send_zc::OP_SEND_ZC;
use crate::udp_opts::AlignedCmsg;

pub(crate) const OP_RECV: u64 = 1;
pub(crate) const OP_SEND: u64 = 2;
pub(crate) const OP_CANCEL: u64 = 3;
pub(crate) const OP_WAKEUP: u64 = 4;

const _: () = {
    assert!(OP_RECV_MULTI != OP_RECV && OP_RECV_MULTI != OP_SEND && OP_RECV_MULTI != OP_CANCEL);
    assert!(OP_RECV_MULTI != OP_WAKEUP && OP_SEND_ZC != OP_RECV_MULTI);
    assert!(OP_SEND_ZC != OP_RECV && OP_SEND_ZC != OP_SEND && OP_SEND_ZC != OP_CANCEL);
    assert!(OP_SEND_ZC != OP_WAKEUP);
};

pub(crate) const fn encode_user_data(op: u64, buf: BufId) -> u64 {
    (op << 48) | ((buf.generation() as u64) << 16) | (buf.slot_index() as u64)
}

pub(crate) const fn decode_user_data(raw: u64) -> (u64, u16, u16) {
    let op = raw >> 48;
    let generation = ((raw >> 16) & 0xffff) as u16;
    let slot = (raw & 0xffff) as u16;
    (op, slot, generation)
}

/// Per-slot stable kernel I/O control block so `msghdr`, `iovec`, `sockaddr_storage`, and `cmsg`
/// pointers remain pinned and unaliased while an `IORING_OP_SENDMSG` / `IORING_OP_RECVMSG` SQE
/// is in flight inside the kernel.
pub(crate) struct IoSlotState {
    pub(crate) msghdr: libc::msghdr,
    pub(crate) iov: libc::iovec,
    pub(crate) addr: libc::sockaddr_storage,
    pub(crate) cmsg: AlignedCmsg,
}

impl IoSlotState {
    fn new() -> Self {
        // SAFETY: `msghdr`, `iovec`, and `sockaddr_storage` are plain C POD structs valid zeroed.
        unsafe {
            Self {
                msghdr: std::mem::zeroed(),
                iov: std::mem::zeroed(),
                addr: std::mem::zeroed(),
                cmsg: AlignedCmsg::zeroed(),
            }
        }
    }
}

/// Heap-pinned array of per-slot [`IoSlotState`] blocks accessed strictly via per-slot raw
/// pointers (`NonNull<UnsafeCell<IoSlotState>>`) so:
/// 1. Accessing slot `i` never materializes `&[IoSlotState]` or `&mut [IoSlotState]` covering
///    unrelated slots concurrently referenced by the Linux kernel.
/// 2. Moving the owning `UringDriver` never retags the heap allocation via `Box`'s `Unique`
///    provenance.
pub(crate) struct PinnedSlotStates {
    ptr: NonNull<UnsafeCell<IoSlotState>>,
    len: usize,
}

impl PinnedSlotStates {
    pub(crate) fn new(len: usize) -> Self {
        let mut vec = Vec::with_capacity(len);
        for _ in 0..len {
            vec.push(UnsafeCell::new(IoSlotState::new()));
        }
        let raw_slice: *mut [UnsafeCell<IoSlotState>] = Box::into_raw(vec.into_boxed_slice());
        // SAFETY: `Box::into_raw` on a boxed slice always produces a non-null data pointer
        // (aligned dangling pointer if `len == 0`, valid heap allocation otherwise).
        let ptr = unsafe { NonNull::new_unchecked(raw_slice.cast::<UnsafeCell<IoSlotState>>()) };
        Self { ptr, len }
    }

    /// Returns a raw mutable pointer to slot `idx` without forming a slice reference over
    /// sibling slots.
    pub(crate) fn slot_ptr(&self, idx: usize) -> Option<*mut IoSlotState> {
        if idx >= self.len {
            return None;
        }
        // SAFETY: `idx < self.len`, so `add(idx)` stays within the allocated slice and
        // `UnsafeCell::get` returns a pointer with `SharedReadWrite` provenance to slot `idx`.
        unsafe { Some((*self.ptr.as_ptr().add(idx)).get()) }
    }

    /// Reclaims the heap allocation.
    ///
    /// # Safety
    ///
    /// Must be called at most once, and only after all in-flight kernel `io_uring` operations
    /// referencing any slot in this allocation have been reaped.
    pub(crate) unsafe fn dealloc(&mut self) {
        let slice_ptr = ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len);
        // SAFETY: Reconstructs the exact `Box<[UnsafeCell<IoSlotState>]>` created in `Self::new`,
        // and caller guarantees no live kernel or CPU pointers remain into any element.
        unsafe {
            drop(Box::from_raw(slice_ptr));
        }
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use quic_buf::{EcnCodepoint, SlabPool};

    use super::*;
    use crate::udp_opts::encode_tx_cmsgs;

    #[test]
    fn pinned_slot_states_provide_disjoint_raw_pointers_without_slice_aliasing() {
        let mut states = PinnedSlotStates::new(4);
        assert!(states.slot_ptr(4).is_none());

        let p0 = states.slot_ptr(0).expect("slot 0");
        let p1 = states.slot_ptr(1).expect("slot 1");
        assert_ne!(p0, p1);

        // Simulate slot 0 in flight (kernel holding `&raw const (*p0).msghdr` and a registered
        // `SlabPool` buffer pointer) while slot 1 is prepared independently through `p1` (including
        // `encode_tx_cmsgs(&mut (*p1).cmsg, ...)` and `&SlabPool` `view_mut`) without ever forming
        // `&mut [IoSlotState]` or `&mut SlabPool`.
        let pool_raw = Box::into_raw(Box::new(SlabPool::<4, 64>::new()));
        // SAFETY: `Box::into_raw` returns a valid, aligned, non-null heap pointer.
        let pool = unsafe { NonNull::new_unchecked(pool_raw) };
        // SAFETY: `pool` is valid until reclaimed at the end of this test; accessed via `&SlabPool`.
        let pool_ref = unsafe { pool.as_ref() };
        let b0 = pool_ref.alloc().expect("alloc b0");
        let b1 = pool_ref.alloc().expect("alloc b1");
        let rx_ptr_0 = pool_ref
            .slot_ptr(usize::from(b0.slot_index()))
            .expect("slot 0 ptr");

        // SAFETY: `p0` and `p1` point to distinct, heap-pinned `IoSlotState` elements, and
        // `rx_ptr_0` points to slot 0 while `view_mut(b1)` touches only slot 1.
        unsafe {
            (*p0).iov = libc::iovec {
                iov_base: rx_ptr_0.cast::<libc::c_void>(),
                iov_len: 64,
            };
            (*p0).msghdr.msg_iov = &raw mut (*p0).iov;
            (*p0).msghdr.msg_iovlen = 1;
            let kernel_msghdr_ptr: *const libc::msghdr = &raw const (*p0).msghdr;

            // Prepare sibling TX slot 1 via `SlabPool` + `PinnedSlotStates`.
            {
                let mut v1 = pool_ref.view_mut(b1).expect("view b1");
                v1.append(b"tx-slot-1").expect("append b1");
                // Concurrent kernel write into in-flight RX slot 0 while CPU holds `v1`!
                ptr::copy_nonoverlapping(b"rx-0".as_ptr(), rx_ptr_0, 4);
            }
            let (tx_ptr_1, tx_len_1) = pool_ref.slot_active_ptr(b1).expect("active b1");
            (*p1).iov = libc::iovec {
                iov_base: tx_ptr_1.cast::<libc::c_void>(),
                iov_len: tx_len_1,
            };
            let cmsg_len = encode_tx_cmsgs(&mut (*p1).cmsg, None, None, EcnCodepoint::Ect0, true);
            (*p1).msghdr.msg_iov = &raw mut (*p1).iov;
            (*p1).msghdr.msg_iovlen = 1;
            (*p1).msghdr.msg_control = (&raw mut (*p1).cmsg).cast::<libc::c_void>();
            (*p1).msghdr.msg_controllen = cmsg_len;

            // `kernel_msghdr_ptr` and slot 0 payload remain valid and unaliased after sibling ops.
            assert_eq!((*kernel_msghdr_ptr).msg_iovlen, 1);
            assert_eq!(std::slice::from_raw_parts(rx_ptr_0, 4), b"rx-0");

            states.dealloc();
            drop(Box::from_raw(pool.as_ptr()));
        }
    }
}
