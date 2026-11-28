//! Native Linux `io_uring` zero-copy UDP driver backed by a pinned, kernel-registered [`SlabPool`].

use std::cell::UnsafeCell;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::ptr::{self, NonNull};

use io_uring::{IoUring, opcode, types};
use quic_buf::{BufId, EcnCodepoint, PacingTime, RxDatagram, SlabPool, TxDatagram};

use crate::udp_opts::{
    AlignedCmsg, bind_udp_socket, decode_rx_ecn, encode_tx_cmsgs, raw_to_socket_addr,
    socket_addr_to_raw,
};
use crate::{
    IoBackendKind, IoCompletion, IoConfig, IoError, ReceivedPacket, SocketCapabilities,
    monotonic_now_ns,
};

const OP_RECV: u64 = 1;
const OP_SEND: u64 = 2;
const OP_CANCEL: u64 = 3;

const fn encode_user_data(op: u64, buf: BufId) -> u64 {
    (op << 48) | ((buf.generation() as u64) << 16) | (buf.slot_index() as u64)
}

const fn decode_user_data(raw: u64) -> (u64, u16, u16) {
    let op = raw >> 48;
    let generation = ((raw >> 16) & 0xffff) as u16;
    let slot = (raw & 0xffff) as u16;
    (op, slot, generation)
}

/// Per-slot stable kernel I/O control block so `msghdr`, `iovec`, `sockaddr_storage`, and `cmsg`
/// pointers remain pinned and unaliased while an `IORING_OP_SENDMSG` / `IORING_OP_RECVMSG` SQE
/// is in flight inside the kernel.
struct IoSlotState {
    msghdr: libc::msghdr,
    iov: libc::iovec,
    addr: libc::sockaddr_storage,
    cmsg: AlignedCmsg,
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
/// 2. Moving the owning [`UringDriver`] (e.g. returning from `bind()` or boxing into
///    `CompletionDriver::Uring`) never retags the heap allocation via `Box`'s `Unique` provenance.
struct PinnedSlotStates {
    ptr: NonNull<UnsafeCell<IoSlotState>>,
    len: usize,
}

impl PinnedSlotStates {
    fn new(len: usize) -> Self {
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
    fn slot_ptr(&self, idx: usize) -> Option<*mut IoSlotState> {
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
    unsafe fn dealloc(&mut self) {
        let slice_ptr = ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len);
        // SAFETY: Reconstructs the exact `Box<[UnsafeCell<IoSlotState>]>` created in `Self::new`,
        // and caller guarantees no live kernel or CPU pointers remain into any element.
        unsafe {
            drop(Box::from_raw(slice_ptr));
        }
        self.len = 0;
    }
}

/// Native Linux `io_uring` zero-copy completion driver owning a pinned [`SlabPool`] registered
/// directly with `IORING_REGISTER_BUFFERS`.
pub struct UringDriver<const SLOTS: usize, const SLOT_SIZE: usize> {
    ring: IoUring,
    socket: UdpSocket,
    local_addr: SocketAddr,
    /// Heap-pinned [`SlabPool`] held behind `NonNull` (rather than `Box`) so moving `Self`
    /// never triggers `Box` `Unique` retagging while registered buffers are in flight.
    pool: NonNull<SlabPool<SLOTS, SLOT_SIZE>>,
    slot_states: PinnedSlotStates,
    /// CPU-only per-slot in-flight handle table, kept separate from `slot_states` so checking
    /// occupancy never touches kernel-referenced [`IoSlotState`] memory.
    in_flight: Box<[Option<BufId>]>,
    caps: SocketCapabilities,
    rx_target_depth: usize,
    rx_in_flight: usize,
    tx_in_flight: usize,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> std::fmt::Debug for UringDriver<SLOTS, SLOT_SIZE> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UringDriver")
            .field("local_addr", &self.local_addr)
            .field("caps", &self.caps)
            .field("rx_in_flight", &self.rx_in_flight)
            .field("tx_in_flight", &self.tx_in_flight)
            .field("pool_allocated", &self.pool().allocated_count())
            .finish()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> UringDriver<SLOTS, SLOT_SIZE> {
    /// Creates a Linux `io_uring` driver, binds the UDP socket with requested offloads,
    /// registers all `SLOTS` buffers from the pinned [`SlabPool`] with the kernel, and
    /// pre-posts `config.rx_ring_depth` receive operations.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if `io_uring_setup` is unsupported/disallowed, socket binding fails,
    /// or initial RX buffer allocation fails.
    pub fn bind(mut config: IoConfig) -> Result<Self, IoError> {
        // Linux UDP_GRO coalesces multiple back-to-back UDP datagrams into a single recvmsg
        // buffer larger than one MTU (2 * 1200 B = 2400 B+). Only enable UDP_GRO when the
        // SlabPool slot size can hold coalesced datagrams without kernel MSG_TRUNC truncation.
        if SLOT_SIZE < 4096 {
            config.enable_gro = false;
        }
        let ring = IoUring::new(config.ring_entries.max(8))?;
        let (socket, mut caps) = bind_udp_socket(config)?;
        let local_addr = socket.local_addr()?;

        let pool_raw = Box::into_raw(Box::new(SlabPool::<SLOTS, SLOT_SIZE>::new()));
        // SAFETY: `Box::into_raw` returns a valid, aligned, non-null heap pointer.
        let pool = unsafe { NonNull::new_unchecked(pool_raw) };

        // Register all `SLOTS` backing buffers with `io_uring` (`IORING_REGISTER_BUFFERS`) using
        // per-slot raw pointers derived via shared `&SlabPool` (never `&mut [[u8; SLOT_SIZE]; SLOTS]`).
        let mut iovecs = Vec::with_capacity(SLOTS);
        // SAFETY: `pool` was just allocated and is exclusively owned by this function.
        let pool_ref = unsafe { pool.as_ref() };
        for i in 0..SLOTS {
            if let Some(slot_ptr) = pool_ref.slot_ptr(i) {
                iovecs.push(libc::iovec {
                    iov_base: slot_ptr.cast::<libc::c_void>(),
                    iov_len: SLOT_SIZE,
                });
            }
        }
        // SAFETY: `pool` is heap-pinned behind `NonNull` and never reallocated or freed until
        // `Drop`, where all in-flight ops are reaped and `unregister_buffers()` runs first.
        if unsafe { ring.submitter().register_buffers(&iovecs) }.is_ok() {
            caps.registered_buffers = true;
        }
        caps.backend = Some(IoBackendKind::LinuxIoUring);

        let slot_states = PinnedSlotStates::new(SLOTS);
        let in_flight: Box<[Option<BufId>]> = vec![None; SLOTS].into_boxed_slice();
        let rx_target_depth = config.rx_ring_depth.min(SLOTS / 2).max(1);

        let mut driver = Self {
            ring,
            socket,
            local_addr,
            pool,
            slot_states,
            in_flight,
            caps,
            rx_target_depth,
            rx_in_flight: 0,
            tx_in_flight: 0,
        };
        driver.replenish_rx()?;
        let _ = driver.ring.submit()?;
        Ok(driver)
    }

    /// Returns the bound local UDP address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a reference to the underlying `UdpSocket` (e.g., for attaching `SO_REUSEPORT` BPF).
    #[must_use]
    pub const fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Returns the enabled kernel/socket capabilities.
    #[must_use]
    pub const fn capabilities(&self) -> SocketCapabilities {
        self.caps
    }

    /// Returns a shared reference to the pinned [`SlabPool`] for direct `quic-core` packet
    /// sealing, in-place decryption, and slot allocation/release without ever creating
    /// `&mut SlabPool` while kernel-registered buffers are in flight.
    #[must_use]
    pub fn pool(&self) -> &SlabPool<SLOTS, SLOT_SIZE> {
        // SAFETY: `self.pool` remains valid for the entire lifetime of `self` and is never
        // mutably referenced while any kernel operation or registered buffer exists.
        unsafe { self.pool.as_ref() }
    }

    /// Submits a zero-copy `IORING_OP_SENDMSG` for `tx` directly from its registered `SlabPool`
    /// slot, stamping `SCM_TXTIME` (if `SO_TXTIME` is enabled) and ECN `IP_TOS`.
    ///
    /// Ownership of `tx.buf` transfers to the ring; it is automatically released back to the
    /// `SlabPool` when the send CQE completes.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if `tx.buf` is invalid or the submission queue is full.
    pub fn submit_send(&mut self, tx: TxDatagram, peer: SocketAddr) -> Result<(), IoError> {
        self.submit_send_inner(tx.buf, usize::from(tx.len), None, peer, tx.tx_time, tx.ecn)
    }

    /// Submits a coalesced `UDP_GSO` (`UDP_SEGMENT`) zero-copy send directly from a registered
    /// `SlabPool` slot containing multiple concatenated datagrams of `segment_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if `buf` is invalid or the submission queue is full.
    pub fn submit_send_gso(
        &mut self,
        buf: BufId,
        total_len: usize,
        segment_size: u16,
        peer: SocketAddr,
        tx_time: Option<PacingTime>,
        ecn: EcnCodepoint,
    ) -> Result<(), IoError> {
        let gso = if self.caps.udp_gso {
            Some(segment_size)
        } else {
            None
        };
        self.submit_send_inner(buf, total_len, gso, peer, tx_time, ecn)
    }

    fn submit_send_inner(
        &mut self,
        buf: BufId,
        len: usize,
        gso_segment_size: Option<u16>,
        peer: SocketAddr,
        tx_time: Option<PacingTime>,
        ecn: EcnCodepoint,
    ) -> Result<(), IoError> {
        let slot_idx = usize::from(buf.slot_index());
        if self.in_flight.get(slot_idx).is_some_and(Option::is_some) {
            return Err(IoError::BufferInFlight);
        }
        let (raw_ptr, active_len) = self.pool().slot_active_ptr(buf).map_err(|e| match e {
            quic_buf::PoolError::SlotInFlight => IoError::BufferInFlight,
            other => IoError::Pool(other),
        })?;
        let send_len = len.min(active_len);

        let Some(st_ptr) = self.slot_states.slot_ptr(slot_idx) else {
            return Err(IoError::Pool(quic_buf::PoolError::InvalidHandle));
        };
        if slot_idx >= self.in_flight.len() {
            return Err(IoError::Pool(quic_buf::PoolError::InvalidHandle));
        }

        // Pin the slot in SlabPool BEFORE handing its pointer to the kernel so any same-slot
        // caller misuse (`pool().view(buf)`, `pool().view_mut(buf)`, `pool().release(buf)`)
        // fails deterministically with `PoolError::SlotInFlight`.
        self.pool().pin_in_flight(buf).map_err(|e| match e {
            quic_buf::PoolError::SlotInFlight => IoError::BufferInFlight,
            other => IoError::Pool(other),
        })?;

        let (addr_storage, addr_len) = socket_addr_to_raw(peer);
        let tx_time_opt = if self.caps.so_txtime { tx_time } else { None };

        // SAFETY: `self.in_flight[slot_idx]` is `None`, so the kernel holds no references to
        // slot `slot_idx`. All writes go strictly through `st_ptr` for this single slot without
        // forming `&mut [IoSlotState]`, and all `msghdr` pointers are derived from `st_ptr` after
        // the temporary `&mut AlignedCmsg` borrow ends.
        let msghdr_ptr: *const libc::msghdr = unsafe {
            (*st_ptr).addr = addr_storage;
            (*st_ptr).iov = libc::iovec {
                iov_base: raw_ptr.cast::<libc::c_void>(),
                iov_len: send_len,
            };
            let cmsg_len = encode_tx_cmsgs(
                &mut (*st_ptr).cmsg,
                tx_time_opt,
                gso_segment_size,
                ecn,
                peer.is_ipv4(),
            );
            (*st_ptr).msghdr = std::mem::zeroed();
            (*st_ptr).msghdr.msg_name = (&raw mut (*st_ptr).addr).cast::<libc::c_void>();
            (*st_ptr).msghdr.msg_namelen = addr_len;
            (*st_ptr).msghdr.msg_iov = &raw mut (*st_ptr).iov;
            (*st_ptr).msghdr.msg_iovlen = 1;
            if cmsg_len > 0 {
                (*st_ptr).msghdr.msg_control = (&raw mut (*st_ptr).cmsg).cast::<libc::c_void>();
                (*st_ptr).msghdr.msg_controllen = cmsg_len;
            }
            &raw const (*st_ptr).msghdr
        };

        let sqe = opcode::SendMsg::new(types::Fd(self.socket.as_raw_fd()), msghdr_ptr)
            .build()
            .user_data(encode_user_data(OP_SEND, buf));

        // SAFETY: `st_ptr` and `self.pool` slot `slot_idx` are heap-pinned behind `NonNull` and
        // pinned in `SlabPool` until the matching CQE is harvested.
        let push_res = unsafe { self.ring.submission().push(&sqe) };
        if push_res.is_err() {
            let _ = self.pool().unpin_in_flight(buf);
            return Err(IoError::SubmissionQueueFull);
        }
        self.in_flight[slot_idx] = Some(buf);
        self.tx_in_flight += 1;
        Ok(())
    }

    /// Submits queued SQEs (optionally waiting for `wait_min` completions), harvests all ready
    /// CQEs into `out`, releases completed TX `BufId`s, and replenishes RX slots.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on ring submission failure.
    pub fn poll_completions(
        &mut self,
        wait_min: usize,
        out: &mut Vec<IoCompletion>,
    ) -> Result<usize, IoError> {
        self.replenish_rx()?;
        let in_flight = self.rx_in_flight + self.tx_in_flight;
        if wait_min > 0 && in_flight > 0 {
            self.ring.submit_and_wait(wait_min.min(in_flight))?;
        } else {
            self.ring.submit()?;
        }

        let now = monotonic_now_ns();
        let mut count = 0usize;

        let mut cqes = Vec::new();
        {
            let mut cq = self.ring.completion();
            for cqe in &mut cq {
                cqes.push((cqe.user_data(), cqe.result()));
            }
        }

        for (user_data, res) in cqes {
            let (op, slot_idx, expected_gen) = decode_user_data(user_data);
            if op != OP_SEND && op != OP_RECV {
                continue;
            }
            let Some(in_flight_slot) = self.in_flight.get_mut(usize::from(slot_idx)) else {
                continue;
            };
            let Some(buf) = *in_flight_slot else {
                continue;
            };
            if buf.generation() != expected_gen {
                continue;
            }
            *in_flight_slot = None;
            let _ = self.pool().unpin_in_flight(buf);

            match op {
                OP_SEND => {
                    self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                    let _ = self.pool().release(buf);
                    let io_res = if res >= 0 {
                        Ok(res as usize)
                    } else {
                        Err(io::Error::from_raw_os_error(-res))
                    };
                    out.push(IoCompletion::TxComplete {
                        buf,
                        result: io_res,
                    });
                    count += 1;
                }
                OP_RECV => {
                    self.rx_in_flight = self.rx_in_flight.saturating_sub(1);
                    if res > 0
                        && let Some(st_ptr) = self.slot_states.slot_ptr(usize::from(slot_idx))
                    {
                        let n = (res as usize).min(SLOT_SIZE);
                        // SAFETY: The kernel has posted the CQE for `slot_idx` and `in_flight`
                        // is now `None`, so this single slot's `IoSlotState` is exclusively owned
                        // by the CPU and no sibling slots are touched.
                        let (peer_opt, ecn) = unsafe {
                            let peer_opt = raw_to_socket_addr(&(*st_ptr).addr);
                            let ecn = decode_rx_ecn(&(*st_ptr).msghdr);
                            (peer_opt, ecn)
                        };
                        if self.pool().set_slot_range(buf, 0, n).is_ok()
                            && let Some(peer) = peer_opt
                        {
                            out.push(IoCompletion::Rx(ReceivedPacket {
                                datagram: RxDatagram {
                                    buf,
                                    len: n as u16,
                                    path_id: 0,
                                    rx_time: now,
                                    ecn,
                                },
                                peer,
                            }));
                            count += 1;
                        } else {
                            let _ = self.pool().release(buf);
                        }
                    } else {
                        let _ = self.pool().release(buf);
                    }
                }
                _ => {}
            }
        }

        self.replenish_rx()?;
        let _ = self.ring.submit();
        Ok(count)
    }

    fn replenish_rx(&mut self) -> Result<(), IoError> {
        while self.rx_in_flight < self.rx_target_depth {
            let Ok(buf) = self.pool().alloc() else {
                break;
            };
            let slot_idx = usize::from(buf.slot_index());
            if self.in_flight.get(slot_idx).is_none_or(Option::is_some) {
                let _ = self.pool().release(buf);
                break;
            }
            let Some(slot_ptr) = self.pool().slot_ptr(slot_idx) else {
                let _ = self.pool().release(buf);
                break;
            };
            let Some(st_ptr) = self.slot_states.slot_ptr(slot_idx) else {
                let _ = self.pool().release(buf);
                break;
            };
            if self.pool().pin_in_flight(buf).is_err() {
                let _ = self.pool().release(buf);
                break;
            }

            // SAFETY: `self.in_flight[slot_idx]` is `None`, so the kernel holds no references
            // to slot `slot_idx`. All writes target only `*st_ptr` via raw pointer, avoiding any
            // `&mut [IoSlotState]` across sibling in-flight slots.
            let msghdr_ptr: *mut libc::msghdr = unsafe {
                (*st_ptr).iov = libc::iovec {
                    iov_base: slot_ptr.cast::<libc::c_void>(),
                    iov_len: SLOT_SIZE,
                };
                (*st_ptr).cmsg.clear();
                let cmsg_len = (*st_ptr).cmsg.len();
                (*st_ptr).addr = std::mem::zeroed();
                (*st_ptr).msghdr = std::mem::zeroed();
                (*st_ptr).msghdr.msg_name = (&raw mut (*st_ptr).addr).cast::<libc::c_void>();
                (*st_ptr).msghdr.msg_namelen =
                    size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                (*st_ptr).msghdr.msg_iov = &raw mut (*st_ptr).iov;
                (*st_ptr).msghdr.msg_iovlen = 1;
                (*st_ptr).msghdr.msg_control = (&raw mut (*st_ptr).cmsg).cast::<libc::c_void>();
                (*st_ptr).msghdr.msg_controllen = cmsg_len;
                &raw mut (*st_ptr).msghdr
            };

            let sqe = opcode::RecvMsg::new(types::Fd(self.socket.as_raw_fd()), msghdr_ptr)
                .build()
                .user_data(encode_user_data(OP_RECV, buf));

            // SAFETY: `st_ptr` and `self.pool` slot `slot_idx` are heap-pinned behind `NonNull`;
            // the slot stays leased and untouched by CPU code until its matching CQE is reaped.
            let pushed = unsafe { self.ring.submission().push(&sqe) };
            if pushed.is_err() {
                let _ = self.pool().unpin_in_flight(buf);
                let _ = self.pool().release(buf);
                break;
            }
            self.in_flight[slot_idx] = Some(buf);
            self.rx_in_flight += 1;
        }
        Ok(())
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> Drop for UringDriver<SLOTS, SLOT_SIZE> {
    fn drop(&mut self) {
        // Flush any queued SQEs first so `AsyncCancel2` has room in the SQ and cancels every
        // submitted operation before `slot_states` and `pool` are freed.
        let _ = self.ring.submit();

        if self.rx_in_flight + self.tx_in_flight > 0 {
            let cancel = opcode::AsyncCancel2::new(types::CancelBuilder::any())
                .build()
                .user_data(OP_CANCEL << 48);
            // SAFETY: `AsyncCancel2` references no user memory pointers.
            if unsafe { self.ring.submission().push(&cancel) }.is_err() {
                let _ = self.ring.submit();
                // SAFETY: `AsyncCancel2` references no user memory pointers.
                let _ = unsafe { self.ring.submission().push(&cancel) };
            }
            let _ = self.ring.submit();

            // Reap all in-flight RX/TX CQEs using CPU-only `self.in_flight` so the kernel
            // holds zero pointers into `slot_states` or `pool` before they are freed.
            let mut spins = 0usize;
            while self.rx_in_flight + self.tx_in_flight > 0 && spins < 64 {
                spins += 1;
                if self.ring.submit_and_wait(1).is_err() {
                    break;
                }
                // SAFETY: `self.pool` remains valid for the entire lifetime of `self`.
                let pool_ref = unsafe { self.pool.as_ref() };
                let mut cq = self.ring.completion();
                for cqe in &mut cq {
                    let (op, slot_idx, expected_gen) = decode_user_data(cqe.user_data());
                    if (op == OP_SEND || op == OP_RECV)
                        && let Some(slot) = self.in_flight.get_mut(usize::from(slot_idx))
                        && let Some(buf) = *slot
                        && buf.generation() == expected_gen
                    {
                        *slot = None;
                        let _ = pool_ref.unpin_in_flight(buf);
                        if op == OP_SEND {
                            self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                        } else {
                            self.rx_in_flight = self.rx_in_flight.saturating_sub(1);
                        }
                    }
                }
            }
        }

        if self.caps.registered_buffers {
            let _ = self.ring.submitter().unregister_buffers();
        }

        // Only deallocate pinned buffers once every in-flight kernel operation has been reaped;
        // if the kernel failed to deliver a cancellation CQE, leaking is sound whereas freeing
        // would risk kernel use-after-free.
        if self.rx_in_flight + self.tx_in_flight == 0 {
            // SAFETY: All in-flight CQEs have been reaped and buffers unregistered; `slot_states`
            // and `pool` were allocated via `Box::into_raw` and are freed exactly once here.
            unsafe {
                self.slot_states.dealloc();
                drop(Box::from_raw(self.pool.as_ptr()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
