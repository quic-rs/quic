//! Native Linux `io_uring` zero-copy UDP driver backed by a pinned, kernel-registered [`SlabPool`].

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;
use std::time::Duration;

use io_uring::{IoUring, opcode, types};
use quic_buf::{BufId, EcnCodepoint, PacingTime, SlabPool, TxDatagram};

use crate::pbuf_ring::{MIN_PBUF_SLOT_SIZE, OP_RECV_MULTI, PBUF_BGID, PbufRxState};
use crate::send_zc::{OP_SEND_ZC, SENDMSG_ZC_MIN_BYTES, SendZcState, wait_for_drop_cqe};
use crate::udp_opts::{
    bind_udp_socket, decode_rx_cmsgs, encode_tx_cmsgs, raw_to_socket_addr, socket_addr_to_raw,
};
use crate::uring_slots::{
    OP_CANCEL, OP_RECV, OP_SEND, OP_WAKEUP, PinnedSlotStates, decode_user_data, encode_user_data,
};
use crate::{
    IoBackendKind, IoCompletion, IoConfig, IoError, IoWaker, SocketCapabilities, monotonic_now_ns,
    split_gro_payload,
};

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
    wakeup_fd: Option<Arc<OwnedFd>>,
    wakeup_poll_armed: bool,
    woken: bool,
    pbuf_rx: Option<PbufRxState>,
    send_zc: SendZcState,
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

        let pool_raw = Box::into_raw(SlabPool::<SLOTS, SLOT_SIZE>::new_boxed());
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
        let mut probe = io_uring::Probe::new();
        if ring.submitter().register_probe(&mut probe).is_ok() {
            caps.recvmsg_multishot = probe.is_supported(opcode::RecvMsgMulti::CODE);
            caps.sendmsg_zc =
                config.enable_sendmsg_zc && probe.is_supported(opcode::SendMsgZc::CODE);
        }
        let pbuf_rx = if caps.recvmsg_multishot && SLOT_SIZE >= MIN_PBUF_SLOT_SIZE {
            let state = PbufRxState::try_register(&ring, SLOTS);
            if state.is_some() {
                caps.pbuf_ring = true;
            }
            state
        } else {
            None
        };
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
            wakeup_fd: None,
            wakeup_poll_armed: false,
            woken: false,
            pbuf_rx,
            send_zc: SendZcState::new(SLOTS),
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

    /// Returns total `IORING_CQE_F_NOTIF` zero-copy TX buffer release notifications received.
    #[must_use]
    pub const fn sendmsg_zc_notifs(&self) -> u64 {
        self.send_zc.notifs_received()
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

        let sqe = if self.caps.sendmsg_zc && send_len >= SENDMSG_ZC_MIN_BYTES {
            opcode::SendMsgZc::new(types::Fd(self.socket.as_raw_fd()), msghdr_ptr)
                .build()
                .user_data(encode_user_data(OP_SEND_ZC, buf))
        } else {
            opcode::SendMsg::new(types::Fd(self.socket.as_raw_fd()), msghdr_ptr)
                .build()
                .user_data(encode_user_data(OP_SEND, buf))
        };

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

    /// Returns a thread-safe `eventfd`-backed [`IoWaker`] that interrupts blocking `io_uring`
    /// waits via `IORING_OP_POLL_ADD`.
    pub fn waker(&mut self) -> IoWaker {
        if let Some(fd) = &self.wakeup_fd {
            return IoWaker::from_eventfd(Arc::clone(fd));
        }
        // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates an isolated kernel event counter.
        let raw_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_fd < 0 {
            return IoWaker::noop();
        }
        // SAFETY: `raw_fd >= 0` is a freshly created owned file descriptor from `eventfd(2)`.
        let owned = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        self.wakeup_fd = Some(Arc::clone(&owned));
        self.arm_wakeup_poll();
        IoWaker::from_eventfd(owned)
    }

    /// Returns `true` if an `eventfd` wakeup handle has been initialized on this driver.
    #[must_use]
    pub const fn has_waker(&self) -> bool {
        self.wakeup_fd.is_some()
    }

    /// Returns and clears whether an `OP_WAKEUP` completion was harvested since the last check.
    pub fn take_woken(&mut self) -> bool {
        std::mem::replace(&mut self.woken, false)
    }

    fn arm_wakeup_poll(&mut self) {
        if self.wakeup_poll_armed {
            return;
        }
        let Some(fd) = &self.wakeup_fd else {
            return;
        };
        let sqe = opcode::PollAdd::new(types::Fd(fd.as_raw_fd()), libc::POLLIN as u32)
            .build()
            .user_data(OP_WAKEUP << 48);
        // SAFETY: `PollAdd` references no user memory pointers; `wakeup_fd` stays alive until
        // after `ring` drops (struct field drop order) and is canceled in `Drop`.
        let push_ok = unsafe { self.ring.submission().push(&sqe) }.is_ok()
            || (self.ring.submit().is_ok() && unsafe { self.ring.submission().push(&sqe) }.is_ok());
        if push_ok {
            self.wakeup_poll_armed = true;
        }
    }

    fn drain_wakeup_fd(&self) {
        if let Some(fd) = &self.wakeup_fd {
            let mut val = 0u64;
            // SAFETY: `fd` is a valid non-blocking `eventfd` and `val` is an 8-byte buffer.
            let _ = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    (&raw mut val).cast::<libc::c_void>(),
                    size_of::<u64>(),
                )
            };
        }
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
        self.poll_completions_timeout(wait_min, None, out)
    }

    /// Submits queued SQEs and optionally blocks up to `timeout` waiting for `wait_min`
    /// completions (including UDP RX/TX and `eventfd` `IORING_OP_POLL_ADD` wakeups).
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on fatal ring submission failure.
    pub fn poll_completions_timeout(
        &mut self,
        wait_min: usize,
        timeout: Option<Duration>,
        out: &mut Vec<IoCompletion>,
    ) -> Result<usize, IoError> {
        // Arm `OP_WAKEUP` BEFORE replenishing RX slots so RX refills can never starve the single
        // SQE needed for `eventfd` wakeup, and never enter a blocking wait if a waker is active
        // yet `OP_WAKEUP` failed to arm (prevents uninterruptible wait / deadlock).
        self.arm_wakeup_poll();
        self.replenish_rx()?;
        let pending_rx_sqes = self
            .pbuf_rx
            .as_ref()
            .map_or(self.rx_in_flight, |p| usize::from(p.is_armed()));
        let in_flight = pending_rx_sqes + self.tx_in_flight + usize::from(self.wakeup_poll_armed);
        let can_block = !self.has_waker() || self.wakeup_poll_armed;
        if wait_min > 0 && in_flight > 0 && can_block {
            let want = wait_min.min(in_flight);
            if let Some(dur) = timeout {
                if self.ring.params().is_feature_ext_arg() {
                    let ts = types::Timespec::from(dur);
                    let args = types::SubmitArgs::new().timespec(&ts);
                    match self.ring.submitter().submit_with_args(want, &args) {
                        Ok(_) => {}
                        Err(e) if matches!(e.raw_os_error(), Some(libc::ETIME | libc::EINTR)) => {}
                        Err(e) => return Err(IoError::Os(e)),
                    }
                } else {
                    self.ring.submit()?;
                    if self.ring.completion().is_empty() {
                        std::thread::sleep(dur.min(Duration::from_micros(200)));
                    }
                }
            } else {
                match self.ring.submit_and_wait(want) {
                    Ok(_) => {}
                    Err(e) if e.raw_os_error() == Some(libc::EINTR) => {}
                    Err(e) => return Err(IoError::Os(e)),
                }
            }
        } else {
            self.ring.submit()?;
        }

        let now = monotonic_now_ns();
        let mut count = 0usize;

        let mut cqes = Vec::new();
        {
            let mut cq = self.ring.completion();
            for cqe in &mut cq {
                cqes.push((cqe.user_data(), cqe.result(), cqe.flags()));
            }
        }

        for (user_data, res, flags) in cqes {
            let (op, slot_idx, expected_gen) = decode_user_data(user_data);
            if op == OP_WAKEUP {
                self.wakeup_poll_armed = false;
                self.drain_wakeup_fd();
                self.woken = true;
                continue;
            }
            if op == OP_RECV_MULTI {
                if let Some(pbuf) = self.pbuf_rx.as_mut() {
                    // SAFETY: `self.pool` stays valid and unmoved for the lifetime of `self`.
                    let pool_ref = unsafe { self.pool.as_ref() };
                    count += pbuf.on_cqe(
                        pool_ref,
                        &mut self.in_flight,
                        &mut self.rx_in_flight,
                        (res, flags),
                        now,
                        out,
                    );
                }
                continue;
            }
            if op == OP_SEND_ZC {
                // SAFETY: `self.pool` stays valid and unmoved for the lifetime of `self`.
                let pool_ref = unsafe { self.pool.as_ref() };
                count += self.send_zc.on_cqe(
                    pool_ref,
                    &mut self.in_flight,
                    &mut self.tx_in_flight,
                    &mut self.caps.sendmsg_zc,
                    usize::from(slot_idx),
                    expected_gen,
                    res,
                    flags,
                    out,
                );
                continue;
            }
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
                        let (peer_opt, meta) = unsafe {
                            let peer_opt = raw_to_socket_addr(&(*st_ptr).addr);
                            let meta = decode_rx_cmsgs(&(*st_ptr).msghdr);
                            (peer_opt, meta)
                        };
                        if let Some(peer) = peer_opt {
                            count += split_gro_payload(
                                self.pool(),
                                buf,
                                n,
                                meta.gro_segment_size,
                                peer,
                                now,
                                meta.ecn,
                                out,
                            );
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

    fn pending_kernel_sqes(&self) -> usize {
        let rx_sqes = self
            .pbuf_rx
            .as_ref()
            .map_or(self.rx_in_flight, |p| usize::from(p.is_armed()));
        rx_sqes + self.tx_in_flight + usize::from(self.wakeup_poll_armed)
    }

    fn replenish_rx(&mut self) -> Result<(), IoError> {
        if let Some(pbuf) = self.pbuf_rx.as_mut() {
            // SAFETY: `self.pool` stays valid and unmoved for the lifetime of `self`.
            let pool_ref = unsafe { self.pool.as_ref() };
            pbuf.replenish(
                &mut self.ring,
                self.socket.as_raw_fd(),
                pool_ref,
                &mut self.in_flight,
                &mut self.rx_in_flight,
                self.rx_target_depth,
            );
            return Ok(());
        }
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
        let _ = self.ring.submit();

        if self.pending_kernel_sqes() > 0 {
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

            let mut spins = 0usize;
            while self.pending_kernel_sqes() > 0 && spins < 64 {
                spins += 1;
                if !wait_for_drop_cqe(&mut self.ring, self.send_zc.pending_notifs(), spins) {
                    break;
                }
                // SAFETY: `self.pool` remains valid for the entire lifetime of `self`.
                let pool_ref = unsafe { self.pool.as_ref() };
                let cqes: Vec<(u64, u32)> = {
                    let mut cq = self.ring.completion();
                    cq.by_ref().map(|c| (c.user_data(), c.flags())).collect()
                };
                for (user_data, flags) in cqes {
                    let (op, slot_idx, expected_gen) = decode_user_data(user_data);
                    match op {
                        OP_WAKEUP => self.wakeup_poll_armed = false,
                        OP_RECV_MULTI => {
                            if let Some(pbuf) = self.pbuf_rx.as_mut() {
                                pbuf.on_drop_cqe(
                                    pool_ref,
                                    &mut self.in_flight,
                                    &mut self.rx_in_flight,
                                    flags,
                                );
                            }
                        }
                        OP_SEND_ZC => self.send_zc.on_drop_cqe(
                            pool_ref,
                            &mut self.in_flight,
                            &mut self.tx_in_flight,
                            usize::from(slot_idx),
                            expected_gen,
                            flags,
                        ),
                        OP_SEND | OP_RECV => {
                            if let Some(slot) = self.in_flight.get_mut(usize::from(slot_idx))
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
                        _ => {}
                    }
                }
            }
        }

        if self.pending_kernel_sqes() == 0 {
            if self.caps.pbuf_ring {
                let _ = self.ring.submitter().unregister_buf_ring(PBUF_BGID);
            }
            // SAFETY: `self.pool` remains valid until freed below.
            let pool_ref = unsafe { self.pool.as_ref() };
            for slot in &mut self.in_flight {
                if let Some(buf) = slot.take() {
                    let _ = pool_ref.unpin_in_flight(buf);
                    let _ = pool_ref.release(buf);
                    self.rx_in_flight = self.rx_in_flight.saturating_sub(1);
                }
            }
            if self.caps.registered_buffers {
                let _ = self.ring.submitter().unregister_buffers();
            }
            // SAFETY: All in-flight CQEs have been reaped and rings/buffers unregistered.
            unsafe {
                self.slot_states.dealloc();
                drop(Box::from_raw(self.pool.as_ptr()));
            }
        } else {
            // Kernel still holds references; leak buffers/rings rather than risking kernel UAF.
            std::mem::forget(self.pbuf_rx.take());
        }
    }
}
