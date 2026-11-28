//! `IORING_OP_SENDMSG_ZC` zero-copy TX notification lifetime state machine.
//!
//! Per Linux `io_uring_prep_sendmsg_zc(3)`, each `SendMsgZc` SQE may produce **two** CQEs with
//! the same `user_data`:
//! 1. The send-result CQE (`!IORING_CQE_F_NOTIF`). When `IORING_CQE_F_MORE` is set, the kernel /
//!    NIC still holds references to the transmitted `SlabPool` slot and WILL post a follow-up
//!    notification CQE once DMA / skb consumption finishes.
//! 2. The notification CQE (`IORING_CQE_F_NOTIF`), signaling that the buffer is finally safe to
//!    unpin and return to [`SlabPool`].
//!
//! This module enforces the strict soundness invariant that a `BufId` is **never** unpinned,
//! reused, or released before the kernel releases all zero-copy references.

use std::io;

use io_uring::cqueue;
use quic_buf::{BufId, SlabPool};

use crate::IoCompletion;

/// Distinct `user_data` operation tag for `IORING_OP_SENDMSG_ZC`.
pub(crate) const OP_SEND_ZC: u64 = 6;

/// Copy-break threshold below which `IORING_OP_SENDMSG` is faster than zero-copy page pinning
/// plus a follow-up `IORING_CQE_F_NOTIF` CQE (e.g., tiny QUIC ACKs and probes).
pub(crate) const SENDMSG_ZC_MIN_BYTES: usize = 512;

/// Per-slot zero-copy send notification tracker kept strictly in CPU memory.
pub(crate) struct SendZcState {
    pending_results: Box<[Option<i32>]>,
    pending_notifs: usize,
    notifs_received: u64,
}

impl SendZcState {
    pub(crate) fn new(slots: usize) -> Self {
        Self {
            pending_results: vec![None; slots].into_boxed_slice(),
            pending_notifs: 0,
            notifs_received: 0,
        }
    }

    /// Number of transmitted slots currently pinned awaiting `IORING_CQE_F_NOTIF`.
    #[inline]
    pub(crate) const fn pending_notifs(&self) -> usize {
        self.pending_notifs
    }

    /// Total `IORING_CQE_F_NOTIF` completions observed on this driver.
    #[inline]
    pub(crate) const fn notifs_received(&self) -> u64 {
        self.notifs_received
    }

    /// Processes one `OP_SEND_ZC` CQE (`(res, flags)`), maintaining strict `SlabPool` pin
    /// lifetime until either `IORING_CQE_F_NOTIF` arrives or a non-`MORE` CQE completes.
    ///
    /// Returns the number of [`IoCompletion::TxComplete`] events pushed to `out` (`0` or `1`).
    #[allow(
        clippy::too_many_arguments,
        reason = "keeps SendZcState decoupled from UringDriver for Miri unit testing"
    )]
    pub(crate) fn on_cqe<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        in_flight: &mut [Option<BufId>],
        tx_in_flight: &mut usize,
        caps_sendmsg_zc: &mut bool,
        slot_idx: usize,
        expected_gen: u16,
        res: i32,
        flags: u32,
        out: &mut Vec<IoCompletion>,
    ) -> usize {
        let Some(slot) = in_flight.get_mut(slot_idx) else {
            return 0;
        };
        let Some(buf) = *slot else {
            return 0;
        };
        if buf.generation() != expected_gen {
            return 0;
        }

        let is_notif = cqueue::notif(flags);
        let has_more = cqueue::more(flags);

        if is_notif {
            let final_res = self
                .pending_results
                .get_mut(slot_idx)
                .and_then(Option::take)
                .unwrap_or(res);
            if matches!(
                final_res,
                r if r == -libc::EOPNOTSUPP || r == -libc::EINVAL || r == -libc::ENOSYS
            ) {
                *caps_sendmsg_zc = false;
            }
            self.pending_notifs = self.pending_notifs.saturating_sub(1);
            self.notifs_received = self.notifs_received.saturating_add(1);
            *slot = None;
            let _ = pool.unpin_in_flight(buf);
            let _ = pool.release(buf);
            *tx_in_flight = tx_in_flight.saturating_sub(1);
            out.push(IoCompletion::TxComplete {
                buf,
                result: map_cqe_result(final_res),
            });
            return 1;
        }

        if has_more {
            // Kernel still holds zero-copy reference(s) to this slot: keep `in_flight[slot_idx]`
            // occupied, keep `buf` pinned in `SlabPool`, and defer `TxComplete` until NOTIF.
            if let Some(saved) = self.pending_results.get_mut(slot_idx) {
                if saved.is_none() {
                    self.pending_notifs = self.pending_notifs.saturating_add(1);
                }
                *saved = Some(res);
            }
            return 0;
        }

        // Single-CQE completion (no follow-up NOTIF will arrive). If kernel reports opcode/flag
        // unsupported at runtime, gracefully disable `SendMsgZc` for subsequent sends.
        if matches!(res, r if r == -libc::EOPNOTSUPP || r == -libc::EINVAL || r == -libc::ENOSYS) {
            *caps_sendmsg_zc = false;
        }
        if let Some(saved) = self.pending_results.get_mut(slot_idx)
            && saved.take().is_some()
        {
            self.pending_notifs = self.pending_notifs.saturating_sub(1);
        }
        *slot = None;
        let _ = pool.unpin_in_flight(buf);
        let _ = pool.release(buf);
        *tx_in_flight = tx_in_flight.saturating_sub(1);
        out.push(IoCompletion::TxComplete {
            buf,
            result: map_cqe_result(res),
        });
        1
    }

    /// Reaps one `OP_SEND_ZC` CQE during `UringDriver::drop`.
    ///
    /// Keeps the slot pinned and `tx_in_flight` non-zero if CQE #1 arrived with
    /// `IORING_CQE_F_MORE` so `Drop` never frees the backing `SlabPool` before `NOTIF`.
    pub(crate) fn on_drop_cqe<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        in_flight: &mut [Option<BufId>],
        tx_in_flight: &mut usize,
        slot_idx: usize,
        expected_gen: u16,
        flags: u32,
    ) {
        let Some(slot) = in_flight.get_mut(slot_idx) else {
            return;
        };
        let Some(buf) = *slot else {
            return;
        };
        if buf.generation() != expected_gen {
            return;
        }

        let is_notif = cqueue::notif(flags);
        let has_more = cqueue::more(flags);
        if !is_notif && has_more {
            if let Some(saved) = self.pending_results.get_mut(slot_idx)
                && saved.is_none()
            {
                self.pending_notifs = self.pending_notifs.saturating_add(1);
                *saved = Some(0);
            }
            return;
        }

        if let Some(saved) = self.pending_results.get_mut(slot_idx)
            && saved.take().is_some()
        {
            self.pending_notifs = self.pending_notifs.saturating_sub(1);
        }
        if is_notif {
            self.notifs_received = self.notifs_received.saturating_add(1);
        }
        *slot = None;
        let _ = pool.unpin_in_flight(buf);
        let _ = pool.release(buf);
        *tx_in_flight = tx_in_flight.saturating_sub(1);
    }
}

/// Waits for one completion during `UringDriver::drop`, always using a bounded timeout when
/// `IORING_FEAT_EXT_ARG` is available so teardown never deadlocks on unread zero-copy skbs or
/// uncancelable kernel requests.
pub(crate) fn wait_for_drop_cqe(
    ring: &mut io_uring::IoUring,
    pending_notifs: usize,
    spins: usize,
) -> bool {
    if ring.params().is_feature_ext_arg() {
        let ts = io_uring::types::Timespec::from(std::time::Duration::from_millis(5));
        let args = io_uring::types::SubmitArgs::new().timespec(&ts);
        if ring.submitter().submit_with_args(1, &args).is_err() && spins >= 10 {
            return false;
        }
        return true;
    }
    if pending_notifs > 0 {
        return false;
    }
    ring.submit_and_wait(1).is_ok()
}

fn map_cqe_result(res: i32) -> io::Result<usize> {
    if res >= 0 {
        Ok(res as usize)
    } else {
        Err(io::Error::from_raw_os_error(-res))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAG_MORE: u32 = 1 << 1; // IORING_CQE_F_MORE
    const FLAG_NOTIF: u32 = 1 << 3; // IORING_CQE_F_NOTIF

    #[test]
    fn send_zc_holds_buf_pinned_until_notif_cqe_arrives() {
        let pool: SlabPool<8, 128> = SlabPool::new();
        let buf = pool.alloc().expect("alloc");
        pool.pin_in_flight(buf).expect("pin");

        let idx = usize::from(buf.slot_index());
        let mut in_flight = [None; 8];
        in_flight[idx] = Some(buf);
        let mut tx_in_flight = 1usize;
        let mut caps_zc = true;
        let mut state = SendZcState::new(8);
        let mut out = Vec::new();

        // 1. CQE #1: send succeeded (64 bytes), MORE flag set -> buffer MUST remain pinned!
        let emitted = state.on_cqe(
            &pool,
            &mut in_flight,
            &mut tx_in_flight,
            &mut caps_zc,
            idx,
            buf.generation(),
            64,
            FLAG_MORE,
            &mut out,
        );
        assert_eq!(emitted, 0, "must not emit TxComplete before NOTIF");
        assert!(out.is_empty());
        assert_eq!(tx_in_flight, 1);
        assert_eq!(state.pending_notifs(), 1);
        assert!(in_flight[idx].is_some());
        assert!(
            pool.is_in_flight(buf),
            "SlabPool slot must remain pinned until NOTIF"
        );
        assert!(
            pool.release(buf).is_err(),
            "caller release must fail while kernel zero-copy ref is active"
        );
        assert!(
            pool.view_mut(buf).is_err(),
            "mutable access must fail while kernel zero-copy ref is active"
        );

        // 2. CQE #2: IORING_CQE_F_NOTIF arrives -> unpin, release, emit original 64-byte result!
        let emitted = state.on_cqe(
            &pool,
            &mut in_flight,
            &mut tx_in_flight,
            &mut caps_zc,
            idx,
            buf.generation(),
            0,
            FLAG_NOTIF,
            &mut out,
        );
        assert_eq!(emitted, 1);
        assert_eq!(tx_in_flight, 0);
        assert_eq!(state.pending_notifs(), 0);
        assert_eq!(state.notifs_received(), 1);
        assert!(in_flight[idx].is_none());
        assert_eq!(pool.allocated_count(), 0, "BufId must be released on NOTIF");
        assert_eq!(out.len(), 1);
        match &out[0] {
            IoCompletion::TxComplete {
                buf: done_buf,
                result: Ok(n),
            } => {
                assert_eq!(*done_buf, buf);
                assert_eq!(*n, 64);
            }
            other => panic!("expected Ok(64) TxComplete, got {other:?}"),
        }
    }

    #[test]
    fn send_zc_single_cqe_error_releases_immediately_and_triggers_fallback() {
        let pool: SlabPool<4, 128> = SlabPool::new();
        let buf = pool.alloc().expect("alloc");
        pool.pin_in_flight(buf).expect("pin");

        let idx = usize::from(buf.slot_index());
        let mut in_flight = [None; 4];
        in_flight[idx] = Some(buf);
        let mut tx_in_flight = 1usize;
        let mut caps_zc = true;
        let mut state = SendZcState::new(4);
        let mut out = Vec::new();

        // Single CQE with -EOPNOTSUPP and NO MORE flag -> release immediately & disable ZC.
        let emitted = state.on_cqe(
            &pool,
            &mut in_flight,
            &mut tx_in_flight,
            &mut caps_zc,
            idx,
            buf.generation(),
            -libc::EOPNOTSUPP,
            0,
            &mut out,
        );
        assert_eq!(emitted, 1);
        assert!(!caps_zc, "EOPNOTSUPP must disable sendmsg_zc fallback");
        assert_eq!(tx_in_flight, 0);
        assert_eq!(state.pending_notifs(), 0);
        assert_eq!(pool.allocated_count(), 0);
    }

    #[test]
    fn send_zc_drop_cqe_waits_for_notif_before_releasing() {
        let pool: SlabPool<4, 128> = SlabPool::new();
        let buf = pool.alloc().expect("alloc");
        pool.pin_in_flight(buf).expect("pin");

        let idx = usize::from(buf.slot_index());
        let mut in_flight = [None; 4];
        in_flight[idx] = Some(buf);
        let mut tx_in_flight = 1usize;
        let mut state = SendZcState::new(4);

        state.on_drop_cqe(
            &pool,
            &mut in_flight,
            &mut tx_in_flight,
            idx,
            buf.generation(),
            FLAG_MORE,
        );
        assert_eq!(tx_in_flight, 1, "Drop must NOT clear slot before NOTIF");
        assert!(pool.is_in_flight(buf));

        state.on_drop_cqe(
            &pool,
            &mut in_flight,
            &mut tx_in_flight,
            idx,
            buf.generation(),
            FLAG_NOTIF,
        );
        assert_eq!(tx_in_flight, 0);
        assert_eq!(pool.allocated_count(), 0);
    }

    #[test]
    fn send_zc_error_with_more_flag_holds_pin_and_disables_zc_on_notif() {
        let pool: SlabPool<4, 128> = SlabPool::new();
        let buf = pool.alloc().expect("alloc");
        pool.pin_in_flight(buf).expect("pin");

        let idx = usize::from(buf.slot_index());
        let mut in_flight = [None; 4];
        in_flight[idx] = Some(buf);
        let mut tx_in_flight = 1usize;
        let mut caps_zc = true;
        let mut state = SendZcState::new(4);
        let mut out = Vec::new();

        // CQE #1: error (-EINVAL) with MORE set -> keep pinned until NOTIF.
        assert_eq!(
            state.on_cqe(
                &pool,
                &mut in_flight,
                &mut tx_in_flight,
                &mut caps_zc,
                idx,
                buf.generation(),
                -libc::EINVAL,
                FLAG_MORE,
                &mut out,
            ),
            0
        );
        assert!(pool.is_in_flight(buf));

        // CQE #2: NOTIF -> release, emit Err(EINVAL), and disable caps_zc.
        assert_eq!(
            state.on_cqe(
                &pool,
                &mut in_flight,
                &mut tx_in_flight,
                &mut caps_zc,
                idx,
                buf.generation(),
                0,
                FLAG_NOTIF,
                &mut out,
            ),
            1
        );
        assert!(!caps_zc, "NOTIF carrying -EINVAL must disable sendmsg_zc");
        assert_eq!(tx_in_flight, 0);
        assert_eq!(pool.allocated_count(), 0);
    }
}
