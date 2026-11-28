//! Extended RFC 9000 / RFC 8899 / ACK_FREQUENCY / 0-RTT / qlog control APIs on [`Connection`].

use quon_buf::{DurationNs, InstantNs};
use quon_crypto::KeySet;

use crate::cc::CongestionController;
use crate::cid::ConnectionId;
use crate::connection::Connection;
use crate::error::CoreError;
use crate::multipath::PathId;
use crate::packet_special::MAX_RETRY_TOKEN_LEN;
use crate::pmtud::PmtudState;
use crate::qlog::{ConnectionMetrics, QlogEvent, QlogSink};

/// Compact stack-allocated token buffer (`MAX_RETRY_TOKEN_LEN` = 64 B).
#[derive(Debug, Clone, Copy)]
pub(super) struct InlineTokenBuf {
    bytes: [u8; MAX_RETRY_TOKEN_LEN],
    len: u8,
}

impl InlineTokenBuf {
    pub(super) const fn empty() -> Self {
        Self {
            bytes: [0u8; MAX_RETRY_TOKEN_LEN],
            len: 0,
        }
    }

    pub(super) fn set(&mut self, src: &[u8]) -> Result<(), CoreError> {
        if src.len() > MAX_RETRY_TOKEN_LEN {
            return Err(CoreError::BufferTooShort);
        }
        self.bytes[..src.len()].copy_from_slice(src);
        self.len = src.len() as u8;
        Ok(())
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// `draft-ietf-quic-ack-frequency` per-connection negotiation & delayed-ACK controller.
#[derive(Debug, Clone, Copy)]
pub(super) struct AckFrequencyState {
    pub(super) peer_seq: Option<u64>,
    pub(super) ack_eliciting_threshold: u64,
    pub(super) max_ack_delay_ns: u64,
    pub(super) reordering_threshold: u64,
    pub(super) local_seq: u64,
    pub(super) pending_tx: Option<(u64, u64, u64, u64)>,
    pub(super) last_tx: Option<(u64, u64, u64, u64)>,
    pub(super) pending_immediate_ack: bool,
    pub(super) rx_ack_eliciting_count: u64,
    pub(super) ack_deadline: Option<InstantNs>,
    pub(super) immediate_ack_due: bool,
    pub(super) peer_min_ack_delay_us: Option<u64>,
}

impl AckFrequencyState {
    pub(super) const fn new(max_ack_delay_ms: u64) -> Self {
        Self {
            peer_seq: None,
            ack_eliciting_threshold: 1,
            max_ack_delay_ns: max_ack_delay_ms.saturating_mul(1_000_000),
            reordering_threshold: 1,
            local_seq: 0,
            pending_tx: None,
            last_tx: None,
            pending_immediate_ack: false,
            rx_ack_eliciting_count: 0,
            ack_deadline: None,
            immediate_ack_due: false,
            peer_min_ack_delay_us: None,
        }
    }

    pub(super) fn on_ack_frequency_frame(
        &mut self,
        seq: u64,
        threshold: u64,
        max_delay_us: u64,
        reordering: u64,
        local_min_ack_delay_us: Option<u64>,
    ) -> Result<bool, CoreError> {
        if let Some(prev) = self.peer_seq
            && seq <= prev
        {
            return Ok(false);
        }
        if let Some(min_us) = local_min_ack_delay_us
            && max_delay_us < min_us
        {
            return Err(CoreError::InvalidFrame);
        }
        self.peer_seq = Some(seq);
        self.ack_eliciting_threshold = threshold.max(1);
        self.max_ack_delay_ns = max_delay_us.saturating_mul(1_000);
        self.reordering_threshold = reordering;
        Ok(true)
    }

    pub(super) fn on_ack_eliciting_rx(
        &mut self,
        pn: u64,
        prev_largest_rx: u64,
        had_prev: bool,
        now: InstantNs,
        handshake_confirmed: bool,
    ) {
        self.rx_ack_eliciting_count = self.rx_ack_eliciting_count.saturating_add(1);
        let reordered = had_prev
            && self.reordering_threshold > 0
            && ((pn < prev_largest_rx && prev_largest_rx - pn >= self.reordering_threshold)
                || pn > prev_largest_rx.saturating_add(self.reordering_threshold));
        if !handshake_confirmed
            || self.rx_ack_eliciting_count >= self.ack_eliciting_threshold
            || reordered
        {
            self.immediate_ack_due = true;
            self.ack_deadline = None;
        } else if self.ack_deadline.is_none() {
            self.ack_deadline =
                Some(now.saturating_add(DurationNs::from_nanos(self.max_ack_delay_ns)));
        }
    }

    pub(super) fn on_immediate_ack_frame(&mut self) {
        self.immediate_ack_due = true;
        self.ack_deadline = None;
    }

    #[must_use]
    pub(super) fn should_send_pure_ack(&self, now: InstantNs) -> bool {
        if self.immediate_ack_due {
            return true;
        }
        self.ack_deadline.is_some_and(|dl| now >= dl)
    }

    pub(super) fn on_ack_sent(&mut self) {
        self.rx_ack_eliciting_count = 0;
        self.ack_deadline = None;
        self.immediate_ack_due = false;
    }
}

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize, C: CongestionController>
    Connection<MAX_PATHS, MAX_INFLIGHT, C>
{
    /// Issues a new local Connection ID to the peer via a reliable `NEW_CONNECTION_ID` frame,
    /// returning the assigned sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the connection is closed, `cid` is empty, or the CID table is full.
    pub fn issue_new_connection_id(
        &mut self,
        cid: ConnectionId,
        reset_token: [u8; 16],
        retire_prior_to: u64,
    ) -> Result<u64, CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        self.cid_mgr
            .issue_local_cid(cid, reset_token, retire_prior_to)
    }

    /// Actively rotates the remote Destination Connection ID to the next peer-provided CID
    /// (queuing `RETIRE_CONNECTION_ID` for the previous one), returning the newly active CID.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CapacityExceeded`] if no spare peer-issued CID is available.
    pub fn rotate_peer_cid(&mut self) -> Result<ConnectionId, CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        let (seq, cid) = self.cid_mgr.rotate_peer_cid(&mut self.config.remote_cid)?;
        self.metrics.cid_rotations = self.metrics.cid_rotations.saturating_add(1);
        self.record_qlog(QlogEvent::CidRotated { sequence: seq });
        Ok(cid)
    }

    /// Migrates active traffic toward `path_id` (RFC 9000 §9), rotating to a fresh peer CID when
    /// available to preserve unlinkability across network paths.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnknownPath`] if `path_id` is not registered, or
    /// [`CoreError::InvalidStateTransition`] if the path is abandoned or connection is closed.
    pub fn migrate_to_path(&mut self, path_id: PathId) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        let path = self.paths.get_mut(path_id).ok_or(CoreError::UnknownPath)?;
        if path.state.is_abandoned() {
            return Err(CoreError::InvalidStateTransition);
        }
        let _ = self.rotate_peer_cid();
        Ok(())
    }

    /// Copies all currently active (non-retired) peer stateless reset tokens into `out`,
    /// returning the number of tokens written.
    ///
    /// Allows multi-connection runtimes to maintain an O(1) stateless-reset lookup table
    /// synchronized with CID installation and retirement.
    #[must_use]
    pub fn peer_reset_tokens(&self, out: &mut [[u8; 16]]) -> usize {
        self.cid_mgr.active_peer_reset_tokens(out)
    }

    /// Checks whether an undecryptable short-header `datagram` is a valid RFC 9000 §10.3
    /// Stateless Reset from the peer, transitioning into `Draining` if matched.
    pub fn handle_possible_stateless_reset(&mut self, datagram: &[u8], now: InstantNs) -> bool {
        if self.state.is_closed() || !self.cid_mgr.matches_stateless_reset(datagram) {
            return false;
        }
        let rto = self
            .paths
            .get(PathId::PRIMARY)
            .map_or(DurationNs::from_millis(300), |p| {
                DurationNs::from_nanos(p.rtt.pto(0, true).as_nanos().saturating_mul(3))
            });
        let _ = self.state.enter_draining(now.saturating_add(rto));
        self.pending_closed = Some(crate::varint::VarInt::ZERO);
        self.record_qlog(QlogEvent::StateUpdated {
            time: now,
            state: self.state,
        });
        true
    }

    /// Queues an RFC 9000 §19.7 `NEW_TOKEN` address-validation frame for 1-RTT transmission
    /// (server-only).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] on a client connection or closed state, or
    /// [`CoreError::BufferTooShort`] if `token` is empty or exceeds [`MAX_RETRY_TOKEN_LEN`].
    pub fn issue_new_token(&mut self, token: &[u8]) -> Result<(), CoreError> {
        if !matches!(self.config.role, crate::state::Role::Server) || self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        if token.is_empty() {
            return Err(CoreError::InvalidFrame);
        }
        self.new_token_buf.set(token)?;
        self.new_token_pending_tx = true;
        Ok(())
    }

    /// Returns the most recent `NEW_TOKEN` received from the server (client-only).
    #[must_use]
    pub fn last_new_token(&self) -> Option<&[u8]> {
        if !matches!(self.config.role, crate::state::Role::Client) || self.new_token_buf.is_empty()
        {
            return None;
        }
        Some(self.new_token_buf.as_slice())
    }

    /// Returns the active Retry / address-validation token sent in client Initial packets.
    #[must_use]
    pub fn initial_token(&self) -> &[u8] {
        &self.config.initial_token[..usize::from(self.config.initial_token_len)]
    }

    /// Returns the server Retry Source Connection ID received from a verified Retry packet, if any.
    #[must_use]
    pub const fn retry_source_cid(&self) -> Option<ConnectionId> {
        self.retry_source_cid
    }

    /// Installs 0-RTT early-data packet protection keys (TX keys on client, RX keys on server).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the connection is already closed.
    pub fn install_zero_rtt_keys(&mut self, keys: KeySet) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        self.keys.install_zero_rtt_keys(keys);
        Ok(())
    }

    /// Returns `true` if 0-RTT early-data keys are currently installed.
    #[must_use]
    pub const fn has_zero_rtt_keys(&self) -> bool {
        self.keys.has_zero_rtt()
    }

    /// Handles server 0-RTT rejection on a client by discarding 0-RTT keys, removing rejected
    /// 0-RTT packets from in-flight recovery tracking without triggering congestion loss
    /// (RFC 9002 §6.4), and requeuing unacknowledged early-data stream bytes for 1-RTT retransmission.
    pub fn set_zero_rtt_rejected(&mut self) {
        if let Some(max_pn) = self.keys.discard_zero_rtt() {
            let paths = &mut self.paths;
            if let Some(sp) = self
                .app_spaces
                .iter_mut()
                .flatten()
                .find(|sp| sp.path_id == PathId::PRIMARY)
            {
                sp.sent.discard_up_to_with(max_pn, |pkt| {
                    if let Some(p) = paths.get_mut(pkt.path_id) {
                        p.bytes_in_flight =
                            p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
                    }
                    let _ = sp.frames.take(pkt.packet_number);
                });
            }
        }
        for st in self.streams.iter_mut().flatten() {
            st.send.requeue_unacked_for_pto();
        }
    }

    /// Enables or disables active RFC 8899 DPLPMTUD MTU discovery probes.
    pub fn enable_pmtud(&mut self, enabled: bool) {
        self.pmtud.set_enabled(enabled);
    }

    /// Returns the current RFC 8899 DPLPMTUD state.
    #[must_use]
    pub const fn pmtud_state(&self) -> PmtudState {
        self.pmtud.state()
    }

    /// Returns the currently validated path MTU in bytes.
    #[must_use]
    pub const fn current_mtu(&self) -> u16 {
        self.pmtud.current_mtu()
    }

    /// Queues a `draft-ietf-quic-ack-frequency` `ACK_FREQUENCY` frame for 1-RTT transmission.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the connection is closed, or
    /// [`CoreError::InvalidFrame`] if `max_ack_delay_us` is below the peer's advertised `min_ack_delay`.
    pub fn request_ack_frequency(
        &mut self,
        ack_eliciting_threshold: u64,
        max_ack_delay_us: u64,
        reordering_threshold: u64,
    ) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        if let Some(peer_min) = self.ack_freq.peer_min_ack_delay_us
            && max_ack_delay_us < peer_min
        {
            return Err(CoreError::InvalidFrame);
        }
        let seq = self.ack_freq.local_seq;
        self.ack_freq.local_seq = seq.saturating_add(1);
        self.ack_freq.pending_tx = Some((
            seq,
            ack_eliciting_threshold.max(1),
            max_ack_delay_us,
            reordering_threshold,
        ));
        Ok(())
    }

    /// Queues a `draft-ietf-quic-ack-frequency` `IMMEDIATE_ACK` frame for 1-RTT transmission.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the connection is closed.
    pub fn request_immediate_ack(&mut self) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        self.ack_freq.pending_immediate_ack = true;
        Ok(())
    }

    /// Returns the active peer-requested `ack_eliciting_threshold` (defaults to `1`).
    #[must_use]
    pub const fn ack_eliciting_threshold(&self) -> u64 {
        self.ack_freq.ack_eliciting_threshold
    }

    /// Returns the active effective maximum ACK delay in nanoseconds.
    #[must_use]
    pub const fn effective_max_ack_delay_ns(&self) -> u64 {
        self.ack_freq.max_ack_delay_ns
    }

    /// Returns a snapshot of live per-connection transport metrics.
    #[must_use]
    pub const fn metrics(&self) -> ConnectionMetrics {
        self.metrics
    }

    /// Enables or disables structured [`QlogEvent`] recording (disabled by default for zero overhead).
    pub fn enable_qlog(&mut self, enabled: bool) {
        self.qlog_enabled = enabled;
    }

    /// Pops the next recorded structured [`QlogEvent`], if any.
    pub fn poll_qlog_event(&mut self) -> Option<QlogEvent> {
        self.qlog_events.pop()
    }

    /// Drains all buffered [`QlogEvent`]s into `sink`.
    pub fn drain_qlog_events<S: QlogSink>(&mut self, sink: &mut S) {
        while let Some(ev) = self.qlog_events.pop() {
            sink.on_event(&ev);
        }
    }

    #[inline]
    pub(super) fn record_qlog(&mut self, event: QlogEvent) {
        if !self.qlog_enabled {
            return;
        }
        if self.qlog_events.push(event).is_err() {
            let _ = self.qlog_events.pop();
            let _ = self.qlog_events.push(event);
        }
    }
}
