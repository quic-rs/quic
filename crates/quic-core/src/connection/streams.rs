//! Application stream, datagram, and constant-space closed-stream tracking operations.

use crate::connection::{Connection, QueuedDatagram};
use crate::error::CoreError;
use crate::multipath::PathId;
use crate::state::{RecvStreamState, Role, StreamDirection, StreamId};
use crate::stream::QuicStream;
use crate::varint::VarInt;

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> Connection<MAX_PATHS, MAX_INFLIGHT> {
    /// Opens the next locally-initiated QUIC stream in `direction`, enforcing the peer's
    /// `MAX_STREAMS` limit (RFC 9000 §4.6).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::StreamLimitError`] if peer stream limit is exhausted, or
    /// [`CoreError::CapacityExceeded`] if the active stream table is full.
    pub fn open_stream(&mut self, direction: StreamDirection) -> Result<StreamId, CoreError> {
        let (seq, limit) = match direction {
            StreamDirection::Bidirectional => {
                (self.next_local_bidi_seq, self.peer_max_streams_bidi)
            }
            StreamDirection::Unidirectional => (self.next_local_uni_seq, self.peer_max_streams_uni),
        };
        if seq >= limit {
            match direction {
                StreamDirection::Bidirectional if !self.streams_blocked_bidi_sent => {
                    self.streams_blocked_bidi_pending = true;
                    self.streams_blocked_bidi_sent = true;
                }
                StreamDirection::Unidirectional if !self.streams_blocked_uni_sent => {
                    self.streams_blocked_uni_pending = true;
                    self.streams_blocked_uni_sent = true;
                }
                _ => {}
            }
            return Err(CoreError::StreamLimitError);
        }
        let sid = StreamId::new(self.config.role, direction, seq)?;
        self.ensure_stream(sid, true)?;
        Ok(sid)
    }

    /// Appends `data` (and optional `fin`) to the reliable send buffer of `stream_id`,
    /// returning how many bytes were accepted into the sliding window.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the connection is closed, `stream_id` cannot be written by the
    /// local role, or `FIN` was already set.
    pub fn stream_write(
        &mut self,
        stream_id: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        let local_role = self.config.role;
        let is_local = stream_id.initiator() == local_role;
        if matches!(stream_id.direction(), StreamDirection::Unidirectional) && !is_local {
            return Err(CoreError::InvalidStreamId);
        }

        // RFC 9000 §2.1: local endpoint may implicitly open locally-owned streams (within
        // peer MAX_STREAMS), but must never fabricate an unopened peer-initiated bidi stream.
        let idx = if is_local {
            self.ensure_stream(stream_id, true)?
        } else {
            self.find_stream_index(stream_id)
                .ok_or(CoreError::InvalidStreamId)?
        };
        let st = self.streams[idx]
            .as_mut()
            .ok_or(CoreError::InvalidStreamId)?;

        let written = st.send.write(data, fin)?;
        if written > 0 || (fin && written == data.len()) {
            let final_fin = fin && written == data.len();
            let _ = st.send_state.on_send(written as u64, final_fin)?;
        }
        Ok(written)
    }

    /// Queues reliable `STREAM` frame data starting at `offset` (backwards-compatible wrapper
    /// over [`Self::stream_write`] that validates contiguous offset alignment).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the connection is closed, `offset` mismatches the stream's
    /// write cursor, or the send buffer lacks capacity for the full slice.
    pub fn send_stream(
        &mut self,
        stream_id: StreamId,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        let local_role = self.config.role;
        let is_local = stream_id.initiator() == local_role;
        if matches!(stream_id.direction(), StreamDirection::Unidirectional) && !is_local {
            return Err(CoreError::InvalidStreamId);
        }
        let idx = if is_local {
            self.ensure_stream(stream_id, true)?
        } else {
            self.find_stream_index(stream_id)
                .ok_or(CoreError::InvalidStreamId)?
        };
        let st = self.streams[idx]
            .as_mut()
            .ok_or(CoreError::InvalidStreamId)?;

        if offset != st.send.write_offset() {
            return Err(CoreError::InvalidStateTransition);
        }
        if data.len() > st.send.available_capacity() {
            return Err(CoreError::CapacityExceeded);
        }
        let written = st.send.write(data, fin)?;
        let _ = st.send_state.on_send(written as u64, fin)?;
        Ok(())
    }

    /// Reads contiguous, reassembled bytes from `stream_id` into `dst`, returning
    /// `(bytes_read, fin_reached)` and automatically scheduling `MAX_STREAM_DATA` / `MAX_DATA`
    /// credit replenishment.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStreamId`] if `stream_id` is not active.
    pub fn read_stream(
        &mut self,
        stream_id: StreamId,
        dst: &mut [u8],
    ) -> Result<(usize, bool), CoreError> {
        let idx = self
            .find_stream_index(stream_id)
            .ok_or(CoreError::InvalidStreamId)?;
        let (n, fin, consumed_delta) = {
            let st = self.streams[idx]
                .as_mut()
                .ok_or(CoreError::InvalidStreamId)?;
            let (n, fin) = st.recv.read(dst);
            if n > 0 {
                st.maybe_replenish_recv_window();
            }
            if fin {
                st.fin_emitted = true;
                if matches!(st.recv_state, RecvStreamState::SizeKnown { .. }) {
                    let _ = st.recv_state.on_all_data_received();
                }
                if matches!(st.recv_state, RecvStreamState::DataRecvd { .. }) {
                    let _ = st.recv_state.on_all_data_read();
                }
            }
            if st.recv.contiguous_readable_len() == 0 && (!st.recv.is_fin_ready() || st.fin_emitted)
            {
                st.readable_notified = false;
            }
            (n, fin, n as u64)
        };

        if consumed_delta > 0 {
            self.on_conn_data_consumed(consumed_delta);
        }
        self.reclaim_closed_streams();
        Ok((n, fin))
    }

    /// Abruptly resets the local send side of `stream_id` by queuing `RESET_STREAM`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStreamId`] or [`CoreError::InvalidStateTransition`].
    pub fn reset_stream(
        &mut self,
        stream_id: StreamId,
        error_code: VarInt,
    ) -> Result<(), CoreError> {
        let idx = self
            .find_stream_index(stream_id)
            .ok_or(CoreError::InvalidStreamId)?;
        let st = self.streams[idx]
            .as_mut()
            .ok_or(CoreError::InvalidStreamId)?;
        let final_size = st.send_state.on_reset(error_code)?;
        st.reset_pending = Some((error_code, final_size));
        Ok(())
    }

    /// Requests that the peer abort sending on `stream_id` by queuing `STOP_SENDING`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStreamId`].
    pub fn stop_sending(
        &mut self,
        stream_id: StreamId,
        error_code: VarInt,
    ) -> Result<(), CoreError> {
        let idx = self
            .find_stream_index(stream_id)
            .ok_or(CoreError::InvalidStreamId)?;
        let st = self.streams[idx]
            .as_mut()
            .ok_or(CoreError::InvalidStreamId)?;
        st.stop_sending_pending = Some(error_code);
        Ok(())
    }

    /// Queues an unreliable RFC 9221 `DATAGRAM` payload for transmission.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if `data.len()` exceeds `config.max_datagram_payload`,
    /// or [`CoreError::CapacityExceeded`] if the outbound datagram queue is full.
    pub fn send_datagram(
        &mut self,
        path_hint: Option<PathId>,
        data: &[u8],
    ) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        let max_len = self.config.effective_max_datagram_payload();
        if data.len() > max_len {
            return Err(CoreError::BufferTooShort);
        }
        self.datagram_queue
            .push(QueuedDatagram::from_slice(path_hint, data))
    }

    /// Enqueues an owned [`SlabPool`](quic_buf::SlabPool) buffer for zero-copy RFC 9221 `DATAGRAM`
    /// transmission.
    ///
    /// Ownership of `buf` transfers to the connection on `Ok(())`: when the buffer has enough
    /// headroom (`>= 1 + remote_cid.len() + 4 + 1` bytes) and tailroom (`>= 16` bytes),
    /// [`Self::poll_transmit`] seals the 1-RTT packet directly in place and returns a
    /// [`TxDatagram`](quic_buf::TxDatagram) carrying the **same `BufId`** with zero payload copies.
    /// On `Err(_)`, ownership of `buf` remains with the caller.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if closed, [`CoreError::BufferTooShort`] if
    /// `len` exceeds `max_datagram_payload`, or [`CoreError::CapacityExceeded`] if the queue is full.
    pub fn send_datagram_buf(
        &mut self,
        path_hint: Option<PathId>,
        buf: quic_buf::BufId,
        len: u16,
    ) -> Result<(), CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        let max_len = self.config.effective_max_datagram_payload();
        if usize::from(len) > max_len {
            return Err(CoreError::BufferTooShort);
        }
        self.tx_datagram_bufs.push((path_hint, buf, len))
    }

    /// Pops the next zero-copy received RFC 9221 `DATAGRAM` buffer produced by
    /// [`Self::on_rx_datagram_zero_copy`].
    ///
    /// Ownership of the returned [`PooledDatagram::buf`](crate::PooledDatagram::buf) transfers to
    /// the caller, who must either forward it via [`Self::send_datagram_buf`] or release it back
    /// to the `SlabPool`.
    #[must_use]
    pub fn recv_datagram_buf(&mut self) -> Option<crate::connection::PooledDatagram> {
        let d = self.rx_datagram_bufs.pop()?;
        if self.rx_datagram_bufs.is_empty() && self.rx_datagrams.is_empty() {
            self.pending_datagram_readable = false;
        }
        Some(d)
    }

    /// Releases all queued zero-copy RX and TX datagram buffers back to `pool`.
    ///
    /// Call on connection teardown when using [`Self::on_rx_datagram_zero_copy`] or
    /// [`Self::send_datagram_buf`] so no slab slots leak.
    pub fn drain_datagram_bufs<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &quic_buf::SlabPool<SLOTS, SLOT_SIZE>,
    ) {
        while let Some(rx) = self.rx_datagram_bufs.pop() {
            let _ = pool.release(rx.buf);
        }
        while let Some((_, buf, _)) = self.tx_datagram_bufs.pop() {
            let _ = pool.release(buf);
        }
    }

    /// Pops the next received RFC 9221 `DATAGRAM` into `dst`, returning `Some((path_id, len))`.
    ///
    /// Used primarily in [`StreamDelivery::PullBuffer`](super::StreamDelivery::PullBuffer) mode
    /// for full-MTU WebTransport and MASQUE datagrams up to [`Self::max_datagram_payload`].
    pub fn recv_datagram(&mut self, dst: &mut [u8]) -> Option<(PathId, usize)> {
        let d = self.rx_datagrams.pop()?;
        let src = d.as_slice();
        let copy_len = src.len().min(dst.len());
        dst[..copy_len].copy_from_slice(&src[..copy_len]);
        if self.rx_datagrams.is_empty() && self.rx_datagram_bufs.is_empty() {
            self.pending_datagram_readable = false;
        }
        Some((d.path_id, copy_len))
    }

    pub(super) fn find_stream_index(&self, stream_id: StreamId) -> Option<usize> {
        self.streams
            .iter()
            .position(|s| s.as_ref().is_some_and(|st| st.id == stream_id))
    }

    pub(super) fn initial_peer_stream_limit(
        stream_id: StreamId,
        local_role: Role,
        bidi_local: u64,
        bidi_remote: u64,
        uni: u64,
    ) -> u64 {
        match stream_id.direction() {
            StreamDirection::Bidirectional => {
                if stream_id.initiator() == local_role {
                    bidi_remote
                } else {
                    bidi_local
                }
            }
            StreamDirection::Unidirectional => uni,
        }
    }

    pub(super) fn initial_local_stream_limit(&self, stream_id: StreamId) -> u64 {
        let tp = self.config.local_transport_params;
        let raw = match stream_id.direction() {
            StreamDirection::Bidirectional => {
                if stream_id.initiator() == self.config.role {
                    tp.initial_max_stream_data_bidi_local
                } else {
                    tp.initial_max_stream_data_bidi_remote
                }
            }
            StreamDirection::Unidirectional => tp.initial_max_stream_data_uni,
        };
        raw.min(self.config.effective_stream_buf_capacity() as u64)
    }

    pub(super) fn next_seq_for(&self, stream_id: StreamId) -> u64 {
        let is_local = stream_id.initiator() == self.config.role;
        match (is_local, stream_id.direction()) {
            (true, StreamDirection::Bidirectional) => self.next_local_bidi_seq,
            (true, StreamDirection::Unidirectional) => self.next_local_uni_seq,
            (false, StreamDirection::Bidirectional) => self.next_peer_bidi_seq,
            (false, StreamDirection::Unidirectional) => self.next_peer_uni_seq,
        }
    }

    fn set_next_seq_for(&mut self, stream_id: StreamId, next_seq: u64) {
        let is_local = stream_id.initiator() == self.config.role;
        match (is_local, stream_id.direction()) {
            (true, StreamDirection::Bidirectional) => self.next_local_bidi_seq = next_seq,
            (true, StreamDirection::Unidirectional) => self.next_local_uni_seq = next_seq,
            (false, StreamDirection::Bidirectional) => self.next_peer_bidi_seq = next_seq,
            (false, StreamDirection::Unidirectional) => self.next_peer_uni_seq = next_seq,
        }
    }

    pub(super) fn ensure_stream(
        &mut self,
        stream_id: StreamId,
        locally_opened: bool,
    ) -> Result<usize, CoreError> {
        if let Some(idx) = self.find_stream_index(stream_id) {
            return Ok(idx);
        }

        let seq = stream_id.sequence();
        let next_seq = self.next_seq_for(stream_id);
        // Never resurrect a stream that was already opened, closed, and reclaimed.
        if seq < next_seq {
            return Err(CoreError::InvalidStateTransition);
        }

        // Enforce RFC 9000 §4.6 MAX_STREAMS on both locally-initiated and peer-initiated streams.
        let limit = match (locally_opened, stream_id.direction()) {
            (true, StreamDirection::Bidirectional) => self.peer_max_streams_bidi,
            (true, StreamDirection::Unidirectional) => self.peer_max_streams_uni,
            (false, StreamDirection::Bidirectional) => self.local_max_streams_bidi,
            (false, StreamDirection::Unidirectional) => self.local_max_streams_uni,
        };
        if seq >= limit {
            if locally_opened {
                match stream_id.direction() {
                    StreamDirection::Bidirectional if !self.streams_blocked_bidi_sent => {
                        self.streams_blocked_bidi_pending = true;
                        self.streams_blocked_bidi_sent = true;
                    }
                    StreamDirection::Unidirectional if !self.streams_blocked_uni_sent => {
                        self.streams_blocked_uni_pending = true;
                        self.streams_blocked_uni_sent = true;
                    }
                    _ => {}
                }
            }
            return Err(CoreError::StreamLimitError);
        }

        self.reclaim_closed_streams();
        // RFC 9000 §2.1: opening stream `seq` implicitly opens all lower-numbered streams
        // `next_seq..=seq` in the same `(initiator, direction)` subspace. Validate table capacity
        // atomically before mutating `self.streams` or `next_*_seq`.
        let needed = (seq - next_seq).saturating_add(1);
        let free_slots = self.streams.iter().filter(|s| s.is_none()).count() as u64;
        if needed > free_slots {
            return Err(CoreError::CapacityExceeded);
        }

        let initiator = stream_id.initiator();
        let direction = stream_id.direction();
        let mut target_idx = 0usize;
        for s in next_seq..=seq {
            let sid = StreamId::new(initiator, direction, s)?;
            let free_idx = self
                .streams
                .iter()
                .position(Option::is_none)
                .ok_or(CoreError::CapacityExceeded)?;
            let local_limit = self.initial_local_stream_limit(sid);
            let peer_limit = Self::initial_peer_stream_limit(
                sid,
                self.config.role,
                self.peer_max_stream_data_bidi_local,
                self.peer_max_stream_data_bidi_remote,
                self.peer_max_stream_data_uni,
            );
            let buf_cap = self.config.effective_stream_buf_capacity();
            self.streams[free_idx] = Some(QuicStream::new(sid, local_limit, peer_limit, buf_cap));
            target_idx = free_idx;
        }
        self.set_next_seq_for(stream_id, seq + 1);
        Ok(target_idx)
    }

    pub(super) fn on_conn_data_consumed(&mut self, delta: u64) {
        self.rx_data_consumed = self.rx_data_consumed.saturating_add(delta);
        let window = self.config.local_transport_params.initial_max_data;
        let target = self.rx_data_consumed.saturating_add(window);
        if target.saturating_sub(self.local_max_data) >= window / 2 {
            self.local_max_data = target;
            self.max_data_pending = true;
        }
    }

    /// Returns `true` if `stream_id` was previously opened and subsequently closed/reclaimed.
    ///
    /// Because streams in each `(initiator, direction)` subspace are opened contiguously up to
    /// `next_*_seq` (RFC 9000 §2.1), any stream with `seq < next_seq` absent from `self.streams`
    /// is definitively closed — providing unbounded non-resurrection in constant O(1) space.
    pub(super) fn is_stream_closed(&self, stream_id: StreamId) -> bool {
        stream_id.sequence() < self.next_seq_for(stream_id)
            && self.find_stream_index(stream_id).is_none()
    }

    pub(super) fn reclaim_closed_streams(&mut self) {
        let local_role = self.config.role;
        for slot in &mut self.streams {
            if let Some(st) = slot
                && st.is_reclaimable(local_role)
            {
                let is_peer = st.id.initiator() != local_role;
                let dir = st.id.direction();
                *slot = None;
                if is_peer {
                    match dir {
                        StreamDirection::Bidirectional => {
                            self.local_max_streams_bidi =
                                self.local_max_streams_bidi.saturating_add(1);
                            self.max_streams_bidi_pending = true;
                        }
                        StreamDirection::Unidirectional => {
                            self.local_max_streams_uni =
                                self.local_max_streams_uni.saturating_add(1);
                            self.max_streams_uni_pending = true;
                        }
                    }
                }
            }
        }
    }
}
