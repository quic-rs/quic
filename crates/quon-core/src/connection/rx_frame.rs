//! Inbound QUIC frame dispatch (`CRYPTO`, `STREAM`, flow control, `RESET_STREAM`, `DATAGRAM`,
//! multipath control, and `CONNECTION_CLOSE`).

use quon_buf::{DurationNs, InstantNs};

use crate::cc::CongestionController;
use crate::connection::config::ReceivedDatagram;
use crate::connection::{
    Connection, ConnectionEvent, CryptoLevel, MAX_INLINE_PAYLOAD, StreamDelivery, TlsMode,
};
use crate::error::CoreError;
use crate::frame::Frame;
use crate::multipath::PathId;
use crate::recovery::PacketNumberSpace;
use crate::state::{ConnectionState, RecvStreamState, Role, StreamDirection};

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize, C: CongestionController>
    Connection<MAX_PATHS, MAX_INFLIGHT, C>
{
    pub(super) fn handle_frame(
        &mut self,
        space: PacketNumberSpace,
        path_id: PathId,
        now: InstantNs,
        frame: Frame<'_>,
    ) -> Result<(), CoreError> {
        // RFC 9000 §12.4 Table 3 & §12.5: Initial and Handshake packets may only carry
        // PADDING, PING, ACK, CRYPTO, and transport CONNECTION_CLOSE (0x1c).
        if !matches!(space, PacketNumberSpace::ApplicationData) {
            let allowed_in_init_hs = matches!(
                frame,
                Frame::Padding(_)
                    | Frame::Ping
                    | Frame::Ack(_)
                    | Frame::Crypto { .. }
                    | Frame::ConnectionClose {
                        frame_type: Some(_),
                        ..
                    }
            );
            if !allowed_in_init_hs {
                return Err(CoreError::InvalidFrame);
            }
        }

        match frame {
            Frame::Padding(_) | Frame::Ping => {}
            Frame::Ack(ack) => match space {
                PacketNumberSpace::Initial | PacketNumberSpace::Handshake => {
                    self.on_ack_init_hs(space, path_id, now, &ack);
                }
                PacketNumberSpace::ApplicationData => {
                    self.on_ack_app_path(PathId::PRIMARY, now, &ack);
                }
            },
            Frame::PathAck {
                path_id: ack_pid_var,
                ack,
            } => {
                if let Ok(raw) = u32::try_from(ack_pid_var.into_inner()) {
                    self.on_ack_app_path(PathId(raw), now, &ack);
                }
            }
            Frame::Crypto { offset, data } => {
                let level = CryptoLevel::from_space(space);
                let _ = self
                    .crypto_streams
                    .on_recv_frame(level.index(), offset, data)?;
                if self.crypto_streams.contiguous_readable_len(level.index()) > 0 {
                    self.pending_crypto_readable[level.index()] = true;
                }
                if matches!(self.config.tls_mode, TlsMode::BuiltInSynthetic)
                    && matches!(self.config.role, Role::Server)
                    && space == PacketNumberSpace::Initial
                    && self.state == ConnectionState::Initial
                    && !self.server_synthetic_initial_sent
                {
                    let _ = self
                        .crypto_streams
                        .initial
                        .send
                        .write(b"QUIC-SERVER-HELLO", false);
                    self.server_synthetic_initial_sent = true;
                }
            }
            Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } => {
                let is_local = stream_id.initiator() == self.config.role;
                // RFC 9000 §2.1: peer cannot send on locally-initiated unidirectional streams.
                if matches!(stream_id.direction(), StreamDirection::Unidirectional) && is_local {
                    return Err(CoreError::InvalidStreamId);
                }
                // RFC 9000 §3.2: ignore late/retransmitted STREAM frames for closed streams.
                if self.is_stream_closed(stream_id) {
                    return Ok(());
                }
                // RFC 9000 §19.8: peer cannot initiate a locally-owned bidirectional stream.
                let idx = if is_local {
                    self.find_stream_index(stream_id)
                        .ok_or(CoreError::InvalidStreamId)?
                } else {
                    self.ensure_stream(stream_id, false)?
                };
                let delta_highest = {
                    let st = self.streams[idx]
                        .as_mut()
                        .ok_or(CoreError::InvalidStreamId)?;
                    // Check connection-level MAX_DATA before mutating stream receive state.
                    let end = offset
                        .checked_add(data.len() as u64)
                        .ok_or(CoreError::FlowControlError)?;
                    let delta_preview = end.saturating_sub(st.recv.highest_offset());
                    if self.rx_data_highest.saturating_add(delta_preview) > self.local_max_data {
                        return Err(CoreError::FlowControlError);
                    }
                    let delta = st.recv.on_frame(offset, data, fin, st.local_max_data)?;
                    if matches!(
                        st.recv_state,
                        RecvStreamState::Recv { .. } | RecvStreamState::SizeKnown { .. }
                    ) {
                        st.recv_state.on_data(offset, data.len() as u64, fin)?;
                    }
                    if st.recv.is_fin_ready()
                        && matches!(st.recv_state, RecvStreamState::SizeKnown { .. })
                    {
                        let _ = st.recv_state.on_all_data_received();
                    }
                    delta
                };
                self.rx_data_highest = self.rx_data_highest.saturating_add(delta_highest);
            }
            Frame::NewToken(token) => {
                // RFC 9000 §19.7: clients MUST NOT send NEW_TOKEN frames.
                if matches!(self.config.role, Role::Server) || token.is_empty() {
                    return Err(CoreError::InvalidFrame);
                }
                if self.new_token_buf.set(token).is_ok() {
                    self.push_discrete_event(ConnectionEvent::NewTokenReceived)?;
                }
            }
            Frame::MaxData(max) => {
                let next = max.into_inner();
                if next > self.peer_max_data {
                    self.peer_max_data = next;
                    self.flow_signals.data_blocked.reset_idle();
                }
            }
            Frame::MaxStreamData {
                stream_id,
                max_data,
            } => {
                let is_local = stream_id.initiator() == self.config.role;
                // RFC 9000 §19.10: MAX_STREAM_DATA for a receive-only stream is STREAM_STATE_ERROR.
                if matches!(stream_id.direction(), StreamDirection::Unidirectional) && !is_local {
                    return Err(CoreError::InvalidStreamId);
                }
                if self.is_stream_closed(stream_id) {
                    return Ok(());
                }
                let idx = if is_local {
                    self.find_stream_index(stream_id)
                        .ok_or(CoreError::InvalidStreamId)?
                } else {
                    self.ensure_stream(stream_id, false)?
                };
                if let Some(st) = self.streams[idx].as_mut() {
                    let next = max_data.into_inner();
                    if next > st.peer_max_data {
                        st.peer_max_data = next;
                        st.stream_data_blocked_sent = false;
                    }
                }
            }
            Frame::MaxStreams {
                bidirectional,
                max_streams,
            } => {
                let next = max_streams.into_inner();
                if bidirectional {
                    if next > self.peer_max_streams_bidi {
                        self.peer_max_streams_bidi = next;
                        self.flow_signals.streams_blocked_bidi.reset_idle();
                    }
                } else if next > self.peer_max_streams_uni {
                    self.peer_max_streams_uni = next;
                    self.flow_signals.streams_blocked_uni.reset_idle();
                }
            }
            Frame::DataBlocked(limit) => {
                // RFC 9000 §19.12: re-advertise MAX_DATA if our local window is already higher.
                if self.local_max_data > limit.into_inner() {
                    self.flow_signals.max_data.mark_pending();
                }
            }
            Frame::StreamDataBlocked {
                stream_id,
                max_stream_data,
            } => {
                // RFC 9000 §19.13: peer cannot be blocked sending on our send-only uni stream.
                let is_local = stream_id.initiator() == self.config.role;
                if matches!(stream_id.direction(), StreamDirection::Unidirectional) && is_local {
                    return Err(CoreError::InvalidStreamId);
                }
                if self.is_stream_closed(stream_id) {
                    return Ok(());
                }
                let idx = if is_local {
                    self.find_stream_index(stream_id)
                        .ok_or(CoreError::InvalidStreamId)?
                } else {
                    self.ensure_stream(stream_id, false)?
                };
                if let Some(st) = self.streams[idx].as_mut()
                    && st.local_max_data > max_stream_data.into_inner()
                {
                    st.max_stream_data_pending = true;
                }
            }
            Frame::StreamsBlocked {
                bidirectional,
                max_streams,
            } => {
                // RFC 9000 §19.14: re-advertise MAX_STREAMS if our local limit is already higher.
                let reported = max_streams.into_inner();
                if bidirectional {
                    if self.local_max_streams_bidi > reported {
                        self.flow_signals.max_streams_bidi.mark_pending();
                    }
                } else if self.local_max_streams_uni > reported {
                    self.flow_signals.max_streams_uni.mark_pending();
                }
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                let is_local = stream_id.initiator() == self.config.role;
                // RFC 9000 §19.4: peer cannot reset a locally-initiated unidirectional stream.
                if matches!(stream_id.direction(), StreamDirection::Unidirectional) && is_local {
                    return Err(CoreError::InvalidStreamId);
                }
                // Ignore late/retransmitted RESET_STREAM for already-closed streams.
                if self.is_stream_closed(stream_id) {
                    return Ok(());
                }
                let idx = if is_local {
                    self.find_stream_index(stream_id)
                        .ok_or(CoreError::InvalidStreamId)?
                } else {
                    self.ensure_stream(stream_id, false)?
                };
                let mut newly_reset = false;
                let mut skipped_unread = 0u64;
                if let Some(st) = self.streams[idx].as_mut() {
                    let fs = final_size.into_inner();
                    // Ignore idempotent duplicate RESET_STREAM with matching final_size.
                    let already_terminal_same = match st.recv_state {
                        RecvStreamState::DataRecvd { final_size: known }
                        | RecvStreamState::ResetRecvd {
                            final_size: known, ..
                        } => known == fs,
                        RecvStreamState::DataRead | RecvStreamState::ResetRead => {
                            st.recv.final_size() == Some(fs)
                        }
                        _ => false,
                    };
                    if already_terminal_same {
                        return Ok(());
                    }
                    if fs > st.local_max_data {
                        return Err(CoreError::FlowControlError);
                    }
                    let delta = fs.saturating_sub(st.recv.highest_offset());
                    if self.rx_data_highest.saturating_add(delta) > self.local_max_data {
                        return Err(CoreError::FlowControlError);
                    }
                    // Validate state transition BEFORE mutating connection-level counters.
                    st.recv_state.on_reset(error_code, fs)?;
                    skipped_unread = fs.saturating_sub(st.recv.read_offset());
                    self.rx_data_highest = self.rx_data_highest.saturating_add(delta);
                    st.recv.on_reset(fs);
                    st.recv_state = RecvStreamState::ResetRead;
                    st.fin_emitted = true;
                    newly_reset = true;
                }
                if skipped_unread > 0 {
                    self.on_conn_data_consumed(skipped_unread);
                }
                if newly_reset {
                    self.push_discrete_event(ConnectionEvent::StreamReset {
                        stream_id,
                        error_code,
                    })?;
                    self.reclaim_closed_streams();
                }
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                let is_local = stream_id.initiator() == self.config.role;
                // RFC 9000 §19.5: STOP_SENDING for a receive-only stream is STREAM_STATE_ERROR.
                if matches!(stream_id.direction(), StreamDirection::Unidirectional) && !is_local {
                    return Err(CoreError::InvalidStreamId);
                }
                // RFC 9000 §3.5: ignore late/retransmitted STOP_SENDING for closed streams.
                if self.is_stream_closed(stream_id) {
                    return Ok(());
                }
                let idx = if is_local {
                    self.find_stream_index(stream_id)
                        .ok_or(CoreError::InvalidStreamId)?
                } else {
                    self.ensure_stream(stream_id, false)?
                };
                if let Some(st) = self.streams[idx].as_mut()
                    && let Ok(final_size) = st.send_state.on_reset(error_code)
                {
                    st.reset_pending = Some((error_code, final_size));
                }
                self.push_discrete_event(ConnectionEvent::StopSending {
                    stream_id,
                    error_code,
                })?;
            }
            Frame::Datagram { data } => {
                let max_allowed = self.config.effective_max_datagram_payload();
                if data.len() > max_allowed {
                    return Err(CoreError::BufferTooShort);
                }
                match self.config.stream_delivery {
                    StreamDelivery::EventChunks => {
                        if data.len() > MAX_INLINE_PAYLOAD {
                            return Err(CoreError::BufferTooShort);
                        }
                        let mut payload = [0u8; MAX_INLINE_PAYLOAD];
                        payload[..data.len()].copy_from_slice(data);
                        self.push_discrete_event(ConnectionEvent::DatagramReceived {
                            path_id,
                            payload,
                            len: data.len(),
                        })?;
                    }
                    StreamDelivery::PullBuffer => {
                        self.rx_datagrams
                            .push(ReceivedDatagram::from_slice(path_id, data))
                            .map_err(|_| CoreError::EventQueueFull)?;
                        self.pending_datagram_readable = true;
                    }
                }
            }
            Frame::PathChallenge(token) => {
                let _ = self.path_responses.push((path_id, token));
            }
            Frame::PathResponse(token) => {
                if let Some(p) = self.paths.get_mut(path_id)
                    && p.on_path_response(token)
                {
                    self.push_discrete_event(ConnectionEvent::PathValidated(path_id))?;
                }
            }
            Frame::PathAbandon {
                path_id: pid_var,
                error_code,
            } => {
                if let Ok(raw) = u32::try_from(pid_var.into_inner()) {
                    let pid = PathId(raw);
                    if let Some(p) = self.paths.get_mut(pid) {
                        p.abandon(error_code);
                        self.push_discrete_event(ConnectionEvent::PathAbandoned {
                            path_id: pid,
                            error_code,
                        })?;
                    }
                }
            }
            Frame::HandshakeDone => {
                if matches!(self.config.role, Role::Client)
                    && self.state == ConnectionState::Handshaking
                {
                    let _ = self.confirm_handshake();
                }
            }
            Frame::ConnectionClose { error_code, .. } => {
                let rto = self
                    .paths
                    .get(PathId::PRIMARY)
                    .map_or(DurationNs::from_millis(300), |p| {
                        DurationNs::from_nanos(p.rtt.pto(0, true).as_nanos().saturating_mul(3))
                    });
                let _ = self.state.enter_draining(now.saturating_add(rto));
                self.pending_closed = Some(error_code);
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                let limit = self
                    .config
                    .local_transport_params
                    .active_connection_id_limit;
                let rotated = self.cid_mgr.on_new_connection_id(
                    sequence.into_inner(),
                    retire_prior_to.into_inner(),
                    cid,
                    reset_token,
                    limit,
                    &mut self.config.remote_cid,
                )?;
                if let Some(new_seq) = rotated {
                    self.metrics.cid_rotations = self.metrics.cid_rotations.saturating_add(1);
                    self.record_qlog(crate::qlog::QlogEvent::CidRotated { sequence: new_seq });
                }
            }
            Frame::RetireConnectionId(sequence) => {
                if let Some(retired_cid) = self
                    .cid_mgr
                    .on_retire_connection_id(sequence.into_inner())?
                {
                    self.push_discrete_event(ConnectionEvent::LocalCidRetired {
                        sequence: sequence.into_inner(),
                        cid: retired_cid,
                    })?;
                }
            }
            Frame::ImmediateAck => {
                self.ack_freq.on_immediate_ack_frame();
                if let Some(sp) = self.app_space_mut(path_id) {
                    sp.rx_acks.ack_needed = true;
                }
            }
            Frame::AckFrequency {
                sequence_number,
                ack_eliciting_threshold,
                request_max_ack_delay_us,
                reordering_threshold,
            } => {
                let updated = self.ack_freq.on_ack_frequency_frame(
                    sequence_number.into_inner(),
                    ack_eliciting_threshold.into_inner(),
                    request_max_ack_delay_us.into_inner(),
                    reordering_threshold.into_inner(),
                    self.config.local_transport_params.min_ack_delay_us,
                )?;
                if updated {
                    self.record_qlog(crate::qlog::QlogEvent::AckFrequencyUpdated {
                        ack_eliciting_threshold: ack_eliciting_threshold.into_inner(),
                        max_ack_delay_us: request_max_ack_delay_us.into_inner(),
                    });
                }
            }
            Frame::PathStatusBackup { .. } | Frame::PathStatusAvailable { .. } => {}
        }
        Ok(())
    }
}
