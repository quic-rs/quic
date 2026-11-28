//! TLS key lifecycle, handshake confirmation, multipath control, and sent-frame resolution.

use quic_buf::InstantNs;
use quic_crypto::{CipherSuite, KeySet, TrafficSecret};

use crate::cc::BbrV3;
use crate::connection::space::SentFrameTag;
use crate::connection::{Connection, CryptoLevel, TlsMode};
use crate::error::CoreError;
use crate::multipath::{PathContext, PathId};
use crate::recovery::PacketNumberSpace;
use crate::state::{ConnectionState, Role};
use crate::transport_params::TransportParameters;

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> Connection<MAX_PATHS, MAX_INFLIGHT> {
    /// Applies decoded peer [`TransportParameters`] received during the TLS 1.3 handshake.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidTransportParameter`] if validation fails.
    pub fn apply_peer_transport_params(
        &mut self,
        params: TransportParameters,
    ) -> Result<(), CoreError> {
        params.validate()?;
        if matches!(self.config.role, Role::Client)
            && self.retry_source_cid.is_some()
            && params.retry_source_connection_id != self.retry_source_cid
        {
            return Err(CoreError::InvalidTransportParameter);
        }
        if let Some(token) = params.stateless_reset_token {
            self.cid_mgr.set_initial_peer_reset_token(Some(token));
        }
        let local_mtu_cap = self
            .config
            .local_transport_params
            .max_udp_payload_size
            .max(self.config.max_datagram_size as u64)
            .min(1500);
        let peer_max_mtu = params.max_udp_payload_size.min(local_mtu_cap) as u16;
        self.pmtud.set_max_mtu(peer_max_mtu);
        self.ack_freq.peer_min_ack_delay_us = params.min_ack_delay_us;
        if self.config.enable_ack_frequency
            && self
                .config
                .local_transport_params
                .min_ack_delay_us
                .is_some()
            && let Some(peer_min_us) = params.min_ack_delay_us
            && self.ack_freq.local_seq == 0
            && self.ack_freq.pending_tx.is_none()
        {
            let _ = self.request_ack_frequency(4, peer_min_us.max(2_000), 1);
        }
        self.peer_max_data = self.peer_max_data.max(params.initial_max_data);
        self.peer_max_stream_data_bidi_local = self
            .peer_max_stream_data_bidi_local
            .max(params.initial_max_stream_data_bidi_local);
        self.peer_max_stream_data_bidi_remote = self
            .peer_max_stream_data_bidi_remote
            .max(params.initial_max_stream_data_bidi_remote);
        self.peer_max_stream_data_uni = self
            .peer_max_stream_data_uni
            .max(params.initial_max_stream_data_uni);
        self.peer_max_streams_bidi = self
            .peer_max_streams_bidi
            .max(params.initial_max_streams_bidi);
        self.peer_max_streams_uni = self
            .peer_max_streams_uni
            .max(params.initial_max_streams_uni);
        // Update peer_max_data on any already-created streams.
        let local_role = self.config.role;
        for st in self.streams.iter_mut().flatten() {
            let limit = Self::initial_peer_stream_limit(
                st.id,
                local_role,
                self.peer_max_stream_data_bidi_local,
                self.peer_max_stream_data_bidi_remote,
                self.peer_max_stream_data_uni,
            );
            st.peer_max_data = st.peer_max_data.max(limit);
        }
        self.peer_transport_params = Some(params);
        Ok(())
    }

    /// Queues outbound TLS handshake bytes onto the reliable `CRYPTO` stream at `level`.
    ///
    /// Returns the number of bytes accepted into the fixed-capacity sliding `CRYPTO` send buffer.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the connection is closed.
    pub fn write_crypto(&mut self, level: CryptoLevel, data: &[u8]) -> Result<usize, CoreError> {
        if self.state.is_closed() {
            return Err(CoreError::InvalidStateTransition);
        }
        self.crypto_streams.write_send(level.index(), data)
    }

    /// Reads ordered, reassembled peer TLS handshake bytes from `CRYPTO` stream `level` into `dst`.
    pub fn read_crypto(&mut self, level: CryptoLevel, dst: &mut [u8]) -> usize {
        let n = self.crypto_streams.read_recv(level.index(), dst);
        if self.crypto_streams.contiguous_readable_len(level.index()) == 0 {
            self.pending_crypto_readable[level.index()] = false;
        }
        n
    }

    /// Returns `true` if ordered peer TLS bytes are ready to read at `level`.
    #[must_use]
    pub fn has_crypto_readable(&self, level: CryptoLevel) -> bool {
        self.crypto_streams.contiguous_readable_len(level.index()) > 0
    }

    /// Installs Handshake encryption keys and advances `Initial -> Handshaking`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in `Initial`.
    pub fn install_handshake_keys(&mut self, tx: KeySet, rx: KeySet) -> Result<(), CoreError> {
        if self.state == ConnectionState::Initial {
            self.state.start_handshake()?;
        }
        self.handshake_tx = Some(tx);
        self.handshake_rx = Some(rx);
        if matches!(self.config.tls_mode, TlsMode::BuiltInSynthetic) {
            let _ = self
                .crypto_streams
                .handshake
                .send
                .write(b"QUIC-FINISHED", false);
        }
        Ok(())
    }

    /// Installs 1-RTT Application traffic secrets (supporting RFC 9001 §6 key updates).
    ///
    /// In [`TlsMode::BuiltInSynthetic`], server transitions immediately to `Established` and queues
    /// `HANDSHAKE_DONE`. In [`TlsMode::ExternalTls`], server retains Handshake keys until
    /// [`Self::confirm_handshake`] is invoked after verifying the client's TLS `Finished` message.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] if key derivation fails.
    pub fn install_application_secrets(
        &mut self,
        suite: CipherSuite,
        tx_secret: TrafficSecret,
        rx_secret: TrafficSecret,
    ) -> Result<(), CoreError> {
        let tx = tx_secret.derive_key_set(self.config.version, suite)?;
        let rx = rx_secret.derive_key_set(self.config.version, suite)?;
        self.app_suite = suite;
        self.app_tx_secret = Some(tx_secret);
        self.app_rx_secret = Some(rx_secret);
        self.app_tx = Some(tx);
        self.app_rx = Some(rx);
        self.app_rx_prev = None;
        self.app_rx_phase_first_pn = None;
        self.tx_key_phase = false;
        self.rx_key_phase = false;

        if matches!(self.config.tls_mode, TlsMode::BuiltInSynthetic)
            && matches!(self.config.role, Role::Server)
            && self.state == ConnectionState::Handshaking
        {
            self.confirm_handshake()?;
        }
        Ok(())
    }

    /// Confirms TLS handshake completion (RFC 9001 §4.1.2).
    ///
    /// For a server, transitions `Handshaking -> Established`, discards Initial/Handshake packet
    /// spaces, queues `HANDSHAKE_DONE`, and raises [`ConnectionEvent::Established`](super::ConnectionEvent::Established).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in `Handshaking`.
    pub fn confirm_handshake(&mut self) -> Result<(), CoreError> {
        if self.state == ConnectionState::Established {
            return Ok(());
        }
        self.state.confirm_handshake()?;
        self.discard_packet_space(PacketNumberSpace::Initial);
        self.discard_packet_space(PacketNumberSpace::Handshake);
        self.zero_rtt_keys = None;
        if matches!(self.config.role, Role::Server) {
            self.handshake_done_pending = true;
            self.handshake_done_acked = false;
        }
        self.pending_established = true;
        Ok(())
    }

    /// Discards all recovery state and pending probes for `Initial` or `Handshake` space per
    /// RFC 9002 §6.4, removing any remaining in-flight bytes from their owning paths.
    pub(super) fn discard_packet_space(&mut self, space: PacketNumberSpace) {
        let idx = space.index();
        if idx >= 2 {
            return;
        }
        let paths = &mut self.paths;
        self.sent_init_hs[idx].discard_all_with(|pkt| {
            if let Some(p) = paths.get_mut(pkt.path_id) {
                p.bytes_in_flight = p.bytes_in_flight.saturating_sub(u64::from(pkt.sent_bytes));
            }
        });
        self.sent_frames_init_hs[idx].clear();
        self.rx_acks_init_hs[idx].ack_needed = false;
        self.pto_probe_init_hs[idx] = false;
    }

    /// Initiates a local 1-RTT key update per RFC 9001 §6.1.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::KeysUnavailable`] if 1-RTT keys are not installed, or
    /// [`CoreError::InvalidStateTransition`] if a previous key update has not yet been
    /// acknowledged by the peer.
    pub fn initiate_key_update(&mut self) -> Result<(), CoreError> {
        if self.tx_key_phase != self.rx_key_phase {
            return Err(CoreError::InvalidStateTransition);
        }
        let current_secret = self
            .app_tx_secret
            .as_ref()
            .ok_or(CoreError::KeysUnavailable)?;
        let next_secret = current_secret.next_secret(self.config.version)?;
        let next_packet = next_secret.derive_packet_key(self.config.version, self.app_suite)?;

        if let Some(app_tx) = &mut self.app_tx {
            app_tx.packet = next_packet;
        } else {
            return Err(CoreError::KeysUnavailable);
        }
        self.app_tx_secret = Some(next_secret);
        self.tx_key_phase = !self.tx_key_phase;
        self.metrics.key_updates = self.metrics.key_updates.saturating_add(1);
        self.record_qlog(crate::qlog::QlogEvent::KeyUpdated {
            key_phase: self.tx_key_phase,
        });
        self.pending_key_phase = Some(self.tx_key_phase);
        Ok(())
    }

    /// Registers a new multipath candidate path, allocates its dedicated 1-RTT packet number
    /// space, and queues a `PATH_CHALLENGE` probe (RFC 9000 §8.2).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CapacityExceeded`] if the path table or control queue is full.
    pub fn add_path(
        &mut self,
        path_id: PathId,
        challenge: [u8; 8],
        now: InstantNs,
    ) -> Result<(), CoreError> {
        let ctx = PathContext::new_validating(
            path_id,
            BbrV3::new(self.config.max_datagram_size as u64, now),
            challenge,
            now,
        );
        self.paths.insert(ctx)?;
        self.ensure_app_space(path_id)?;
        self.path_challenges.push((path_id, challenge))?;
        Ok(())
    }

    /// Marks an existing validated path as `Standby` (backup-only until active paths fail).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnknownPath`] or [`CoreError::InvalidStateTransition`].
    pub fn set_path_standby(&mut self, path_id: PathId) -> Result<(), CoreError> {
        let path = self.paths.get_mut(path_id).ok_or(CoreError::UnknownPath)?;
        path.mark_standby()
    }

    pub(super) fn on_sent_frame_resolved(&mut self, tag: SentFrameTag, acked: bool) {
        match tag {
            SentFrameTag::Crypto { level, offset, len } => {
                let idx = usize::from(level);
                if idx < 3 {
                    if acked {
                        self.crypto_streams
                            .on_send_ack(idx, u64::from(offset), usize::from(len));
                    } else {
                        self.crypto_streams
                            .on_send_loss(idx, u64::from(offset), usize::from(len));
                    }
                }
            }
            SentFrameTag::Stream {
                stream_id,
                offset,
                len,
                fin,
            } => {
                self.streams
                    .resolve_stream_frame(stream_id, offset, len, fin, acked);
                if acked {
                    self.reclaim_closed_streams();
                }
            }
            SentFrameTag::HandshakeDone => {
                if acked {
                    self.handshake_done_acked = true;
                } else if !self.handshake_done_acked {
                    self.handshake_done_pending = true;
                }
            }
            SentFrameTag::MaxData => {
                if !acked {
                    self.max_data_pending = true;
                }
            }
            SentFrameTag::MaxStreamData(stream_id) => {
                if !acked
                    && let Some(idx) = self.find_stream_index(stream_id)
                    && let Some(st) = self.streams[idx].as_mut()
                {
                    st.max_stream_data_pending = true;
                }
            }
            SentFrameTag::MaxStreams { bidirectional } => {
                if !acked {
                    if bidirectional {
                        self.max_streams_bidi_pending = true;
                    } else {
                        self.max_streams_uni_pending = true;
                    }
                }
            }
            SentFrameTag::DataBlocked => {
                if !acked {
                    self.data_blocked_sent = false;
                }
            }
            SentFrameTag::StreamDataBlocked => {
                if !acked {
                    for st in self.streams.iter_mut().flatten() {
                        st.stream_data_blocked_sent = false;
                    }
                }
            }
            SentFrameTag::StreamsBlocked { bidirectional } => {
                if !acked {
                    if bidirectional {
                        if self.next_local_bidi_seq >= self.peer_max_streams_bidi {
                            self.streams_blocked_bidi_pending = true;
                        } else {
                            self.streams_blocked_bidi_sent = false;
                        }
                    } else if self.next_local_uni_seq >= self.peer_max_streams_uni {
                        self.streams_blocked_uni_pending = true;
                    } else {
                        self.streams_blocked_uni_sent = false;
                    }
                }
            }
            SentFrameTag::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                if let Some(idx) = self.find_stream_index(stream_id)
                    && let Some(st) = self.streams[idx].as_mut()
                {
                    if acked {
                        let _ = st.send_state.on_reset_acked();
                    } else {
                        st.reset_pending = Some((error_code, final_size));
                    }
                }
                if acked {
                    self.reclaim_closed_streams();
                }
            }
            SentFrameTag::StopSending {
                stream_id,
                error_code,
            } => {
                if !acked
                    && let Some(idx) = self.find_stream_index(stream_id)
                    && let Some(st) = self.streams[idx].as_mut()
                {
                    st.stop_sending_pending = Some(error_code);
                }
            }
            SentFrameTag::PathAbandon {
                path_id,
                error_code,
            } => {
                if !acked {
                    let _ = self.path_abandons.push((path_id, error_code));
                }
            }
            SentFrameTag::NewConnectionId(seq) => {
                if !acked {
                    self.cid_mgr.requeue_new_cid(seq);
                }
            }
            SentFrameTag::RetireConnectionId(seq) => {
                if !acked {
                    self.cid_mgr.requeue_retire_cid(seq);
                }
            }
            SentFrameTag::NewToken => {
                if !acked && !self.new_token_buf.is_empty() {
                    self.new_token_pending_tx = true;
                }
            }
            SentFrameTag::AckFrequency => {
                if !acked && self.ack_freq.pending_tx.is_none() {
                    self.ack_freq.pending_tx = self.ack_freq.last_tx;
                }
            }
            SentFrameTag::ImmediateAck => {
                if !acked {
                    self.ack_freq.pending_immediate_ack = true;
                }
            }
        }
    }
}
