//! Receive path: in-place packet opening, coalesced datagrams, and RFC 9001 §6 1-RTT key updates.

use quon_buf::{RxDatagram, SlabPool};
use quon_crypto::derive_initial_keys;

use crate::cc::CongestionController;
use crate::connection::{Connection, ConnectionEvent};
use crate::error::CoreError;
use crate::frame::Frame;
use crate::multipath::{PathContext, PathId, PathState};
use crate::packet::{
    LongHeader, LongPacketType, OpenedPacket, PacketHeader, open_packet_in_place,
    parse_header_prefix,
};
use crate::packet_special::{parse_and_verify_retry_packet, parse_version_negotiation};
use crate::qlog::QlogEvent;
use crate::recovery::PacketNumberSpace;
use crate::state::{ConnectionState, Role};
use crate::varint::BufReader;

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize, C: CongestionController>
    Connection<MAX_PATHS, MAX_INFLIGHT, C>
{
    /// Processes a received datagram (including RFC 9000 §12.2 coalesced packets) in place
    /// inside `pool` and always releases `rx.buf` back to `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the buffer handle is invalid, zero valid packets could be
    /// opened, a protocol/flow-control invariant was violated, or the discrete event queue is full.
    pub fn on_rx_datagram<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        rx: RxDatagram,
    ) -> Result<(), CoreError> {
        let result = self.process_rx_datagram_inner(pool, rx, false);
        let _ = pool.release(rx.buf);
        result.map(|_| ())
    }

    /// Processes a received datagram in place inside `pool` with zero-copy RFC 9221 `DATAGRAM`
    /// ownership transfer.
    ///
    /// When the packet is a single 1-RTT packet containing an RFC 9221 `DATAGRAM` frame and
    /// [`Self::recv_datagram_buf`] has queue capacity, the slot's active view is adjusted in place
    /// to the exact datagram payload (preserving QUIC header headroom for zero-copy MASQUE/proxy
    /// re-framing) and ownership of `rx.buf` is transferred to the caller via
    /// [`Self::recv_datagram_buf`]. For all other packets (or on error), `rx.buf` is always
    /// released back to `pool` so slab slots never leak.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] on invalid handle, decryption failure, or protocol violation.
    pub fn on_rx_datagram_zero_copy<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        rx: RxDatagram,
    ) -> Result<(), CoreError> {
        match self.process_rx_datagram_inner(pool, rx, true) {
            Ok(true) => Ok(()),
            Ok(false) => {
                let _ = pool.release(rx.buf);
                Ok(())
            }
            Err(e) => {
                let _ = pool.release(rx.buf);
                Err(e)
            }
        }
    }

    fn process_rx_datagram_inner<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        rx: RxDatagram,
        zero_copy_dgram: bool,
    ) -> Result<bool, CoreError> {
        if self.state.is_closed() {
            return Ok(false);
        }

        let path_id = PathId(rx.path_id);
        let mut view = pool.view_mut(rx.buf)?;
        let buf = view.as_mut_slice();
        let datagram_len = usize::from(rx.len).min(buf.len());
        let datagram = &mut buf[..datagram_len];

        // RFC 9000 §17.2.1: Version Negotiation packet (long header with version == 0).
        if datagram_len >= 5 && (datagram[0] & 0x80) != 0 && datagram[1..5] == [0, 0, 0, 0] {
            if matches!(self.config.role, Role::Client) && !self.received_valid_packet {
                let vn = parse_version_negotiation(datagram)?;
                if vn.dcid == self.config.local_cid
                    && vn.scid == self.config.remote_cid
                    && let Some(selected) = vn.select_supported()
                    && selected != self.config.version
                {
                    self.config.version = selected;
                    let init_pair = derive_initial_keys(selected, self.original_dcid.as_slice())?;
                    self.keys
                        .replace_initial_keys(init_pair.client, init_pair.server);
                    self.crypto_streams.requeue_unacked_for_pto(0);
                    self.push_discrete_event(ConnectionEvent::VersionNegotiated(selected))?;
                }
            }
            return Ok(false);
        }

        let mut offset = 0usize;
        let mut processed_any = false;
        let mut claimed_dgram: Option<(usize, usize)> = None;

        while offset < datagram_len {
            let packet_buf = &mut datagram[offset..];
            let prefix = match parse_header_prefix(packet_buf, self.config.local_cid.len()) {
                Ok(p) => p,
                Err(e) => {
                    if processed_any {
                        break;
                    }
                    return Err(e);
                }
            };

            let (space, is_short, is_zero_rtt, server_initial_scid) = match prefix {
                PacketHeader::Long(LongHeader {
                    packet_type: LongPacketType::Initial,
                    scid,
                    ..
                }) => (PacketNumberSpace::Initial, false, false, Some(scid)),
                PacketHeader::Long(LongHeader {
                    packet_type: LongPacketType::Handshake,
                    ..
                }) => (PacketNumberSpace::Handshake, false, false, None),
                PacketHeader::Short(_) => (PacketNumberSpace::ApplicationData, true, false, None),
                PacketHeader::Long(LongHeader {
                    packet_type: LongPacketType::ZeroRtt,
                    ..
                }) => (PacketNumberSpace::ApplicationData, false, true, None),
                PacketHeader::Long(LongHeader {
                    packet_type: LongPacketType::Retry,
                    ..
                }) => {
                    if matches!(self.config.role, Role::Client)
                        && !self.received_retry
                        && !self.received_valid_packet
                    {
                        let retry = parse_and_verify_retry_packet(packet_buf, self.original_dcid)?;
                        if retry.dcid == self.config.local_cid && !retry.token.is_empty() {
                            if retry.token.len() > crate::packet_special::MAX_RETRY_TOKEN_LEN {
                                return Err(CoreError::BufferTooShort);
                            }
                            self.config.initial_token[..retry.token.len()]
                                .copy_from_slice(retry.token);
                            self.config.initial_token_len = retry.token.len() as u8;
                            self.config.remote_cid = retry.scid;
                            self.retry_source_cid = Some(retry.scid);
                            let init_pair =
                                derive_initial_keys(self.config.version, retry.scid.as_slice())?;
                            self.keys
                                .replace_initial_keys(init_pair.client, init_pair.server);
                            self.crypto_streams.requeue_unacked_for_pto(0);
                            self.received_retry = true;
                            self.push_discrete_event(ConnectionEvent::RetryReceived)?;
                        }
                    }
                    return Ok(false);
                }
            };

            let largest_rx = match space {
                PacketNumberSpace::Initial | PacketNumberSpace::Handshake => {
                    self.rx_acks_init_hs[space.index()].largest_received()
                }
                PacketNumberSpace::ApplicationData => self
                    .app_space(path_id)
                    .map_or(0, |sp| sp.rx_acks.largest_received()),
            };

            let opened_res = match (space, is_short) {
                (PacketNumberSpace::Initial, _) => open_packet_in_place(
                    packet_buf,
                    self.config.local_cid.len(),
                    largest_rx,
                    self.keys.initial_rx(),
                ),
                (PacketNumberSpace::Handshake, _) => match self.keys.handshake_rx() {
                    Some(keys) => open_packet_in_place(
                        packet_buf,
                        self.config.local_cid.len(),
                        largest_rx,
                        keys,
                    ),
                    None => Err(CoreError::KeysUnavailable),
                },
                (PacketNumberSpace::ApplicationData, true) => {
                    self.open_1rtt_in_place(packet_buf, path_id, largest_rx)
                }
                (PacketNumberSpace::ApplicationData, false) => {
                    if !matches!(self.config.role, Role::Server) {
                        Err(CoreError::InvalidHeader)
                    } else if let Some(keys) = self.keys.zero_rtt_keys() {
                        open_packet_in_place(
                            packet_buf,
                            self.config.local_cid.len(),
                            largest_rx,
                            keys,
                        )
                    } else {
                        Err(CoreError::KeysUnavailable)
                    }
                }
            };

            let opened = match opened_res {
                Ok(o) => o,
                Err(e) => {
                    if is_short && self.handle_possible_stateless_reset(packet_buf, rx.rx_time) {
                        return Ok(false);
                    }
                    if processed_any {
                        // RFC 9000 §12.2: ignore undecryptable trailing coalesced packets
                        // (e.g., Handshake coalesced with Initial before keys are installed).
                        break;
                    }
                    return Err(e);
                }
            };
            self.received_valid_packet = true;
            self.metrics.packets_received = self.metrics.packets_received.saturating_add(1);
            self.metrics.bytes_received = self
                .metrics
                .bytes_received
                .saturating_add(opened.packet_len as u64);
            if is_zero_rtt {
                self.metrics.zero_rtt_packets_received =
                    self.metrics.zero_rtt_packets_received.saturating_add(1);
            }
            self.record_qlog(QlogEvent::PacketReceived {
                time: rx.rx_time,
                space,
                path_id,
                pn: opened.packet_number,
                bytes: opened.packet_len as u16,
            });

            // RFC 9000 §7.2: client switches DCID to the server's chosen SCID from first Initial.
            if matches!(self.config.role, Role::Client)
                && self.state == ConnectionState::Initial
                && let Some(scid) = server_initial_scid
                && !scid.is_empty()
            {
                self.config.remote_cid = scid;
            }

            // Only allocate/account path state after cryptographic authentication succeeds
            // (prevents unauthenticated PathTable exhaustion DoS).
            if !processed_any {
                if self.paths.get(path_id).is_none() {
                    let ctx = PathContext::new_active(
                        path_id,
                        C::new_path(self.config.max_datagram_size as u64, rx.rx_time),
                        false,
                    );
                    let _ = self.paths.insert(ctx);
                }
                let _ = self.ensure_app_space(path_id);
                if let Some(p) = self.paths.get_mut(path_id) {
                    p.stats.rx_packets += 1;
                    p.stats.rx_bytes = p.stats.rx_bytes.saturating_add(datagram_len as u64);
                }
                processed_any = true;
            }

            if !matches!(space, PacketNumberSpace::Initial)
                && let Some(p) = self.paths.get_mut(path_id)
                && !matches!(p.state, PathState::Validating { .. })
            {
                p.address_validated = true;
                p.pto_count = 0;
            }

            // Suppress replayed/duplicate packets before dispatching frames or counting ECN.
            let is_duplicate = match space {
                PacketNumberSpace::Initial | PacketNumberSpace::Handshake => {
                    self.rx_acks_init_hs[space.index()].contains(opened.packet_number)
                }
                PacketNumberSpace::ApplicationData => self
                    .app_space(path_id)
                    .is_some_and(|sp| sp.rx_acks.contains(opened.packet_number)),
            };

            if !is_duplicate {
                let mut r = BufReader::new(&packet_buf[opened.payload_start..opened.payload_end]);
                let mut ack_eliciting = false;
                while !r.is_empty() {
                    let frame = Frame::decode(&mut r)?;
                    if is_zero_rtt
                        && matches!(
                            frame,
                            Frame::Ack(_)
                                | Frame::PathAck { .. }
                                | Frame::Crypto { .. }
                                | Frame::HandshakeDone
                                | Frame::NewToken(_)
                                | Frame::PathChallenge(_)
                                | Frame::PathResponse(_)
                                | Frame::RetireConnectionId(_)
                        )
                    {
                        return Err(CoreError::InvalidFrame);
                    }
                    if frame.is_ack_eliciting() {
                        ack_eliciting = true;
                    }
                    if zero_copy_dgram
                        && is_short
                        && offset == 0
                        && claimed_dgram.is_none()
                        && let Frame::Datagram { data } = frame
                    {
                        let max_allowed = self.config.effective_max_datagram_payload();
                        if data.len() > max_allowed {
                            return Err(CoreError::BufferTooShort);
                        }
                        if self.rx_datagram_bufs.remaining_capacity() > 0 {
                            let end_in_view = opened.payload_start + r.position();
                            let start_in_view = end_in_view.saturating_sub(data.len());
                            claimed_dgram = Some((start_in_view, data.len()));
                            continue;
                        }
                    }
                    self.handle_frame(space, path_id, rx.rx_time, frame)?;
                }

                match space {
                    PacketNumberSpace::Initial | PacketNumberSpace::Handshake => {
                        self.rx_acks_init_hs[space.index()].record(
                            opened.packet_number,
                            ack_eliciting,
                            rx.ecn,
                        );
                    }
                    PacketNumberSpace::ApplicationData => {
                        let (had_prev, prev_largest) =
                            self.app_space(path_id).map_or((false, 0), |sp| {
                                (sp.rx_acks.has_received(), sp.rx_acks.largest_received())
                            });
                        if let Some(sp) = self.app_space_mut(path_id) {
                            sp.rx_acks
                                .record(opened.packet_number, ack_eliciting, rx.ecn);
                        }
                        if ack_eliciting {
                            let confirmed = self.state.is_established();
                            self.ack_freq.on_ack_eliciting_rx(
                                opened.packet_number,
                                prev_largest,
                                had_prev,
                                rx.rx_time,
                                confirmed,
                            );
                        }
                    }
                }
            }

            if is_short || opened.packet_len == 0 || self.state.is_closed() {
                break;
            }
            offset = offset.saturating_add(opened.packet_len);
        }

        if let Some((start_in_view, data_len)) = claimed_dgram {
            view.advance(start_in_view)?;
            view.truncate(data_len);
            self.rx_datagram_bufs
                .push(crate::connection::PooledDatagram {
                    buf: rx.buf,
                    len: data_len as u16,
                    path_id,
                })?;
            self.pending_datagram_readable = true;
            return Ok(true);
        }

        Ok(false)
    }

    /// Opens a 1-RTT Short Header packet with single-pass header protection removal,
    /// multipath per-path nonce calculation, and RFC 9001 §6 key-phase dispatch.
    fn open_1rtt_in_place(
        &mut self,
        packet_buf: &mut [u8],
        path_id: PathId,
        largest_rx: u64,
    ) -> Result<OpenedPacket, CoreError> {
        let (opened, rotated_tx) = self.keys.open_1rtt_in_place(
            self.config.version,
            packet_buf,
            self.config.local_cid.len(),
            path_id.as_u32(),
            largest_rx,
        )?;
        if let Some(phase) = rotated_tx {
            self.pending_key_phase = Some(phase);
        }
        Ok(opened)
    }
}
