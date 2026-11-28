//! Transmit path: Initial/Handshake packet emission, ACK encoding, and zero-copy packet sealing.

use quic_buf::{EcnCodepoint, InstantNs, SlabPool, TxDatagram};

use crate::cc::CongestionController;
use crate::connection::space::{SentFrameTag, SentPacketFrames};
use crate::connection::{Connection, CryptoLevel};
use crate::error::CoreError;
use crate::frame::Frame;
use crate::multipath::{PathId, PathState};
use crate::packet::{LongPacketType, encoded_pn_len, seal_long_packet, seal_short_packet_for_path};
use crate::recovery::{PacketNumberSpace, SentPacket};
use crate::state::{ConnectionState, Role};
use crate::varint::{BufWriter, VarInt};

/// Maximum plaintext buffer assembled for a single outgoing QUIC packet.
pub(super) const MAX_PACKET_PLAINTEXT: usize = 1500;

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> Connection<MAX_PATHS, MAX_INFLIGHT> {
    /// Selects a non-abandoned fallback path for control/ACK/PTO packets when `select_tx_path`
    /// returns `None` (e.g., all active paths are cwnd-limited).
    pub(super) fn fallback_tx_path(&self) -> PathId {
        if let Some(p) = self
            .paths
            .iter()
            .find(|p| matches!(p.state, PathState::Active))
        {
            return p.id;
        }
        if let Some(p) = self
            .paths
            .iter()
            .find(|p| matches!(p.state, PathState::Standby))
        {
            return p.id;
        }
        if let Some(p) = self.paths.iter().find(|p| !p.state.is_abandoned()) {
            return p.id;
        }
        PathId::PRIMARY
    }

    /// Drives the connection's transmit path, allocating one slot from `pool` when a packet
    /// is ready to send and returning its completion-first [`TxDatagram`] (with BBRv3 `PacingTime`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] on pool exhaustion or packet sealing failure.
    pub fn poll_transmit<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        now: InstantNs,
    ) -> Result<Option<TxDatagram>, CoreError> {
        if matches!(
            self.state,
            ConnectionState::Draining { .. } | ConnectionState::Closed
        ) {
            return Ok(None);
        }

        if let Some(error_code) = self.close_frame_pending.take() {
            let space = if self.app_tx.is_some() {
                PacketNumberSpace::ApplicationData
            } else if self.handshake_tx.is_some() {
                PacketNumberSpace::Handshake
            } else {
                PacketNumberSpace::Initial
            };
            let target_path = self.fallback_tx_path();
            let mut scratch = [0u8; 64];
            let mut w = BufWriter::new(&mut scratch);
            Frame::ConnectionClose {
                error_code,
                frame_type: Some(VarInt::ZERO),
                reason: b"closed",
            }
            .encode(&mut w)?;
            let len = w.written();
            let empty_tags = SentPacketFrames::new(0);
            return self
                .emit_packet(
                    pool,
                    space,
                    target_path,
                    now,
                    &scratch[..len],
                    false,
                    empty_tags,
                )
                .map(Some);
        }

        let init_idx = PacketNumberSpace::Initial.index();
        if (self.crypto_streams.initial.send.has_pending(u64::MAX)
            || self.rx_acks_init_hs[init_idx].ack_needed
            || self.pto_probe_init_hs[init_idx])
            && let Some(tx) = self.poll_initial_tx(pool, now)?
        {
            return Ok(Some(tx));
        }

        let hs_idx = PacketNumberSpace::Handshake.index();
        if self.handshake_tx.is_some()
            && (self.crypto_streams.handshake.send.has_pending(u64::MAX)
                || self.rx_acks_init_hs[hs_idx].ack_needed
                || self.pto_probe_init_hs[hs_idx])
            && let Some(tx) = self.poll_handshake_tx(pool, now)?
        {
            return Ok(Some(tx));
        }

        if self.app_tx.is_some() {
            return self.poll_app_tx(pool, now);
        }

        if matches!(self.config.role, Role::Client) && self.zero_rtt_keys.is_some() {
            return self.poll_zero_rtt_tx(pool, now);
        }

        Ok(None)
    }

    fn poll_zero_rtt_tx<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        now: InstantNs,
    ) -> Result<Option<TxDatagram>, CoreError> {
        let target_path = PathId::PRIMARY;
        let _ = self.ensure_app_space(target_path);
        if self
            .app_space(target_path)
            .is_none_or(|sp| sp.sent.is_full())
        {
            return Ok(None);
        }
        let max_payload = self
            .config
            .max_datagram_size
            .min(SLOT_SIZE)
            .saturating_sub(64)
            .min(MAX_PACKET_PLAINTEXT);
        let mut payload = [0u8; MAX_PACKET_PLAINTEXT];
        let pn = self.app_space(target_path).map_or(0, |sp| sp.next_pn);
        let mut tags = SentPacketFrames::new(pn);
        let mut w = BufWriter::new(&mut payload[..max_payload]);
        let mut sent_any = false;

        let local_role = self.config.role;
        for slot in &mut self.streams {
            let Some(st) = slot else {
                continue;
            };
            if !st.can_local_send(local_role) {
                continue;
            }
            let conn_remaining = self.peer_max_data.saturating_sub(self.tx_data_sent);
            let effective_peer_limit = st
                .peer_max_data
                .min(st.send.send_offset().saturating_add(conn_remaining));
            let max_chunk = w.remaining().saturating_sub(24).min(1200);
            if max_chunk == 0 || !st.send.has_pending(effective_peer_limit) {
                continue;
            }
            let mut chunk = [0u8; 1200];
            let prev_send_offset = st.send.send_offset();
            if let Some((offset, len, fin)) =
                st.send
                    .next_chunk(max_chunk, effective_peer_limit, &mut chunk)
            {
                let fresh_end = offset.saturating_add(len as u64);
                if fresh_end > prev_send_offset {
                    self.tx_data_sent = self
                        .tx_data_sent
                        .saturating_add(fresh_end - prev_send_offset);
                }
                Frame::Stream {
                    stream_id: st.id,
                    offset,
                    fin,
                    data: &chunk[..len],
                }
                .encode(&mut w)?;
                tags.push(SentFrameTag::Stream {
                    stream_id: st.id,
                    offset,
                    len: len as u16,
                    fin,
                });
                sent_any = true;
                break;
            }
        }

        if !sent_any && let Some(dg) = self.datagram_queue.pop() {
            if w.remaining() >= dg.len() + 4 {
                Frame::Datagram {
                    data: dg.as_slice(),
                }
                .encode(&mut w)?;
                sent_any = true;
            } else {
                let _ = self.datagram_queue.push(dg);
            }
        }

        if !sent_any {
            return Ok(None);
        }

        let len = w.written();
        let largest_acked = self
            .app_space(target_path)
            .and_then(|sp| sp.sent.largest_acked());
        let pn_len = encoded_pn_len(pn, largest_acked);
        tags.packet_number = pn;

        let buf_id = pool.alloc()?;
        let write_result = (|| -> Result<usize, CoreError> {
            let mut view = pool.view_mut(buf_id)?;
            let cap = self.config.max_datagram_size.min(SLOT_SIZE);
            let out = view.extend_tail(cap)?;
            let keys = self
                .zero_rtt_keys
                .as_ref()
                .ok_or(CoreError::KeysUnavailable)?;
            let written = seal_long_packet(
                out,
                self.config.version,
                LongPacketType::ZeroRtt,
                self.config.remote_cid,
                self.config.local_cid,
                &[],
                pn,
                pn_len,
                &payload[..len],
                0,
                keys,
            )?;
            view.truncate(written);
            Ok(written)
        })();

        let written = match write_result {
            Ok(n) => n,
            Err(e) => {
                let _ = pool.release(buf_id);
                return Err(e);
            }
        };

        let (tx_time, delivered_at_send, delivered_time_at_send) =
            if let Some(p) = self.paths.get_mut(target_path) {
                let d_bytes = p.cc.delivered_bytes();
                let d_time = p.cc.delivered_time();
                let pacing = Some(p.cc.schedule_tx_time(now, written as u64));
                p.cc.on_packet_sent(now, written as u64);
                p.bytes_in_flight = p.bytes_in_flight.saturating_add(written as u64);
                p.stats.tx_packets += 1;
                p.stats.tx_bytes = p.stats.tx_bytes.saturating_add(written as u64);
                (pacing, d_bytes, d_time)
            } else {
                (None, 0, now)
            };

        if let Some(sp) = self.app_space_mut(target_path) {
            sp.next_pn = pn.saturating_add(1);
            if sp
                .sent
                .on_packet_sent(SentPacket {
                    packet_number: pn,
                    path_id: target_path,
                    sent_time: now,
                    sent_bytes: written as u32,
                    ack_eliciting: true,
                    delivered_at_send,
                    delivered_time_at_send,
                })
                .is_ok()
            {
                if !tags.is_empty() {
                    sp.frames.insert(tags);
                }
            } else if let Some(p) = self.paths.get_mut(target_path) {
                p.bytes_in_flight = p.bytes_in_flight.saturating_sub(written as u64);
            }
        }
        self.zero_rtt_max_pn = Some(self.zero_rtt_max_pn.map_or(pn, |m| m.max(pn)));
        self.metrics.packets_sent = self.metrics.packets_sent.saturating_add(1);
        self.metrics.bytes_sent = self.metrics.bytes_sent.saturating_add(written as u64);
        self.metrics.zero_rtt_packets_sent = self.metrics.zero_rtt_packets_sent.saturating_add(1);
        self.record_qlog(crate::qlog::QlogEvent::PacketSent {
            time: now,
            space: PacketNumberSpace::ApplicationData,
            path_id: target_path,
            pn,
            bytes: written as u16,
            is_zero_rtt: true,
        });

        Ok(Some(TxDatagram {
            buf: buf_id,
            len: written as u16,
            path_id: target_path.as_u32(),
            tx_time,
            ecn: EcnCodepoint::Ect0,
        }))
    }

    fn poll_initial_tx<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        now: InstantNs,
    ) -> Result<Option<TxDatagram>, CoreError> {
        let idx = PacketNumberSpace::Initial.index();
        let has_crypto = self.crypto_streams.initial.send.has_pending(u64::MAX);
        let will_be_ack_eliciting = has_crypto || self.pto_probe_init_hs[idx];
        let in_flight = will_be_ack_eliciting || matches!(self.config.role, Role::Client);
        if in_flight && self.sent_init_hs[idx].is_full() {
            return Ok(None);
        }

        // Enforce RFC 9000 §8.1 server anti-amplification budget before address validation.
        if let Some(p) = self.paths.get(PathId::PRIMARY)
            && !p.address_validated
            && !p.can_send_amplification(96)
        {
            return Ok(None);
        }

        let max_payload = self
            .config
            .max_datagram_size
            .min(SLOT_SIZE)
            .saturating_sub(96)
            .min(MAX_PACKET_PLAINTEXT);
        let mut payload = [0u8; MAX_PACKET_PLAINTEXT];
        let mut w = BufWriter::new(&mut payload[..max_payload]);
        let mut ack_eliciting = false;
        let pn = self.next_pn_init_hs[idx];
        let mut tags = SentPacketFrames::new(pn);

        if self.rx_acks_init_hs[idx].ack_needed
            && let Some(ack) = self.rx_acks_init_hs[idx].build_ack()
        {
            Frame::Ack(ack).encode(&mut w)?;
            self.rx_acks_init_hs[idx].ack_needed = false;
        }

        if has_crypto {
            let max_crypto = w.remaining().saturating_sub(16).min(1024);
            let mut chunk = [0u8; 1024];
            if max_crypto > 0
                && let Some((offset, len, _)) =
                    self.crypto_streams
                        .initial
                        .send
                        .next_chunk(max_crypto, u64::MAX, &mut chunk)
            {
                Frame::Crypto {
                    offset,
                    data: &chunk[..len],
                }
                .encode(&mut w)?;
                tags.push(SentFrameTag::Crypto {
                    level: CryptoLevel::Initial as u8,
                    offset: offset as u32,
                    len: len as u16,
                });
                ack_eliciting = true;
            }
        }

        if self.pto_probe_init_hs[idx] {
            if !ack_eliciting {
                Frame::Ping.encode(&mut w)?;
                ack_eliciting = true;
            }
            self.pto_probe_init_hs[idx] = false;
        }

        let len = w.written();
        if len == 0 {
            return Ok(None);
        }
        self.emit_packet(
            pool,
            PacketNumberSpace::Initial,
            PathId::PRIMARY,
            now,
            &payload[..len],
            ack_eliciting,
            tags,
        )
        .map(Some)
    }

    fn poll_handshake_tx<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        now: InstantNs,
    ) -> Result<Option<TxDatagram>, CoreError> {
        let idx = PacketNumberSpace::Handshake.index();
        let has_crypto = self.crypto_streams.handshake.send.has_pending(u64::MAX);
        let will_be_ack_eliciting = has_crypto || self.pto_probe_init_hs[idx];
        if will_be_ack_eliciting && self.sent_init_hs[idx].is_full() {
            return Ok(None);
        }
        if let Some(p) = self.paths.get(PathId::PRIMARY)
            && !p.address_validated
            && !p.can_send_amplification(96)
        {
            return Ok(None);
        }

        let max_payload = self
            .config
            .max_datagram_size
            .min(SLOT_SIZE)
            .saturating_sub(96)
            .min(MAX_PACKET_PLAINTEXT);
        let mut payload = [0u8; MAX_PACKET_PLAINTEXT];
        let mut w = BufWriter::new(&mut payload[..max_payload]);
        let mut ack_eliciting = false;
        let pn = self.next_pn_init_hs[idx];
        let mut tags = SentPacketFrames::new(pn);

        if self.rx_acks_init_hs[idx].ack_needed
            && let Some(ack) = self.rx_acks_init_hs[idx].build_ack()
        {
            Frame::Ack(ack).encode(&mut w)?;
            self.rx_acks_init_hs[idx].ack_needed = false;
        }

        if has_crypto {
            let max_crypto = w.remaining().saturating_sub(16).min(1024);
            let mut chunk = [0u8; 1024];
            if max_crypto > 0
                && let Some((offset, len, _)) =
                    self.crypto_streams
                        .handshake
                        .send
                        .next_chunk(max_crypto, u64::MAX, &mut chunk)
            {
                Frame::Crypto {
                    offset,
                    data: &chunk[..len],
                }
                .encode(&mut w)?;
                tags.push(SentFrameTag::Crypto {
                    level: CryptoLevel::Handshake as u8,
                    offset: offset as u32,
                    len: len as u16,
                });
                ack_eliciting = true;
            }
        }

        if self.pto_probe_init_hs[idx] {
            if !ack_eliciting {
                Frame::Ping.encode(&mut w)?;
                ack_eliciting = true;
            }
            self.pto_probe_init_hs[idx] = false;
        }

        let len = w.written();
        if len == 0 {
            return Ok(None);
        }
        self.emit_packet(
            pool,
            PacketNumberSpace::Handshake,
            PathId::PRIMARY,
            now,
            &payload[..len],
            ack_eliciting,
            tags,
        )
        .map(Some)
    }

    pub(super) fn encode_pending_app_acks(
        &mut self,
        w: &mut BufWriter<'_>,
    ) -> Result<(), CoreError> {
        let mut scratch = [0u8; 192];
        for slot in &mut self.app_spaces {
            let Some(sp) = slot else {
                continue;
            };
            if !sp.rx_acks.ack_needed {
                continue;
            }
            if let Some(ack) = sp.rx_acks.build_ack() {
                let mut sw = BufWriter::new(&mut scratch);
                let encode_res = if sp.path_id == PathId::PRIMARY {
                    Frame::Ack(ack).encode(&mut sw)
                } else {
                    Frame::PathAck {
                        path_id: VarInt::from(sp.path_id.as_u32()),
                        ack,
                    }
                    .encode(&mut sw)
                };
                if encode_res.is_ok() {
                    let encoded_len = sw.written();
                    if encoded_len <= w.remaining() {
                        w.write_bytes(&scratch[..encoded_len])?;
                        sp.rx_acks.ack_needed = false;
                        self.ack_freq.on_ack_sent();
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal zero-copy packet sealing helper"
    )]
    pub(super) fn emit_packet<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        space: PacketNumberSpace,
        path_id: PathId,
        now: InstantNs,
        plaintext: &[u8],
        ack_eliciting: bool,
        mut tags: SentPacketFrames,
    ) -> Result<TxDatagram, CoreError> {
        let (pn, largest_acked) = match space {
            PacketNumberSpace::Initial | PacketNumberSpace::Handshake => {
                let idx = space.index();
                (
                    self.next_pn_init_hs[idx],
                    self.sent_init_hs[idx].largest_acked(),
                )
            }
            PacketNumberSpace::ApplicationData => {
                let sp = self.ensure_app_space(path_id)?;
                (sp.next_pn, sp.sent.largest_acked())
            }
        };
        let pn_len = encoded_pn_len(pn, largest_acked);
        tags.packet_number = pn;

        let buf_id = pool.alloc()?;
        let write_result = (|| -> Result<usize, CoreError> {
            let mut view = pool.view_mut(buf_id)?;
            let cap = self
                .config
                .max_datagram_size
                .max(plaintext.len() + 48)
                .min(SLOT_SIZE);
            let out = view.extend_tail(cap)?;

            let written = match space {
                PacketNumberSpace::Initial => {
                    // RFC 9000 §14.1: Client Initial packets must be padded to at least 1200 bytes
                    // (when the slab slot can hold 1200 bytes).
                    let min_initial_len = if matches!(self.config.role, Role::Client) && cap >= 1200
                    {
                        1200
                    } else {
                        0
                    };
                    seal_long_packet(
                        out,
                        self.config.version,
                        LongPacketType::Initial,
                        self.config.remote_cid,
                        self.config.local_cid,
                        &self.config.initial_token[..usize::from(self.config.initial_token_len)],
                        pn,
                        pn_len,
                        plaintext,
                        min_initial_len,
                        &self.initial_tx,
                    )?
                }
                PacketNumberSpace::Handshake => {
                    let keys = self
                        .handshake_tx
                        .as_ref()
                        .ok_or(CoreError::KeysUnavailable)?;
                    seal_long_packet(
                        out,
                        self.config.version,
                        LongPacketType::Handshake,
                        self.config.remote_cid,
                        self.config.local_cid,
                        &[],
                        pn,
                        pn_len,
                        plaintext,
                        0,
                        keys,
                    )?
                }
                PacketNumberSpace::ApplicationData => {
                    let keys = self.app_tx.as_ref().ok_or(CoreError::KeysUnavailable)?;
                    seal_short_packet_for_path(
                        out,
                        self.config.remote_cid,
                        false,
                        self.tx_key_phase,
                        path_id.as_u32(),
                        pn,
                        pn_len,
                        plaintext,
                        keys,
                    )?
                }
            };
            view.truncate(written);
            Ok(written)
        })();

        let written = match write_result {
            Ok(n) => n,
            Err(e) => {
                let _ = pool.release(buf_id);
                return Err(e);
            }
        };

        let in_flight = ack_eliciting
            || (matches!(space, PacketNumberSpace::Initial)
                && matches!(self.config.role, Role::Client));

        let (tx_time, delivered_at_send, delivered_time_at_send) =
            if let Some(p) = self.paths.get_mut(path_id) {
                let d_bytes = p.cc.delivered_bytes();
                let d_time = p.cc.delivered_time();
                // RFC 9002 §7.7: non-in-flight pure ACK packets are not congestion-controlled
                // and must not be delayed by the sender's data pacer.
                let pacing = if in_flight {
                    Some(p.cc.schedule_tx_time(now, written as u64))
                } else {
                    None
                };
                p.stats.tx_packets += 1;
                p.stats.tx_bytes = p.stats.tx_bytes.saturating_add(written as u64);
                if in_flight {
                    p.cc.on_packet_sent(now, written as u64);
                    p.bytes_in_flight = p.bytes_in_flight.saturating_add(written as u64);
                }
                (pacing, d_bytes, d_time)
            } else {
                (None, 0, now)
            };

        let sent_pkt = SentPacket {
            packet_number: pn,
            sent_time: now,
            sent_bytes: written as u32,
            ack_eliciting,
            path_id,
            delivered_at_send,
            delivered_time_at_send,
        };

        match space {
            PacketNumberSpace::Initial | PacketNumberSpace::Handshake => {
                let idx = space.index();
                self.next_pn_init_hs[idx] = pn.saturating_add(1);
                if in_flight {
                    if self.sent_init_hs[idx].on_packet_sent(sent_pkt).is_ok() {
                        self.sent_frames_init_hs[idx].insert(tags);
                    } else if let Some(p) = self.paths.get_mut(path_id) {
                        p.bytes_in_flight = p.bytes_in_flight.saturating_sub(written as u64);
                    }
                }
            }
            PacketNumberSpace::ApplicationData => {
                if let Some(sp) = self.app_space_mut(path_id) {
                    sp.next_pn = pn.saturating_add(1);
                    if in_flight {
                        if sp.sent.on_packet_sent(sent_pkt).is_ok() {
                            sp.frames.insert(tags);
                        } else if let Some(p) = self.paths.get_mut(path_id) {
                            p.bytes_in_flight = p.bytes_in_flight.saturating_sub(written as u64);
                        }
                    }
                }
            }
        }

        self.metrics.packets_sent = self.metrics.packets_sent.saturating_add(1);
        self.metrics.bytes_sent = self.metrics.bytes_sent.saturating_add(written as u64);
        self.record_qlog(crate::qlog::QlogEvent::PacketSent {
            time: now,
            space,
            path_id,
            pn,
            bytes: written as u16,
            is_zero_rtt: false,
        });

        Ok(TxDatagram {
            buf: buf_id,
            len: written as u16,
            path_id: path_id.as_u32(),
            tx_time,
            ecn: EcnCodepoint::Ect0,
        })
    }
}
