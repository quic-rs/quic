//! 1-RTT ApplicationData packet assembly (multipath path challenges/responses, control frames,
//! reliable STREAM/CRYPTO emission, and RFC 9221 DATAGRAM transmission).

use quic_buf::{InstantNs, SlabPool, TxDatagram};

use crate::connection::space::{SentFrameTag, SentPacketFrames};
use crate::connection::tx::MAX_PACKET_PLAINTEXT;
use crate::connection::{Connection, CryptoLevel};
use crate::error::CoreError;
use crate::frame::Frame;
use crate::recovery::PacketNumberSpace;
use crate::varint::{BufWriter, VarInt};

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> Connection<MAX_PATHS, MAX_INFLIGHT> {
    pub(super) fn poll_app_tx<const SLOTS: usize, const SLOT_SIZE: usize>(
        &mut self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        now: InstantNs,
    ) -> Result<Option<TxDatagram>, CoreError> {
        let header_overhead = 1 + self.config.remote_cid.len() + 4 + 16;
        let max_payload = self
            .config
            .max_datagram_size
            .min(SLOT_SIZE)
            .saturating_sub(header_overhead)
            .min(MAX_PACKET_PLAINTEXT);
        let mut payload = [0u8; MAX_PACKET_PLAINTEXT];

        // 1. Immediate PATH_RESPONSE on the path that received PATH_CHALLENGE.
        if let Some((pid, token)) = self.path_responses.pop() {
            let _ = self.ensure_app_space(pid);
            if self.app_space(pid).is_some_and(|sp| !sp.sent.is_full()) {
                let mut w = BufWriter::new(&mut payload[..max_payload]);
                Frame::PathResponse(token).encode(&mut w)?;
                self.encode_pending_app_acks(&mut w)?;
                let len = w.written();
                let pn = self.app_space(pid).map_or(0, |sp| sp.next_pn);
                return self
                    .emit_packet(
                        pool,
                        PacketNumberSpace::ApplicationData,
                        pid,
                        now,
                        &payload[..len],
                        true,
                        SentPacketFrames::new(pn),
                    )
                    .map(Some);
            }
            let _ = self.path_responses.push((pid, token));
        }

        // 2. Immediate PATH_CHALLENGE on the candidate path.
        if let Some((pid, token)) = self.path_challenges.pop() {
            let _ = self.ensure_app_space(pid);
            if self.app_space(pid).is_some_and(|sp| !sp.sent.is_full()) {
                let mut w = BufWriter::new(&mut payload[..max_payload]);
                Frame::PathChallenge(token).encode(&mut w)?;
                let len = w.written();
                let pn = self.app_space(pid).map_or(0, |sp| sp.next_pn);
                return self
                    .emit_packet(
                        pool,
                        PacketNumberSpace::ApplicationData,
                        pid,
                        now,
                        &payload[..len],
                        true,
                        SentPacketFrames::new(pn),
                    )
                    .map(Some);
            }
            let _ = self.path_challenges.push((pid, token));
        }

        // 3. Dedicated per-path PTO probe if a specific path has a pending PTO probe.
        let pto_path = self.app_spaces.iter().flatten().find_map(|sp| {
            if sp.pto_probe
                && !sp.sent.is_full()
                && self
                    .paths
                    .get(sp.path_id)
                    .is_some_and(|p| !p.state.is_abandoned())
            {
                Some(sp.path_id)
            } else {
                None
            }
        });

        let max_dgram = self.config.max_datagram_size as u64;
        let selected_path = self
            .paths
            .select_tx_path(self.config.path_scheduler, max_dgram);
        let mut target_path = pto_path
            .or(selected_path)
            .unwrap_or_else(|| self.fallback_tx_path());

        let _ = self.ensure_app_space(target_path);
        let tracker_full = self
            .app_space(target_path)
            .is_none_or(|sp| sp.sent.is_full());
        let pn = self.app_space(target_path).map_or(0, |sp| sp.next_pn);
        let mut tags = SentPacketFrames::new(pn);
        let mut w = BufWriter::new(&mut payload[..max_payload]);
        let mut ack_eliciting = false;

        // 4. Encode pending ACK (Path 0) and PATH_ACK (Path > 0) frames (honoring ACK_FREQUENCY).
        let pure_ack_ready = self.ack_freq.should_send_pure_ack(now);
        let mut encoded_ack = false;
        if pure_ack_ready {
            self.encode_pending_app_acks(&mut w)?;
            encoded_ack = w.written() > 0;
        }

        // 5. Reliable connection/stream control frames.
        if !tracker_full && self.handshake_done_pending {
            Frame::HandshakeDone.encode(&mut w)?;
            self.handshake_done_pending = false;
            tags.push(SentFrameTag::HandshakeDone);
            ack_eliciting = true;
        }

        if !tracker_full && self.max_data_pending && w.remaining() >= 16 {
            Frame::MaxData(VarInt::try_from_u64(self.local_max_data)?).encode(&mut w)?;
            self.max_data_pending = false;
            tags.push(SentFrameTag::MaxData);
            ack_eliciting = true;
        }

        if !tracker_full && self.max_streams_bidi_pending && w.remaining() >= 16 {
            Frame::MaxStreams {
                bidirectional: true,
                max_streams: VarInt::try_from_u64(self.local_max_streams_bidi)?,
            }
            .encode(&mut w)?;
            self.max_streams_bidi_pending = false;
            tags.push(SentFrameTag::MaxStreams {
                bidirectional: true,
            });
            ack_eliciting = true;
        }

        if !tracker_full && self.max_streams_uni_pending && w.remaining() >= 16 {
            Frame::MaxStreams {
                bidirectional: false,
                max_streams: VarInt::try_from_u64(self.local_max_streams_uni)?,
            }
            .encode(&mut w)?;
            self.max_streams_uni_pending = false;
            tags.push(SentFrameTag::MaxStreams {
                bidirectional: false,
            });
            ack_eliciting = true;
        }

        if !tracker_full && self.streams_blocked_bidi_pending && w.remaining() >= 12 {
            Frame::StreamsBlocked {
                bidirectional: true,
                max_streams: VarInt::try_from_u64(self.peer_max_streams_bidi)?,
            }
            .encode(&mut w)?;
            self.streams_blocked_bidi_pending = false;
            tags.push(SentFrameTag::StreamsBlocked {
                bidirectional: true,
            });
            ack_eliciting = true;
        }
        if !tracker_full && self.streams_blocked_uni_pending && w.remaining() >= 12 {
            Frame::StreamsBlocked {
                bidirectional: false,
                max_streams: VarInt::try_from_u64(self.peer_max_streams_uni)?,
            }
            .encode(&mut w)?;
            self.streams_blocked_uni_pending = false;
            tags.push(SentFrameTag::StreamsBlocked {
                bidirectional: false,
            });
            ack_eliciting = true;
        }

        if !tracker_full && !tags.has_primary() {
            for slot in &mut self.streams {
                let Some(st) = slot else {
                    continue;
                };
                if !tags.has_primary() && st.max_stream_data_pending && w.remaining() >= 24 {
                    Frame::MaxStreamData {
                        stream_id: st.id,
                        max_data: VarInt::try_from_u64(st.local_max_data)?,
                    }
                    .encode(&mut w)?;
                    st.max_stream_data_pending = false;
                    tags.push(SentFrameTag::MaxStreamData(st.id));
                    ack_eliciting = true;
                    break;
                }
                if !tags.has_primary()
                    && let Some((error_code, final_size)) = st.reset_pending
                    && w.remaining() >= 32
                {
                    Frame::ResetStream {
                        stream_id: st.id,
                        error_code,
                        final_size: VarInt::try_from_u64(final_size)?,
                    }
                    .encode(&mut w)?;
                    st.reset_pending = None;
                    tags.push(SentFrameTag::ResetStream {
                        stream_id: st.id,
                        error_code,
                        final_size,
                    });
                    ack_eliciting = true;
                    break;
                }
                if !tags.has_primary()
                    && let Some(error_code) = st.stop_sending_pending
                    && w.remaining() >= 24
                {
                    Frame::StopSending {
                        stream_id: st.id,
                        error_code,
                    }
                    .encode(&mut w)?;
                    st.stop_sending_pending = None;
                    tags.push(SentFrameTag::StopSending {
                        stream_id: st.id,
                        error_code,
                    });
                    ack_eliciting = true;
                    break;
                }
            }
        }

        if !tracker_full
            && !tags.has_primary()
            && let Some((abandoned_pid, err_code)) = self.path_abandons.pop()
        {
            if w.remaining() >= 24 {
                Frame::PathAbandon {
                    path_id: VarInt::from(abandoned_pid.as_u32()),
                    error_code: err_code,
                }
                .encode(&mut w)?;
                tags.push(SentFrameTag::PathAbandon {
                    path_id: abandoned_pid,
                    error_code: err_code,
                });
                ack_eliciting = true;
            } else {
                let _ = self.path_abandons.push((abandoned_pid, err_code));
            }
        }

        if !tracker_full
            && !tags.has_primary()
            && let Some((seq, retire_prior_to, cid, reset_token)) =
                self.cid_mgr.take_pending_new_cid()
        {
            if w.remaining() >= 48 {
                Frame::NewConnectionId {
                    sequence: VarInt::try_from_u64(seq)?,
                    retire_prior_to: VarInt::try_from_u64(retire_prior_to)?,
                    cid,
                    reset_token,
                }
                .encode(&mut w)?;
                tags.push(SentFrameTag::NewConnectionId(seq));
                ack_eliciting = true;
            } else {
                self.cid_mgr.requeue_new_cid(seq);
            }
        }

        if !tracker_full
            && !tags.has_primary()
            && let Some(seq) = self.cid_mgr.take_pending_retire_cid()
        {
            if w.remaining() >= 12 {
                Frame::RetireConnectionId(VarInt::try_from_u64(seq)?).encode(&mut w)?;
                tags.push(SentFrameTag::RetireConnectionId(seq));
                ack_eliciting = true;
            } else {
                self.cid_mgr.requeue_retire_cid(seq);
            }
        }

        if !tracker_full
            && !tags.has_primary()
            && self.new_token_pending_tx
            && !self.new_token_buf.is_empty()
            && w.remaining() >= self.new_token_buf.as_slice().len() + 8
        {
            Frame::NewToken(self.new_token_buf.as_slice()).encode(&mut w)?;
            self.new_token_pending_tx = false;
            tags.push(SentFrameTag::NewToken);
            ack_eliciting = true;
        }

        if !tracker_full
            && !tags.has_primary()
            && let Some((seq, threshold, max_delay_us, reordering)) = self.ack_freq.pending_tx
            && w.remaining() >= 36
        {
            Frame::AckFrequency {
                sequence_number: VarInt::try_from_u64(seq)?,
                ack_eliciting_threshold: VarInt::try_from_u64(threshold)?,
                request_max_ack_delay_us: VarInt::try_from_u64(max_delay_us)?,
                reordering_threshold: VarInt::try_from_u64(reordering)?,
            }
            .encode(&mut w)?;
            self.ack_freq.last_tx = Some((seq, threshold, max_delay_us, reordering));
            self.ack_freq.pending_tx = None;
            tags.push(SentFrameTag::AckFrequency);
            ack_eliciting = true;
        }

        if !tracker_full
            && !tags.has_primary()
            && self.ack_freq.pending_immediate_ack
            && w.remaining() >= 2
        {
            Frame::ImmediateAck.encode(&mut w)?;
            self.ack_freq.pending_immediate_ack = false;
            tags.push(SentFrameTag::ImmediateAck);
            ack_eliciting = true;
        }

        // 6. 1-RTT CRYPTO frames (e.g., TLS 1.3 NewSessionTicket).
        if !tracker_full
            && !tags.has_primary()
            && self.crypto_streams.app.send.has_pending(u64::MAX)
            && w.remaining() > 32
        {
            let max_c = w.remaining().saturating_sub(16).min(1024);
            let mut chunk = [0u8; 1024];
            if let Some((offset, len, _)) =
                self.crypto_streams
                    .app
                    .send
                    .next_chunk(max_c, u64::MAX, &mut chunk)
            {
                Frame::Crypto {
                    offset,
                    data: &chunk[..len],
                }
                .encode(&mut w)?;
                tags.push(SentFrameTag::Crypto {
                    level: CryptoLevel::ApplicationData as u8,
                    offset: offset as u32,
                    len: len as u16,
                });
                ack_eliciting = true;
            }
        }

        // 7. Application STREAM (with multi-frame coalescing) and DATAGRAM payloads
        //    (requires cwnd-open validated path).
        if !tracker_full && let Some(open_path) = selected_path {
            if pto_path.is_none() {
                target_path = open_path;
            }
            let mut sent_stream = false;
            let max_extra_streams = self
                .app_space(target_path)
                .map_or(0, |sp| sp.frames.available_extra_stream_slots());

            if tags.can_push_stream(max_extra_streams) {
                let mut chunk = [0u8; MAX_PACKET_PLAINTEXT];
                loop {
                    if !tags.can_push_stream(max_extra_streams) || w.remaining() <= 24 {
                        break;
                    }
                    let mut progress = false;
                    for slot in &mut self.streams {
                        if !tags.can_push_stream(max_extra_streams) || w.remaining() <= 24 {
                            break;
                        }
                        let Some(st) = slot else {
                            continue;
                        };
                        let conn_budget = self.peer_max_data.saturating_sub(self.tx_data_sent);
                        let prev_send_offset = st.send.send_offset();
                        let effective_limit = st
                            .peer_max_data
                            .min(prev_send_offset.saturating_add(conn_budget));
                        if !st.send.has_pending(effective_limit) {
                            if st.send.has_pending(u64::MAX) && w.remaining() >= 20 {
                                if st.peer_max_data <= prev_send_offset
                                    && !st.stream_data_blocked_sent
                                {
                                    Frame::StreamDataBlocked {
                                        stream_id: st.id,
                                        max_stream_data: VarInt::try_from_u64(st.peer_max_data)?,
                                    }
                                    .encode(&mut w)?;
                                    st.stream_data_blocked_sent = true;
                                    tags.push(SentFrameTag::StreamDataBlocked);
                                    ack_eliciting = true;
                                } else if conn_budget == 0 && !self.data_blocked_sent {
                                    Frame::DataBlocked(VarInt::try_from_u64(self.peer_max_data)?)
                                        .encode(&mut w)?;
                                    self.data_blocked_sent = true;
                                    tags.push(SentFrameTag::DataBlocked);
                                    ack_eliciting = true;
                                }
                            }
                            continue;
                        }
                        let max_chunk = w.remaining().saturating_sub(20).min(MAX_PACKET_PLAINTEXT);
                        if let Some((offset, len, fin)) =
                            st.send.next_chunk(max_chunk, effective_limit, &mut chunk)
                        {
                            let new_fresh = st.send.send_offset().saturating_sub(prev_send_offset);
                            self.tx_data_sent = self.tx_data_sent.saturating_add(new_fresh);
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
                            ack_eliciting = true;
                            sent_stream = true;
                            progress = true;
                        }
                    }
                    if !progress {
                        break;
                    }
                }
            }

            if !sent_stream && let Some(dg) = self.datagram_queue.pop() {
                if w.remaining() >= dg.len() + 4 {
                    if tags.is_empty()
                        && let Some(hint) = dg.path_hint
                        && self
                            .paths
                            .get(hint)
                            .is_some_and(|p| p.state.is_validated() && p.can_send_cwnd(max_dgram))
                        && self.app_space(hint).is_none_or(|sp| !sp.sent.is_full())
                    {
                        target_path = hint;
                    }
                    Frame::Datagram {
                        data: dg.as_slice(),
                    }
                    .encode(&mut w)?;
                    ack_eliciting = true;
                } else {
                    let _ = self.datagram_queue.push(dg);
                }
            }
        }

        // 8. PTO probe PING on `target_path` if needed.
        if let Some(sp) = self.app_space_mut(target_path)
            && sp.pto_probe
        {
            if !ack_eliciting && !sp.sent.is_full() && w.remaining() >= 1 {
                Frame::Ping.encode(&mut w)?;
                ack_eliciting = true;
            }
            sp.pto_probe = false;
        }

        // Piggyback any pending ACKs when we are already sending an ack-eliciting packet.
        if !encoded_ack && w.written() > 0 {
            self.encode_pending_app_acks(&mut w)?;
        }

        // 9. RFC 8899 DPLPMTUD probe packet when idle and cwnd/slot permits.
        if w.written() == 0
            && !tracker_full
            && self.state.is_established()
            && let Some(probe_size) = self.pmtud.poll_probe(now)
        {
            let probe_usize = usize::from(probe_size);
            if probe_usize <= SLOT_SIZE && probe_usize <= MAX_PACKET_PLAINTEXT + 48 {
                let (probe_pn, probe_largest_acked) = self
                    .app_space(target_path)
                    .map_or((0, None), |sp| (sp.next_pn, sp.sent.largest_acked()));
                let pn_len = crate::packet::encoded_pn_len(probe_pn, probe_largest_acked);
                let target_plain = probe_usize
                    .saturating_sub(1 + self.config.remote_cid.len() + pn_len + 16)
                    .min(MAX_PACKET_PLAINTEXT);
                if target_plain >= 2 {
                    let mut pw = BufWriter::new(&mut payload[..target_plain]);
                    Frame::Ping.encode(&mut pw)?;
                    let pad = pw.remaining();
                    if pad > 0 {
                        Frame::Padding(pad).encode(&mut pw)?;
                    }
                    let plen = pw.written();
                    let tx = self.emit_packet(
                        pool,
                        PacketNumberSpace::ApplicationData,
                        target_path,
                        now,
                        &payload[..plen],
                        true,
                        SentPacketFrames::new(probe_pn),
                    )?;
                    self.pmtud.on_probe_sent(probe_pn, tx.len, now);
                    self.metrics.pmtud_probes_sent =
                        self.metrics.pmtud_probes_sent.saturating_add(1);
                    return Ok(Some(tx));
                }
            }
        }

        let len = w.written();
        if len == 0 {
            return Ok(None);
        }

        // Refresh `tags.packet_number` in case `target_path` switched (e.g., datagram path hint).
        let final_pn = self.app_space(target_path).map_or(0, |sp| sp.next_pn);
        tags.packet_number = final_pn;

        self.emit_packet(
            pool,
            PacketNumberSpace::ApplicationData,
            target_path,
            now,
            &payload[..len],
            ack_eliciting,
            tags,
        )
        .map(Some)
    }
}
