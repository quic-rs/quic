//! Inbound HTTP/3 stream parsing (control, QPACK, request, WebTransport, and RFC 9297 datagrams).

use alloc::vec;
use alloc::vec::Vec;

use quon_core::{BufReader, Connection, MAX_DATAGRAM_PAYLOAD, StreamId, VarInt};

use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{
    H3Frame, STREAM_TYPE_CONTROL, STREAM_TYPE_QPACK_DECODER, STREAM_TYPE_QPACK_ENCODER,
    STREAM_TYPE_WEBTRANSPORT_UNI, WT_BIDI_SIGNAL, decode_h3_datagram,
};
use crate::priority::Priority;
use crate::qpack::{QpackDecodeOutcome, QpackDecoder};

use super::{BidiStreamKind, H3Connection, H3Event, UniStreamRole};

impl H3Connection {
    pub(super) fn drain_datagrams<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), H3Error> {
        let cap = conn.max_datagram_payload().max(MAX_DATAGRAM_PAYLOAD);
        let mut buf = vec![0u8; cap];
        while let Some((_, len)) = conn.recv_datagram(&mut buf) {
            let (qsid, payload) = decode_h3_datagram(&buf[..len])?;
            let raw_sid = qsid
                .checked_mul(4)
                .ok_or(H3Error::Protocol(H3ErrorCode::IdError))?;
            let stream_id = StreamId::from_varint(VarInt::try_from_u64(raw_sid)?);
            self.events.push_back(H3Event::Datagram {
                stream_id,
                payload: payload.to_vec(),
            });
        }
        Ok(())
    }

    pub(super) fn process_uni_stream(&mut self, sid: StreamId) -> Result<(), H3Error> {
        let role = *self.uni_roles.entry(sid).or_insert(UniStreamRole::Unknown);
        if role == UniStreamRole::Unknown {
            let Some(sb) = self.streams.get_mut(&sid) else {
                return Ok(());
            };
            let mut r = BufReader::new(&sb.rx);
            let Ok(ty_vi) = r.read_varint() else {
                return Ok(());
            };
            let ty = ty_vi.into_inner();
            let consumed = sb.rx.len() - r.remaining();
            let new_role = match ty {
                STREAM_TYPE_CONTROL => {
                    if self.peer_control_stream.is_some() {
                        return Err(H3Error::Protocol(H3ErrorCode::StreamCreationError));
                    }
                    self.peer_control_stream = Some(sid);
                    sb.rx.drain(..consumed);
                    UniStreamRole::Control {
                        settings_received: false,
                    }
                }
                STREAM_TYPE_QPACK_ENCODER => {
                    if self.peer_qpack_enc_stream.is_some() {
                        return Err(H3Error::Protocol(H3ErrorCode::StreamCreationError));
                    }
                    self.peer_qpack_enc_stream = Some(sid);
                    sb.rx.drain(..consumed);
                    UniStreamRole::QpackEncoder
                }
                STREAM_TYPE_QPACK_DECODER => {
                    if self.peer_qpack_dec_stream.is_some() {
                        return Err(H3Error::Protocol(H3ErrorCode::StreamCreationError));
                    }
                    self.peer_qpack_dec_stream = Some(sid);
                    sb.rx.drain(..consumed);
                    UniStreamRole::QpackDecoder
                }
                STREAM_TYPE_WEBTRANSPORT_UNI => {
                    let Ok(sess_vi) = r.read_varint() else {
                        return Ok(());
                    };
                    let total_consumed = sb.rx.len() - r.remaining();
                    sb.rx.drain(..total_consumed);
                    let session_id = StreamId::from_varint(sess_vi);
                    self.events.push_back(H3Event::WebTransportUniStream {
                        stream_id: sid,
                        session_id,
                    });
                    UniStreamRole::WebTransport { session_id }
                }
                _ => {
                    sb.rx.drain(..consumed);
                    UniStreamRole::Ignored
                }
            };
            self.uni_roles.insert(sid, new_role);
        }

        let current_role = *self.uni_roles.get(&sid).unwrap_or(&UniStreamRole::Unknown);
        match current_role {
            UniStreamRole::Control {
                mut settings_received,
            } => loop {
                let (frame_res, fin_recvd) = {
                    let Some(sb) = self.streams.get(&sid) else {
                        return Ok(());
                    };
                    if sb.rx.is_empty() {
                        (None, sb.fin_received)
                    } else {
                        (Some(H3Frame::decode(&sb.rx)), sb.fin_received)
                    }
                };
                match frame_res {
                    Some(Ok((frame, consumed))) => {
                        if let Some(sb) = self.streams.get_mut(&sid) {
                            sb.rx.drain(..consumed);
                        }
                        if !settings_received {
                            match frame {
                                H3Frame::Settings(s) => {
                                    settings_received = true;
                                    self.peer_settings = Some(s);
                                    if let Some(cap_inst) = self.qpack_encoder.configure_peer(
                                        s.qpack_max_table_capacity as usize,
                                        s.qpack_blocked_streams,
                                    ) && let Some(enc_sid) = self.qpack_enc_tx_stream
                                    {
                                        self.queue_raw_write(enc_sid, &cap_inst, false);
                                    }
                                    self.uni_roles.insert(
                                        sid,
                                        UniStreamRole::Control {
                                            settings_received: true,
                                        },
                                    );
                                    self.events.push_back(H3Event::SettingsReceived(s));
                                }
                                _ => {
                                    return Err(H3Error::Protocol(H3ErrorCode::MissingSettings));
                                }
                            }
                        } else {
                            match frame {
                                H3Frame::Settings(_) => {
                                    return Err(H3Error::Protocol(H3ErrorCode::FrameUnexpected));
                                }
                                H3Frame::GoAway(id) => {
                                    self.events.push_back(H3Event::GoAway(id));
                                }
                                H3Frame::PriorityUpdate {
                                    prioritized_element_id,
                                    priority_field_value,
                                    is_push: false,
                                } => {
                                    let priority = Priority::parse(&priority_field_value)?;
                                    let target_sid = StreamId::from_varint(VarInt::try_from_u64(
                                        prioritized_element_id,
                                    )?);
                                    self.stream_priorities.insert(target_sid, priority);
                                    self.events.push_back(H3Event::PriorityUpdate {
                                        stream_id: target_sid,
                                        priority,
                                    });
                                }
                                H3Frame::Data(_) | H3Frame::Headers(_) => {
                                    return Err(H3Error::Protocol(H3ErrorCode::FrameUnexpected));
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(Err(H3Error::Incomplete)) => {
                        if fin_recvd {
                            return Err(H3Error::Protocol(H3ErrorCode::ClosedCriticalStream));
                        }
                        break;
                    }
                    Some(Err(e)) => return Err(e),
                    None => {
                        if fin_recvd {
                            return Err(H3Error::Protocol(H3ErrorCode::ClosedCriticalStream));
                        }
                        break;
                    }
                }
            },
            UniStreamRole::QpackEncoder => {
                let mut advanced = false;
                if let Some(sb) = self.streams.get_mut(&sid) {
                    if sb.fin_received {
                        return Err(H3Error::Protocol(H3ErrorCode::ClosedCriticalStream));
                    }
                    let before = self.qpack_decoder.insert_count();
                    let consumed = self.qpack_decoder.decode_encoder_stream(&sb.rx)?;
                    if consumed > 0 {
                        sb.rx.drain(..consumed);
                    }
                    advanced = self.qpack_decoder.insert_count() > before;
                }
                if advanced {
                    self.try_unblock_streams()?;
                }
            }
            UniStreamRole::QpackDecoder => {
                if let Some(sb) = self.streams.get_mut(&sid) {
                    if sb.fin_received {
                        return Err(H3Error::Protocol(H3ErrorCode::ClosedCriticalStream));
                    }
                    let consumed = self.qpack_encoder.decode_decoder_stream(&sb.rx)?;
                    if consumed > 0 {
                        sb.rx.drain(..consumed);
                    }
                }
            }
            UniStreamRole::Ignored => {
                if let Some(sb) = self.streams.get_mut(&sid) {
                    sb.rx.clear();
                }
            }
            UniStreamRole::Unknown | UniStreamRole::WebTransport { .. } => {}
        }

        Ok(())
    }

    pub(super) fn process_bidi_stream(&mut self, sid: StreamId) -> Result<(), H3Error> {
        let kind = *self
            .bidi_kinds
            .entry(sid)
            .or_insert(BidiStreamKind::Unknown);
        if kind == BidiStreamKind::Unknown {
            let Some(sb) = self.streams.get_mut(&sid) else {
                return Ok(());
            };
            let mut r = BufReader::new(&sb.rx);
            let Ok(first_vi) = r.read_varint() else {
                return Ok(());
            };
            if first_vi.into_inner() == WT_BIDI_SIGNAL {
                // WebTransport bidirectional stream: `0x41` signal + `session_id` varint.
                let Ok(sess_vi) = r.read_varint() else {
                    return Ok(());
                };
                let consumed = sb.rx.len() - r.remaining();
                sb.rx.drain(..consumed);
                let session_id = StreamId::from_varint(sess_vi);
                self.bidi_kinds
                    .insert(sid, BidiStreamKind::WebTransport { session_id });
                self.events.push_back(H3Event::WebTransportBidiStream {
                    stream_id: sid,
                    session_id,
                });
                return Ok(());
            }
            self.bidi_kinds.insert(sid, BidiStreamKind::HttpRequest);
        }

        if matches!(
            self.bidi_kinds.get(&sid),
            Some(BidiStreamKind::WebTransport { .. })
        ) {
            return Ok(());
        }

        loop {
            // Preserve strict in-stream HTTP/3 frame order: while a HEADERS block on `sid` is
            // blocked waiting for QPACK dynamic table inserts, pause parsing subsequent DATA,
            // trailing HEADERS, or FIN on this stream until `try_unblock_streams` resumes it.
            if self
                .streams
                .get(&sid)
                .is_some_and(|sb| !sb.blocked_headers.is_empty())
            {
                break;
            }
            let (frame_res, fin_after) = {
                let Some(sb) = self.streams.get(&sid) else {
                    return Ok(());
                };
                if sb.rx.is_empty() {
                    (None, sb.fin_received)
                } else {
                    (Some(H3Frame::decode(&sb.rx)), sb.fin_received)
                }
            };

            match frame_res {
                Some(Ok((frame, consumed))) => {
                    let rem_empty = if let Some(sb) = self.streams.get_mut(&sid) {
                        sb.rx.drain(..consumed);
                        sb.rx.is_empty()
                    } else {
                        true
                    };
                    let fin = fin_after && rem_empty;
                    match frame {
                        H3Frame::Headers(qpack) => {
                            self.handle_headers_block(sid, qpack, fin)?;
                        }
                        H3Frame::Data(data) => {
                            self.events.push_back(H3Event::Data {
                                stream_id: sid,
                                data,
                                fin,
                            });
                        }
                        H3Frame::Settings(_)
                        | H3Frame::GoAway(_)
                        | H3Frame::MaxPushId(_)
                        | H3Frame::PriorityUpdate { .. } => {
                            return Err(H3Error::Protocol(H3ErrorCode::FrameUnexpected));
                        }
                        _ => {}
                    }
                    if fin && let Some(sb) = self.streams.get_mut(&sid) {
                        sb.fin_received = false;
                    }
                }
                Some(Err(H3Error::Incomplete)) => {
                    if fin_after {
                        return Err(H3Error::Protocol(H3ErrorCode::FrameError));
                    }
                    break;
                }
                Some(Err(e)) => return Err(e),
                None => {
                    if fin_after {
                        if let Some(sb) = self.streams.get_mut(&sid) {
                            sb.fin_received = false;
                        }
                        self.events.push_back(H3Event::Finished(sid));
                    }
                    break;
                }
            }
        }

        Ok(())
    }

    fn handle_headers_block(
        &mut self,
        sid: StreamId,
        qpack: Vec<u8>,
        fin: bool,
    ) -> Result<(), H3Error> {
        let already_blocked = self
            .streams
            .get(&sid)
            .is_some_and(|sb| !sb.blocked_headers.is_empty());
        if already_blocked {
            if let Some(sb) = self.streams.get_mut(&sid) {
                sb.blocked_headers.push_back((qpack, fin));
            }
            return Ok(());
        }

        match self.qpack_decoder.try_decode_field_section(&qpack)? {
            QpackDecodeOutcome::Decoded {
                headers,
                required_insert_count,
            } => {
                self.emit_decoded_headers(sid, headers, required_insert_count, fin);
                Ok(())
            }
            QpackDecodeOutcome::Blocked { .. } => {
                let current_blocked = self
                    .streams
                    .values()
                    .filter(|sb| !sb.blocked_headers.is_empty())
                    .count() as u64;
                if current_blocked >= self.local_settings.qpack_blocked_streams {
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
                }
                if let Some(sb) = self.streams.get_mut(&sid) {
                    sb.blocked_headers.push_back((qpack, fin));
                }
                Ok(())
            }
        }
    }

    fn emit_decoded_headers(
        &mut self,
        sid: StreamId,
        headers: Vec<super::Header>,
        required_insert_count: u64,
        fin: bool,
    ) {
        if required_insert_count > 0
            && let Some(dec_sid) = self.qpack_dec_tx_stream
        {
            let ack = QpackDecoder::encode_section_ack(sid.as_u64());
            self.queue_raw_write(dec_sid, &ack, false);
        }
        let is_trailers = self.streams.get(&sid).is_some_and(|sb| sb.headers_received);
        if let Some(sb) = self.streams.get_mut(&sid) {
            sb.headers_received = true;
        }
        if is_trailers {
            self.events.push_back(H3Event::Trailers {
                stream_id: sid,
                headers,
                fin,
            });
        } else {
            for h in &headers {
                if h.name.eq_ignore_ascii_case(b"priority")
                    && let Ok(p) = Priority::parse(&h.value)
                {
                    self.stream_priorities.insert(sid, p);
                }
            }
            self.events.push_back(H3Event::Headers {
                stream_id: sid,
                headers,
                fin,
            });
        }
    }

    fn try_unblock_streams(&mut self) -> Result<(), H3Error> {
        let blocked_sids: Vec<StreamId> = self
            .streams
            .iter()
            .filter_map(|(&sid, sb)| (!sb.blocked_headers.is_empty()).then_some(sid))
            .collect();
        for sid in blocked_sids {
            let mut unblocked_any = false;
            loop {
                let next_block = self
                    .streams
                    .get(&sid)
                    .and_then(|sb| sb.blocked_headers.front().cloned());
                let Some((qpack, fin)) = next_block else {
                    break;
                };
                match self.qpack_decoder.try_decode_field_section(&qpack)? {
                    QpackDecodeOutcome::Decoded {
                        headers,
                        required_insert_count,
                    } => {
                        if let Some(sb) = self.streams.get_mut(&sid) {
                            sb.blocked_headers.pop_front();
                        }
                        self.emit_decoded_headers(sid, headers, required_insert_count, fin);
                        unblocked_any = true;
                    }
                    QpackDecodeOutcome::Blocked { .. } => break,
                }
            }
            if unblocked_any
                && self
                    .streams
                    .get(&sid)
                    .is_some_and(|sb| sb.blocked_headers.is_empty())
            {
                self.process_bidi_stream(sid)?;
            }
        }
        Ok(())
    }
}
