//! Inbound HTTP/3 stream parsing (control, QPACK, request, WebTransport, and RFC 9297 datagrams).

use quic_core::{BufReader, Connection, MAX_DATAGRAM_PAYLOAD, StreamId, VarInt};

use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{
    H3Frame, STREAM_TYPE_CONTROL, STREAM_TYPE_QPACK_DECODER, STREAM_TYPE_QPACK_ENCODER,
    STREAM_TYPE_WEBTRANSPORT_UNI, WT_BIDI_SIGNAL, decode_h3_datagram,
};

use super::{BidiStreamKind, H3Connection, H3Event, UniStreamRole};

impl H3Connection {
    pub(super) fn drain_datagrams<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), H3Error> {
        let mut buf = [0u8; MAX_DATAGRAM_PAYLOAD];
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
                if let Some(sb) = self.streams.get_mut(&sid) {
                    if sb.fin_received {
                        return Err(H3Error::Protocol(H3ErrorCode::ClosedCriticalStream));
                    }
                    let consumed = self.qpack_decoder.decode_encoder_stream(&sb.rx)?;
                    if consumed > 0 {
                        sb.rx.drain(..consumed);
                    }
                }
            }
            UniStreamRole::QpackDecoder => {
                if let Some(sb) = self.streams.get_mut(&sid) {
                    if sb.fin_received {
                        return Err(H3Error::Protocol(H3ErrorCode::ClosedCriticalStream));
                    }
                    sb.rx.clear();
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
                            let headers = self.qpack_decoder.decode_field_section(&qpack)?;
                            self.events.push_back(H3Event::Headers {
                                stream_id: sid,
                                headers,
                                fin,
                            });
                        }
                        H3Frame::Data(data) => {
                            self.events.push_back(H3Event::Data {
                                stream_id: sid,
                                data,
                                fin,
                            });
                        }
                        H3Frame::Settings(_) | H3Frame::GoAway(_) | H3Frame::MaxPushId(_) => {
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
}
