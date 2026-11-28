//! RFC 9114 HTTP/3 wire frames, settings, RFC 9297 HTTP Datagrams, and HTTP Capsules.

use alloc::vec::Vec;

use quon_core::{BufReader, BufWriter, VarInt};

use crate::error::{H3Error, H3ErrorCode};

/// RFC 9114 §6.2.1 Control unidirectional stream type.
pub const STREAM_TYPE_CONTROL: u64 = 0x00;
/// RFC 9114 §6.2.2 Push unidirectional stream type.
pub const STREAM_TYPE_PUSH: u64 = 0x01;
/// RFC 9204 §4.2 QPACK Encoder unidirectional stream type.
pub const STREAM_TYPE_QPACK_ENCODER: u64 = 0x02;
/// RFC 9204 §4.2 QPACK Decoder unidirectional stream type.
pub const STREAM_TYPE_QPACK_DECODER: u64 = 0x03;
/// WebTransport unidirectional stream type (`draft-ietf-webtrans-http3`).
pub const STREAM_TYPE_WEBTRANSPORT_UNI: u64 = 0x54;
/// WebTransport bidirectional stream signal value (`draft-ietf-webtrans-http3`).
pub const WT_BIDI_SIGNAL: u64 = 0x41;

const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_CANCEL_PUSH: u64 = 0x03;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;
const FRAME_GOAWAY: u64 = 0x07;
const FRAME_MAX_PUSH_ID: u64 = 0x0d;
const FRAME_PRIORITY_UPDATE_REQUEST: u64 = 0x0f0700;
const FRAME_PRIORITY_UPDATE_PUSH: u64 = 0x0f0701;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const SETTINGS_H3_DATAGRAM: u64 = 0x33;
const SETTINGS_ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;
const SETTINGS_WEBTRANSPORT_MAX_SESSIONS: u64 = 0xc671_706a;

/// HTTP/3 `SETTINGS` frame parameters (RFC 9114 §7.2.4, RFC 9220, RFC 9297, WebTransport).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3Settings {
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`).
    pub qpack_max_table_capacity: u64,
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`).
    pub max_field_section_size: Option<u64>,
    /// `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`).
    pub qpack_blocked_streams: u64,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, RFC 9220 Extended CONNECT).
    pub enable_connect_protocol: bool,
    /// `SETTINGS_H3_DATAGRAM` (`0x33`, RFC 9297 HTTP/3 Datagrams).
    pub h3_datagram: bool,
    /// `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`).
    pub enable_webtransport: bool,
    /// `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` (`0xc671706a`).
    pub webtransport_max_sessions: u64,
}

impl Default for H3Settings {
    fn default() -> Self {
        Self {
            qpack_max_table_capacity: 0,
            max_field_section_size: Some(16_384),
            qpack_blocked_streams: 0,
            enable_connect_protocol: true,
            h3_datagram: true,
            enable_webtransport: true,
            webtransport_max_sessions: 4,
        }
    }
}

/// Decoded HTTP/3 frame (RFC 9114 §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum H3Frame {
    /// `DATA` (`0x00`) payload bytes.
    Data(Vec<u8>),
    /// `HEADERS` (`0x01`) QPACK-encoded field section.
    Headers(Vec<u8>),
    /// `CANCEL_PUSH` (`0x03`).
    CancelPush(u64),
    /// `SETTINGS` (`0x04`).
    Settings(H3Settings),
    /// `PUSH_PROMISE` (`0x05`).
    PushPromise {
        /// Push identifier.
        push_id: u64,
        /// QPACK-encoded field section.
        encoded_field_section: Vec<u8>,
    },
    /// `GOAWAY` (`0x07`).
    GoAway(u64),
    /// `MAX_PUSH_ID` (`0x0d`).
    MaxPushId(u64),
    /// `PRIORITY_UPDATE` frame (RFC 9218 §7.1, types `0x0f0700` request / `0x0f0701` push).
    PriorityUpdate {
        /// Prioritized request stream ID or push ID.
        prioritized_element_id: u64,
        /// RFC 9218 Structured Field Dictionary priority value (e.g. `b"u=1, i"`).
        priority_field_value: Vec<u8>,
        /// Whether this targets a push stream (`0x0f0701`) vs request stream (`0x0f0700`).
        is_push: bool,
    },
    /// Unknown/GREASE extension frame (ignored per RFC 9114 §7.2.8).
    Unknown {
        /// Frame type identifier.
        frame_type: u64,
        /// Raw payload bytes.
        payload: Vec<u8>,
    },
}

fn push_varint(out: &mut Vec<u8>, v: u64) -> Result<(), H3Error> {
    let vi = VarInt::try_from_u64(v)?;
    let mut tmp = [0u8; 8];
    let mut w = BufWriter::new(&mut tmp);
    w.write_varint(vi)?;
    let n = w.written();
    out.extend_from_slice(&tmp[..n]);
    Ok(())
}

impl H3Frame {
    /// Encodes this HTTP/3 frame to `out`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on varint overflow.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), H3Error> {
        match self {
            Self::Data(data) => {
                push_varint(out, FRAME_DATA)?;
                push_varint(out, data.len() as u64)?;
                out.extend_from_slice(data);
            }
            Self::Headers(qpack) => {
                push_varint(out, FRAME_HEADERS)?;
                push_varint(out, qpack.len() as u64)?;
                out.extend_from_slice(qpack);
            }
            Self::CancelPush(id) => {
                let mut payload = Vec::new();
                push_varint(&mut payload, *id)?;
                push_varint(out, FRAME_CANCEL_PUSH)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(&payload);
            }
            Self::Settings(s) => {
                let mut payload = Vec::new();
                if s.qpack_max_table_capacity != 0 {
                    push_varint(&mut payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY)?;
                    push_varint(&mut payload, s.qpack_max_table_capacity)?;
                }
                if let Some(mfs) = s.max_field_section_size {
                    push_varint(&mut payload, SETTINGS_MAX_FIELD_SECTION_SIZE)?;
                    push_varint(&mut payload, mfs)?;
                }
                if s.qpack_blocked_streams != 0 {
                    push_varint(&mut payload, SETTINGS_QPACK_BLOCKED_STREAMS)?;
                    push_varint(&mut payload, s.qpack_blocked_streams)?;
                }
                if s.enable_connect_protocol {
                    push_varint(&mut payload, SETTINGS_ENABLE_CONNECT_PROTOCOL)?;
                    push_varint(&mut payload, 1)?;
                }
                if s.h3_datagram {
                    push_varint(&mut payload, SETTINGS_H3_DATAGRAM)?;
                    push_varint(&mut payload, 1)?;
                }
                if s.enable_webtransport {
                    push_varint(&mut payload, SETTINGS_ENABLE_WEBTRANSPORT)?;
                    push_varint(&mut payload, 1)?;
                }
                if s.webtransport_max_sessions > 0 {
                    push_varint(&mut payload, SETTINGS_WEBTRANSPORT_MAX_SESSIONS)?;
                    push_varint(&mut payload, s.webtransport_max_sessions)?;
                }
                push_varint(out, FRAME_SETTINGS)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(&payload);
            }
            Self::PushPromise {
                push_id,
                encoded_field_section,
            } => {
                let mut payload = Vec::new();
                push_varint(&mut payload, *push_id)?;
                payload.extend_from_slice(encoded_field_section);
                push_varint(out, FRAME_PUSH_PROMISE)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(&payload);
            }
            Self::GoAway(id) => {
                let mut payload = Vec::new();
                push_varint(&mut payload, *id)?;
                push_varint(out, FRAME_GOAWAY)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(&payload);
            }
            Self::MaxPushId(id) => {
                let mut payload = Vec::new();
                push_varint(&mut payload, *id)?;
                push_varint(out, FRAME_MAX_PUSH_ID)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(&payload);
            }
            Self::PriorityUpdate {
                prioritized_element_id,
                priority_field_value,
                is_push,
            } => {
                let mut payload = Vec::with_capacity(priority_field_value.len() + 8);
                push_varint(&mut payload, *prioritized_element_id)?;
                payload.extend_from_slice(priority_field_value);
                let ft = if *is_push {
                    FRAME_PRIORITY_UPDATE_PUSH
                } else {
                    FRAME_PRIORITY_UPDATE_REQUEST
                };
                push_varint(out, ft)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(&payload);
            }
            Self::Unknown {
                frame_type,
                payload,
            } => {
                push_varint(out, *frame_type)?;
                push_varint(out, payload.len() as u64)?;
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }

    /// Decodes a single HTTP/3 frame from `input`, returning `(frame, bytes_consumed)`.
    ///
    /// Returns `Err(H3Error::Incomplete)` if more stream bytes are needed.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on incomplete data or RFC 9114 frame/settings violations.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), H3Error> {
        let mut r = BufReader::new(input);
        let frame_type = r
            .read_varint()
            .map_err(|_| H3Error::Incomplete)?
            .into_inner();
        let len_u64 = r
            .read_varint()
            .map_err(|_| H3Error::Incomplete)?
            .into_inner();
        let len =
            usize::try_from(len_u64).map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?;
        let payload = r.read_bytes(len).map_err(|_| H3Error::Incomplete)?;
        let consumed = input.len() - r.remaining();

        let frame = match frame_type {
            FRAME_DATA => Self::Data(payload.to_vec()),
            FRAME_HEADERS => Self::Headers(payload.to_vec()),
            FRAME_CANCEL_PUSH => {
                let mut pr = BufReader::new(payload);
                let id = pr
                    .read_varint()
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
                    .into_inner();
                if !pr.is_empty() {
                    return Err(H3Error::Protocol(H3ErrorCode::FrameError));
                }
                Self::CancelPush(id)
            }
            FRAME_SETTINGS => Self::Settings(decode_settings(payload)?),
            FRAME_PUSH_PROMISE => {
                let mut pr = BufReader::new(payload);
                let push_id = pr
                    .read_varint()
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
                    .into_inner();
                let rem = pr.remaining();
                let field_sec = pr
                    .read_bytes(rem)
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?;
                Self::PushPromise {
                    push_id,
                    encoded_field_section: field_sec.to_vec(),
                }
            }
            FRAME_GOAWAY => {
                let mut pr = BufReader::new(payload);
                let id = pr
                    .read_varint()
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
                    .into_inner();
                if !pr.is_empty() {
                    return Err(H3Error::Protocol(H3ErrorCode::FrameError));
                }
                Self::GoAway(id)
            }
            FRAME_MAX_PUSH_ID => {
                let mut pr = BufReader::new(payload);
                let id = pr
                    .read_varint()
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
                    .into_inner();
                if !pr.is_empty() {
                    return Err(H3Error::Protocol(H3ErrorCode::FrameError));
                }
                Self::MaxPushId(id)
            }
            FRAME_PRIORITY_UPDATE_REQUEST | FRAME_PRIORITY_UPDATE_PUSH => {
                let mut pr = BufReader::new(payload);
                let id = pr
                    .read_varint()
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
                    .into_inner();
                let rem = pr.remaining();
                let field_val = pr
                    .read_bytes(rem)
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?;
                Self::PriorityUpdate {
                    prioritized_element_id: id,
                    priority_field_value: field_val.to_vec(),
                    is_push: frame_type == FRAME_PRIORITY_UPDATE_PUSH,
                }
            }
            // RFC 9114 §7.2.8: HTTP/2 reserved frame types 0x02, 0x06, 0x08, 0x09 are forbidden.
            0x02 | 0x06 | 0x08 | 0x09 => {
                return Err(H3Error::Protocol(H3ErrorCode::FrameUnexpected));
            }
            other => Self::Unknown {
                frame_type: other,
                payload: payload.to_vec(),
            },
        };

        Ok((frame, consumed))
    }
}

fn decode_settings(payload: &[u8]) -> Result<H3Settings, H3Error> {
    let mut r = BufReader::new(payload);
    let mut settings = H3Settings {
        qpack_max_table_capacity: 0,
        max_field_section_size: None,
        qpack_blocked_streams: 0,
        enable_connect_protocol: false,
        h3_datagram: false,
        enable_webtransport: false,
        webtransport_max_sessions: 0,
    };
    let mut seen: Vec<u64> = Vec::new();

    while !r.is_empty() {
        let id = r
            .read_varint()
            .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
            .into_inner();
        let val = r
            .read_varint()
            .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?
            .into_inner();

        // RFC 9114 §7.2.4.1: HTTP/2 reserved settings (0x02..=0x05) MUST be rejected.
        if (0x02..=0x05).contains(&id) {
            return Err(H3Error::Protocol(H3ErrorCode::SettingsError));
        }
        if seen.contains(&id) {
            return Err(H3Error::Protocol(H3ErrorCode::SettingsError));
        }
        seen.push(id);

        match id {
            SETTINGS_QPACK_MAX_TABLE_CAPACITY => settings.qpack_max_table_capacity = val,
            SETTINGS_MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = Some(val),
            SETTINGS_QPACK_BLOCKED_STREAMS => settings.qpack_blocked_streams = val,
            SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                if val > 1 {
                    return Err(H3Error::Protocol(H3ErrorCode::SettingsError));
                }
                settings.enable_connect_protocol = val == 1;
            }
            SETTINGS_H3_DATAGRAM => {
                if val > 1 {
                    return Err(H3Error::Protocol(H3ErrorCode::SettingsError));
                }
                settings.h3_datagram = val == 1;
            }
            SETTINGS_ENABLE_WEBTRANSPORT => {
                if val > 1 {
                    return Err(H3Error::Protocol(H3ErrorCode::SettingsError));
                }
                settings.enable_webtransport = val == 1;
            }
            SETTINGS_WEBTRANSPORT_MAX_SESSIONS => settings.webtransport_max_sessions = val,
            _ => {}
        }
    }

    Ok(settings)
}

/// Encodes an RFC 9297 HTTP/3 Datagram (`Quarter Stream ID` varint + `payload`).
///
/// # Errors
///
/// Returns [`H3Error`] on varint overflow.
pub fn encode_h3_datagram(quarter_stream_id: u64, payload: &[u8]) -> Result<Vec<u8>, H3Error> {
    let mut out = Vec::with_capacity(8 + payload.len());
    push_varint(&mut out, quarter_stream_id)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes an RFC 9297 HTTP/3 Datagram, returning `(quarter_stream_id, payload_slice)`.
///
/// # Errors
///
/// Returns [`H3Error::Incomplete`] if `raw` does not contain a valid Quarter Stream ID varint.
pub fn decode_h3_datagram(raw: &[u8]) -> Result<(u64, &[u8]), H3Error> {
    let mut r = BufReader::new(raw);
    let qsid = r
        .read_varint()
        .map_err(|_| H3Error::Incomplete)?
        .into_inner();
    let rem = r.remaining();
    let payload = r.read_bytes(rem).map_err(|_| H3Error::Incomplete)?;
    Ok((qsid, payload))
}

/// RFC 9297 §3.2 HTTP Capsule (`Type` varint, `Length` varint, `Value` bytes) shared by
/// WebTransport and MASQUE (`CONNECT-UDP` / `CONNECT-IP`) over HTTP/3 `DATA` streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    /// Capsule type identifier (e.g., `0x00` DATAGRAM, `0x01` ADDRESS_ASSIGN, `0x2843` CLOSE_WT).
    pub capsule_type: u64,
    /// Raw capsule value bytes.
    pub value: Vec<u8>,
}

impl Capsule {
    /// Encodes this capsule into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on varint overflow.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), H3Error> {
        push_varint(out, self.capsule_type)?;
        push_varint(out, self.value.len() as u64)?;
        out.extend_from_slice(&self.value);
        Ok(())
    }

    /// Decodes a single capsule from `input`, returning `(capsule, bytes_consumed)`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error::Incomplete`] if more bytes are needed.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), H3Error> {
        let mut r = BufReader::new(input);
        let capsule_type = r
            .read_varint()
            .map_err(|_| H3Error::Incomplete)?
            .into_inner();
        let len_u64 = r
            .read_varint()
            .map_err(|_| H3Error::Incomplete)?
            .into_inner();
        let len =
            usize::try_from(len_u64).map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?;
        let val = r.read_bytes(len).map_err(|_| H3Error::Incomplete)?;
        let consumed = input.len() - r.remaining();
        Ok((
            Self {
                capsule_type,
                value: val.to_vec(),
            },
            consumed,
        ))
    }
}
