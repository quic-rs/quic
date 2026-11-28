//! Wire encoder and zero-copy decoder for QUIC [`Frame`]s.

use crate::cid::ConnectionId;
use crate::error::CoreError;
use crate::state::StreamId;
use crate::varint::{BufReader, BufWriter, VARINT_MAX, VarInt};

use super::{
    AckFrame, AckRange, EcnCounts, FRAME_ACK, FRAME_ACK_ECN, FRAME_ACK_FREQUENCY,
    FRAME_CONNECTION_CLOSE_APP, FRAME_CONNECTION_CLOSE_TRANSPORT, FRAME_CRYPTO, FRAME_DATA_BLOCKED,
    FRAME_DATAGRAM, FRAME_DATAGRAM_LEN, FRAME_HANDSHAKE_DONE, FRAME_IMMEDIATE_ACK, FRAME_MAX_DATA,
    FRAME_MAX_STREAM_DATA, FRAME_MAX_STREAMS_BIDI, FRAME_MAX_STREAMS_UNI, FRAME_NEW_CONNECTION_ID,
    FRAME_NEW_TOKEN, FRAME_PADDING, FRAME_PATH_ABANDON, FRAME_PATH_ACK, FRAME_PATH_ACK_ECN,
    FRAME_PATH_CHALLENGE, FRAME_PATH_RESPONSE, FRAME_PATH_STATUS_AVAILABLE,
    FRAME_PATH_STATUS_BACKUP, FRAME_PING, FRAME_RESET_STREAM, FRAME_RETIRE_CONNECTION_ID,
    FRAME_STOP_SENDING, FRAME_STREAM_BASE, FRAME_STREAM_DATA_BLOCKED, FRAME_STREAMS_BLOCKED_BIDI,
    FRAME_STREAMS_BLOCKED_UNI, Frame, MAX_ACK_RANGES,
};

impl<'a> Frame<'a> {
    /// Returns `true` if this frame is ACK-eliciting per RFC 9002 §2.
    #[must_use]
    pub const fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding(_) | Self::Ack(_) | Self::PathAck { .. } | Self::ConnectionClose { .. }
        )
    }

    /// Encodes this frame into `w`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] or [`CoreError::VarIntOverflow`] if encoding fails.
    pub fn encode(&self, w: &mut BufWriter<'_>) -> Result<(), CoreError> {
        match *self {
            Self::Padding(count) => w.write_zeros(count),
            Self::Ping => w.write_u8(FRAME_PING as u8),
            Self::Ack(ack) => encode_ack(ack, w),
            Self::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                w.write_u8(FRAME_RESET_STREAM as u8)?;
                w.write_varint(stream_id.into_varint())?;
                w.write_varint(error_code)?;
                w.write_varint(final_size)
            }
            Self::StopSending {
                stream_id,
                error_code,
            } => {
                w.write_u8(FRAME_STOP_SENDING as u8)?;
                w.write_varint(stream_id.into_varint())?;
                w.write_varint(error_code)
            }
            Self::Crypto { offset, data } => {
                w.write_u8(FRAME_CRYPTO as u8)?;
                w.write_varint(VarInt::try_from_u64(offset)?)?;
                w.write_varint(VarInt::try_from(data.len())?)?;
                w.write_bytes(data)
            }
            Self::NewToken(token) => {
                if token.is_empty() {
                    return Err(CoreError::InvalidFrame);
                }
                w.write_u8(FRAME_NEW_TOKEN as u8)?;
                w.write_varint(VarInt::try_from(token.len())?)?;
                w.write_bytes(token)
            }
            Self::Stream {
                stream_id,
                offset,
                fin,
                data,
            } => {
                let mut ty = FRAME_STREAM_BASE as u8 | 0x02; // Always include LEN bit.
                if offset > 0 {
                    ty |= 0x04;
                }
                if fin {
                    ty |= 0x01;
                }
                w.write_u8(ty)?;
                w.write_varint(stream_id.into_varint())?;
                if offset > 0 {
                    w.write_varint(VarInt::try_from_u64(offset)?)?;
                }
                w.write_varint(VarInt::try_from(data.len())?)?;
                w.write_bytes(data)
            }
            Self::MaxData(max) => {
                w.write_u8(FRAME_MAX_DATA as u8)?;
                w.write_varint(max)
            }
            Self::MaxStreamData {
                stream_id,
                max_data,
            } => {
                w.write_u8(FRAME_MAX_STREAM_DATA as u8)?;
                w.write_varint(stream_id.into_varint())?;
                w.write_varint(max_data)
            }
            Self::MaxStreams {
                bidirectional,
                max_streams,
            } => {
                if max_streams.into_inner() > (1u64 << 60) {
                    return Err(CoreError::InvalidFrame);
                }
                let ty = if bidirectional {
                    FRAME_MAX_STREAMS_BIDI
                } else {
                    FRAME_MAX_STREAMS_UNI
                };
                w.write_u8(ty as u8)?;
                w.write_varint(max_streams)
            }
            Self::DataBlocked(limit) => {
                w.write_u8(FRAME_DATA_BLOCKED as u8)?;
                w.write_varint(limit)
            }
            Self::StreamDataBlocked {
                stream_id,
                max_stream_data,
            } => {
                w.write_u8(FRAME_STREAM_DATA_BLOCKED as u8)?;
                w.write_varint(stream_id.into_varint())?;
                w.write_varint(max_stream_data)
            }
            Self::StreamsBlocked {
                bidirectional,
                max_streams,
            } => {
                if max_streams.into_inner() > (1u64 << 60) {
                    return Err(CoreError::InvalidFrame);
                }
                let ty = if bidirectional {
                    FRAME_STREAMS_BLOCKED_BIDI
                } else {
                    FRAME_STREAMS_BLOCKED_UNI
                };
                w.write_u8(ty as u8)?;
                w.write_varint(max_streams)
            }
            Self::NewConnectionId {
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                w.write_u8(FRAME_NEW_CONNECTION_ID as u8)?;
                w.write_varint(sequence)?;
                w.write_varint(retire_prior_to)?;
                w.write_u8(cid.len() as u8)?;
                w.write_bytes(cid.as_slice())?;
                w.write_bytes(&reset_token)
            }
            Self::RetireConnectionId(seq) => {
                w.write_u8(FRAME_RETIRE_CONNECTION_ID as u8)?;
                w.write_varint(seq)
            }
            Self::PathChallenge(data) => {
                w.write_u8(FRAME_PATH_CHALLENGE as u8)?;
                w.write_bytes(&data)
            }
            Self::PathResponse(data) => {
                w.write_u8(FRAME_PATH_RESPONSE as u8)?;
                w.write_bytes(&data)
            }
            Self::ConnectionClose {
                error_code,
                frame_type,
                reason,
            } => {
                if let Some(ft) = frame_type {
                    w.write_u8(FRAME_CONNECTION_CLOSE_TRANSPORT as u8)?;
                    w.write_varint(error_code)?;
                    w.write_varint(ft)?;
                } else {
                    w.write_u8(FRAME_CONNECTION_CLOSE_APP as u8)?;
                    w.write_varint(error_code)?;
                }
                w.write_varint(VarInt::try_from(reason.len())?)?;
                w.write_bytes(reason)
            }
            Self::HandshakeDone => w.write_u8(FRAME_HANDSHAKE_DONE as u8),
            Self::ImmediateAck => w.write_u8(FRAME_IMMEDIATE_ACK as u8),
            Self::AckFrequency {
                sequence_number,
                ack_eliciting_threshold,
                request_max_ack_delay_us,
                reordering_threshold,
            } => {
                w.write_varint(VarInt::try_from_u64(FRAME_ACK_FREQUENCY)?)?;
                w.write_varint(sequence_number)?;
                w.write_varint(ack_eliciting_threshold)?;
                w.write_varint(request_max_ack_delay_us)?;
                w.write_varint(reordering_threshold)
            }
            Self::Datagram { data } => {
                w.write_u8(FRAME_DATAGRAM_LEN as u8)?;
                w.write_varint(VarInt::try_from(data.len())?)?;
                w.write_bytes(data)
            }
            Self::PathAck { path_id, ack } => encode_path_ack(path_id, ack, w),
            Self::PathAbandon {
                path_id,
                error_code,
            } => {
                w.write_varint(VarInt::try_from_u64(FRAME_PATH_ABANDON)?)?;
                w.write_varint(path_id)?;
                w.write_varint(error_code)
            }
            Self::PathStatusBackup { path_id, sequence } => {
                w.write_varint(VarInt::try_from_u64(FRAME_PATH_STATUS_BACKUP)?)?;
                w.write_varint(path_id)?;
                w.write_varint(sequence)
            }
            Self::PathStatusAvailable { path_id, sequence } => {
                w.write_varint(VarInt::try_from_u64(FRAME_PATH_STATUS_AVAILABLE)?)?;
                w.write_varint(path_id)?;
                w.write_varint(sequence)
            }
        }
    }

    /// Decodes the next frame from `r` without copying payload slices.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnexpectedEof`] or [`CoreError::InvalidFrame`] on malformed input.
    pub fn decode(r: &mut BufReader<'a>) -> Result<Self, CoreError> {
        let frame_type = r.read_varint()?.into_inner();
        match frame_type {
            FRAME_PADDING => {
                let mut count = 1usize;
                while let Some(&0x00) = r.peek_slice().first() {
                    let _ = r.read_u8()?;
                    count += 1;
                }
                Ok(Self::Padding(count))
            }
            FRAME_PING => Ok(Self::Ping),
            FRAME_ACK | FRAME_ACK_ECN => Ok(Self::Ack(decode_ack(r, frame_type == FRAME_ACK_ECN)?)),
            FRAME_RESET_STREAM => {
                let stream_id = StreamId::from_varint(r.read_varint()?);
                let error_code = r.read_varint()?;
                let final_size = r.read_varint()?;
                Ok(Self::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                })
            }
            FRAME_STOP_SENDING => {
                let stream_id = StreamId::from_varint(r.read_varint()?);
                let error_code = r.read_varint()?;
                Ok(Self::StopSending {
                    stream_id,
                    error_code,
                })
            }
            FRAME_CRYPTO => {
                let offset = r.read_varint()?.into_inner();
                let len = usize::try_from(r.read_varint()?.into_inner())
                    .map_err(|_| CoreError::InvalidFrame)?;
                let data = r.read_bytes(len)?;
                if offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > VARINT_MAX)
                {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::Crypto { offset, data })
            }
            FRAME_NEW_TOKEN => {
                let len = usize::try_from(r.read_varint()?.into_inner())
                    .map_err(|_| CoreError::InvalidFrame)?;
                if len == 0 {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::NewToken(r.read_bytes(len)?))
            }
            0x08..=0x0f => {
                let has_off = (frame_type & 0x04) != 0;
                let has_len = (frame_type & 0x02) != 0;
                let fin = (frame_type & 0x01) != 0;
                let stream_id = StreamId::from_varint(r.read_varint()?);
                let offset = if has_off {
                    r.read_varint()?.into_inner()
                } else {
                    0
                };
                let data = if has_len {
                    let len = usize::try_from(r.read_varint()?.into_inner())
                        .map_err(|_| CoreError::InvalidFrame)?;
                    r.read_bytes(len)?
                } else {
                    let rem = r.remaining();
                    r.read_bytes(rem)?
                };
                if offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > VARINT_MAX)
                {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                })
            }
            FRAME_MAX_DATA => Ok(Self::MaxData(r.read_varint()?)),
            FRAME_MAX_STREAM_DATA => Ok(Self::MaxStreamData {
                stream_id: StreamId::from_varint(r.read_varint()?),
                max_data: r.read_varint()?,
            }),
            FRAME_MAX_STREAMS_BIDI => {
                let max_streams = r.read_varint()?;
                if max_streams.into_inner() > (1u64 << 60) {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::MaxStreams {
                    bidirectional: true,
                    max_streams,
                })
            }
            FRAME_MAX_STREAMS_UNI => {
                let max_streams = r.read_varint()?;
                if max_streams.into_inner() > (1u64 << 60) {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::MaxStreams {
                    bidirectional: false,
                    max_streams,
                })
            }
            FRAME_DATA_BLOCKED => Ok(Self::DataBlocked(r.read_varint()?)),
            FRAME_STREAM_DATA_BLOCKED => Ok(Self::StreamDataBlocked {
                stream_id: StreamId::from_varint(r.read_varint()?),
                max_stream_data: r.read_varint()?,
            }),
            FRAME_STREAMS_BLOCKED_BIDI => {
                let max_streams = r.read_varint()?;
                if max_streams.into_inner() > (1u64 << 60) {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::StreamsBlocked {
                    bidirectional: true,
                    max_streams,
                })
            }
            FRAME_STREAMS_BLOCKED_UNI => {
                let max_streams = r.read_varint()?;
                if max_streams.into_inner() > (1u64 << 60) {
                    return Err(CoreError::InvalidFrame);
                }
                Ok(Self::StreamsBlocked {
                    bidirectional: false,
                    max_streams,
                })
            }
            FRAME_NEW_CONNECTION_ID => {
                let sequence = r.read_varint()?;
                let retire_prior_to = r.read_varint()?;
                if retire_prior_to > sequence {
                    return Err(CoreError::InvalidFrame);
                }
                let cid_len = usize::from(r.read_u8()?);
                if cid_len == 0 || cid_len > 20 {
                    return Err(CoreError::InvalidCidLength);
                }
                let cid = ConnectionId::try_from_slice(r.read_bytes(cid_len)?)?;
                let reset_token = r.read_array::<16>()?;
                Ok(Self::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                })
            }
            FRAME_RETIRE_CONNECTION_ID => Ok(Self::RetireConnectionId(r.read_varint()?)),
            FRAME_PATH_CHALLENGE => Ok(Self::PathChallenge(r.read_array::<8>()?)),
            FRAME_PATH_RESPONSE => Ok(Self::PathResponse(r.read_array::<8>()?)),
            FRAME_CONNECTION_CLOSE_TRANSPORT => {
                let error_code = r.read_varint()?;
                let ft = r.read_varint()?;
                let reason_len = usize::try_from(r.read_varint()?.into_inner())
                    .map_err(|_| CoreError::InvalidFrame)?;
                let reason = r.read_bytes(reason_len)?;
                Ok(Self::ConnectionClose {
                    error_code,
                    frame_type: Some(ft),
                    reason,
                })
            }
            FRAME_CONNECTION_CLOSE_APP => {
                let error_code = r.read_varint()?;
                let reason_len = usize::try_from(r.read_varint()?.into_inner())
                    .map_err(|_| CoreError::InvalidFrame)?;
                let reason = r.read_bytes(reason_len)?;
                Ok(Self::ConnectionClose {
                    error_code,
                    frame_type: None,
                    reason,
                })
            }
            FRAME_HANDSHAKE_DONE => Ok(Self::HandshakeDone),
            FRAME_IMMEDIATE_ACK => Ok(Self::ImmediateAck),
            FRAME_ACK_FREQUENCY => Ok(Self::AckFrequency {
                sequence_number: r.read_varint()?,
                ack_eliciting_threshold: r.read_varint()?,
                request_max_ack_delay_us: r.read_varint()?,
                reordering_threshold: r.read_varint()?,
            }),
            FRAME_DATAGRAM => {
                let rem = r.remaining();
                let data = r.read_bytes(rem)?;
                Ok(Self::Datagram { data })
            }
            FRAME_DATAGRAM_LEN => {
                let len = usize::try_from(r.read_varint()?.into_inner())
                    .map_err(|_| CoreError::InvalidFrame)?;
                let data = r.read_bytes(len)?;
                Ok(Self::Datagram { data })
            }
            FRAME_PATH_ACK => {
                let path_id = r.read_varint()?;
                Ok(Self::PathAck {
                    path_id,
                    ack: decode_ack(r, false)?,
                })
            }
            FRAME_PATH_ACK_ECN => {
                let path_id = r.read_varint()?;
                Ok(Self::PathAck {
                    path_id,
                    ack: decode_ack(r, true)?,
                })
            }
            FRAME_PATH_ABANDON => Ok(Self::PathAbandon {
                path_id: r.read_varint()?,
                error_code: r.read_varint()?,
            }),
            FRAME_PATH_STATUS_BACKUP => Ok(Self::PathStatusBackup {
                path_id: r.read_varint()?,
                sequence: r.read_varint()?,
            }),
            FRAME_PATH_STATUS_AVAILABLE => Ok(Self::PathStatusAvailable {
                path_id: r.read_varint()?,
                sequence: r.read_varint()?,
            }),
            _ => Err(CoreError::InvalidFrame),
        }
    }
}

fn encode_ack(ack: AckFrame, w: &mut BufWriter<'_>) -> Result<(), CoreError> {
    let ty = if ack.ecn.is_some() {
        FRAME_ACK_ECN
    } else {
        FRAME_ACK
    };
    w.write_u8(ty as u8)?;
    encode_ack_body(ack, w)
}

fn encode_path_ack(path_id: VarInt, ack: AckFrame, w: &mut BufWriter<'_>) -> Result<(), CoreError> {
    let ty = if ack.ecn.is_some() {
        FRAME_PATH_ACK_ECN
    } else {
        FRAME_PATH_ACK
    };
    w.write_varint(VarInt::try_from_u64(ty)?)?;
    w.write_varint(path_id)?;
    encode_ack_body(ack, w)
}

fn encode_ack_body(ack: AckFrame, w: &mut BufWriter<'_>) -> Result<(), CoreError> {
    if ack.range_count == 0 || ack.range_count > MAX_ACK_RANGES {
        return Err(CoreError::InvalidFrame);
    }
    let first = ack.ranges[0];
    if first.end < first.start || first.end != ack.largest_acked {
        return Err(CoreError::InvalidFrame);
    }
    w.write_varint(VarInt::try_from_u64(first.end)?)?;
    w.write_varint(VarInt::try_from_u64(ack.ack_delay)?)?;
    w.write_varint(VarInt::try_from(ack.range_count - 1)?)?;
    w.write_varint(VarInt::try_from_u64(first.end - first.start)?)?;

    let mut prev_smallest = first.start;
    for r in &ack.ranges[1..ack.range_count] {
        if r.end < r.start || prev_smallest < r.end.saturating_add(2) {
            return Err(CoreError::InvalidFrame);
        }
        let gap = prev_smallest - r.end - 2;
        let len = r.end - r.start;
        w.write_varint(VarInt::try_from_u64(gap)?)?;
        w.write_varint(VarInt::try_from_u64(len)?)?;
        prev_smallest = r.start;
    }

    if let Some(ecn) = ack.ecn {
        w.write_varint(VarInt::try_from_u64(ecn.ect0)?)?;
        w.write_varint(VarInt::try_from_u64(ecn.ect1)?)?;
        w.write_varint(VarInt::try_from_u64(ecn.ce)?)?;
    }
    Ok(())
}

fn decode_ack(r: &mut BufReader<'_>, has_ecn: bool) -> Result<AckFrame, CoreError> {
    let largest_acked = r.read_varint()?.into_inner();
    let ack_delay = r.read_varint()?.into_inner();
    let extra_range_count = r.read_varint()?.into_inner();
    let first_ack_range = r.read_varint()?.into_inner();

    if first_ack_range > largest_acked {
        return Err(CoreError::InvalidFrame);
    }

    let mut ranges = [AckRange { start: 0, end: 0 }; MAX_ACK_RANGES];
    let mut smallest = largest_acked - first_ack_range;
    ranges[0] = AckRange {
        start: smallest,
        end: largest_acked,
    };
    let mut stored = 1usize;

    for _ in 0..extra_range_count {
        let gap = r.read_varint()?.into_inner();
        let ack_range = r.read_varint()?.into_inner();
        let range_end = smallest
            .checked_sub(gap.checked_add(2).ok_or(CoreError::InvalidFrame)?)
            .ok_or(CoreError::InvalidFrame)?;
        let range_start = range_end
            .checked_sub(ack_range)
            .ok_or(CoreError::InvalidFrame)?;
        if stored < MAX_ACK_RANGES {
            ranges[stored] = AckRange {
                start: range_start,
                end: range_end,
            };
            stored += 1;
        }
        smallest = range_start;
    }

    let ecn = if has_ecn {
        Some(EcnCounts {
            ect0: r.read_varint()?.into_inner(),
            ect1: r.read_varint()?.into_inner(),
            ce: r.read_varint()?.into_inner(),
        })
    } else {
        None
    };

    Ok(AckFrame {
        largest_acked,
        ack_delay,
        ranges,
        range_count: stored,
        ecn,
    })
}
