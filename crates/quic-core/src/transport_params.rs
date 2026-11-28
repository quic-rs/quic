//! RFC 9000 §18, RFC 9221, and `draft-ietf-quic-multipath` transport parameter codec.
//!
//! Strictly `#![no_std]` with zero heap allocation.

use crate::cid::ConnectionId;
use crate::error::CoreError;
use crate::varint::{BufReader, BufWriter, VarInt};

/// Transport parameter IDs (RFC 9000 §18.2, RFC 9221 §3, draft-ietf-quic-multipath).
const TP_ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
const TP_MAX_IDLE_TIMEOUT: u64 = 0x01;
const TP_STATELESS_RESET_TOKEN: u64 = 0x02;
const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const TP_INITIAL_MAX_DATA: u64 = 0x04;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const TP_ACK_DELAY_EXPONENT: u64 = 0x0a;
const TP_MAX_ACK_DELAY: u64 = 0x0b;
const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const TP_INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const TP_RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const TP_MIN_ACK_DELAY: u64 = 0xff04_de1b;
const TP_INITIAL_MAX_PATH_ID: u64 = 0x0f73_9bbc_1b66_6d05;

/// Default maximum UDP payload size advertised by RFC 9000 §18.2.
pub const DEFAULT_MAX_UDP_PAYLOAD_SIZE: u64 = 65_527;

/// Default `ack_delay_exponent` per RFC 9000 §18.2.
pub const DEFAULT_ACK_DELAY_EXPONENT: u64 = 3;

/// Default `max_ack_delay` in milliseconds per RFC 9000 §18.2.
pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;

/// Default `active_connection_id_limit` per RFC 9000 §18.2.
pub const DEFAULT_ACTIVE_CID_LIMIT: u64 = 2;

/// QUIC Transport Parameters exchanged in the TLS 1.3 `quic_transport_parameters` extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportParameters {
    /// Original Destination Connection ID (server-only, RFC 9000 §18.2).
    pub original_destination_connection_id: Option<ConnectionId>,
    /// Maximum idle timeout in milliseconds (`0` disables idle timeout).
    pub max_idle_timeout_ms: u64,
    /// Maximum UDP payload size (`>= 1200`).
    pub max_udp_payload_size: u64,
    /// Initial connection-level `MAX_DATA` credit.
    pub initial_max_data: u64,
    /// Initial per-stream credit for locally-initiated bidirectional streams.
    pub initial_max_stream_data_bidi_local: u64,
    /// Initial per-stream credit for peer-initiated bidirectional streams.
    pub initial_max_stream_data_bidi_remote: u64,
    /// Initial per-stream credit for peer-initiated unidirectional streams.
    pub initial_max_stream_data_uni: u64,
    /// Initial limit on peer-initiated bidirectional streams.
    pub initial_max_streams_bidi: u64,
    /// Initial limit on peer-initiated unidirectional streams.
    pub initial_max_streams_uni: u64,
    /// Exponent used to decode ACK Delay (`<= 20`).
    pub ack_delay_exponent: u64,
    /// Maximum ACK delay in milliseconds (`< 2^14`).
    pub max_ack_delay_ms: u64,
    /// Maximum number of active Connection IDs (`>= 2`).
    pub active_connection_id_limit: u64,
    /// Initial Source Connection ID sent in the first Initial packet.
    pub initial_source_connection_id: Option<ConnectionId>,
    /// Stateless Reset Token for the initial server CID (server-only, RFC 9000 §18.2).
    pub stateless_reset_token: Option<[u8; 16]>,
    /// Retry Source Connection ID echoed after a Retry packet (server-only, RFC 9000 §18.2).
    pub retry_source_connection_id: Option<ConnectionId>,
    /// RFC 9221 `max_datagram_frame_size` (`Some(n)` enables QUIC DATAGRAM frames).
    pub max_datagram_frame_size: Option<u64>,
    /// `draft-ietf-quic-ack-frequency` `min_ack_delay` in microseconds (`< 2^24`).
    pub min_ack_delay_us: Option<u64>,
    /// `draft-ietf-quic-multipath` `initial_max_path_id` (`Some(n)` enables multipath QUIC).
    pub initial_max_path_id: Option<u64>,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            max_idle_timeout_ms: 30_000,
            max_udp_payload_size: 1472,
            initial_max_data: 65_536,
            initial_max_stream_data_bidi_local: 16_384,
            initial_max_stream_data_bidi_remote: 16_384,
            initial_max_stream_data_uni: 16_384,
            initial_max_streams_bidi: 16,
            initial_max_streams_uni: 16,
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
            active_connection_id_limit: 4,
            initial_source_connection_id: None,
            stateless_reset_token: None,
            retry_source_connection_id: None,
            max_datagram_frame_size: Some(1280),
            min_ack_delay_us: Some(1_000),
            initial_max_path_id: Some(3),
        }
    }
}

impl TransportParameters {
    /// Validates RFC 9000 §18.2 transport parameter invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidTransportParameter`] if any bound is violated.
    pub const fn validate(&self) -> Result<(), CoreError> {
        if self.max_udp_payload_size < 1200 {
            return Err(CoreError::InvalidTransportParameter);
        }
        if self.ack_delay_exponent > 20 {
            return Err(CoreError::InvalidTransportParameter);
        }
        if self.max_ack_delay_ms >= (1 << 14) {
            return Err(CoreError::InvalidTransportParameter);
        }
        if self.active_connection_id_limit < 2 {
            return Err(CoreError::InvalidTransportParameter);
        }
        if self.initial_max_streams_bidi > (1u64 << 60)
            || self.initial_max_streams_uni > (1u64 << 60)
        {
            return Err(CoreError::InvalidTransportParameter);
        }
        if let Some(min_ack) = self.min_ack_delay_us
            && (min_ack >= (1u64 << 24) || min_ack > self.max_ack_delay_ms.saturating_mul(1_000))
        {
            return Err(CoreError::InvalidTransportParameter);
        }
        Ok(())
    }

    /// Encodes these transport parameters into `out`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if validation fails or `out` is too short.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CoreError> {
        self.validate()?;
        let mut w = BufWriter::new(out);

        if let Some(odcid) = self.original_destination_connection_id {
            write_bytes_param(
                &mut w,
                TP_ORIGINAL_DESTINATION_CONNECTION_ID,
                odcid.as_slice(),
            )?;
        }
        if self.max_idle_timeout_ms != 0 {
            write_varint_param(&mut w, TP_MAX_IDLE_TIMEOUT, self.max_idle_timeout_ms)?;
        }
        if self.max_udp_payload_size != DEFAULT_MAX_UDP_PAYLOAD_SIZE {
            write_varint_param(&mut w, TP_MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size)?;
        }
        if self.initial_max_data != 0 {
            write_varint_param(&mut w, TP_INITIAL_MAX_DATA, self.initial_max_data)?;
        }
        if self.initial_max_stream_data_bidi_local != 0 {
            write_varint_param(
                &mut w,
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            )?;
        }
        if self.initial_max_stream_data_bidi_remote != 0 {
            write_varint_param(
                &mut w,
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            )?;
        }
        if self.initial_max_stream_data_uni != 0 {
            write_varint_param(
                &mut w,
                TP_INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            )?;
        }
        if self.initial_max_streams_bidi != 0 {
            write_varint_param(
                &mut w,
                TP_INITIAL_MAX_STREAMS_BIDI,
                self.initial_max_streams_bidi,
            )?;
        }
        if self.initial_max_streams_uni != 0 {
            write_varint_param(
                &mut w,
                TP_INITIAL_MAX_STREAMS_UNI,
                self.initial_max_streams_uni,
            )?;
        }
        if self.ack_delay_exponent != DEFAULT_ACK_DELAY_EXPONENT {
            write_varint_param(&mut w, TP_ACK_DELAY_EXPONENT, self.ack_delay_exponent)?;
        }
        if self.max_ack_delay_ms != DEFAULT_MAX_ACK_DELAY_MS {
            write_varint_param(&mut w, TP_MAX_ACK_DELAY, self.max_ack_delay_ms)?;
        }
        if self.active_connection_id_limit != DEFAULT_ACTIVE_CID_LIMIT {
            write_varint_param(
                &mut w,
                TP_ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
            )?;
        }
        if let Some(iscid) = self.initial_source_connection_id {
            write_bytes_param(&mut w, TP_INITIAL_SOURCE_CONNECTION_ID, iscid.as_slice())?;
        }
        if let Some(token) = self.stateless_reset_token {
            write_bytes_param(&mut w, TP_STATELESS_RESET_TOKEN, &token)?;
        }
        if let Some(rscid) = self.retry_source_connection_id {
            write_bytes_param(&mut w, TP_RETRY_SOURCE_CONNECTION_ID, rscid.as_slice())?;
        }
        if let Some(dgram_max) = self.max_datagram_frame_size {
            write_varint_param(&mut w, TP_MAX_DATAGRAM_FRAME_SIZE, dgram_max)?;
        }
        if let Some(min_ack_delay_us) = self.min_ack_delay_us {
            write_varint_param(&mut w, TP_MIN_ACK_DELAY, min_ack_delay_us)?;
        }
        if let Some(max_path_id) = self.initial_max_path_id {
            write_varint_param(&mut w, TP_INITIAL_MAX_PATH_ID, max_path_id)?;
        }

        Ok(w.written())
    }

    /// Decodes QUIC transport parameters from `input`, ignoring unknown extension IDs and
    /// rejecting duplicate parameter IDs or out-of-range values per RFC 9000 §18.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidTransportParameter`] or [`CoreError::UnexpectedEof`] on malformed input.
    pub fn decode(input: &[u8]) -> Result<Self, CoreError> {
        let mut r = BufReader::new(input);
        let mut params = Self {
            original_destination_connection_id: None,
            max_idle_timeout_ms: 0,
            max_udp_payload_size: DEFAULT_MAX_UDP_PAYLOAD_SIZE,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
            active_connection_id_limit: DEFAULT_ACTIVE_CID_LIMIT,
            initial_source_connection_id: None,
            stateless_reset_token: None,
            retry_source_connection_id: None,
            max_datagram_frame_size: None,
            min_ack_delay_us: None,
            initial_max_path_id: None,
        };

        let mut seen_known_mask: u32 = 0;

        while !r.is_empty() {
            let id = r.read_varint()?.into_inner();
            let len = usize::try_from(r.read_varint()?.into_inner())
                .map_err(|_| CoreError::InvalidTransportParameter)?;
            let val = r.read_bytes(len)?;

            let bit = match id {
                TP_ORIGINAL_DESTINATION_CONNECTION_ID => Some(0),
                TP_MAX_IDLE_TIMEOUT => Some(1),
                TP_MAX_UDP_PAYLOAD_SIZE => Some(2),
                TP_INITIAL_MAX_DATA => Some(3),
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => Some(4),
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => Some(5),
                TP_INITIAL_MAX_STREAM_DATA_UNI => Some(6),
                TP_INITIAL_MAX_STREAMS_BIDI => Some(7),
                TP_INITIAL_MAX_STREAMS_UNI => Some(8),
                TP_ACK_DELAY_EXPONENT => Some(9),
                TP_MAX_ACK_DELAY => Some(10),
                TP_ACTIVE_CONNECTION_ID_LIMIT => Some(11),
                TP_INITIAL_SOURCE_CONNECTION_ID => Some(12),
                TP_MAX_DATAGRAM_FRAME_SIZE => Some(13),
                TP_INITIAL_MAX_PATH_ID => Some(14),
                TP_STATELESS_RESET_TOKEN => Some(15),
                TP_RETRY_SOURCE_CONNECTION_ID => Some(16),
                TP_MIN_ACK_DELAY => Some(17),
                _ => None,
            };
            if let Some(b) = bit {
                if (seen_known_mask & (1u32 << b)) != 0 {
                    return Err(CoreError::InvalidTransportParameter);
                }
                seen_known_mask |= 1u32 << b;
            }

            match id {
                TP_ORIGINAL_DESTINATION_CONNECTION_ID => {
                    params.original_destination_connection_id =
                        Some(ConnectionId::try_from_slice(val)?);
                }
                TP_MAX_IDLE_TIMEOUT => params.max_idle_timeout_ms = read_exact_varint(val)?,
                TP_MAX_UDP_PAYLOAD_SIZE => params.max_udp_payload_size = read_exact_varint(val)?,
                TP_INITIAL_MAX_DATA => params.initial_max_data = read_exact_varint(val)?,
                TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    params.initial_max_stream_data_bidi_local = read_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    params.initial_max_stream_data_bidi_remote = read_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAM_DATA_UNI => {
                    params.initial_max_stream_data_uni = read_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAMS_BIDI => {
                    params.initial_max_streams_bidi = read_exact_varint(val)?;
                }
                TP_INITIAL_MAX_STREAMS_UNI => {
                    params.initial_max_streams_uni = read_exact_varint(val)?;
                }
                TP_ACK_DELAY_EXPONENT => params.ack_delay_exponent = read_exact_varint(val)?,
                TP_MAX_ACK_DELAY => params.max_ack_delay_ms = read_exact_varint(val)?,
                TP_ACTIVE_CONNECTION_ID_LIMIT => {
                    params.active_connection_id_limit = read_exact_varint(val)?;
                }
                TP_INITIAL_SOURCE_CONNECTION_ID => {
                    params.initial_source_connection_id = Some(ConnectionId::try_from_slice(val)?);
                }
                TP_STATELESS_RESET_TOKEN => {
                    if val.len() != 16 {
                        return Err(CoreError::InvalidTransportParameter);
                    }
                    let mut token = [0u8; 16];
                    token.copy_from_slice(val);
                    params.stateless_reset_token = Some(token);
                }
                TP_RETRY_SOURCE_CONNECTION_ID => {
                    params.retry_source_connection_id = Some(ConnectionId::try_from_slice(val)?);
                }
                TP_MAX_DATAGRAM_FRAME_SIZE => {
                    params.max_datagram_frame_size = Some(read_exact_varint(val)?);
                }
                TP_MIN_ACK_DELAY => {
                    params.min_ack_delay_us = Some(read_exact_varint(val)?);
                }
                TP_INITIAL_MAX_PATH_ID => {
                    params.initial_max_path_id = Some(read_exact_varint(val)?);
                }
                _ => {
                    // RFC 9000 §18.1: unknown transport parameters MUST be ignored.
                }
            }
        }

        params.validate()?;
        Ok(params)
    }
}

fn write_varint_param(w: &mut BufWriter<'_>, id: u64, value: u64) -> Result<(), CoreError> {
    let v = VarInt::try_from_u64(value)?;
    w.write_varint(VarInt::try_from_u64(id)?)?;
    w.write_varint(VarInt::try_from(v.encoded_len())?)?;
    w.write_varint(v)
}

fn write_bytes_param(w: &mut BufWriter<'_>, id: u64, bytes: &[u8]) -> Result<(), CoreError> {
    w.write_varint(VarInt::try_from_u64(id)?)?;
    w.write_varint(VarInt::try_from(bytes.len())?)?;
    w.write_bytes(bytes)
}

fn read_exact_varint(val: &[u8]) -> Result<u64, CoreError> {
    let mut r = BufReader::new(val);
    let v = r.read_varint()?.into_inner();
    if !r.is_empty() {
        return Err(CoreError::InvalidTransportParameter);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_params_roundtrip_and_reject_invalid() {
        let tp = TransportParameters {
            initial_source_connection_id: Some(
                ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid"),
            ),
            original_destination_connection_id: Some(
                ConnectionId::try_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]).expect("odcid"),
            ),
            ..TransportParameters::default()
        };

        let mut buf = [0u8; 256];
        let n = tp.encode(&mut buf).expect("encode");
        let decoded = TransportParameters::decode(&buf[..n]).expect("decode");
        assert_eq!(decoded, tp);

        // Duplicate parameter ID must be rejected.
        let dup = [0x04, 0x01, 0x10, 0x04, 0x01, 0x20];
        assert_eq!(
            TransportParameters::decode(&dup),
            Err(CoreError::InvalidTransportParameter)
        );

        // max_udp_payload_size < 1200 must be rejected.
        let mut bad = tp;
        bad.max_udp_payload_size = 1199;
        assert_eq!(
            bad.encode(&mut buf),
            Err(CoreError::InvalidTransportParameter)
        );
    }
}
