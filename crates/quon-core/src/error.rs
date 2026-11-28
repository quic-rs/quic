//! Error types for the `#![no_std]` QUIC core protocol engine.

use core::fmt;

use quon_buf::PoolError;
use quon_crypto::CryptoError;

/// Errors returned by [`quon-core`](crate) wire parsing, state transitions, and connection processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoreError {
    /// Input buffer ended before a complete field or frame could be decoded.
    UnexpectedEof,
    /// Output buffer had insufficient remaining space for encoding.
    BufferTooShort,
    /// Value exceeded the 62-bit QUIC VarInt maximum (`2^62 - 1`).
    VarIntOverflow,
    /// Connection ID exceeded the RFC 9000 maximum of 20 bytes.
    InvalidCidLength,
    /// Fixed bit (0x40) or packet header invariants were violated.
    InvalidHeader,
    /// Encountered an unsupported QUIC wire version.
    UnsupportedVersion(u32),
    /// Encountered an unknown or malformed QUIC frame type or encoding.
    InvalidFrame,
    /// Requested an illegal connection, stream, or path state transition.
    InvalidStateTransition,
    /// Cryptographic operation failed.
    Crypto(CryptoError),
    /// Buffer pool operation failed.
    Pool(PoolError),
    /// Fixed-capacity table or queue (paths, inflight packets, or frames) is full.
    CapacityExceeded,
    /// Referenced path ID does not exist in the multipath table.
    UnknownPath,
    /// Packet rejected because keys for its encryption level are not yet installed.
    KeysUnavailable,
    /// Peer violated connection-level or stream-level flow control limits (RFC 9000 §4).
    FlowControlError,
    /// Peer exceeded the advertised `MAX_STREAMS` limit (RFC 9000 §4.6).
    StreamLimitError,
    /// Peer sent conflicting `FIN` final size or data past `final_size` (RFC 9000 §4.5).
    FinalSizeError,
    /// Application event queue is full; caller must drain `poll_event`.
    EventQueueFull,
    /// Transport parameters failed RFC 9000 §18 decoding or validation.
    InvalidTransportParameter,
    /// Operation referenced an invalid or wrong-direction stream identifier.
    InvalidStreamId,
}

impl From<CryptoError> for CoreError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<PoolError> for CoreError {
    fn from(value: PoolError) -> Self {
        Self::Pool(value)
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of buffer"),
            Self::BufferTooShort => f.write_str("output buffer too short"),
            Self::VarIntOverflow => f.write_str("varint exceeds 62-bit maximum"),
            Self::InvalidCidLength => f.write_str("connection id exceeds 20 bytes"),
            Self::InvalidHeader => f.write_str("invalid quic packet header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported quic version 0x{v:08x}"),
            Self::InvalidFrame => f.write_str("invalid quic frame"),
            Self::InvalidStateTransition => f.write_str("illegal state transition"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Pool(e) => write!(f, "buffer pool error: {e}"),
            Self::CapacityExceeded => f.write_str("fixed-capacity table or queue full"),
            Self::UnknownPath => f.write_str("unknown multipath path id"),
            Self::KeysUnavailable => f.write_str("encryption keys unavailable for packet level"),
            Self::FlowControlError => f.write_str("quic flow control limit exceeded"),
            Self::StreamLimitError => f.write_str("quic stream concurrency limit exceeded"),
            Self::FinalSizeError => f.write_str("conflicting or exceeded stream final size"),
            Self::EventQueueFull => f.write_str("connection event queue full; drain poll_event"),
            Self::InvalidTransportParameter => f.write_str("invalid quic transport parameter"),
            Self::InvalidStreamId => f.write_str("invalid quic stream identifier"),
        }
    }
}

impl core::error::Error for CoreError {}
