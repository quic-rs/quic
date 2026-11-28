//! RFC 9114 §8.1 HTTP/3 and RFC 9204 §6 QPACK error types and wire error codes.

use core::fmt;

use quon_core::CoreError;

/// Standard RFC 9114 / RFC 9204 HTTP/3 application error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum H3ErrorCode {
    /// Graceful shutdown (`H3_NO_ERROR`).
    NoError = 0x100,
    /// Protocol violation (`H3_GENERAL_PROTOCOL_ERROR`).
    GeneralProtocolError = 0x101,
    /// Internal implementation error (`H3_INTERNAL_ERROR`).
    InternalError = 0x102,
    /// Critical stream creation failed (`H3_STREAM_CREATION_ERROR`).
    StreamCreationError = 0x103,
    /// Critical unidirectional stream was closed (`H3_CLOSED_CRITICAL_STREAM`).
    ClosedCriticalStream = 0x104,
    /// Frame not permitted on this stream or in current state (`H3_FRAME_UNEXPECTED`).
    FrameUnexpected = 0x105,
    /// Malformed frame payload (`H3_FRAME_ERROR`).
    FrameError = 0x106,
    /// Peer exceeded resource limits (`H3_EXCESSIVE_LOAD`).
    ExcessiveLoad = 0x107,
    /// Invalid stream or push ID (`H3_ID_ERROR`).
    IdError = 0x108,
    /// Invalid or duplicate `SETTINGS` entry (`H3_SETTINGS_ERROR`).
    SettingsError = 0x109,
    /// First frame on control stream was not `SETTINGS` (`H3_MISSING_SETTINGS`).
    MissingSettings = 0x10a,
    /// Request rejected before processing (`H3_REQUEST_REJECTED`).
    RequestRejected = 0x10b,
    /// Request cancelled (`H3_REQUEST_CANCELLED`).
    RequestCancelled = 0x10c,
    /// Request stream terminated before message completed (`H3_REQUEST_INCOMPLETE`).
    RequestIncomplete = 0x10d,
    /// Malformed HTTP message (`H3_MESSAGE_ERROR`).
    MessageError = 0x10e,
    /// Extended CONNECT error (`H3_CONNECT_ERROR`).
    ConnectError = 0x10f,
    /// Version fallback requested (`H3_VERSION_FALLBACK`).
    VersionFallback = 0x110,
    /// QPACK decompression failure (`QPACK_DECOMPRESSION_FAILED`).
    QpackDecompressionFailed = 0x200,
    /// QPACK encoder stream failure (`QPACK_ENCODER_STREAM_ERROR`).
    QpackEncoderStreamError = 0x201,
    /// QPACK decoder stream failure (`QPACK_DECODER_STREAM_ERROR`).
    QpackDecoderStreamError = 0x202,
}

impl H3ErrorCode {
    /// Returns the raw 62-bit QUIC application error code value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

/// Errors returned by [`quon-h3`](crate) framing, QPACK, and connection operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum H3Error {
    /// Underlying [`quon_core`] transport error.
    Transport(CoreError),
    /// Input buffer ended before a complete frame or field could be decoded.
    Incomplete,
    /// Wire-level HTTP/3 or QPACK protocol violation with its RFC error code.
    Protocol(H3ErrorCode),
    /// Invalid QPACK Huffman code or non-EOS padding.
    InvalidHuffman,
    /// Invalid QPACK static/dynamic table index.
    InvalidQpackIndex,
    /// Output buffer too small for encoding.
    BufferTooShort,
}

impl From<CoreError> for H3Error {
    fn from(value: CoreError) -> Self {
        Self::Transport(value)
    }
}

impl fmt::Display for H3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "quic transport error: {e}"),
            Self::Incomplete => f.write_str("incomplete http/3 frame or field"),
            Self::Protocol(code) => {
                write!(f, "http/3 protocol error: {code:?} (0x{:x})", code.as_u64())
            }
            Self::InvalidHuffman => f.write_str("invalid qpack huffman encoding"),
            Self::InvalidQpackIndex => f.write_str("invalid qpack table index"),
            Self::BufferTooShort => f.write_str("output buffer too short"),
        }
    }
}

impl core::error::Error for H3Error {}
