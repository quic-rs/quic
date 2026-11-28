//! Zero-copy RFC 9000 §19, RFC 9221 (`DATAGRAM`), and Multipath frame codecs.

mod codec;
#[cfg(test)]
mod tests;

use crate::cid::ConnectionId;
use crate::state::StreamId;
use crate::varint::VarInt;

/// Maximum number of ACK ranges encoded in a single `#![no_std]` [`AckFrame`].
pub const MAX_ACK_RANGES: usize = 8;

/// Frame type identifiers (RFC 9000 §19, RFC 9221, draft-ietf-quic-multipath).
pub const FRAME_PADDING: u64 = 0x00;
/// PING frame type.
pub const FRAME_PING: u64 = 0x01;
/// ACK frame type (without ECN).
pub const FRAME_ACK: u64 = 0x02;
/// ACK frame type (with ECN counts).
pub const FRAME_ACK_ECN: u64 = 0x03;
/// RESET_STREAM frame type.
pub const FRAME_RESET_STREAM: u64 = 0x04;
/// STOP_SENDING frame type.
pub const FRAME_STOP_SENDING: u64 = 0x05;
/// CRYPTO frame type.
pub const FRAME_CRYPTO: u64 = 0x06;
/// NEW_TOKEN frame type (RFC 9000 §19.7).
pub const FRAME_NEW_TOKEN: u64 = 0x07;
/// STREAM frame base type (`0x08..=0x0f`).
pub const FRAME_STREAM_BASE: u64 = 0x08;
/// MAX_DATA frame type.
pub const FRAME_MAX_DATA: u64 = 0x10;
/// MAX_STREAM_DATA frame type.
pub const FRAME_MAX_STREAM_DATA: u64 = 0x11;
/// MAX_STREAMS (bidirectional) frame type.
pub const FRAME_MAX_STREAMS_BIDI: u64 = 0x12;
/// MAX_STREAMS (unidirectional) frame type.
pub const FRAME_MAX_STREAMS_UNI: u64 = 0x13;
/// DATA_BLOCKED frame type (RFC 9000 §19.12).
pub const FRAME_DATA_BLOCKED: u64 = 0x14;
/// STREAM_DATA_BLOCKED frame type (RFC 9000 §19.13).
pub const FRAME_STREAM_DATA_BLOCKED: u64 = 0x15;
/// STREAMS_BLOCKED (bidirectional) frame type (RFC 9000 §19.14).
pub const FRAME_STREAMS_BLOCKED_BIDI: u64 = 0x16;
/// STREAMS_BLOCKED (unidirectional) frame type (RFC 9000 §19.14).
pub const FRAME_STREAMS_BLOCKED_UNI: u64 = 0x17;
/// NEW_CONNECTION_ID frame type.
pub const FRAME_NEW_CONNECTION_ID: u64 = 0x18;
/// RETIRE_CONNECTION_ID frame type.
pub const FRAME_RETIRE_CONNECTION_ID: u64 = 0x19;
/// PATH_CHALLENGE frame type.
pub const FRAME_PATH_CHALLENGE: u64 = 0x1a;
/// PATH_RESPONSE frame type.
pub const FRAME_PATH_RESPONSE: u64 = 0x1b;
/// CONNECTION_CLOSE (transport error) frame type.
pub const FRAME_CONNECTION_CLOSE_TRANSPORT: u64 = 0x1c;
/// CONNECTION_CLOSE (application error) frame type.
pub const FRAME_CONNECTION_CLOSE_APP: u64 = 0x1d;
/// HANDSHAKE_DONE frame type.
pub const FRAME_HANDSHAKE_DONE: u64 = 0x1e;
/// IMMEDIATE_ACK frame type (`draft-ietf-quic-ack-frequency`).
pub const FRAME_IMMEDIATE_ACK: u64 = 0x1f;
/// ACK_FREQUENCY frame type (`draft-ietf-quic-ack-frequency`).
pub const FRAME_ACK_FREQUENCY: u64 = 0xaf;
/// RFC 9221 DATAGRAM frame (without explicit length).
pub const FRAME_DATAGRAM: u64 = 0x30;
/// RFC 9221 DATAGRAM frame (with explicit length).
pub const FRAME_DATAGRAM_LEN: u64 = 0x31;
/// draft-ietf-quic-multipath PATH_ACK frame without ECN.
pub const FRAME_PATH_ACK: u64 = 0x1522_8c00;
/// draft-ietf-quic-multipath PATH_ACK frame with ECN counts.
pub const FRAME_PATH_ACK_ECN: u64 = 0x1522_8c01;
/// draft-ietf-quic-multipath PATH_ABANDON frame.
pub const FRAME_PATH_ABANDON: u64 = 0x1522_8c05;
/// draft-ietf-quic-multipath PATH_STATUS_BACKUP frame.
pub const FRAME_PATH_STATUS_BACKUP: u64 = 0x1522_8c07;
/// draft-ietf-quic-multipath PATH_STATUS_AVAILABLE frame.
pub const FRAME_PATH_STATUS_AVAILABLE: u64 = 0x1522_8c08;

/// Inclusive packet number range `[start..=end]` inside an [`AckFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AckRange {
    /// Lowest acknowledged packet number in this range.
    pub start: u64,
    /// Highest acknowledged packet number in this range (inclusive).
    pub end: u64,
}

/// ECN codepoint counts carried by `ACK_ECN` (`0x03`) frames (RFC 9000 §19.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EcnCounts {
    /// Count of packets received with ECT(0).
    pub ect0: u64,
    /// Count of packets received with ECT(1).
    pub ect1: u64,
    /// Count of packets received with ECN-CE.
    pub ce: u64,
}

/// Fixed-capacity, zero-allocation decoded QUIC ACK frame.
///
/// Ranges are stored in descending order (`ranges[0].end == largest_acked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckFrame {
    /// Largest packet number acknowledged.
    pub largest_acked: u64,
    /// Encoded ACK delay (in units of $2^{\text{ack\_delay\_exponent}}$ microseconds).
    pub ack_delay: u64,
    /// Inclusive acknowledged packet number ranges, sorted descending.
    pub ranges: [AckRange; MAX_ACK_RANGES],
    /// Number of valid entries in `ranges` (`1..=MAX_ACK_RANGES`).
    pub range_count: usize,
    /// Optional ECN counts when frame type is `0x03`.
    pub ecn: Option<EcnCounts>,
}

impl AckFrame {
    /// Creates an [`AckFrame`] acknowledging a single inclusive range `[start..=end]`.
    #[must_use]
    pub const fn single_range(
        start: u64,
        end: u64,
        ack_delay: u64,
        ecn: Option<EcnCounts>,
    ) -> Self {
        let mut ranges = [AckRange { start: 0, end: 0 }; MAX_ACK_RANGES];
        ranges[0] = AckRange { start, end };
        Self {
            largest_acked: end,
            ack_delay,
            ranges,
            range_count: 1,
            ecn,
        }
    }

    /// Returns the slice of valid acknowledged ranges in descending order.
    #[must_use]
    pub fn active_ranges(&self) -> &[AckRange] {
        &self.ranges[..self.range_count]
    }

    /// Returns `true` if `pn` falls inside any acknowledged range of this frame.
    #[must_use]
    pub fn acknowledges(&self, pn: u64) -> bool {
        self.active_ranges()
            .iter()
            .any(|r| pn >= r.start && pn <= r.end)
    }
}

/// Zero-copy QUIC frame borrowing payload slices directly from the packet buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Frame<'a> {
    /// One or more contiguous PADDING (`0x00`) bytes.
    Padding(usize),
    /// PING (`0x01`) liveness / ACK-eliciting probe.
    Ping,
    /// ACK (`0x02` / `0x03`) frame.
    Ack(AckFrame),
    /// RESET_STREAM (`0x04`) abrupt stream termination.
    ResetStream {
        /// Target stream identifier.
        stream_id: StreamId,
        /// Application error code.
        error_code: VarInt,
        /// Final byte size sent on the stream.
        final_size: VarInt,
    },
    /// STOP_SENDING (`0x05`) request to abort peer's send side.
    StopSending {
        /// Target stream identifier.
        stream_id: StreamId,
        /// Application error code.
        error_code: VarInt,
    },
    /// CRYPTO (`0x06`) handshake stream data.
    Crypto {
        /// Byte offset within the crypto stream.
        offset: u64,
        /// Borrowed cryptographic handshake bytes.
        data: &'a [u8],
    },
    /// NEW_TOKEN (`0x07`) address validation token issued by server (RFC 9000 §19.7).
    NewToken(&'a [u8]),
    /// STREAM (`0x08..=0x0f`) reliable application stream data.
    Stream {
        /// Stream identifier.
        stream_id: StreamId,
        /// Byte offset within the stream.
        offset: u64,
        /// Whether this frame carries the FIN bit.
        fin: bool,
        /// Borrowed stream payload bytes.
        data: &'a [u8],
    },
    /// MAX_DATA (`0x10`) connection-level flow-control credit update.
    MaxData(VarInt),
    /// MAX_STREAM_DATA (`0x11`) stream-level flow-control credit update.
    MaxStreamData {
        /// Target stream identifier.
        stream_id: StreamId,
        /// New maximum byte offset.
        max_data: VarInt,
    },
    /// MAX_STREAMS (`0x12` / `0x13`) concurrency limit update.
    MaxStreams {
        /// Whether limit applies to bidirectional streams (vs unidirectional).
        bidirectional: bool,
        /// Maximum stream count.
        max_streams: VarInt,
    },
    /// DATA_BLOCKED (`0x14`) connection-level flow-control blocked signal (RFC 9000 §19.12).
    DataBlocked(VarInt),
    /// STREAM_DATA_BLOCKED (`0x15`) stream-level flow-control blocked signal (RFC 9000 §19.13).
    StreamDataBlocked {
        /// Blocked stream identifier.
        stream_id: StreamId,
        /// Stream data limit at which blocking occurred.
        max_stream_data: VarInt,
    },
    /// STREAMS_BLOCKED (`0x16` / `0x17`) stream concurrency blocked signal (RFC 9000 §19.14).
    StreamsBlocked {
        /// Whether blocked on bidirectional streams (vs unidirectional).
        bidirectional: bool,
        /// Stream count limit at which blocking occurred.
        max_streams: VarInt,
    },
    /// NEW_CONNECTION_ID (`0x18`) frame.
    NewConnectionId {
        /// Sequence number assigned to the CID.
        sequence: VarInt,
        /// Peers must retire CIDs with sequence strictly less than this value.
        retire_prior_to: VarInt,
        /// Newly issued Connection ID.
        cid: ConnectionId,
        /// 16-byte stateless reset token.
        reset_token: [u8; 16],
    },
    /// RETIRE_CONNECTION_ID (`0x19`) frame.
    RetireConnectionId(VarInt),
    /// PATH_CHALLENGE (`0x1a`) multipath validation probe.
    PathChallenge([u8; 8]),
    /// PATH_RESPONSE (`0x1b`) multipath validation reply.
    PathResponse([u8; 8]),
    /// CONNECTION_CLOSE (`0x1c` transport / `0x1d` application) frame.
    ConnectionClose {
        /// Error code (`u62`).
        error_code: VarInt,
        /// Triggering frame type (`Some` for transport close `0x1c`, `None` for app close `0x1d`).
        frame_type: Option<VarInt>,
        /// UTF-8 reason phrase bytes.
        reason: &'a [u8],
    },
    /// HANDSHAKE_DONE (`0x1e`) server confirmation frame.
    HandshakeDone,
    /// `draft-ietf-quic-ack-frequency` `IMMEDIATE_ACK` (`0x1f`) frame.
    ImmediateAck,
    /// `draft-ietf-quic-ack-frequency` `ACK_FREQUENCY` (`0xaf`) frame.
    AckFrequency {
        /// Monotonically increasing sequence number for ignoring reordered updates.
        sequence_number: VarInt,
        /// Maximum number of ACK-eliciting packets received before sending an ACK.
        ack_eliciting_threshold: VarInt,
        /// Requested maximum ACK delay in microseconds.
        request_max_ack_delay_us: VarInt,
        /// Out-of-order packet number gap triggering an immediate ACK (`0` disables).
        reordering_threshold: VarInt,
    },
    /// RFC 9221 unreliable DATAGRAM (`0x30` / `0x31`) frame.
    Datagram {
        /// Borrowed datagram payload.
        data: &'a [u8],
    },
    /// Multipath PATH_ACK frame acknowledging packets in a path-specific PN space.
    PathAck {
        /// Target path identifier.
        path_id: VarInt,
        /// Acknowledged packet ranges and optional ECN counts.
        ack: AckFrame,
    },
    /// Multipath PATH_ABANDON frame notifying peer that a path is being retired.
    PathAbandon {
        /// Path sequence / identifier being abandoned.
        path_id: VarInt,
        /// Reason error code.
        error_code: VarInt,
    },
    /// Multipath PATH_STATUS_BACKUP frame marking a path as standby.
    PathStatusBackup {
        /// Target path identifier.
        path_id: VarInt,
        /// Monotonic status sequence number.
        sequence: VarInt,
    },
    /// Multipath PATH_STATUS_AVAILABLE frame marking a path as active.
    PathStatusAvailable {
        /// Target path identifier.
        path_id: VarInt,
        /// Monotonic status sequence number.
        sequence: VarInt,
    },
}
