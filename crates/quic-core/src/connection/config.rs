//! Configuration, delivery mode, and event types for [`Connection`](super::Connection).

use quic_crypto::QuicVersion;

use crate::cc::DEFAULT_MSS;
use crate::cid::ConnectionId;
use crate::multipath::{PathId, PathScheduler};
use crate::recovery::PacketNumberSpace;
use crate::state::{Role, StreamId};
use crate::stream::{MAX_ACTIVE_STREAMS, STREAM_BUF_CAP};
use crate::transport_params::TransportParameters;
use crate::varint::VarInt;

/// Maximum payload bytes per inline `ConnectionEvent` chunk in `no_std` event-chunk mode.
pub const MAX_INLINE_PAYLOAD: usize = 256;

/// Maximum payload bytes for RFC 9221 `DATAGRAM` frames in pull-buffer mode (WebTransport / MASQUE).
pub const MAX_DATAGRAM_PAYLOAD: usize = 384;

/// QUIC encryption level for `CRYPTO` stream read/write operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoLevel {
    /// Initial encryption level (RFC 9001 §5.2).
    Initial = 0,
    /// Handshake encryption level.
    Handshake = 1,
    /// 1-RTT ApplicationData encryption level (e.g., `NewSessionTicket`).
    ApplicationData = 2,
}

impl CryptoLevel {
    /// Returns the array index (`0..3`) for this encryption level.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Converts a [`PacketNumberSpace`] to its matching [`CryptoLevel`].
    #[must_use]
    pub const fn from_space(space: PacketNumberSpace) -> Self {
        match space {
            PacketNumberSpace::Initial => Self::Initial,
            PacketNumberSpace::Handshake => Self::Handshake,
            PacketNumberSpace::ApplicationData => Self::ApplicationData,
        }
    }
}

/// Controls whether the connection uses built-in synthetic handshake markers (for unit/sim tests)
/// or an external TLS 1.3 engine (such as `quic-tls-rustls`) driving `CRYPTO` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMode {
    /// Built-in synthetic `CRYPTO` messages for deterministic transport-only simulations.
    #[default]
    BuiltInSynthetic,
    /// External TLS 1.3 state machine driving [`Connection::write_crypto`](super::Connection::write_crypto) / [`Connection::read_crypto`](super::Connection::read_crypto).
    ExternalTls,
}

/// Controls how received `STREAM` and `DATAGRAM` payloads are delivered to the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamDelivery {
    /// Lazily yields [`ConnectionEvent::StreamDataReceived`] and [`ConnectionEvent::DatagramReceived`]
    /// chunks directly from [`Connection::poll_event`](super::Connection::poll_event).
    #[default]
    EventChunks,
    /// Emits coalesced [`ConnectionEvent::StreamReadable`] / [`ConnectionEvent::DatagramReadable`]
    /// notifications so the caller pulls full slices via [`Connection::read_stream`](super::Connection::read_stream) / [`Connection::recv_datagram`](super::Connection::recv_datagram).
    PullBuffer,
}

/// Configuration for initializing a Sans-I/O [`Connection`](super::Connection).
#[derive(Debug, Clone, Copy)]
pub struct ConnectionConfig {
    /// Endpoint role (Client or Server).
    pub role: Role,
    /// QUIC wire version (v1 or v2).
    pub version: QuicVersion,
    /// Local Connection ID chosen by this endpoint.
    pub local_cid: ConnectionId,
    /// Remote Connection ID (for Client, the initial DCID used to derive Initial keys).
    pub remote_cid: ConnectionId,
    /// Multipath packet scheduling policy.
    pub path_scheduler: PathScheduler,
    /// Maximum datagram size (defaults to 1200 bytes).
    pub max_datagram_size: usize,
    /// Consecutive PTOs on an active path before automatically marking it abandoned when
    /// another validated path exists.
    pub failover_pto_threshold: u32,
    /// Handshake TLS integration mode.
    pub tls_mode: TlsMode,
    /// Stream and datagram delivery mode.
    pub stream_delivery: StreamDelivery,
    /// Maximum accepted RFC 9221 `DATAGRAM` payload length (defaults to [`MAX_INLINE_PAYLOAD`];
    /// may be raised up to [`MAX_DATAGRAM_PAYLOAD`] in [`StreamDelivery::PullBuffer`] mode).
    pub max_datagram_payload: usize,
    /// Local QUIC transport parameters advertised to the peer and enforced on RX.
    pub local_transport_params: TransportParameters,
}

impl ConnectionConfig {
    /// Creates a baseline configuration with RFC 9000 defaults.
    #[must_use]
    pub fn new(
        role: Role,
        version: QuicVersion,
        local_cid: ConnectionId,
        remote_cid: ConnectionId,
    ) -> Self {
        let local_transport_params = TransportParameters {
            initial_max_data: (STREAM_BUF_CAP as u64) * 4,
            initial_max_stream_data_bidi_local: STREAM_BUF_CAP as u64,
            initial_max_stream_data_bidi_remote: STREAM_BUF_CAP as u64,
            initial_max_stream_data_uni: STREAM_BUF_CAP as u64,
            initial_max_streams_bidi: MAX_ACTIVE_STREAMS as u64,
            initial_max_streams_uni: MAX_ACTIVE_STREAMS as u64,
            initial_source_connection_id: Some(local_cid),
            max_datagram_frame_size: Some(MAX_INLINE_PAYLOAD as u64),
            ..TransportParameters::default()
        };

        Self {
            role,
            version,
            local_cid,
            remote_cid,
            path_scheduler: PathScheduler::MinRtt,
            max_datagram_size: DEFAULT_MSS as usize,
            failover_pto_threshold: 3,
            tls_mode: TlsMode::BuiltInSynthetic,
            stream_delivery: StreamDelivery::EventChunks,
            max_datagram_payload: MAX_INLINE_PAYLOAD,
            local_transport_params,
        }
    }

    /// Configures this connection for external TLS 1.3 (`quic-tls-rustls`) and pull-buffer
    /// stream/datagram delivery (suitable for HTTP/3, WebTransport, and MASQUE).
    #[must_use]
    pub fn with_external_tls(mut self) -> Self {
        self.tls_mode = TlsMode::ExternalTls;
        self.stream_delivery = StreamDelivery::PullBuffer;
        self.max_datagram_payload = MAX_DATAGRAM_PAYLOAD;
        self.local_transport_params.max_datagram_frame_size = Some(MAX_DATAGRAM_PAYLOAD as u64);
        self
    }
}

/// Application-observable events produced by [`Connection::poll_event`](super::Connection::poll_event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionEvent {
    /// Connection transitioned into [`ConnectionState::Established`](crate::state::ConnectionState::Established).
    Established,
    /// Ordered TLS handshake bytes are available to read via [`Connection::read_crypto`](super::Connection::read_crypto).
    CryptoReadable(CryptoLevel),
    /// Received an unreliable RFC 9221 `DATAGRAM` payload (in [`StreamDelivery::EventChunks`] mode).
    DatagramReceived {
        /// Path on which the datagram arrived.
        path_id: PathId,
        /// Payload bytes (valid slice is `&payload[..len]`).
        payload: [u8; MAX_INLINE_PAYLOAD],
        /// Payload length in bytes.
        len: usize,
    },
    /// One or more RFC 9221 `DATAGRAM` payloads are ready via [`Connection::recv_datagram`](super::Connection::recv_datagram)
    /// (in [`StreamDelivery::PullBuffer`] mode).
    DatagramReadable,
    /// Received ordered reliable `STREAM` data (in [`StreamDelivery::EventChunks`] mode).
    StreamDataReceived {
        /// Target stream identifier.
        stream_id: StreamId,
        /// Stream byte offset.
        offset: u64,
        /// Whether FIN bit was set on the final byte of this chunk.
        fin: bool,
        /// Payload bytes (valid slice is `&payload[..len]`).
        payload: [u8; MAX_INLINE_PAYLOAD],
        /// Payload length in bytes.
        len: usize,
    },
    /// Ordered `STREAM` bytes or `FIN` are ready to pull via [`Connection::read_stream`](super::Connection::read_stream)
    /// (in [`StreamDelivery::PullBuffer`] mode).
    StreamReadable(StreamId),
    /// Peer abruptly reset its send side of `stream_id` with `RESET_STREAM`.
    StreamReset {
        /// Reset stream identifier.
        stream_id: StreamId,
        /// Peer application error code.
        error_code: VarInt,
    },
    /// Peer requested this endpoint stop sending on `stream_id` via `STOP_SENDING`.
    StopSending {
        /// Target stream identifier.
        stream_id: StreamId,
        /// Peer application error code.
        error_code: VarInt,
    },
    /// A multipath path completed `PATH_CHALLENGE`/`PATH_RESPONSE` validation.
    PathValidated(PathId),
    /// A multipath path was abandoned (locally on failover or by peer `PATH_ABANDON`).
    PathAbandoned {
        /// Abandoned path ID.
        path_id: PathId,
        /// Reason code.
        error_code: VarInt,
    },
    /// 1-RTT key phase rotated cleanly.
    KeyPhaseUpdated {
        /// New active key phase bit.
        key_phase: bool,
    },
    /// Peer sent `CONNECTION_CLOSE` or draining completed.
    Closed {
        /// Transport or application error code.
        error_code: VarInt,
    },
}

#[derive(Debug, Clone, Copy)]
pub(super) struct QueuedDatagram {
    pub(super) path_hint: Option<PathId>,
    pub(super) data: [u8; MAX_DATAGRAM_PAYLOAD],
    pub(super) len: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ReceivedDatagram {
    pub(super) path_id: PathId,
    pub(super) data: [u8; MAX_DATAGRAM_PAYLOAD],
    pub(super) len: usize,
}
