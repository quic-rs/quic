//! Configuration, delivery mode, and event types for [`Connection`](super::Connection).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use quon_crypto::QuicVersion;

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
/// or an external TLS 1.3 engine (such as `quon-tls-rustls`) driving `CRYPTO` streams.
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
    /// may be raised up to [`MAX_DATAGRAM_PAYLOAD`] in zero-`alloc` `no_std`, or up to full MTU
    /// `1280`–`1500+` bytes when the `alloc` feature is enabled).
    pub max_datagram_payload: usize,
    /// Per-stream sliding buffer capacity in bytes (defaults to [`STREAM_BUF_CAP`] = 400 B for
    /// zero-`alloc` `no_std`; configurable to `64 KiB+` when `alloc` is enabled).
    pub stream_buf_capacity: usize,
    /// Maximum concurrent active QUIC streams (defaults to [`MAX_ACTIVE_STREAMS`] = 9 for
    /// zero-`alloc` `no_std`; configurable to hundreds/thousands when `alloc` is enabled).
    pub max_active_streams: usize,
    /// Maximum queued outbound datagrams awaiting transmission.
    pub max_tx_datagrams: usize,
    /// Maximum queued inbound datagrams awaiting `recv_datagram` in `PullBuffer` mode.
    pub max_rx_datagrams: usize,
    /// Local QUIC transport parameters advertised to the peer and enforced on RX.
    pub local_transport_params: TransportParameters,
    /// Optional address-validation token (from a previous `NEW_TOKEN`) sent in client Initial packets.
    pub initial_token: [u8; crate::packet_special::MAX_RETRY_TOKEN_LEN],
    /// Valid prefix length of `initial_token`.
    pub initial_token_len: u8,
    /// Enable active RFC 8899 DPLPMTUD MTU probing (default `false` in compact mode, `true` in high-throughput).
    pub enable_pmtud: bool,
    /// Automatically negotiate `draft-ietf-quic-ack-frequency` once peer transport parameters
    /// Advertise `min_ack_delay` (default `false` in compact mode, `true` in high-throughput).
    pub enable_ack_frequency: bool,
    /// Maximum unacknowledged 1-RTT packets tracked per path (`0` defaults to the compile-time
    /// `MAX_INFLIGHT` type parameter; set to `4096` by [`Self::with_high_throughput_profile`]).
    /// Clamped to `MAX_INFLIGHT` in zero-`alloc` `#![no_std]` builds.
    pub max_inflight_packets: usize,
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
            stream_buf_capacity: STREAM_BUF_CAP,
            max_active_streams: MAX_ACTIVE_STREAMS,
            max_tx_datagrams: 8,
            max_rx_datagrams: 2,
            local_transport_params,
            initial_token: [0u8; crate::packet_special::MAX_RETRY_TOKEN_LEN],
            initial_token_len: 0,
            enable_pmtud: false,
            enable_ack_frequency: false,
            max_inflight_packets: 0,
        }
    }

    /// Configures this connection for external TLS 1.3 (`quon-tls-rustls`) and pull-buffer
    /// stream/datagram delivery (suitable for HTTP/3, WebTransport, and MASQUE).
    #[must_use]
    pub fn with_external_tls(mut self) -> Self {
        self.tls_mode = TlsMode::ExternalTls;
        self.stream_delivery = StreamDelivery::PullBuffer;
        self.max_datagram_payload = MAX_DATAGRAM_PAYLOAD;
        self.local_transport_params.max_datagram_frame_size = Some(MAX_DATAGRAM_PAYLOAD as u64);
        self
    }

    /// Configures a high-throughput server/client profile with large sliding stream windows
    /// (`256 KiB`), high concurrent stream limits (`256`), `draft-ietf-quic-ack-frequency`
    /// negotiation (`min_ack_delay = 1 ms`), and full-MTU (`1450 B`) WebTransport / MASQUE
    /// datagrams without capsule fallback.
    ///
    /// In zero-`alloc` `#![no_std]` builds, effective capacities clamp cleanly to the compile-time
    /// embedded bounds (`STREAM_BUF_CAP`, `MAX_ACTIVE_STREAMS`, `MAX_DATAGRAM_PAYLOAD`).
    #[must_use]
    pub fn with_high_throughput_profile(mut self) -> Self {
        self.stream_delivery = StreamDelivery::PullBuffer;
        self.stream_buf_capacity = 262_144;
        self.max_active_streams = 256;
        self.max_datagram_payload = 1450;
        self.max_datagram_size = 1472;
        self.max_tx_datagrams = 64;
        self.max_rx_datagrams = 64;
        let eff_buf = self.effective_stream_buf_capacity() as u64;
        let eff_streams = self.effective_max_active_streams() as u64;
        let eff_dgram = self.effective_max_datagram_payload() as u64;
        self.local_transport_params.max_udp_payload_size = 1472;
        self.local_transport_params.initial_max_data = eff_buf.saturating_mul(16);
        self.local_transport_params
            .initial_max_stream_data_bidi_local = eff_buf;
        self.local_transport_params
            .initial_max_stream_data_bidi_remote = eff_buf;
        self.local_transport_params.initial_max_stream_data_uni = eff_buf;
        self.local_transport_params.initial_max_streams_bidi = eff_streams;
        self.local_transport_params.initial_max_streams_uni = eff_streams;
        self.local_transport_params.max_datagram_frame_size = Some(eff_dgram);
        self.local_transport_params.min_ack_delay_us = Some(1_000);
        self.enable_ack_frequency = true;
        self.max_inflight_packets = 4096;
        self
    }

    /// Configures an initial address-validation token (received from a prior `NEW_TOKEN` frame)
    /// to include in the client's Initial packets.
    #[must_use]
    pub fn with_initial_token(mut self, token: &[u8]) -> Self {
        let len = token.len().min(crate::packet_special::MAX_RETRY_TOKEN_LEN);
        self.initial_token[..len].copy_from_slice(&token[..len]);
        self.initial_token_len = len as u8;
        self
    }

    /// Enables or disables `draft-ietf-quic-ack-frequency` negotiation.
    #[must_use]
    pub const fn with_max_inflight_packets(mut self, max_inflight: usize) -> Self {
        self.max_inflight_packets = if max_inflight == 0 { 1 } else { max_inflight };
        self
    }

    /// Enables or disables active RFC 8899 DPLPMTUD MTU probing.
    #[must_use]
    pub const fn with_pmtud(mut self, enabled: bool) -> Self {
        self.enable_pmtud = enabled;
        self
    }

    /// Sets the per-stream sliding buffer capacity (clamped to [`STREAM_BUF_CAP`] without `alloc`)
    /// and updates local initial stream/connection flow-control windows accordingly.
    #[must_use]
    pub fn with_stream_buf_capacity(mut self, capacity: usize) -> Self {
        self.stream_buf_capacity = capacity.max(1);
        let eff = self.effective_stream_buf_capacity() as u64;
        self.local_transport_params
            .initial_max_stream_data_bidi_local = eff;
        self.local_transport_params
            .initial_max_stream_data_bidi_remote = eff;
        self.local_transport_params.initial_max_stream_data_uni = eff;
        if self.local_transport_params.initial_max_data < eff.saturating_mul(4) {
            self.local_transport_params.initial_max_data = eff.saturating_mul(4);
        }
        self
    }

    /// Sets the maximum concurrent active stream count (clamped to [`MAX_ACTIVE_STREAMS`] without
    /// `alloc`) and updates local `initial_max_streams_*` transport parameters.
    #[must_use]
    pub fn with_max_active_streams(mut self, max_streams: usize) -> Self {
        self.max_active_streams = max_streams.max(1);
        let eff = self.effective_max_active_streams() as u64;
        self.local_transport_params.initial_max_streams_bidi = eff;
        self.local_transport_params.initial_max_streams_uni = eff;
        self
    }

    /// Sets the maximum accepted/transmitted RFC 9221 `DATAGRAM` payload size (clamped to
    /// [`MAX_DATAGRAM_PAYLOAD`] without `alloc`, or `65_535` with `alloc`) and updates
    /// `max_datagram_frame_size` in local transport parameters.
    #[must_use]
    pub fn with_max_datagram_payload(mut self, max_payload: usize) -> Self {
        self.max_datagram_payload = max_payload;
        let eff = self.effective_max_datagram_payload();
        self.local_transport_params.max_datagram_frame_size = Some(eff as u64);
        if eff + 48 > self.max_datagram_size {
            self.max_datagram_size = eff + 48;
        }
        self
    }

    /// Effective per-stream sliding buffer capacity honoring the active feature set.
    #[must_use]
    pub const fn effective_stream_buf_capacity(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            if self.stream_buf_capacity < STREAM_BUF_CAP {
                self.stream_buf_capacity
            } else {
                STREAM_BUF_CAP
            }
        }
        #[cfg(feature = "alloc")]
        {
            if self.stream_buf_capacity == 0 {
                STREAM_BUF_CAP
            } else {
                self.stream_buf_capacity
            }
        }
    }

    /// Effective concurrent active stream capacity honoring the active feature set.
    #[must_use]
    pub const fn effective_max_active_streams(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            if self.max_active_streams < MAX_ACTIVE_STREAMS {
                self.max_active_streams
            } else {
                MAX_ACTIVE_STREAMS
            }
        }
        #[cfg(feature = "alloc")]
        {
            if self.max_active_streams == 0 {
                MAX_ACTIVE_STREAMS
            } else {
                self.max_active_streams
            }
        }
    }

    /// Effective maximum RFC 9221 `DATAGRAM` payload size honoring the active feature set.
    #[must_use]
    pub const fn effective_max_datagram_payload(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            if self.max_datagram_payload < MAX_DATAGRAM_PAYLOAD {
                self.max_datagram_payload
            } else {
                MAX_DATAGRAM_PAYLOAD
            }
        }
        #[cfg(feature = "alloc")]
        {
            if self.max_datagram_payload > 65_535 {
                65_535
            } else {
                self.max_datagram_payload
            }
        }
    }

    /// Effective per-path 1-RTT in-flight packet tracking capacity honoring the active feature set.
    #[must_use]
    pub const fn effective_max_inflight<const MAX_INFLIGHT: usize>(&self) -> usize {
        #[cfg(not(feature = "alloc"))]
        {
            if self.max_inflight_packets > 0 && self.max_inflight_packets < MAX_INFLIGHT {
                self.max_inflight_packets
            } else {
                MAX_INFLIGHT
            }
        }
        #[cfg(feature = "alloc")]
        {
            if self.max_inflight_packets == 0 {
                MAX_INFLIGHT
            } else {
                self.max_inflight_packets
            }
        }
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
    /// Peer retired one of our locally-issued Connection IDs (`RETIRE_CONNECTION_ID`).
    LocalCidRetired {
        /// Retired sequence number.
        sequence: u64,
        /// Retired Connection ID (routers/endpoints should remove this entry from their CID map).
        cid: ConnectionId,
    },
    /// Client received and verified a server `Retry` packet and restarted Initial with the Retry token.
    RetryReceived,
    /// Client received a server `VersionNegotiation` packet and switched to `version`.
    VersionNegotiated(QuicVersion),
    /// Client received a `NEW_TOKEN` address validation token (retrieve via `Connection::last_new_token`).
    NewTokenReceived,
}

#[derive(Debug, Clone)]
pub(super) struct QueuedDatagram {
    pub(super) path_hint: Option<PathId>,
    #[cfg(not(feature = "alloc"))]
    data: [u8; MAX_DATAGRAM_PAYLOAD],
    #[cfg(not(feature = "alloc"))]
    len: usize,
    #[cfg(feature = "alloc")]
    data: Vec<u8>,
}

impl QueuedDatagram {
    pub(super) fn from_slice(path_hint: Option<PathId>, src: &[u8]) -> Self {
        #[cfg(not(feature = "alloc"))]
        {
            let mut data = [0u8; MAX_DATAGRAM_PAYLOAD];
            let len = src.len().min(MAX_DATAGRAM_PAYLOAD);
            data[..len].copy_from_slice(&src[..len]);
            Self {
                path_hint,
                data,
                len,
            }
        }
        #[cfg(feature = "alloc")]
        {
            Self {
                path_hint,
                data: src.to_vec(),
            }
        }
    }

    #[must_use]
    pub(super) fn as_slice(&self) -> &[u8] {
        #[cfg(not(feature = "alloc"))]
        {
            &self.data[..self.len]
        }
        #[cfg(feature = "alloc")]
        {
            &self.data
        }
    }

    #[must_use]
    pub(super) fn len(&self) -> usize {
        self.as_slice().len()
    }
}

#[derive(Debug, Clone)]
pub(super) struct ReceivedDatagram {
    pub(super) path_id: PathId,
    #[cfg(not(feature = "alloc"))]
    data: [u8; MAX_DATAGRAM_PAYLOAD],
    #[cfg(not(feature = "alloc"))]
    len: usize,
    #[cfg(feature = "alloc")]
    data: Vec<u8>,
}

impl ReceivedDatagram {
    pub(super) fn from_slice(path_id: PathId, src: &[u8]) -> Self {
        #[cfg(not(feature = "alloc"))]
        {
            let mut data = [0u8; MAX_DATAGRAM_PAYLOAD];
            let len = src.len().min(MAX_DATAGRAM_PAYLOAD);
            data[..len].copy_from_slice(&src[..len]);
            Self { path_id, data, len }
        }
        #[cfg(feature = "alloc")]
        {
            Self {
                path_id,
                data: src.to_vec(),
            }
        }
    }

    #[must_use]
    pub(super) fn as_slice(&self) -> &[u8] {
        #[cfg(not(feature = "alloc"))]
        {
            &self.data[..self.len]
        }
        #[cfg(feature = "alloc")]
        {
            &self.data
        }
    }
}
