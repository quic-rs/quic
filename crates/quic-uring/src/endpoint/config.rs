//! Configuration, handle, event, and error types for [`Endpoint`](super::Endpoint).

use std::fmt;
use std::net::SocketAddr;

use quic_core::{CoreError, StreamId, VarInt};
use quic_crypto::QuicVersion;
use quic_lb::LbConfig;
use quic_tls_rustls::TlsError;

use crate::{IoConfig, IoError};

/// Opaque handle identifying a connection owned by a single-core [`Endpoint`](super::Endpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnHandle(pub(super) u64);

impl ConnHandle {
    /// Returns the raw numeric identifier for this connection handle.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Memory and throughput profile applied to connections created by an [`Endpoint`](super::Endpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionProfile {
    /// Server/client high-throughput profile (`256 KiB` stream windows, `256` streams, `1450 B` datagrams).
    HighThroughput,
    /// Compact low-memory profile (`400 B` stream windows, `9` streams, `384 B` datagrams).
    Compact,
}

/// Configuration for a per-core multi-connection [`Endpoint`](super::Endpoint).
#[derive(Debug, Clone)]
pub struct EndpointConfig {
    /// Underlying UDP socket & completion-ring I/O configuration.
    pub io: IoConfig,
    /// Preferred QUIC wire version (`V1` or `V2`).
    pub version: QuicVersion,
    /// Connection buffer/window sizing profile.
    pub profile: ConnectionProfile,
    /// Maximum concurrent active connections managed by this shard.
    pub max_connections: usize,
    /// Optional 32-byte secret enabling stateless RFC 9000 `Retry` address validation on servers.
    pub retry_secret: Option<[u8; 32]>,
    /// 32-byte secret used to derive deterministic RFC 9000 §10.3 stateless reset tokens.
    pub stateless_reset_secret: [u8; 32],
    /// Optional QUIC-LB configuration installed on the underlying [`CoreWorker`](crate::CoreWorker).
    pub lb_config: Option<LbConfig>,
    /// Thread-per-core shard index (`0..num_cores`).
    pub core_id: u32,
    /// Total number of thread-per-core shards sharing this UDP port.
    pub num_cores: u32,
    /// Length in bytes of locally generated Connection IDs (`1..=20`, default `8`).
    pub local_cid_len: usize,
}

impl EndpointConfig {
    /// Creates an [`EndpointConfig`] bound to `bind_addr` with production high-throughput defaults.
    #[must_use]
    pub fn new(bind_addr: SocketAddr) -> Self {
        Self {
            io: IoConfig::new(bind_addr),
            version: QuicVersion::V1,
            profile: ConnectionProfile::HighThroughput,
            max_connections: 1024,
            retry_secret: None,
            stateless_reset_secret: [0x5a; 32],
            lb_config: None,
            core_id: 0,
            num_cores: 1,
            local_cid_len: 8,
        }
    }

    /// Enables stateless RFC 9000 `Retry` address validation using `secret`.
    #[must_use]
    pub const fn with_retry_secret(mut self, secret: [u8; 32]) -> Self {
        self.retry_secret = Some(secret);
        self
    }

    /// Sets the preferred QUIC version (`V1` or `V2`).
    #[must_use]
    pub const fn with_version(mut self, version: QuicVersion) -> Self {
        self.version = version;
        self
    }
}

/// Application-facing events emitted by [`Endpoint::poll_event`](super::Endpoint::poll_event).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointEvent {
    /// Server accepted a new inbound connection and completed its TLS 1.3 handshake.
    Accepted {
        /// Handle of the newly established connection.
        conn: ConnHandle,
        /// Remote peer UDP address.
        remote: SocketAddr,
    },
    /// Client outbound connection completed its TLS 1.3 handshake.
    Connected {
        /// Handle of the established connection.
        conn: ConnHandle,
    },
    /// Ordered stream bytes or `FIN` are available to pull via [`Endpoint::read_stream`](super::Endpoint::read_stream).
    StreamReadable {
        /// Target connection handle.
        conn: ConnHandle,
        /// Readable QUIC stream ID.
        stream_id: StreamId,
    },
    /// Peer reset its send side of `stream_id`.
    StreamReset {
        /// Target connection handle.
        conn: ConnHandle,
        /// Reset stream ID.
        stream_id: StreamId,
        /// Application error code.
        error_code: VarInt,
    },
    /// Peer requested we stop sending on `stream_id`.
    StopSending {
        /// Target connection handle.
        conn: ConnHandle,
        /// Target stream ID.
        stream_id: StreamId,
        /// Application error code.
        error_code: VarInt,
    },
    /// Received an unreliable RFC 9221 `DATAGRAM` payload.
    DatagramReceived {
        /// Source connection handle.
        conn: ConnHandle,
        /// Datagram payload bytes.
        data: Vec<u8>,
    },
    /// Peer migrated to a new remote UDP socket address.
    Migrated {
        /// Migrated connection handle.
        conn: ConnHandle,
        /// New remote UDP address.
        remote: SocketAddr,
    },
    /// Client received a `NEW_TOKEN` address validation token from the server.
    NewToken {
        /// Connection handle.
        conn: ConnHandle,
        /// Opaque token bytes.
        token: Vec<u8>,
    },
    /// Connection closed or finished draining and was removed from the active table.
    Closed {
        /// Closed connection handle.
        conn: ConnHandle,
        /// Transport or application error code.
        error_code: VarInt,
    },
}

/// Errors returned by [`Endpoint`](super::Endpoint) operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum EndpointError {
    /// Underlying UDP / completion-ring I/O error.
    Io(IoError),
    /// Sans-I/O QUIC protocol error.
    Core(CoreError),
    /// TLS 1.3 handshake error.
    Tls(TlsError),
    /// Provided [`ConnHandle`] does not refer to an active connection.
    UnknownConnection,
    /// Endpoint reached `max_connections`.
    MaxConnectionsReached,
    /// Attempted client connect or server accept without matching TLS configuration.
    MissingTlsConfig,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "endpoint io error: {e}"),
            Self::Core(e) => write!(f, "endpoint core error: {e}"),
            Self::Tls(e) => write!(f, "endpoint tls error: {e}"),
            Self::UnknownConnection => f.write_str("unknown connection handle"),
            Self::MaxConnectionsReached => f.write_str("maximum active connections reached"),
            Self::MissingTlsConfig => f.write_str("missing tls configuration for role"),
        }
    }
}

impl std::error::Error for EndpointError {}

impl From<IoError> for EndpointError {
    fn from(value: IoError) -> Self {
        Self::Io(value)
    }
}

impl From<CoreError> for EndpointError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<TlsError> for EndpointError {
    fn from(value: TlsError) -> Self {
        Self::Tls(value)
    }
}
