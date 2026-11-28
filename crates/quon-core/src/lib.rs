//! Strict `#![no_std]` Sans-I/O QUIC protocol core.
//!
//! Built with zero heap allocation (`no_std`, no `alloc`) and zero `unsafe` code:
//! - [`varint`]: RFC 9000 §16 62-bit variable-length integers and zero-copy cursors.
//! - [`cid`]: Stack-allocated QUIC Connection IDs (`0..=20` bytes).
//! - [`packet`]: RFC 9000/9369 v1 & v2 header codecs, packet number reconstruction,
//!   and in-place AEAD + header protection seal/open.
//! - [`frame`]: Zero-copy RFC 9000, RFC 9221 (`DATAGRAM`), and multipath frame codecs.
//! - [`state`]: Explicit, illegal-state-unrepresentable connection and stream state machines.
//! - [`recovery`]: RFC 9002 RTT estimation and fixed-capacity loss detection.
//! - [`cc`]: Pluggable congestion control and explicit BBRv3 state machine with `SO_TXTIME` pacing.
//! - [`multipath`]: First-class multipath path table, validation, anti-amplification, and schedulers.
//! - [`stream`]: Fixed-capacity sliding-window `CRYPTO`/`STREAM` retransmission & reassembly buffers.
//! - [`transport_params`]: RFC 9000 §18, RFC 9221, and multipath transport parameter codec.
//! - [`connection`]: Completion-first Sans-I/O connection engine operating directly on `quon-buf` slabs.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod cc;
pub mod cid;
pub mod connection;
pub mod error;
pub mod frame;
pub mod multipath;
pub mod packet;
pub mod packet_special;
pub mod pmtud;
pub mod qlog;
pub mod recovery;
pub mod state;
pub mod stream;
pub mod transport_params;
pub mod varint;

pub use cc::{BbrPhase, BbrV3, CongestionController, Cubic, ProbeBwCycle};
pub use cid::ConnectionId;
pub use connection::{
    Connection, ConnectionConfig, ConnectionEvent, CryptoLevel, MAX_DATAGRAM_PAYLOAD,
    MAX_INLINE_PAYLOAD, MAX_PEER_RESET_TOKENS, PooledDatagram, StreamDelivery, TlsMode,
};
pub use error::CoreError;
pub use frame::{AckFrame, AckRange, EcnCounts, Frame};
pub use multipath::{PathContext, PathId, PathScheduler, PathState, PathStats, PathTable};
pub use packet::{LongHeader, LongPacketType, PacketHeader, ShortHeader};
pub use packet_special::{
    MAX_RETRY_TOKEN_LEN, MIN_STATELESS_RESET_LEN, RetryPacket, RetryTokenCodec, ValidatedToken,
    VersionNegotiationPacket, detect_stateless_reset, encode_retry_packet, encode_stateless_reset,
    encode_version_negotiation, parse_and_verify_retry_packet, parse_version_negotiation,
};
pub use pmtud::{BASE_PMTU, Dplpmtud, PmtudState};
pub use qlog::{ConnectionMetrics, NoopQlogSink, QlogEvent, QlogSink};
pub use recovery::{AckOutcome, PacketNumberSpace, RttEstimator, SentPacketTracker};
pub use state::{
    ConnectionState, RecvStreamState, Role, SendStreamState, StreamDirection, StreamId,
};
pub use transport_params::TransportParameters;
pub use varint::{BufReader, BufWriter, VarInt};
