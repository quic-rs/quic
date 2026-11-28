//! Quon — pure-Rust layered QUIC stack (`#![no_std]` core through `io_uring`/IOCP/Tokio,
//! HTTP/3, WebTransport, and MASQUE).
//!
//! Disable default features (`default-features = false`) for strict zero-allocation `#![no_std]`
//! builds targeting embedded MCUs or WASM, or keep default features for full Tokio async I/O,
//! Linux `io_uring`, TLS 1.3, HTTP/3, WebTransport, and MASQUE support.

#![no_std]

pub use quon_buf as buf;
pub use quon_core as core;
pub use quon_crypto as crypto;
#[cfg(feature = "h3")]
pub use quon_h3 as h3;
pub use quon_lb as lb;
#[cfg(feature = "masque")]
pub use quon_masque as masque;
#[cfg(feature = "tls-rustls")]
pub use quon_tls_rustls as tls;
#[cfg(feature = "tokio")]
pub use quon_tokio as tokio;
#[cfg(feature = "uring")]
pub use quon_uring as uring;
#[cfg(feature = "wt")]
pub use quon_wt as wt;

pub use quon_buf::SlabPool;
pub use quon_core::{
    BbrV3, CongestionController, Connection, ConnectionConfig, ConnectionEvent, ConnectionId,
    ConnectionState, Cubic, PathId, Role, StreamDirection, StreamId,
};
#[cfg(feature = "tokio")]
pub use quon_tokio::{QuicConnection, QuicEndpoint, RecvStream, SendStream, TokioQuicError};
