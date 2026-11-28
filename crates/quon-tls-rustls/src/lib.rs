//! Pure-Rust TLS 1.3 QUIC handshake integration for [`quon-core`](quon_core).
//!
//! Combines `rustls::quic` with `rustls-pure` (TLS 1.3 key exchange, post-quantum X25519MLKEM768,
//! ECDSA/Ed25519 signatures and WebPKI verification) and [`quon-crypto`](quon_crypto) (RFC 9001/9369
//! QUIC packet and header protection) with **zero C, assembly, or BoringSSL dependencies**.

mod provider;
mod session;

#[cfg(any(test, feature = "test-util"))]
pub mod test_certs;

#[cfg(feature = "hw-crypto")]
pub use provider::{
    hardware_accelerated_quic_provider, hardware_accelerated_quic_provider_for_suite,
};
pub use provider::{pure_rust_quic_provider, pure_rust_quic_provider_for_suite};
pub use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
pub use rustls::{ClientConfig, RootCertStore, ServerConfig};
pub use session::{HandshakeStatus, TlsError, TlsSession};
