//! Pure-Rust `#![no_std]` QUIC v1 (RFC 9001) and QUIC v2 (RFC 9369) cryptography.
//!
//! Eliminates C/BoringSSL build dependencies while maintaining strict `#![no_std]`
//! compatibility (zero `alloc`, zero `unsafe`) for embedded, kernel, WASM, and
//! high-throughput server workloads.
//!
//! Provided primitives:
//! - RFC 9001 §5.1–5.2 & RFC 9369 §3.3 Initial secret derivation (`derive_initial_keys`).
//! - RFC 9001 §5.3 & §6 AEAD packet protection (`PacketKey`, AES-128-GCM and ChaCha20-Poly1305)
//!   and key-phase rotation (`TrafficSecret::next_secret`).
//! - RFC 9001 §5.4 header protection (`HeaderProtectionKey`, AES-128-ECB and ChaCha20).
//! - RFC 9001 §5.8 & RFC 9369 §3.3.3 Retry integrity tag computation and verification.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod aead;
mod error;
mod hp;
mod kdf;
mod retry;

pub use aead::{AEAD_TAG_LEN, PacketKey, is_hw_crypto_cpu_supported};
pub use error::CryptoError;
pub use hp::{HEADER_SAMPLE_LEN, HeaderProtectionKey, apply_hp, remove_hp};
pub use kdf::{
    CipherSuite, InitialKeyPair, KeySet, QuicVersion, TrafficSecret, compute_token_mac,
    derive_initial_keys, derive_stateless_reset_token, hkdf_expand_label, hkdf_expand_label_sha384,
};
pub use retry::{RETRY_TAG_LEN, compute_retry_integrity_tag, verify_retry_integrity_tag};
