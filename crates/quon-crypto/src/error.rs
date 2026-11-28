//! Error types for QUIC cryptographic operations.

use core::fmt;

/// Errors returned by QUIC cryptographic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// AEAD encryption failed.
    EncryptFailed,
    /// AEAD decryption or authentication tag verification failed.
    DecryptFailed,
    /// HKDF expansion failed due to an invalid label or output length.
    KeyDerivationFailed,
    /// Header protection buffer is too short for the packet number or sample.
    InvalidHeaderLength,
    /// Packet number length decoded from header was outside `1..=4`.
    InvalidPacketNumberLength,
    /// Retry integrity tag did not match the expected value.
    InvalidRetryTag,
    /// Traffic secret or key length does not match the selected cipher suite.
    InvalidKeyLength,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptFailed => f.write_str("packet encryption failed"),
            Self::DecryptFailed => f.write_str("packet decryption or authentication failed"),
            Self::KeyDerivationFailed => f.write_str("hkdf key derivation failed"),
            Self::InvalidHeaderLength => f.write_str("packet header too short for protection"),
            Self::InvalidPacketNumberLength => f.write_str("packet number length out of range"),
            Self::InvalidRetryTag => f.write_str("retry integrity tag mismatch"),
            Self::InvalidKeyLength => f.write_str("secret or key length does not match suite"),
        }
    }
}

impl core::error::Error for CryptoError {}
