//! RFC 9001 §5.8 & RFC 9369 §3.3.3 Retry Integrity Tag computation and verification.

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, KeyInit};

use crate::error::CryptoError;
use crate::kdf::QuicVersion;

/// Length of the QUIC Retry Integrity Tag in bytes.
pub const RETRY_TAG_LEN: usize = 16;

/// RFC 9001 §5.8 fixed AES-128-GCM key for QUIC v1 Retry packets.
const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// RFC 9001 §5.8 fixed 12-byte nonce for QUIC v1 Retry packets.
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// RFC 9369 §3.3.3 fixed AES-128-GCM key for QUIC v2 Retry packets.
const RETRY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];

/// RFC 9369 §3.3.3 fixed 12-byte nonce for QUIC v2 Retry packets.
const RETRY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

/// Maximum supported Retry pseudo-packet size on the stack (1 + 20 ODCID + 1500 Retry packet).
const MAX_RETRY_PSEUDO_PACKET: usize = 1 + 20 + 1500;

/// Computes the 16-byte Retry Integrity Tag over `original_dcid` and `retry_without_tag`.
///
/// # Errors
///
/// Returns [`CryptoError::EncryptFailed`] if `original_dcid.len() > 20` or the combined
/// Retry pseudo-packet exceeds 1,521 bytes.
pub fn compute_retry_integrity_tag(
    version: QuicVersion,
    original_dcid: &[u8],
    retry_without_tag: &[u8],
) -> Result<[u8; RETRY_TAG_LEN], CryptoError> {
    if original_dcid.len() > 20 {
        return Err(CryptoError::EncryptFailed);
    }
    let pseudo_len = 1 + original_dcid.len() + retry_without_tag.len();
    if pseudo_len > MAX_RETRY_PSEUDO_PACKET {
        return Err(CryptoError::EncryptFailed);
    }

    let mut pseudo = [0u8; MAX_RETRY_PSEUDO_PACKET];
    pseudo[0] = original_dcid.len() as u8;
    pseudo[1..1 + original_dcid.len()].copy_from_slice(original_dcid);
    pseudo[1 + original_dcid.len()..pseudo_len].copy_from_slice(retry_without_tag);

    let (key, nonce) = match version {
        QuicVersion::V1 => (&RETRY_KEY_V1, &RETRY_NONCE_V1),
        QuicVersion::V2 => (&RETRY_KEY_V2, &RETRY_NONCE_V2),
    };

    let cipher = Aes128Gcm::new(key.into());
    let mut empty = [];
    let tag = cipher
        .encrypt_inout_detached(
            nonce.into(),
            &pseudo[..pseudo_len],
            empty.as_mut_slice().into(),
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok(tag.into())
}

/// Verifies a received Retry Integrity Tag in constant time.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidRetryTag`] if the tag does not match.
pub fn verify_retry_integrity_tag(
    version: QuicVersion,
    original_dcid: &[u8],
    retry_without_tag: &[u8],
    received_tag: &[u8; RETRY_TAG_LEN],
) -> Result<(), CryptoError> {
    let expected = compute_retry_integrity_tag(version, original_dcid, retry_without_tag)
        .map_err(|_| CryptoError::InvalidRetryTag)?;
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(received_tag.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(CryptoError::InvalidRetryTag)
    }
}
