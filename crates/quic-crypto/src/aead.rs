//! RFC 9001 §5.3 & §6 AEAD packet protection (AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305).

use core::fmt;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// Length of the QUIC AEAD authentication tag in bytes (16 bytes for all QUIC v1/v2 suites).
pub const AEAD_TAG_LEN: usize = 16;

/// Length of the QUIC AEAD IV / nonce in bytes.
pub const AEAD_IV_LEN: usize = 12;

/// RFC 9001 §6.6 confidentiality limit for AES-GCM ($2^{23}$ encrypted packets).
pub const AES_GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 23;

/// RFC 9001 §6.6 integrity limit for AES-GCM ($2^{52}$ failed decryptions).
pub const AES_GCM_INTEGRITY_LIMIT: u64 = 1 << 52;

/// RFC 9001 §6.6 confidentiality limit for ChaCha20-Poly1305 ($2^{62}$ packets).
pub const CHACHA20_CONFIDENTIALITY_LIMIT: u64 = 1 << 62;

/// RFC 9001 §6.6 integrity limit for ChaCha20-Poly1305 ($2^{36}$ failed decryptions).
pub const CHACHA20_INTEGRITY_LIMIT: u64 = 1 << 36;

/// Cipher-specific AEAD key material.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) enum PacketKeyKind {
    /// TLS_AES_128_GCM_SHA256 key (16 bytes).
    Aes128Gcm([u8; 16]),
    /// TLS_AES_256_GCM_SHA384 key (32 bytes).
    Aes256Gcm([u8; 32]),
    /// TLS_CHACHA20_POLY1305_SHA256 key (32 bytes).
    ChaCha20Poly1305([u8; 32]),
}

/// QUIC packet protection key (AEAD key + 12-byte IV).
///
/// Key material is zeroized on drop and redacted in `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PacketKey {
    kind: PacketKeyKind,
    iv: [u8; AEAD_IV_LEN],
}

impl fmt::Debug for PacketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let suite = match self.kind {
            PacketKeyKind::Aes128Gcm(_) => "AES-128-GCM",
            PacketKeyKind::Aes256Gcm(_) => "AES-256-GCM",
            PacketKeyKind::ChaCha20Poly1305(_) => "ChaCha20-Poly1305",
        };
        f.debug_struct("PacketKey")
            .field("suite", &suite)
            .field("key", &"<redacted>")
            .field("iv", &"<redacted>")
            .finish()
    }
}

impl PacketKey {
    /// Constructs an AES-128-GCM packet key from raw key and IV bytes.
    #[must_use]
    pub const fn new_aes_128_gcm(key: [u8; 16], iv: [u8; AEAD_IV_LEN]) -> Self {
        Self {
            kind: PacketKeyKind::Aes128Gcm(key),
            iv,
        }
    }

    /// Constructs an AES-256-GCM packet key from raw key and IV bytes.
    #[must_use]
    pub const fn new_aes_256_gcm(key: [u8; 32], iv: [u8; AEAD_IV_LEN]) -> Self {
        Self {
            kind: PacketKeyKind::Aes256Gcm(key),
            iv,
        }
    }

    /// Constructs a ChaCha20-Poly1305 packet key from raw key and IV bytes.
    #[must_use]
    pub const fn new_chacha20_poly1305(key: [u8; 32], iv: [u8; AEAD_IV_LEN]) -> Self {
        Self {
            kind: PacketKeyKind::ChaCha20Poly1305(key),
            iv,
        }
    }

    /// Returns the AEAD authentication tag length in bytes (`16`).
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        AEAD_TAG_LEN
    }

    /// Returns the RFC 9001 §6.6 confidentiality limit in encrypted packets.
    #[must_use]
    pub const fn confidentiality_limit(&self) -> u64 {
        match self.kind {
            PacketKeyKind::Aes128Gcm(_) | PacketKeyKind::Aes256Gcm(_) => {
                AES_GCM_CONFIDENTIALITY_LIMIT
            }
            PacketKeyKind::ChaCha20Poly1305(_) => CHACHA20_CONFIDENTIALITY_LIMIT,
        }
    }

    /// Returns the RFC 9001 §6.6 integrity limit in failed decryption attempts.
    #[must_use]
    pub const fn integrity_limit(&self) -> u64 {
        match self.kind {
            PacketKeyKind::Aes128Gcm(_) | PacketKeyKind::Aes256Gcm(_) => AES_GCM_INTEGRITY_LIMIT,
            PacketKeyKind::ChaCha20Poly1305(_) => CHACHA20_INTEGRITY_LIMIT,
        }
    }

    /// Constructs the 12-byte AEAD nonce by XORing the IV with `packet_number` (RFC 9001 §5.3).
    #[must_use]
    pub fn nonce(&self, packet_number: u64) -> [u8; AEAD_IV_LEN] {
        self.nonce_for_path(0, packet_number)
    }

    /// Constructs the 12-byte Multipath QUIC AEAD nonce (`draft-ietf-quic-multipath` §2.4)
    /// by XORing the IV with `(path_id << 64) | packet_number`.
    ///
    /// For `path_id == 0`, this is bit-identical to [`Self::nonce`].
    #[must_use]
    pub fn nonce_for_path(&self, path_id: u32, packet_number: u64) -> [u8; AEAD_IV_LEN] {
        let mut nonce = self.iv;
        let path_bytes = path_id.to_be_bytes();
        for i in 0..4 {
            nonce[i] ^= path_bytes[i];
        }
        let pn_bytes = packet_number.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_bytes[i];
        }
        nonce
    }

    /// Encrypts `payload` in place using `packet_number` and associated data `aad`,
    /// returning the detached 16-byte authentication tag.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EncryptFailed`] if the underlying AEAD rejects the inputs.
    pub fn encrypt_in_place(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
        self.encrypt_in_place_for_path(0, packet_number, aad, payload)
    }

    /// Encrypts `payload` in place for multipath `path_id` and `packet_number`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EncryptFailed`] if the underlying AEAD rejects the inputs.
    pub fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
        let nonce_bytes = self.nonce_for_path(path_id, packet_number);
        match &self.kind {
            PacketKeyKind::Aes128Gcm(key) => {
                let cipher = Aes128Gcm::new(key.into());
                let tag = cipher
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                Ok(tag.into())
            }
            PacketKeyKind::Aes256Gcm(key) => {
                let cipher = Aes256Gcm::new(key.into());
                let tag = cipher
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                Ok(tag.into())
            }
            PacketKeyKind::ChaCha20Poly1305(key) => {
                let cipher = ChaCha20Poly1305::new(key.into());
                let tag = cipher
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                Ok(tag.into())
            }
        }
    }

    /// Decrypts and authenticates `payload` in place using `packet_number`, `aad`,
    /// and detached 16-byte authentication `tag`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DecryptFailed`] if tag verification fails.
    pub fn decrypt_in_place(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        self.decrypt_in_place_for_path(0, packet_number, aad, payload, tag)
    }

    /// Decrypts and authenticates `payload` in place for multipath `path_id` and `packet_number`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DecryptFailed`] if tag verification fails.
    pub fn decrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        let nonce_bytes = self.nonce_for_path(path_id, packet_number);
        match &self.kind {
            PacketKeyKind::Aes128Gcm(key) => {
                let cipher = Aes128Gcm::new(key.into());
                cipher
                    .decrypt_inout_detached((&nonce_bytes).into(), aad, payload.into(), tag.into())
                    .map_err(|_| CryptoError::DecryptFailed)
            }
            PacketKeyKind::Aes256Gcm(key) => {
                let cipher = Aes256Gcm::new(key.into());
                cipher
                    .decrypt_inout_detached((&nonce_bytes).into(), aad, payload.into(), tag.into())
                    .map_err(|_| CryptoError::DecryptFailed)
            }
            PacketKeyKind::ChaCha20Poly1305(key) => {
                let cipher = ChaCha20Poly1305::new(key.into());
                cipher
                    .decrypt_inout_detached((&nonce_bytes).into(), aad, payload.into(), tag.into())
                    .map_err(|_| CryptoError::DecryptFailed)
            }
        }
    }

    /// Returns the raw key slice for diagnostic testing only.
    #[cfg(test)]
    pub(crate) fn raw_key(&self) -> &[u8] {
        match &self.kind {
            PacketKeyKind::Aes128Gcm(k) => k,
            PacketKeyKind::Aes256Gcm(k) | PacketKeyKind::ChaCha20Poly1305(k) => k,
        }
    }

    /// Returns the raw IV slice for diagnostic testing only.
    #[cfg(test)]
    pub(crate) fn raw_iv(&self) -> &[u8; AEAD_IV_LEN] {
        &self.iv
    }
}
