//! RFC 9001 §5.3 & §6 AEAD packet protection (AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305).

use core::fmt;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroize;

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

/// Returns `true` when the opt-in `hw-crypto` (`graviola`) backend is compiled in and supported
/// by the current CPU at runtime.
#[must_use]
pub fn is_hw_crypto_cpu_supported() -> bool {
    #[cfg(all(
        feature = "hw-crypto",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        graviola::util::is_cpu_supported()
    }
    #[cfg(not(all(
        feature = "hw-crypto",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        false
    }
}

#[cfg(all(
    feature = "hw-crypto",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn decrypt_preserving_ciphertext(
    payload: &mut [u8],
    f: impl FnOnce(&mut [u8]) -> Result<(), graviola::Error>,
) -> Result<(), CryptoError> {
    std::thread_local! {
        static BACKUP: core::cell::RefCell<std::vec::Vec<u8>> =
            const { core::cell::RefCell::new(std::vec::Vec::new()) };
    }
    BACKUP.with(|cell| {
        let mut backup = cell.borrow_mut();
        backup.clear();
        backup.extend_from_slice(payload);
        match f(payload) {
            Ok(()) => Ok(()),
            Err(_) => {
                payload.copy_from_slice(&backup);
                Err(CryptoError::DecryptFailed)
            }
        }
    })
}

/// Pre-expanded cipher-specific AEAD state under `alloc` (boxed to keep `PacketKey` small),
/// or raw key bytes in zero-`alloc` `#![no_std]` to preserve the `< 32 KiB` embedded footprint.
pub(crate) enum PacketKeyKind {
    /// `TLS_AES_128_GCM_SHA256` expanded key schedule + GHASH table (when `alloc` enabled) or 16-byte key.
    #[cfg(feature = "alloc")]
    Aes128Gcm(Box<Aes128Gcm>),
    #[cfg(not(feature = "alloc"))]
    Aes128Gcm([u8; 16]),
    /// `TLS_AES_256_GCM_SHA384` expanded key schedule + GHASH table (when `alloc` enabled) or 32-byte key.
    #[cfg(feature = "alloc")]
    Aes256Gcm(Box<Aes256Gcm>),
    #[cfg(not(feature = "alloc"))]
    Aes256Gcm([u8; 32]),
    /// `TLS_CHACHA20_POLY1305_SHA256` expanded cipher (when `alloc` enabled) or 32-byte key.
    #[cfg(feature = "alloc")]
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    #[cfg(not(feature = "alloc"))]
    ChaCha20Poly1305([u8; 32]),
    /// Opt-in hardware-accelerated `graviola` AES-128-GCM (AES-NI/VAES + PCLMULQDQ or ARMv8 Crypto).
    #[cfg(all(
        feature = "hw-crypto",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    HwAes128Gcm(Box<graviola::aead::AesGcm>),
    /// Opt-in hardware-accelerated `graviola` AES-256-GCM.
    #[cfg(all(
        feature = "hw-crypto",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    HwAes256Gcm(Box<graviola::aead::AesGcm>),
    /// Opt-in hardware-accelerated `graviola` ChaCha20-Poly1305 (AVX2/AVX-512/NEON).
    #[cfg(all(
        feature = "hw-crypto",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    HwChaCha20Poly1305(Box<graviola::aead::ChaCha20Poly1305>),
}

/// QUIC packet protection key (pre-expanded AEAD key schedule + 12-byte IV).
///
/// Key material and expanded schedules are zeroized on drop and redacted in `Debug` output.
pub struct PacketKey {
    kind: PacketKeyKind,
    iv: [u8; AEAD_IV_LEN],
    #[cfg(test)]
    raw_key_copy: [u8; 32],
    #[cfg(test)]
    raw_key_len: u8,
}

impl Drop for PacketKey {
    fn drop(&mut self) {
        #[cfg(not(feature = "alloc"))]
        match &mut self.kind {
            PacketKeyKind::Aes128Gcm(k) => k.zeroize(),
            PacketKeyKind::Aes256Gcm(k) | PacketKeyKind::ChaCha20Poly1305(k) => k.zeroize(),
        }
        self.iv.zeroize();
        #[cfg(test)]
        {
            self.raw_key_copy.zeroize();
        }
    }
}

impl fmt::Debug for PacketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let suite = match self.kind {
            PacketKeyKind::Aes128Gcm(_) => "AES-128-GCM",
            PacketKeyKind::Aes256Gcm(_) => "AES-256-GCM",
            PacketKeyKind::ChaCha20Poly1305(_) => "ChaCha20-Poly1305",
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(_) => "AES-128-GCM (hw-crypto)",
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes256Gcm(_) => "AES-256-GCM (hw-crypto)",
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwChaCha20Poly1305(_) => "ChaCha20-Poly1305 (hw-crypto)",
        };
        f.debug_struct("PacketKey")
            .field("suite", &suite)
            .field("key", &"<redacted>")
            .field("iv", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
fn copy_raw_key(src: &[u8]) -> ([u8; 32], u8) {
    let mut out = [0u8; 32];
    out[..src.len()].copy_from_slice(src);
    (out, src.len() as u8)
}

impl PacketKey {
    /// Constructs an AES-128-GCM packet key, using the opt-in `hw-crypto` backend when enabled
    /// and supported by the host CPU, or pre-expanded pure-Rust `aes-gcm` otherwise.
    #[must_use]
    pub fn new_aes_128_gcm(key: [u8; 16], iv: [u8; AEAD_IV_LEN]) -> Self {
        #[cfg(all(
            feature = "hw-crypto",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if graviola::util::is_cpu_supported() {
            let mut key = key;
            #[cfg(test)]
            let (raw_key_copy, raw_key_len) = copy_raw_key(&key);
            let cipher = Box::new(graviola::aead::AesGcm::new(&key));
            key.zeroize();
            return Self {
                kind: PacketKeyKind::HwAes128Gcm(cipher),
                iv,
                #[cfg(test)]
                raw_key_copy,
                #[cfg(test)]
                raw_key_len,
            };
        }
        Self::new_aes_128_gcm_pure_rust(key, iv)
    }

    /// Constructs a strictly pure-Rust software AES-128-GCM packet key even when `hw-crypto` is
    /// compiled in.
    #[must_use]
    pub fn new_aes_128_gcm_pure_rust(mut key: [u8; 16], iv: [u8; AEAD_IV_LEN]) -> Self {
        #[cfg(test)]
        let (raw_key_copy, raw_key_len) = copy_raw_key(&key);
        #[cfg(feature = "alloc")]
        let kind = PacketKeyKind::Aes128Gcm(Box::new(Aes128Gcm::new((&key).into())));
        #[cfg(not(feature = "alloc"))]
        let kind = PacketKeyKind::Aes128Gcm(key);
        key.zeroize();
        Self {
            kind,
            iv,
            #[cfg(test)]
            raw_key_copy,
            #[cfg(test)]
            raw_key_len,
        }
    }

    /// Constructs an AES-256-GCM packet key, using the opt-in `hw-crypto` backend when enabled
    /// and supported by the host CPU, or pre-expanded pure-Rust `aes-gcm` otherwise.
    #[must_use]
    pub fn new_aes_256_gcm(key: [u8; 32], iv: [u8; AEAD_IV_LEN]) -> Self {
        #[cfg(all(
            feature = "hw-crypto",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if graviola::util::is_cpu_supported() {
            let mut key = key;
            #[cfg(test)]
            let (raw_key_copy, raw_key_len) = copy_raw_key(&key);
            let cipher = Box::new(graviola::aead::AesGcm::new(&key));
            key.zeroize();
            return Self {
                kind: PacketKeyKind::HwAes256Gcm(cipher),
                iv,
                #[cfg(test)]
                raw_key_copy,
                #[cfg(test)]
                raw_key_len,
            };
        }
        Self::new_aes_256_gcm_pure_rust(key, iv)
    }

    /// Constructs a strictly pure-Rust software AES-256-GCM packet key even when `hw-crypto` is
    /// compiled in.
    #[must_use]
    pub fn new_aes_256_gcm_pure_rust(mut key: [u8; 32], iv: [u8; AEAD_IV_LEN]) -> Self {
        #[cfg(test)]
        let (raw_key_copy, raw_key_len) = copy_raw_key(&key);
        #[cfg(feature = "alloc")]
        let kind = PacketKeyKind::Aes256Gcm(Box::new(Aes256Gcm::new((&key).into())));
        #[cfg(not(feature = "alloc"))]
        let kind = PacketKeyKind::Aes256Gcm(key);
        key.zeroize();
        Self {
            kind,
            iv,
            #[cfg(test)]
            raw_key_copy,
            #[cfg(test)]
            raw_key_len,
        }
    }

    /// Constructs a ChaCha20-Poly1305 packet key, using the opt-in `hw-crypto` backend when
    /// enabled and supported by the host CPU, or pure-Rust `chacha20poly1305` otherwise.
    #[must_use]
    pub fn new_chacha20_poly1305(key: [u8; 32], iv: [u8; AEAD_IV_LEN]) -> Self {
        #[cfg(all(
            feature = "hw-crypto",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if graviola::util::is_cpu_supported() {
            let mut key = key;
            #[cfg(test)]
            let (raw_key_copy, raw_key_len) = copy_raw_key(&key);
            let cipher = Box::new(graviola::aead::ChaCha20Poly1305::new(key));
            key.zeroize();
            return Self {
                kind: PacketKeyKind::HwChaCha20Poly1305(cipher),
                iv,
                #[cfg(test)]
                raw_key_copy,
                #[cfg(test)]
                raw_key_len,
            };
        }
        Self::new_chacha20_poly1305_pure_rust(key, iv)
    }

    /// Constructs a strictly pure-Rust software ChaCha20-Poly1305 packet key even when `hw-crypto`
    /// is compiled in.
    #[must_use]
    pub fn new_chacha20_poly1305_pure_rust(mut key: [u8; 32], iv: [u8; AEAD_IV_LEN]) -> Self {
        #[cfg(test)]
        let (raw_key_copy, raw_key_len) = copy_raw_key(&key);
        #[cfg(feature = "alloc")]
        let kind = PacketKeyKind::ChaCha20Poly1305(Box::new(ChaCha20Poly1305::new((&key).into())));
        #[cfg(not(feature = "alloc"))]
        let kind = PacketKeyKind::ChaCha20Poly1305(key);
        key.zeroize();
        Self {
            kind,
            iv,
            #[cfg(test)]
            raw_key_copy,
            #[cfg(test)]
            raw_key_len,
        }
    }

    /// Returns `true` if this packet key is actively using the opt-in hardware-accelerated
    /// `graviola` AEAD backend.
    #[must_use]
    pub const fn is_hardware_accelerated(&self) -> bool {
        match self.kind {
            PacketKeyKind::Aes128Gcm(_)
            | PacketKeyKind::Aes256Gcm(_)
            | PacketKeyKind::ChaCha20Poly1305(_) => false,
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(_)
            | PacketKeyKind::HwAes256Gcm(_)
            | PacketKeyKind::HwChaCha20Poly1305(_) => true,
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
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(_) | PacketKeyKind::HwAes256Gcm(_) => {
                AES_GCM_CONFIDENTIALITY_LIMIT
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwChaCha20Poly1305(_) => CHACHA20_CONFIDENTIALITY_LIMIT,
        }
    }

    /// Returns the RFC 9001 §6.6 integrity limit in failed decryption attempts.
    #[must_use]
    pub const fn integrity_limit(&self) -> u64 {
        match self.kind {
            PacketKeyKind::Aes128Gcm(_) | PacketKeyKind::Aes256Gcm(_) => AES_GCM_INTEGRITY_LIMIT,
            PacketKeyKind::ChaCha20Poly1305(_) => CHACHA20_INTEGRITY_LIMIT,
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(_) | PacketKeyKind::HwAes256Gcm(_) => {
                AES_GCM_INTEGRITY_LIMIT
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwChaCha20Poly1305(_) => CHACHA20_INTEGRITY_LIMIT,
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
            PacketKeyKind::Aes128Gcm(cipher) => {
                #[cfg(feature = "alloc")]
                let tag = cipher
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                #[cfg(not(feature = "alloc"))]
                let tag = Aes128Gcm::new(cipher.into())
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                Ok(tag.into())
            }
            PacketKeyKind::Aes256Gcm(cipher) => {
                #[cfg(feature = "alloc")]
                let tag = cipher
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                #[cfg(not(feature = "alloc"))]
                let tag = Aes256Gcm::new(cipher.into())
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                Ok(tag.into())
            }
            PacketKeyKind::ChaCha20Poly1305(cipher) => {
                #[cfg(feature = "alloc")]
                let tag = cipher
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                #[cfg(not(feature = "alloc"))]
                let tag = ChaCha20Poly1305::new(cipher.into())
                    .encrypt_inout_detached((&nonce_bytes).into(), aad, payload.into())
                    .map_err(|_| CryptoError::EncryptFailed)?;
                Ok(tag.into())
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(cipher) | PacketKeyKind::HwAes256Gcm(cipher) => {
                let mut tag = [0u8; AEAD_TAG_LEN];
                cipher.encrypt(&nonce_bytes, aad, payload, &mut tag);
                Ok(tag)
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwChaCha20Poly1305(cipher) => {
                let mut tag = [0u8; AEAD_TAG_LEN];
                cipher.encrypt(&nonce_bytes, aad, payload, &mut tag);
                Ok(tag)
            }
        }
    }

    /// Decrypts and authenticates `payload` in place using `packet_number`, `aad`,
    /// and detached 16-byte authentication `tag`, preserving `payload` unchanged if
    /// tag verification fails.
    ///
    /// For hot-path packet opening where callers do not retry on the same buffer after
    /// authentication failure, prefer [`Self::open_in_place`].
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

    /// Decrypts and authenticates `payload` in place for multipath `path_id` and `packet_number`,
    /// preserving `payload` unchanged if tag verification fails.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DecryptFailed`] if tag verification fails.
    fn decrypt_pure(
        &self,
        nonce_bytes: &[u8; AEAD_IV_LEN],
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        match &self.kind {
            PacketKeyKind::Aes128Gcm(cipher) => {
                #[cfg(feature = "alloc")]
                {
                    cipher
                        .decrypt_inout_detached(nonce_bytes.into(), aad, payload.into(), tag.into())
                        .map_err(|_| CryptoError::DecryptFailed)
                }
                #[cfg(not(feature = "alloc"))]
                {
                    Aes128Gcm::new(cipher.into())
                        .decrypt_inout_detached(nonce_bytes.into(), aad, payload.into(), tag.into())
                        .map_err(|_| CryptoError::DecryptFailed)
                }
            }
            PacketKeyKind::Aes256Gcm(cipher) => {
                #[cfg(feature = "alloc")]
                {
                    cipher
                        .decrypt_inout_detached(nonce_bytes.into(), aad, payload.into(), tag.into())
                        .map_err(|_| CryptoError::DecryptFailed)
                }
                #[cfg(not(feature = "alloc"))]
                {
                    Aes256Gcm::new(cipher.into())
                        .decrypt_inout_detached(nonce_bytes.into(), aad, payload.into(), tag.into())
                        .map_err(|_| CryptoError::DecryptFailed)
                }
            }
            PacketKeyKind::ChaCha20Poly1305(cipher) => {
                #[cfg(feature = "alloc")]
                {
                    cipher
                        .decrypt_inout_detached(nonce_bytes.into(), aad, payload.into(), tag.into())
                        .map_err(|_| CryptoError::DecryptFailed)
                }
                #[cfg(not(feature = "alloc"))]
                {
                    ChaCha20Poly1305::new(cipher.into())
                        .decrypt_inout_detached(nonce_bytes.into(), aad, payload.into(), tag.into())
                        .map_err(|_| CryptoError::DecryptFailed)
                }
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(_)
            | PacketKeyKind::HwAes256Gcm(_)
            | PacketKeyKind::HwChaCha20Poly1305(_) => unreachable!(),
        }
    }

    /// Decrypts and authenticates `payload` in place for multipath `path_id` and `packet_number`,
    /// preserving `payload` unchanged if tag verification fails.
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
            PacketKeyKind::Aes128Gcm(_)
            | PacketKeyKind::Aes256Gcm(_)
            | PacketKeyKind::ChaCha20Poly1305(_) => {
                self.decrypt_pure(&nonce_bytes, aad, payload, tag)
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(cipher) | PacketKeyKind::HwAes256Gcm(cipher) => {
                // `graviola::aead::AesGcm::decrypt` stitches CTR decryption with GHASH and zeroes
                // `payload` on tag mismatch; keep a thread-local backup so callers retrying
                // `decrypt_in_place` observe untouched ciphertext without per-packet stack zeroing.
                decrypt_preserving_ciphertext(payload, |buf| {
                    cipher.decrypt(&nonce_bytes, aad, buf, tag)
                })
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwChaCha20Poly1305(cipher) => {
                decrypt_preserving_ciphertext(payload, |buf| {
                    cipher.decrypt(&nonce_bytes, aad, buf, tag)
                })
            }
        }
    }

    /// Zero-copy hot-path AEAD open using `packet_number`, `aad`, and detached 16-byte `tag`.
    ///
    /// Unlike [`Self::decrypt_in_place`], on [`CryptoError::DecryptFailed`] the contents of
    /// `payload` are unspecified (e.g., zeroized by hardware-stitched backends to prevent
    /// unauthenticated plaintext leakage), avoiding any per-packet backup copy.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DecryptFailed`] if tag verification fails.
    pub fn open_in_place(
        &self,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        self.open_in_place_for_path(0, packet_number, aad, payload, tag)
    }

    /// Zero-copy hot-path AEAD open for multipath `path_id` and `packet_number`.
    ///
    /// On [`CryptoError::DecryptFailed`], the contents of `payload` are unspecified.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DecryptFailed`] if tag verification fails.
    pub fn open_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        let nonce_bytes = self.nonce_for_path(path_id, packet_number);
        match &self.kind {
            PacketKeyKind::Aes128Gcm(_)
            | PacketKeyKind::Aes256Gcm(_)
            | PacketKeyKind::ChaCha20Poly1305(_) => {
                self.decrypt_pure(&nonce_bytes, aad, payload, tag)
            }
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwAes128Gcm(cipher) | PacketKeyKind::HwAes256Gcm(cipher) => cipher
                .decrypt(&nonce_bytes, aad, payload, tag)
                .map_err(|_| CryptoError::DecryptFailed),
            #[cfg(all(
                feature = "hw-crypto",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            PacketKeyKind::HwChaCha20Poly1305(cipher) => cipher
                .decrypt(&nonce_bytes, aad, payload, tag)
                .map_err(|_| CryptoError::DecryptFailed),
        }
    }

    /// Returns the raw key slice for diagnostic testing only.
    #[cfg(test)]
    pub(crate) fn raw_key(&self) -> &[u8] {
        &self.raw_key_copy[..usize::from(self.raw_key_len)]
    }

    /// Returns the raw IV slice for diagnostic testing only.
    #[cfg(test)]
    pub(crate) fn raw_iv(&self) -> &[u8; AEAD_IV_LEN] {
        &self.iv
    }
}
