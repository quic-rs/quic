//! RFC 9001 §5.4 QUIC Header Protection (AES-128-ECB, AES-256-ECB, and ChaCha20).

use core::fmt;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use chacha20::cipher::{KeyIvInit, StreamCipherCore};
use chacha20::variants::Ietf;
use chacha20::{ChaChaCore, R20};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// Sample size in bytes required by QUIC header protection (RFC 9001 §5.4.2).
pub const HEADER_SAMPLE_LEN: usize = 16;

/// Header protection mask length in bytes (1 byte for first octet + up to 4 PN bytes).
pub const HEADER_MASK_LEN: usize = 5;

/// Cipher-specific header protection key material.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) enum HeaderProtectionKind {
    /// AES-128-ECB header protection key (16 bytes, RFC 9001 §5.4.3).
    Aes128([u8; 16]),
    /// AES-256-ECB header protection key (32 bytes, RFC 9001 §5.4.3).
    Aes256([u8; 32]),
    /// ChaCha20 header protection key (32 bytes, RFC 9001 §5.4.4).
    ChaCha20([u8; 32]),
}

/// QUIC header protection key.
///
/// Key material is zeroized on drop and redacted in `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HeaderProtectionKey {
    kind: HeaderProtectionKind,
}

impl fmt::Debug for HeaderProtectionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let alg = match self.kind {
            HeaderProtectionKind::Aes128(_) => "AES-128-ECB",
            HeaderProtectionKind::Aes256(_) => "AES-256-ECB",
            HeaderProtectionKind::ChaCha20(_) => "ChaCha20",
        };
        f.debug_struct("HeaderProtectionKey")
            .field("algorithm", &alg)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl HeaderProtectionKey {
    /// Creates an AES-128 header protection key.
    #[must_use]
    pub const fn new_aes_128(key: [u8; 16]) -> Self {
        Self {
            kind: HeaderProtectionKind::Aes128(key),
        }
    }

    /// Creates an AES-256 header protection key.
    #[must_use]
    pub const fn new_aes_256(key: [u8; 32]) -> Self {
        Self {
            kind: HeaderProtectionKind::Aes256(key),
        }
    }

    /// Creates a ChaCha20 header protection key.
    #[must_use]
    pub const fn new_chacha20(key: [u8; 32]) -> Self {
        Self {
            kind: HeaderProtectionKind::ChaCha20(key),
        }
    }

    /// Derives the 5-byte header protection mask from a 16-byte ciphertext `sample`.
    #[must_use]
    pub fn new_mask(&self, sample: &[u8; HEADER_SAMPLE_LEN]) -> [u8; HEADER_MASK_LEN] {
        match &self.kind {
            HeaderProtectionKind::Aes128(key) => {
                let cipher = Aes128::new(key.into());
                let mut block = *sample;
                cipher.encrypt_block((&mut block).into());
                [block[0], block[1], block[2], block[3], block[4]]
            }
            HeaderProtectionKind::Aes256(key) => {
                let cipher = Aes256::new(key.into());
                let mut block = *sample;
                cipher.encrypt_block((&mut block).into());
                [block[0], block[1], block[2], block[3], block[4]]
            }
            HeaderProtectionKind::ChaCha20(key) => {
                // RFC 9001 §5.4.4: first 4 bytes are little-endian block counter,
                // remaining 12 bytes are the ChaCha20 nonce.
                // Use ChaChaCore block-level API directly so counter == u32::MAX
                // (2^-32 natural probability or attacker-chosen sample) never panics
                // with `StreamCipherError` in the stream wrapper.
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let nonce: [u8; 12] = [
                    sample[4], sample[5], sample[6], sample[7], sample[8], sample[9], sample[10],
                    sample[11], sample[12], sample[13], sample[14], sample[15],
                ];
                let mut core = ChaChaCore::<R20, Ietf>::new(key.into(), (&nonce).into());
                core.set_block_pos(counter);
                let mut block = [0u8; 64];
                core.write_keystream_block((&mut block).into());
                [block[0], block[1], block[2], block[3], block[4]]
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn raw_key(&self) -> &[u8] {
        match &self.kind {
            HeaderProtectionKind::Aes128(k) => k,
            HeaderProtectionKind::Aes256(k) | HeaderProtectionKind::ChaCha20(k) => k,
        }
    }
}

/// Applies QUIC header protection in place to `packet`, where `pn_offset` is the
/// byte index of the packet number field (RFC 9001 §5.4.1).
///
/// The ciphertext payload must already be encrypted so that bytes
/// `[pn_offset + 4 .. pn_offset + 20]` contain the 16-byte sample.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidHeaderLength`] if `packet` is too short to hold
/// the first byte, packet number, and 16-byte sample.
pub fn apply_hp(
    hp: &HeaderProtectionKey,
    packet: &mut [u8],
    pn_offset: usize,
) -> Result<(), CryptoError> {
    let sample_start = pn_offset
        .checked_add(4)
        .ok_or(CryptoError::InvalidHeaderLength)?;
    let sample_end = sample_start
        .checked_add(HEADER_SAMPLE_LEN)
        .ok_or(CryptoError::InvalidHeaderLength)?;
    if packet.is_empty() || sample_end > packet.len() {
        return Err(CryptoError::InvalidHeaderLength);
    }

    let first = packet[0];
    let pn_len = usize::from(first & 0x03) + 1;
    let sample: [u8; HEADER_SAMPLE_LEN] = packet[sample_start..sample_end]
        .try_into()
        .map_err(|_| CryptoError::InvalidHeaderLength)?;
    let mask = hp.new_mask(&sample);

    if first & 0x80 != 0 {
        // Long header: 4 bits masked.
        packet[0] ^= mask[0] & 0x0f;
    } else {
        // Short header: 5 bits masked.
        packet[0] ^= mask[0] & 0x1f;
    }

    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }

    Ok(())
}

/// Removes QUIC header protection in place from `packet`, returning the decoded
/// packet number length (`1..=4`) (RFC 9001 §5.4.1).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidHeaderLength`] if `packet` is too short to contain
/// the 16-byte sample starting at `pn_offset + 4`.
pub fn remove_hp(
    hp: &HeaderProtectionKey,
    packet: &mut [u8],
    pn_offset: usize,
) -> Result<usize, CryptoError> {
    let sample_start = pn_offset
        .checked_add(4)
        .ok_or(CryptoError::InvalidHeaderLength)?;
    let sample_end = sample_start
        .checked_add(HEADER_SAMPLE_LEN)
        .ok_or(CryptoError::InvalidHeaderLength)?;
    if packet.is_empty() || sample_end > packet.len() {
        return Err(CryptoError::InvalidHeaderLength);
    }

    let sample: [u8; HEADER_SAMPLE_LEN] = packet[sample_start..sample_end]
        .try_into()
        .map_err(|_| CryptoError::InvalidHeaderLength)?;
    let mask = hp.new_mask(&sample);

    if packet[0] & 0x80 != 0 {
        packet[0] ^= mask[0] & 0x0f;
    } else {
        packet[0] ^= mask[0] & 0x1f;
    }

    let pn_len = usize::from(packet[0] & 0x03) + 1;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }

    Ok(pn_len)
}
