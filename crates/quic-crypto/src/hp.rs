//! RFC 9001 §5.4 QUIC Header Protection (AES-128-ECB, AES-256-ECB, and ChaCha20).

use core::fmt;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use chacha20::cipher::{KeyIvInit, StreamCipherCore};
use chacha20::variants::Ietf;
use chacha20::{ChaChaCore, R20};
use zeroize::Zeroize;

use crate::error::CryptoError;

/// Sample size in bytes required by QUIC header protection (RFC 9001 §5.4.2).
pub const HEADER_SAMPLE_LEN: usize = 16;

/// Header protection mask length in bytes (1 byte for first octet + up to 4 PN bytes).
pub const HEADER_MASK_LEN: usize = 5;

/// Cipher-specific header protection key material (pre-expanded under `alloc`, compact raw
/// bytes in zero-`alloc` `#![no_std]`).
pub(crate) enum HeaderProtectionKind {
    /// AES-128-ECB header protection key (16 bytes, RFC 9001 §5.4.3).
    #[cfg(feature = "alloc")]
    Aes128(Aes128),
    #[cfg(not(feature = "alloc"))]
    Aes128([u8; 16]),
    /// AES-256-ECB header protection key (32 bytes, RFC 9001 §5.4.3).
    #[cfg(feature = "alloc")]
    Aes256(Aes256),
    #[cfg(not(feature = "alloc"))]
    Aes256([u8; 32]),
    /// ChaCha20 header protection key (32 bytes, RFC 9001 §5.4.4).
    ChaCha20([u8; 32]),
}

/// QUIC header protection key.
///
/// Key material is zeroized on drop and redacted in `Debug` output.
pub struct HeaderProtectionKey {
    kind: HeaderProtectionKind,
    #[cfg(test)]
    raw_key_copy: [u8; 32],
    #[cfg(test)]
    raw_key_len: u8,
}

impl Drop for HeaderProtectionKey {
    fn drop(&mut self) {
        match &mut self.kind {
            #[cfg(not(feature = "alloc"))]
            HeaderProtectionKind::Aes128(k) => k.zeroize(),
            #[cfg(not(feature = "alloc"))]
            HeaderProtectionKind::Aes256(k) => k.zeroize(),
            #[cfg(feature = "alloc")]
            HeaderProtectionKind::Aes128(_) | HeaderProtectionKind::Aes256(_) => {}
            HeaderProtectionKind::ChaCha20(k) => k.zeroize(),
        }
        #[cfg(test)]
        {
            self.raw_key_copy.zeroize();
        }
    }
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
    /// Creates an AES-128 header protection key with pre-expanded round keys.
    #[must_use]
    pub fn new_aes_128(mut key: [u8; 16]) -> Self {
        #[cfg(test)]
        let raw_key_copy = {
            let mut out = [0u8; 32];
            out[..16].copy_from_slice(&key);
            out
        };
        #[cfg(feature = "alloc")]
        let kind = HeaderProtectionKind::Aes128(Aes128::new((&key).into()));
        #[cfg(not(feature = "alloc"))]
        let kind = HeaderProtectionKind::Aes128(key);
        key.zeroize();
        Self {
            kind,
            #[cfg(test)]
            raw_key_copy,
            #[cfg(test)]
            raw_key_len: 16,
        }
    }

    /// Creates an AES-256 header protection key.
    #[must_use]
    pub fn new_aes_256(mut key: [u8; 32]) -> Self {
        #[cfg(test)]
        let raw_key_copy = key;
        #[cfg(feature = "alloc")]
        let kind = HeaderProtectionKind::Aes256(Aes256::new((&key).into()));
        #[cfg(not(feature = "alloc"))]
        let kind = HeaderProtectionKind::Aes256(key);
        key.zeroize();
        Self {
            kind,
            #[cfg(test)]
            raw_key_copy,
            #[cfg(test)]
            raw_key_len: 32,
        }
    }

    /// Creates a ChaCha20 header protection key.
    #[must_use]
    pub fn new_chacha20(key: [u8; 32]) -> Self {
        Self {
            kind: HeaderProtectionKind::ChaCha20(key),
            #[cfg(test)]
            raw_key_copy: key,
            #[cfg(test)]
            raw_key_len: 32,
        }
    }

    /// Derives the 5-byte header protection mask from a 16-byte ciphertext `sample`.
    #[must_use]
    pub fn new_mask(&self, sample: &[u8; HEADER_SAMPLE_LEN]) -> [u8; HEADER_MASK_LEN] {
        match &self.kind {
            HeaderProtectionKind::Aes128(cipher) => {
                let mut block = *sample;
                #[cfg(feature = "alloc")]
                cipher.encrypt_block((&mut block).into());
                #[cfg(not(feature = "alloc"))]
                Aes128::new(cipher.into()).encrypt_block((&mut block).into());
                [block[0], block[1], block[2], block[3], block[4]]
            }
            HeaderProtectionKind::Aes256(cipher) => {
                let mut block = *sample;
                #[cfg(feature = "alloc")]
                cipher.encrypt_block((&mut block).into());
                #[cfg(not(feature = "alloc"))]
                Aes256::new(cipher.into()).encrypt_block((&mut block).into());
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
        &self.raw_key_copy[..usize::from(self.raw_key_len)]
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
