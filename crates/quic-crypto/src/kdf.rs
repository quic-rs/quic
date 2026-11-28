//! RFC 9001 §5.1–5.2 & RFC 9369 §3.3 HKDF key derivation and key-phase updates.

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::{AEAD_IV_LEN, PacketKey};
use crate::error::CryptoError;
use crate::hp::HeaderProtectionKey;

/// RFC 9001 §5.2 Initial salt for QUIC v1.
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.3.1 Initial salt for QUIC v2.
const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Supported QUIC wire versions with distinct key-derivation labels and salts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum QuicVersion {
    /// QUIC Version 1 (RFC 9000 / RFC 9001).
    V1 = 0x0000_0001,
    /// QUIC Version 2 (RFC 9369).
    V2 = 0x6b33_43cf,
}

impl QuicVersion {
    /// Parses a 32-bit wire version number into a supported [`QuicVersion`].
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0x0000_0001 => Some(Self::V1),
            0x6b33_43cf => Some(Self::V2),
            _ => None,
        }
    }

    /// Returns the 32-bit wire version identifier.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }

    pub(crate) const fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &INITIAL_SALT_V1,
            Self::V2 => &INITIAL_SALT_V2,
        }
    }

    pub(crate) const fn key_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic key",
            Self::V2 => b"quicv2 key",
        }
    }

    pub(crate) const fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic iv",
            Self::V2 => b"quicv2 iv",
        }
    }

    pub(crate) const fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic hp",
            Self::V2 => b"quicv2 hp",
        }
    }

    pub(crate) const fn ku_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic ku",
            Self::V2 => b"quicv2 ku",
        }
    }
}

/// Supported TLS 1.3 cipher suites for QUIC packet and header protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (mandatory for Initial packets).
    Aes128GcmSha256,
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    ChaCha20Poly1305Sha256,
}

/// Complete key material for a single direction and encryption level.
#[derive(Debug)]
pub struct KeySet {
    /// AEAD packet protection key and IV.
    pub packet: PacketKey,
    /// Header protection key.
    pub header: HeaderProtectionKey,
}

/// Client and server Initial key sets derived from a Destination Connection ID.
#[derive(Debug)]
pub struct InitialKeyPair {
    /// Keys used by the client to protect outgoing Initial packets (and by server to open them).
    pub client: KeySet,
    /// Keys used by the server to protect outgoing Initial packets (and by client to open them).
    pub server: KeySet,
}

/// 32-byte SHA-256 TLS 1.3 / QUIC traffic secret supporting key-phase updates (RFC 9001 §6).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TrafficSecret {
    secret: [u8; 32],
}

impl fmt::Debug for TrafficSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficSecret")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl TrafficSecret {
    /// Wraps a 32-byte traffic secret.
    #[must_use]
    pub const fn new(secret: [u8; 32]) -> Self {
        Self { secret }
    }

    /// Derives packet and header protection keys from this traffic secret.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyDerivationFailed`] if HKDF expansion fails.
    pub fn derive_key_set(
        &self,
        version: QuicVersion,
        suite: CipherSuite,
    ) -> Result<KeySet, CryptoError> {
        let mut iv = [0u8; AEAD_IV_LEN];
        hkdf_expand_label(&self.secret, version.iv_label(), &mut iv)?;

        match suite {
            CipherSuite::Aes128GcmSha256 => {
                let mut key = [0u8; 16];
                let mut hp = [0u8; 16];
                hkdf_expand_label(&self.secret, version.key_label(), &mut key)?;
                hkdf_expand_label(&self.secret, version.hp_label(), &mut hp)?;
                let set = KeySet {
                    packet: PacketKey::new_aes_128_gcm(key, iv),
                    header: HeaderProtectionKey::new_aes_128(hp),
                };
                key.zeroize();
                hp.zeroize();
                iv.zeroize();
                Ok(set)
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut key = [0u8; 32];
                let mut hp = [0u8; 32];
                hkdf_expand_label(&self.secret, version.key_label(), &mut key)?;
                hkdf_expand_label(&self.secret, version.hp_label(), &mut hp)?;
                let set = KeySet {
                    packet: PacketKey::new_chacha20_poly1305(key, iv),
                    header: HeaderProtectionKey::new_chacha20(hp),
                };
                key.zeroize();
                hp.zeroize();
                iv.zeroize();
                Ok(set)
            }
        }
    }

    /// Computes the next 1-RTT traffic secret for a QUIC key update (RFC 9001 §6.1).
    ///
    /// Note that header protection keys do **not** change on key update; only the
    /// AEAD [`PacketKey`] is re-derived from the returned secret.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyDerivationFailed`] if HKDF expansion fails.
    pub fn next_secret(&self, version: QuicVersion) -> Result<Self, CryptoError> {
        let mut next = [0u8; 32];
        hkdf_expand_label(&self.secret, version.ku_label(), &mut next)?;
        Ok(Self { secret: next })
    }

    /// Derives only the AEAD [`PacketKey`] (used during 1-RTT key updates where HP stays fixed).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyDerivationFailed`] if HKDF expansion fails.
    pub fn derive_packet_key(
        &self,
        version: QuicVersion,
        suite: CipherSuite,
    ) -> Result<PacketKey, CryptoError> {
        let mut iv = [0u8; AEAD_IV_LEN];
        hkdf_expand_label(&self.secret, version.iv_label(), &mut iv)?;

        let pkt = match suite {
            CipherSuite::Aes128GcmSha256 => {
                let mut key = [0u8; 16];
                hkdf_expand_label(&self.secret, version.key_label(), &mut key)?;
                let pk = PacketKey::new_aes_128_gcm(key, iv);
                key.zeroize();
                pk
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut key = [0u8; 32];
                hkdf_expand_label(&self.secret, version.key_label(), &mut key)?;
                let pk = PacketKey::new_chacha20_poly1305(key, iv);
                key.zeroize();
                pk
            }
        };
        iv.zeroize();
        Ok(pkt)
    }

    /// Derives an application-specific child secret via HKDF-Expand-Label.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyDerivationFailed`] if HKDF expansion fails.
    pub fn derive_sub_secret(&self, label: &[u8]) -> Result<Self, CryptoError> {
        let mut child = [0u8; 32];
        hkdf_expand_label(&self.secret, label, &mut child)?;
        Ok(Self { secret: child })
    }
}

/// Computes TLS 1.3 `HKDF-Expand-Label(Secret, Label, "", out.len())` with SHA-256
/// using stack storage only (RFC 8446 §7.1, RFC 9001 §5.1).
///
/// # Errors
///
/// Returns [`CryptoError::KeyDerivationFailed`] if the label exceeds 48 bytes or
/// `out.len()` exceeds `u16::MAX` / HKDF output limits.
pub fn hkdf_expand_label(secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    const PREFIX: &[u8] = b"tls13 ";
    let full_label_len = PREFIX
        .len()
        .checked_add(label.len())
        .ok_or(CryptoError::KeyDerivationFailed)?;
    if full_label_len > 54 {
        return Err(CryptoError::KeyDerivationFailed);
    }
    let out_len_u16 = u16::try_from(out.len()).map_err(|_| CryptoError::KeyDerivationFailed)?;

    // HkdfLabel layout:
    //   2 bytes: length (u16 BE)
    //   1 byte : label length
    //   N bytes: "tls13 " || label
    //   1 byte : context length (0)
    let mut info = [0u8; 64];
    let len_bytes = out_len_u16.to_be_bytes();
    info[0] = len_bytes[0];
    info[1] = len_bytes[1];
    info[2] = full_label_len as u8;
    info[3..3 + PREFIX.len()].copy_from_slice(PREFIX);
    info[3 + PREFIX.len()..3 + full_label_len].copy_from_slice(label);
    let info_len = 3 + full_label_len + 1;
    info[info_len - 1] = 0;

    let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| CryptoError::KeyDerivationFailed)?;
    hk.expand(&info[..info_len], out)
        .map_err(|_| CryptoError::KeyDerivationFailed)
}

/// Derives client and server Initial key sets for `version` and client Destination
/// Connection ID `dcid` per RFC 9001 §5.2 and RFC 9369 §3.3.1.
///
/// # Errors
///
/// Returns [`CryptoError::KeyDerivationFailed`] if HKDF derivation fails.
pub fn derive_initial_keys(
    version: QuicVersion,
    dcid: &[u8],
) -> Result<InitialKeyPair, CryptoError> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(version.initial_salt()), dcid);

    let mut client_secret_bytes = [0u8; 32];
    let mut server_secret_bytes = [0u8; 32];
    hkdf_expand_label(&prk, b"client in", &mut client_secret_bytes)?;
    hkdf_expand_label(&prk, b"server in", &mut server_secret_bytes)?;

    let client_secret = TrafficSecret::new(client_secret_bytes);
    let server_secret = TrafficSecret::new(server_secret_bytes);
    client_secret_bytes.zeroize();
    server_secret_bytes.zeroize();

    let client = client_secret.derive_key_set(version, CipherSuite::Aes128GcmSha256)?;
    let server = server_secret.derive_key_set(version, CipherSuite::Aes128GcmSha256)?;

    Ok(InitialKeyPair { client, server })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9001_appendix_a1_and_rfc9369_appendix_a_initial_keys() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

        // RFC 9001 Appendix A.1 exact client & server Initial key/iv/hp bytes.
        let v1 = derive_initial_keys(QuicVersion::V1, &dcid).expect("v1 keys");
        assert_eq!(
            v1.client.packet.raw_key(),
            &[
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            v1.client.packet.raw_iv(),
            &[
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            v1.client.header.raw_key(),
            &[
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );
        assert_eq!(
            v1.server.packet.raw_key(),
            &[
                0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06,
                0x7e, 0x37
            ]
        );
        assert_eq!(
            v1.server.packet.raw_iv(),
            &[
                0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e
            ]
        );
        assert_eq!(
            v1.server.header.raw_key(),
            &[
                0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76, 0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea,
                0xa3, 0x14
            ]
        );

        // RFC 9369 Appendix A.1 exact QUIC v2 client Initial key/iv/hp bytes.
        let v2 = derive_initial_keys(QuicVersion::V2, &dcid).expect("v2 keys");
        assert_eq!(
            v2.client.packet.raw_key(),
            &[
                0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90, 0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd,
                0x04, 0x5d
            ]
        );
        assert_eq!(
            v2.client.packet.raw_iv(),
            &[
                0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f
            ]
        );
        assert_eq!(
            v2.client.header.raw_key(),
            &[
                0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45, 0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29,
                0x4b, 0xa9
            ]
        );
    }
}
