//! Pure-Rust `rustls::crypto::CryptoProvider` for QUIC combining `rustls-pure` with `quon-crypto`.

use std::sync::OnceLock;

use quon_crypto::{CipherSuite, HeaderProtectionKey, PacketKey};
use rustls::crypto::CryptoProvider;
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::quic::{
    Algorithm as RustlsQuicAlg, HeaderProtectionKey as RustlsHpKey, PacketKey as RustlsPacketKey,
    Tag as RustlsTag,
};
use rustls::{
    CipherSuite as RustlsCipherSuite, Error as RustlsError, SupportedCipherSuite, Tls13CipherSuite,
};

/// `rustls::quic::Algorithm` backed directly by [`quon-crypto`](quon_crypto).
struct QuicCryptoAlg {
    suite: CipherSuite,
    #[cfg(feature = "hw-crypto")]
    use_hw: bool,
}

static QUIC_AES_128_GCM: QuicCryptoAlg = QuicCryptoAlg {
    suite: CipherSuite::Aes128GcmSha256,
    #[cfg(feature = "hw-crypto")]
    use_hw: false,
};
static QUIC_AES_256_GCM: QuicCryptoAlg = QuicCryptoAlg {
    suite: CipherSuite::Aes256GcmSha384,
    #[cfg(feature = "hw-crypto")]
    use_hw: false,
};
static QUIC_CHACHA20_POLY1305: QuicCryptoAlg = QuicCryptoAlg {
    suite: CipherSuite::ChaCha20Poly1305Sha256,
    #[cfg(feature = "hw-crypto")]
    use_hw: false,
};

#[cfg(feature = "hw-crypto")]
static HW_QUIC_AES_128_GCM: QuicCryptoAlg = QuicCryptoAlg {
    suite: CipherSuite::Aes128GcmSha256,
    use_hw: true,
};
#[cfg(feature = "hw-crypto")]
static HW_QUIC_AES_256_GCM: QuicCryptoAlg = QuicCryptoAlg {
    suite: CipherSuite::Aes256GcmSha384,
    use_hw: true,
};
#[cfg(feature = "hw-crypto")]
static HW_QUIC_CHACHA20_POLY1305: QuicCryptoAlg = QuicCryptoAlg {
    suite: CipherSuite::ChaCha20Poly1305Sha256,
    use_hw: true,
};

struct QuicPacketKeyAdapter(PacketKey);

impl RustlsPacketKey for QuicPacketKeyAdapter {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<RustlsTag, RustlsError> {
        let tag = self
            .0
            .encrypt_in_place(packet_number, header, payload)
            .map_err(|_| RustlsError::EncryptError)?;
        Ok(RustlsTag::from(tag.as_slice()))
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<RustlsTag, RustlsError> {
        let tag = self
            .0
            .encrypt_in_place_for_path(path_id, packet_number, header, payload)
            .map_err(|_| RustlsError::EncryptError)?;
        Ok(RustlsTag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        self.decrypt_in_place_for_path(0, packet_number, header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], RustlsError> {
        let tag_len = self.0.tag_len();
        if payload.len() < tag_len {
            return Err(RustlsError::DecryptError);
        }
        let ct_len = payload.len() - tag_len;
        let (ct, tag_slice) = payload.split_at_mut(ct_len);
        let tag: [u8; 16] = tag_slice
            .try_into()
            .map_err(|_| RustlsError::DecryptError)?;
        self.0
            .open_in_place_for_path(path_id, packet_number, header, ct, &tag)
            .map_err(|_| RustlsError::DecryptError)?;
        Ok(&payload[..ct_len])
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

struct QuicHpKeyAdapter(HeaderProtectionKey);

impl RustlsHpKey for QuicHpKeyAdapter {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let sample_arr: &[u8; 16] = sample.try_into().map_err(|_| RustlsError::EncryptError)?;
        // RFC 9001 §5.4.1: `rustls::quic::HeaderProtectionKey` callers may pass up to 4 bytes
        // starting at `pn_offset`; read the unprotected `pn_len` BEFORE masking `*first`.
        let pn_len = usize::from(*first & 0x03) + 1;
        if packet_number.len() < pn_len {
            return Err(RustlsError::EncryptError);
        }
        let mask = self.0.new_mask(sample_arr);
        let first_mask = if (*first & 0x80) != 0 { 0x0f } else { 0x1f };
        *first ^= mask[0] & first_mask;
        for (i, b) in packet_number[..pn_len].iter_mut().enumerate() {
            *b ^= mask[1 + i];
        }
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), RustlsError> {
        let sample_arr: &[u8; 16] = sample.try_into().map_err(|_| RustlsError::DecryptError)?;
        let mask = self.0.new_mask(sample_arr);
        let first_mask = if (*first & 0x80) != 0 { 0x0f } else { 0x1f };
        *first ^= mask[0] & first_mask;
        // Read the now-unprotected `pn_len` AFTER unmasking `*first` so bytes beyond the packet
        // number (beginning of ciphertext) are never corrupted.
        let pn_len = usize::from(*first & 0x03) + 1;
        if packet_number.len() < pn_len {
            return Err(RustlsError::DecryptError);
        }
        for (i, b) in packet_number[..pn_len].iter_mut().enumerate() {
            *b ^= mask[1 + i];
        }
        Ok(())
    }

    fn sample_len(&self) -> usize {
        quon_crypto::HEADER_SAMPLE_LEN
    }
}

impl RustlsQuicAlg for QuicCryptoAlg {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn RustlsPacketKey> {
        let mut iv_arr = [0u8; 12];
        iv_arr.copy_from_slice(iv.as_ref());
        #[cfg(feature = "hw-crypto")]
        let use_hw = self.use_hw;
        #[cfg(not(feature = "hw-crypto"))]
        let use_hw = false;
        let pk = match (self.suite, use_hw) {
            (CipherSuite::Aes128GcmSha256, true) => {
                let mut k = [0u8; 16];
                k.copy_from_slice(&key.as_ref()[..16]);
                PacketKey::new_aes_128_gcm(k, iv_arr)
            }
            (CipherSuite::Aes128GcmSha256, false) => {
                let mut k = [0u8; 16];
                k.copy_from_slice(&key.as_ref()[..16]);
                PacketKey::new_aes_128_gcm_pure_rust(k, iv_arr)
            }
            (CipherSuite::Aes256GcmSha384, true) => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key.as_ref()[..32]);
                PacketKey::new_aes_256_gcm(k, iv_arr)
            }
            (CipherSuite::Aes256GcmSha384, false) => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key.as_ref()[..32]);
                PacketKey::new_aes_256_gcm_pure_rust(k, iv_arr)
            }
            (CipherSuite::ChaCha20Poly1305Sha256, true) => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key.as_ref()[..32]);
                PacketKey::new_chacha20_poly1305(k, iv_arr)
            }
            (CipherSuite::ChaCha20Poly1305Sha256, false) => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key.as_ref()[..32]);
                PacketKey::new_chacha20_poly1305_pure_rust(k, iv_arr)
            }
        };
        Box::new(QuicPacketKeyAdapter(pk))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn RustlsHpKey> {
        let hp = match self.suite {
            CipherSuite::Aes128GcmSha256 => {
                let mut k = [0u8; 16];
                k.copy_from_slice(&key.as_ref()[..16]);
                HeaderProtectionKey::new_aes_128(k)
            }
            CipherSuite::Aes256GcmSha384 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key.as_ref()[..32]);
                HeaderProtectionKey::new_aes_256(k)
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key.as_ref()[..32]);
                HeaderProtectionKey::new_chacha20(k)
            }
        };
        Box::new(QuicHpKeyAdapter(hp))
    }

    fn aead_key_len(&self) -> usize {
        match self.suite {
            CipherSuite::Aes128GcmSha256 => 16,
            CipherSuite::Aes256GcmSha384 | CipherSuite::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

fn quic_enabled_suites() -> &'static [SupportedCipherSuite] {
    static SUITES: OnceLock<&'static [SupportedCipherSuite]> = OnceLock::new();
    SUITES.get_or_init(|| {
        let base = rustls_pure::provider();
        let mut out = Vec::with_capacity(3);
        for cs in base.cipher_suites {
            let tls13 = match cs {
                SupportedCipherSuite::Tls13(tls13) => tls13,
                #[allow(
                    unreachable_patterns,
                    reason = "rustls/tls12 variant exists only when hw-crypto enables rustls-graviola"
                )]
                _ => continue,
            };
            let quic_alg: Option<&'static dyn RustlsQuicAlg> = match tls13.common.suite {
                RustlsCipherSuite::TLS13_AES_128_GCM_SHA256 => Some(&QUIC_AES_128_GCM),
                RustlsCipherSuite::TLS13_AES_256_GCM_SHA384 => Some(&QUIC_AES_256_GCM),
                RustlsCipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(&QUIC_CHACHA20_POLY1305),
                _ => None,
            };
            if let Some(alg) = quic_alg {
                let leaked: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
                    common: rustls::CipherSuiteCommon {
                        suite: tls13.common.suite,
                        hash_provider: tls13.common.hash_provider,
                        confidentiality_limit: tls13.common.confidentiality_limit,
                    },
                    hkdf_provider: tls13.hkdf_provider,
                    aead_alg: tls13.aead_alg,
                    quic: Some(alg),
                }));
                out.push(SupportedCipherSuite::Tls13(leaked));
            }
        }
        Box::leak(out.into_boxed_slice())
    })
}

/// Returns a pure-Rust `rustls::crypto::CryptoProvider` with full QUIC support
/// (`TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256`, plus post-quantum
/// `X25519MLKEM768`, `X25519`, `P-256`, `P-384`, ECDSA, and Ed25519) with zero C dependencies.
#[must_use]
pub fn pure_rust_quic_provider() -> CryptoProvider {
    let mut provider = rustls_pure::provider();
    provider.cipher_suites = quic_enabled_suites().to_vec();
    provider
}

/// Returns a pure-Rust QUIC `CryptoProvider` pinned to a single [`CipherSuite`].
#[must_use]
pub fn pure_rust_quic_provider_for_suite(suite: CipherSuite) -> CryptoProvider {
    let target = match suite {
        CipherSuite::Aes128GcmSha256 => RustlsCipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::Aes256GcmSha384 => RustlsCipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::ChaCha20Poly1305Sha256 => RustlsCipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    };
    let mut provider = pure_rust_quic_provider();
    provider.cipher_suites.retain(|cs| cs.suite() == target);
    provider
}

#[cfg(feature = "hw-crypto")]
fn hw_quic_enabled_suites() -> &'static [SupportedCipherSuite] {
    static SUITES: OnceLock<&'static [SupportedCipherSuite]> = OnceLock::new();
    SUITES.get_or_init(|| {
        let base = rustls_graviola::default_provider();
        let mut out = Vec::with_capacity(3);
        for cs in base.cipher_suites {
            let SupportedCipherSuite::Tls13(tls13) = cs else {
                continue;
            };
            let quic_alg: Option<&'static dyn RustlsQuicAlg> = match tls13.common.suite {
                RustlsCipherSuite::TLS13_AES_128_GCM_SHA256 => Some(&HW_QUIC_AES_128_GCM),
                RustlsCipherSuite::TLS13_AES_256_GCM_SHA384 => Some(&HW_QUIC_AES_256_GCM),
                RustlsCipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                    Some(&HW_QUIC_CHACHA20_POLY1305)
                }
                _ => None,
            };
            if let Some(alg) = quic_alg {
                let leaked: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
                    common: rustls::CipherSuiteCommon {
                        suite: tls13.common.suite,
                        hash_provider: tls13.common.hash_provider,
                        confidentiality_limit: tls13.common.confidentiality_limit,
                    },
                    hkdf_provider: tls13.hkdf_provider,
                    aead_alg: tls13.aead_alg,
                    quic: Some(alg),
                }));
                out.push(SupportedCipherSuite::Tls13(leaked));
            }
        }
        Box::leak(out.into_boxed_slice())
    })
}

/// Returns an opt-in hardware-accelerated `rustls::crypto::CryptoProvider` backed by
/// `rustls-graviola` (inline-assembly AES-NI/AVX2/VAES/NEON + `s2n-bignum`, zero C dependencies)
/// paired with `quon-crypto`'s hardware-accelerated QUIC AEAD keys.
///
/// Automatically falls back to [`pure_rust_quic_provider`] if the host CPU does not support the
/// required hardware instructions at runtime.
#[cfg(feature = "hw-crypto")]
#[must_use]
pub fn hardware_accelerated_quic_provider() -> CryptoProvider {
    if !quon_crypto::is_hw_crypto_cpu_supported() {
        return pure_rust_quic_provider();
    }
    let mut provider = rustls_graviola::default_provider();
    provider.cipher_suites = hw_quic_enabled_suites().to_vec();
    provider
}

/// Returns an opt-in hardware-accelerated QUIC `CryptoProvider` pinned to a single [`CipherSuite`].
#[cfg(feature = "hw-crypto")]
#[must_use]
pub fn hardware_accelerated_quic_provider_for_suite(suite: CipherSuite) -> CryptoProvider {
    let target = match suite {
        CipherSuite::Aes128GcmSha256 => RustlsCipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::Aes256GcmSha384 => RustlsCipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::ChaCha20Poly1305Sha256 => RustlsCipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    };
    let mut provider = hardware_accelerated_quic_provider();
    provider.cipher_suites.retain(|cs| cs.suite() == target);
    provider
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hp_key_adapter_masks_only_pn_len_bytes_in_4_byte_slice() {
        let hp = QuicHpKeyAdapter(HeaderProtectionKey::new_aes_128([0x42; 16]));
        let sample = [0x11u8; 16];

        // 1-byte packet number (`first & 0x03 == 0`) with 3 trailing ciphertext bytes in the
        // 4-byte slice passed by `rustls::quic::HeaderProtectionKey` callers (such as `quinn`).
        let mut first = 0xc0u8;
        let mut buf = [0x05u8, 0xaa, 0xbb, 0xcc];
        hp.encrypt_in_place(&sample, &mut first, &mut buf)
            .expect("hp encrypt");
        assert_eq!(
            &buf[1..],
            &[0xaa, 0xbb, 0xcc],
            "trailing ciphertext bytes after pn_len must remain untouched on encrypt"
        );

        hp.decrypt_in_place(&sample, &mut first, &mut buf)
            .expect("hp decrypt");
        assert_eq!(first, 0xc0);
        assert_eq!(
            buf,
            [0x05, 0xaa, 0xbb, 0xcc],
            "decrypt must restore first byte and pn without touching trailing ciphertext bytes"
        );
    }
}
