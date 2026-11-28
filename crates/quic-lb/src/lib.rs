//! Pure-Rust `#![no_std]` QUIC-LB (`draft-ietf-quic-load-balancers`) Connection ID
//! generation and stateless routing.
//!
//! Designed for zero-allocation execution across:
//! - User-space thread-per-core UDP dispatchers (sharding incoming packets to the owning core).
//! - L4 load balancers and eBPF/XDP-compatible routing planes.
//! - QUIC servers issuing routable Connection IDs with hitless configuration rotation (`ConfigId` 0..=6).
//!
//! Supported algorithms:
//! - [`LbAlgorithm::Plaintext`]: direct server ID embedding (testing/internal networks).
//! - [`LbAlgorithm::BlockCipher`]: single-pass AES-128-ECB over 16-byte `(server_id || nonce)`.
//! - [`LbAlgorithm::StreamCipher`]: 4-pass Feistel network with AES-128 PRF supporting arbitrary
//!   lengths (`2..=19` payload bytes, `3..=20` total CID bytes).

#![no_std]

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum QUIC Connection ID length in bytes (RFC 9000 §17.2).
pub const MAX_CID_LEN: usize = 20;

/// Maximum QUIC-LB Server ID length in bytes (`1..=15`).
pub const MAX_SERVER_ID_LEN: usize = 15;

/// Reserved `ConfigId` value (`0b111 = 7`) indicating an unroutable/legacy Connection ID.
pub const UNROUTABLE_CONFIG_ID: u8 = 7;

/// Errors returned by QUIC-LB configuration, generation, and routing operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LbError {
    /// Configuration ID must be in `0..=6` (`7` is reserved for unroutable CIDs).
    InvalidConfigId,
    /// Server ID length must be in `1..=15`.
    InvalidServerIdLength,
    /// Nonce length must be in `1..=18` and `1 + server_id_len + nonce_len <= 20`.
    InvalidNonceLength,
    /// Single-pass block cipher mode requires `server_id_len + nonce_len == 16`.
    BlockCipherRequires16Bytes,
    /// Supplied nonce slice does not match configured nonce length.
    NonceLengthMismatch,
    /// Supplied Connection ID is empty or shorter than required by the matched config.
    CidTooShort,
    /// Connection ID self-describing length disagrees with the actual CID length.
    InvalidSelfDescribedLength,
}

impl fmt::Display for LbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfigId => f.write_str("config id must be in 0..=6"),
            Self::InvalidServerIdLength => f.write_str("server id length must be in 1..=15"),
            Self::InvalidNonceLength => f.write_str("nonce length out of valid range"),
            Self::BlockCipherRequires16Bytes => {
                f.write_str("block cipher mode requires server_id_len + nonce_len == 16")
            }
            Self::NonceLengthMismatch => f.write_str("nonce length does not match config"),
            Self::CidTooShort => f.write_str("connection id too short for matched config"),
            Self::InvalidSelfDescribedLength => {
                f.write_str("self-describing cid length does not match packet cid")
            }
        }
    }
}

impl core::error::Error for LbError {}

/// 3-bit QUIC-LB configuration rotation identifier (`0..=6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigId(u8);

impl ConfigId {
    /// Creates a validated [`ConfigId`] in `0..=6`.
    ///
    /// # Errors
    ///
    /// Returns [`LbError::InvalidConfigId`] if `raw >= 7`.
    pub const fn try_new(raw: u8) -> Result<Self, LbError> {
        if raw >= UNROUTABLE_CONFIG_ID {
            Err(LbError::InvalidConfigId)
        } else {
            Ok(Self(raw))
        }
    }

    /// Returns the raw 3-bit identifier (`0..=6`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

/// Stack-allocated server or thread-per-core shard identifier (`1..=15` bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServerId {
    bytes: [u8; MAX_SERVER_ID_LEN],
    len: u8,
}

impl ServerId {
    /// Creates a [`ServerId`] from `bytes` (must have length `1..=15`).
    ///
    /// # Errors
    ///
    /// Returns [`LbError::InvalidServerIdLength`] if `bytes` is empty or exceeds 15 bytes.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, LbError> {
        if bytes.is_empty() || bytes.len() > MAX_SERVER_ID_LEN {
            return Err(LbError::InvalidServerIdLength);
        }
        let mut buf = [0u8; MAX_SERVER_ID_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: buf,
            len: bytes.len() as u8,
        })
    }

    /// Creates a 4-byte [`ServerId`] from a `u32` (convenient for worker/shard IDs).
    #[must_use]
    pub const fn from_u32(id: u32) -> Self {
        let b = id.to_be_bytes();
        let mut bytes = [0u8; MAX_SERVER_ID_LEN];
        bytes[0] = b[0];
        bytes[1] = b[1];
        bytes[2] = b[2];
        bytes[3] = b[3];
        Self { bytes, len: 4 }
    }

    /// Returns the server ID bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the server ID length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always returns `false` because valid server IDs are non-empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for ServerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerId(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Stack-allocated generated Connection ID (`2..=20` bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct GeneratedCid {
    bytes: [u8; MAX_CID_LEN],
    len: u8,
}

impl GeneratedCid {
    /// Returns the generated CID bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the CID length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for GeneratedCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GeneratedCid(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// First-octet length encoding mode for QUIC-LB CIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthMode {
    /// Lower 5 bits of the first octet encode `(cid.len() - 1)` so routers can inspect
    /// length directly from the first byte.
    SelfDescribing,
    /// Lower 5 bits carry caller-supplied opaque/random bits; routers rely on config length.
    FixedLength,
}

/// QUIC-LB cryptographic algorithm.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum LbAlgorithm {
    /// Plaintext CID encoding (no encryption).
    Plaintext,
    /// Single-pass AES-128-ECB block cipher (`server_id_len + nonce_len == 16`).
    BlockCipher {
        /// 128-bit shared secret between load balancer and QUIC servers.
        key: [u8; 16],
    },
    /// 4-pass Feistel stream cipher using AES-128 PRF (`2 <= server_id_len + nonce_len <= 19`).
    StreamCipher {
        /// 128-bit shared secret between load balancer and QUIC servers.
        key: [u8; 16],
    },
}

impl fmt::Debug for LbAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plaintext => f.write_str("Plaintext"),
            Self::BlockCipher { .. } => f.write_str("BlockCipher(<redacted>)"),
            Self::StreamCipher { .. } => f.write_str("StreamCipher(<redacted>)"),
        }
    }
}

/// Validated QUIC-LB configuration shared between a server and stateless routers.
#[derive(Debug, Clone)]
pub struct LbConfig {
    config_id: ConfigId,
    server_id_len: u8,
    nonce_len: u8,
    length_mode: LengthMode,
    algorithm: LbAlgorithm,
}

impl LbConfig {
    /// Validates and constructs a new [`LbConfig`].
    ///
    /// # Errors
    ///
    /// Returns an [`LbError`] if lengths violate QUIC-LB constraints or if
    /// [`LbAlgorithm::BlockCipher`] is selected with `server_id_len + nonce_len != 16`.
    pub fn try_new(
        config_id: ConfigId,
        server_id_len: usize,
        nonce_len: usize,
        length_mode: LengthMode,
        algorithm: LbAlgorithm,
    ) -> Result<Self, LbError> {
        if server_id_len == 0 || server_id_len > MAX_SERVER_ID_LEN {
            return Err(LbError::InvalidServerIdLength);
        }
        if nonce_len == 0 || 1 + server_id_len + nonce_len > MAX_CID_LEN {
            return Err(LbError::InvalidNonceLength);
        }
        if matches!(algorithm, LbAlgorithm::BlockCipher { .. }) && server_id_len + nonce_len != 16 {
            return Err(LbError::BlockCipherRequires16Bytes);
        }
        Ok(Self {
            config_id,
            server_id_len: server_id_len as u8,
            nonce_len: nonce_len as u8,
            length_mode,
            algorithm,
        })
    }

    /// Returns the 3-bit configuration rotation ID.
    #[must_use]
    pub const fn config_id(&self) -> ConfigId {
        self.config_id
    }

    /// Returns the total Connection ID length in bytes (`1 + server_id_len + nonce_len`).
    #[must_use]
    pub const fn cid_len(&self) -> usize {
        1 + self.server_id_len as usize + self.nonce_len as usize
    }

    /// Returns the configured server ID length in bytes.
    #[must_use]
    pub const fn server_id_len(&self) -> usize {
        self.server_id_len as usize
    }

    /// Returns the configured nonce length in bytes.
    #[must_use]
    pub const fn nonce_len(&self) -> usize {
        self.nonce_len as usize
    }
}

/// Server-side QUIC-LB Connection ID generator.
#[derive(Debug, Clone)]
pub struct CidGenerator {
    config: LbConfig,
    server_id: ServerId,
}

impl CidGenerator {
    /// Creates a generator bound to `config` and `server_id`.
    ///
    /// # Errors
    ///
    /// Returns [`LbError::InvalidServerIdLength`] if `server_id.len() != config.server_id_len()`.
    pub fn try_new(config: LbConfig, server_id: ServerId) -> Result<Self, LbError> {
        if server_id.len() != config.server_id_len() {
            return Err(LbError::InvalidServerIdLength);
        }
        Ok(Self { config, server_id })
    }

    /// Generates a routable Connection ID using the caller-provided `nonce` and optional
    /// 5-bit `first_octet_random` (ignored in [`LengthMode::SelfDescribing`]).
    ///
    /// # Errors
    ///
    /// Returns [`LbError::NonceLengthMismatch`] if `nonce.len() != config.nonce_len()`.
    pub fn generate(&self, nonce: &[u8], first_octet_random: u8) -> Result<GeneratedCid, LbError> {
        if nonce.len() != self.config.nonce_len() {
            return Err(LbError::NonceLengthMismatch);
        }

        let payload_len = self.config.server_id_len() + self.config.nonce_len();
        let total_len = 1 + payload_len;
        let low5 = match self.config.length_mode {
            LengthMode::SelfDescribing => (payload_len as u8) & 0x1f,
            LengthMode::FixedLength => first_octet_random & 0x1f,
        };
        let first_octet = (self.config.config_id.as_u8() << 5) | low5;

        let mut bytes = [0u8; MAX_CID_LEN];
        bytes[0] = first_octet;
        let sid_len = self.config.server_id_len();
        bytes[1..1 + sid_len].copy_from_slice(self.server_id.as_slice());
        bytes[1 + sid_len..total_len].copy_from_slice(nonce);

        match &self.config.algorithm {
            LbAlgorithm::Plaintext => {}
            LbAlgorithm::BlockCipher { key } => {
                let cipher = Aes128::new(key.into());
                let mut block: [u8; 16] = bytes[1..17]
                    .try_into()
                    .expect("BlockCipher config guarantees 16-byte payload");
                cipher.encrypt_block((&mut block).into());
                bytes[1..17].copy_from_slice(&block);
            }
            LbAlgorithm::StreamCipher { key } => {
                feistel_encrypt(key, &mut bytes[1..total_len]);
            }
        }

        Ok(GeneratedCid {
            bytes,
            len: total_len as u8,
        })
    }
}

/// Outcome of routing an incoming Destination Connection ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    /// Successfully extracted the target server/worker ID using `config_id`.
    Routed {
        /// Matched configuration slot (`0..=6`).
        config_id: ConfigId,
        /// Decoded server or thread-per-core shard identifier.
        server_id: ServerId,
    },
    /// CID carries unroutable Config ID `7` or references an unconfigured slot
    /// (caller should fall back to 4-tuple hashing or Initial routing).
    Fallback,
}

/// Stateless QUIC-LB router supporting up to 7 concurrent configs (`0..=6`) for hitless rotation.
#[derive(Debug, Default)]
pub struct CidRouter {
    configs: [Option<LbConfig>; 7],
}

impl CidRouter {
    /// Creates an empty router with no active configurations.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            configs: [None, None, None, None, None, None, None],
        }
    }

    /// Installs or replaces the configuration for `config.config_id()`.
    pub fn install_config(&mut self, config: LbConfig) {
        let slot = usize::from(config.config_id().as_u8());
        self.configs[slot] = Some(config);
    }

    /// Retires the configuration in slot `config_id`.
    pub fn retire_config(&mut self, config_id: ConfigId) {
        self.configs[usize::from(config_id.as_u8())] = None;
    }

    /// Routes an incoming QUIC Destination Connection ID without allocating.
    ///
    /// # Errors
    ///
    /// Returns [`LbError::CidTooShort`] or [`LbError::InvalidSelfDescribedLength`] if the
    /// CID matches an active config ID but violates its length invariants.
    pub fn route(&self, dcid: &[u8]) -> Result<RouteDecision, LbError> {
        let Some(&first) = dcid.first() else {
            return Err(LbError::CidTooShort);
        };
        let raw_cfg = first >> 5;
        if raw_cfg == UNROUTABLE_CONFIG_ID {
            return Ok(RouteDecision::Fallback);
        }
        let Some(cfg) = &self.configs[usize::from(raw_cfg)] else {
            return Ok(RouteDecision::Fallback);
        };

        let expected_len = cfg.cid_len();
        if dcid.len() < expected_len {
            return Err(LbError::CidTooShort);
        }
        if matches!(cfg.length_mode, LengthMode::SelfDescribing) {
            let encoded_payload_len = usize::from(first & 0x1f);
            if 1 + encoded_payload_len != expected_len || dcid.len() != expected_len {
                return Err(LbError::InvalidSelfDescribedLength);
            }
        }

        let payload_len = expected_len - 1;
        let mut decoded = [0u8; MAX_CID_LEN];
        decoded[..payload_len].copy_from_slice(&dcid[1..expected_len]);

        match &cfg.algorithm {
            LbAlgorithm::Plaintext => {}
            LbAlgorithm::BlockCipher { key } => {
                let cipher = Aes128::new(key.into());
                let mut block: [u8; 16] = decoded[..16]
                    .try_into()
                    .expect("BlockCipher config guarantees 16-byte payload");
                cipher.decrypt_block((&mut block).into());
                decoded[..16].copy_from_slice(&block);
            }
            LbAlgorithm::StreamCipher { key } => {
                feistel_decrypt(key, &mut decoded[..payload_len]);
            }
        }

        let server_id = ServerId::try_from_slice(&decoded[..cfg.server_id_len()])?;
        Ok(RouteDecision::Routed {
            config_id: cfg.config_id(),
            server_id,
        })
    }
}

/// 4-pass QUIC-LB Feistel encryption over `buf` (`2 <= buf.len() <= 19`).
fn feistel_encrypt(key: &[u8; 16], buf: &mut [u8]) {
    let cipher = Aes128::new(key.into());
    let n = buf.len();
    for pass in 1u8..=4 {
        feistel_round(&cipher, buf, n, pass);
    }
}

/// 4-pass QUIC-LB Feistel decryption over `buf` (exact inverse: passes 4, 3, 2, 1).
fn feistel_decrypt(key: &[u8; 16], buf: &mut [u8]) {
    let cipher = Aes128::new(key.into());
    let n = buf.len();
    for pass in (1u8..=4).rev() {
        feistel_round(&cipher, buf, n, pass);
    }
}

/// Executes a single involutive Feistel pass (odd pass mutates right half using left half;
/// even pass mutates left half using right half), supporting both even and odd byte lengths
/// via nibble splitting of the middle byte per `draft-ietf-quic-load-balancers`.
fn feistel_round(cipher: &Aes128, buf: &mut [u8], n: usize, pass: u8) {
    let half = n / 2;
    let is_odd = n % 2 == 1;
    let mut prf_in = [0u8; 16];
    prf_in[14] = n as u8;
    prf_in[15] = pass;

    if pass % 2 == 1 {
        // Odd pass: input = L (first `half` bytes + high nibble of middle byte if odd),
        // XOR PRF output into R (low nibble of middle byte if odd + last `half` bytes).
        prf_in[..half].copy_from_slice(&buf[..half]);
        if is_odd {
            prf_in[half] = buf[half] & 0xf0;
        }
        cipher.encrypt_block((&mut prf_in).into());
        if is_odd {
            buf[half] ^= prf_in[0] & 0x0f;
            for i in 0..half {
                buf[half + 1 + i] ^= prf_in[1 + i];
            }
        } else {
            for i in 0..half {
                buf[half + i] ^= prf_in[i];
            }
        }
    } else {
        // Even pass: input = R (low nibble of middle byte if odd + last `half` bytes),
        // XOR PRF output into L (first `half` bytes + high nibble of middle byte if odd).
        if is_odd {
            prf_in[0] = buf[half] & 0x0f;
            prf_in[1..1 + half].copy_from_slice(&buf[half + 1..n]);
        } else {
            prf_in[..half].copy_from_slice(&buf[half..n]);
        }
        cipher.encrypt_block((&mut prf_in).into());
        for i in 0..half {
            buf[i] ^= prf_in[i];
        }
        if is_odd {
            buf[half] ^= prf_in[half] & 0xf0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_roundtrip_and_rotation() {
        let c0 = ConfigId::try_new(0).expect("valid cfg 0");
        let c3 = ConfigId::try_new(3).expect("valid cfg 3");
        let sid = ServerId::from_u32(0x1122_3344);

        let cfg0 = LbConfig::try_new(c0, 4, 4, LengthMode::SelfDescribing, LbAlgorithm::Plaintext)
            .expect("cfg0");
        let cfg3 = LbConfig::try_new(c3, 4, 4, LengthMode::SelfDescribing, LbAlgorithm::Plaintext)
            .expect("cfg3");

        let gen0 = CidGenerator::try_new(cfg0.clone(), sid).expect("gen0");
        let gen3 =
            CidGenerator::try_new(cfg3.clone(), ServerId::from_u32(0xdead_beef)).expect("gen3");

        let cid0 = gen0.generate(&[1, 2, 3, 4], 0).expect("cid0");
        let cid3 = gen3.generate(&[9, 8, 7, 6], 0).expect("cid3");

        let mut router = CidRouter::new();
        router.install_config(cfg0);
        router.install_config(cfg3);

        assert_eq!(
            router.route(cid0.as_slice()),
            Ok(RouteDecision::Routed {
                config_id: c0,
                server_id: sid
            })
        );
        assert_eq!(
            router.route(cid3.as_slice()),
            Ok(RouteDecision::Routed {
                config_id: c3,
                server_id: ServerId::from_u32(0xdead_beef)
            })
        );

        // Retiring c0 makes cid0 fall back gracefully without panicking.
        router.retire_config(c0);
        assert_eq!(router.route(cid0.as_slice()), Ok(RouteDecision::Fallback));

        // Unroutable config ID 7 (0b111_00000 = 0xe0) falls back.
        assert_eq!(router.route(&[0xe5, 1, 2, 3]), Ok(RouteDecision::Fallback));
    }

    #[test]
    fn block_cipher_encrypts_and_routes_correctly() {
        let key = [0x5a; 16];
        let cid_id = ConfigId::try_new(1).expect("cfg 1");
        let sid = ServerId::try_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).expect("sid");
        let cfg = LbConfig::try_new(
            cid_id,
            6,
            10,
            LengthMode::SelfDescribing,
            LbAlgorithm::BlockCipher { key },
        )
        .expect("block cipher cfg");

        let generator = CidGenerator::try_new(cfg.clone(), sid).expect("gen");
        let cid = generator
            .generate(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 0)
            .expect("cid");
        assert_eq!(cid.len(), 17);
        // Server ID must not appear in plaintext inside the encrypted CID.
        assert_ne!(&cid.as_slice()[1..7], sid.as_slice());

        let mut router = CidRouter::new();
        router.install_config(cfg);
        assert_eq!(
            router.route(cid.as_slice()),
            Ok(RouteDecision::Routed {
                config_id: cid_id,
                server_id: sid
            })
        );
    }

    #[test]
    fn stream_cipher_feistel_handles_every_even_and_odd_length() {
        let key = [0x3c; 16];
        let cfg_id = ConfigId::try_new(2).expect("cfg 2");

        // Test every total payload length from 2 to 19 bytes (both even and odd nibble splits).
        for payload_len in 2..=19 {
            let sid_len = (payload_len / 2).clamp(1, MAX_SERVER_ID_LEN);
            let nonce_len = payload_len - sid_len;
            let sid_bytes: [u8; MAX_SERVER_ID_LEN] = core::array::from_fn(|i| (i as u8) + 0x10);
            let nonce_bytes: [u8; 18] = core::array::from_fn(|i| (i as u8) ^ 0xa5);

            let sid = ServerId::try_from_slice(&sid_bytes[..sid_len]).expect("sid");
            let cfg = LbConfig::try_new(
                cfg_id,
                sid_len,
                nonce_len,
                LengthMode::SelfDescribing,
                LbAlgorithm::StreamCipher { key },
            )
            .expect("stream cfg");

            let generator = CidGenerator::try_new(cfg.clone(), sid).expect("gen");
            let cid = generator
                .generate(&nonce_bytes[..nonce_len], 0)
                .expect("cid");
            assert_eq!(cid.len(), 1 + payload_len);

            let mut router = CidRouter::new();
            router.install_config(cfg);
            let routed = router.route(cid.as_slice()).expect("route");
            assert_eq!(
                routed,
                RouteDecision::Routed {
                    config_id: cfg_id,
                    server_id: sid
                },
                "feistel failed for payload_len={payload_len}"
            );
        }
    }

    #[test]
    fn config_validation_rejects_invalid_inputs() {
        assert_eq!(ConfigId::try_new(7), Err(LbError::InvalidConfigId));
        assert_eq!(
            ServerId::try_from_slice(&[]),
            Err(LbError::InvalidServerIdLength)
        );
        assert_eq!(
            LbConfig::try_new(
                ConfigId::try_new(0).expect("0"),
                4,
                4,
                LengthMode::FixedLength,
                LbAlgorithm::BlockCipher { key: [0; 16] }
            )
            .expect_err("block cipher must reject 8-byte payload"),
            LbError::BlockCipherRequires16Bytes
        );
    }
}
