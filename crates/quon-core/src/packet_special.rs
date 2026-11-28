//! RFC 9000 special packet codecs: Version Negotiation (§17.2.1), Retry (§17.2.5 / §8.1),
//! stateless address-validation tokens, and Stateless Reset (§10.3).
//!
//! Strictly `#![no_std]` with zero heap allocation and zero `unsafe`.

use quon_crypto::{
    QuicVersion, RETRY_TAG_LEN, compute_retry_integrity_tag, compute_token_mac,
    verify_retry_integrity_tag,
};

use crate::cid::ConnectionId;
use crate::error::CoreError;
use crate::packet::LongPacketType;
use crate::varint::{BufReader, BufWriter};

/// Maximum number of supported versions decoded from a Version Negotiation packet without `alloc`.
pub const MAX_VN_VERSIONS: usize = 8;

/// Maximum address-validation token payload length supported in stack-only `no_std` paths.
pub const MAX_RETRY_TOKEN_LEN: usize = 64;

/// Minimum length of an RFC 9000 §10.3 Stateless Reset packet (`5` random prefix + `16` token).
pub const MIN_STATELESS_RESET_LEN: usize = 21;

/// Parsed RFC 9000 §17.2.1 Version Negotiation packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionNegotiationPacket {
    /// Destination Connection ID echoed from client's SCID.
    pub dcid: ConnectionId,
    /// Source Connection ID echoed from client's DCID.
    pub scid: ConnectionId,
    /// Supported QUIC versions advertised by the server (valid prefix is `&versions[..version_count]`).
    pub versions: [u32; MAX_VN_VERSIONS],
    /// Number of decoded versions stored in `versions`.
    pub version_count: usize,
}

impl VersionNegotiationPacket {
    /// Returns the slice of advertised 32-bit wire versions.
    #[must_use]
    pub fn supported_versions(&self) -> &[u32] {
        &self.versions[..self.version_count]
    }

    /// Selects the highest mutually supported [`QuicVersion`] from this packet (preferring v2 then v1).
    #[must_use]
    pub fn select_supported(&self) -> Option<QuicVersion> {
        let mut selected = None;
        for &raw in self.supported_versions() {
            if let Some(v) = QuicVersion::from_u32(raw) {
                match (selected, v) {
                    (_, QuicVersion::V2) => selected = Some(QuicVersion::V2),
                    (None, QuicVersion::V1) => selected = Some(QuicVersion::V1),
                    _ => {}
                }
            }
        }
        selected
    }
}

/// Encodes an RFC 9000 §17.2.1 Version Negotiation packet into `out`, returning total bytes written.
///
/// # Errors
///
/// Returns [`CoreError::BufferTooShort`] if `out` cannot hold the packet, or
/// [`CoreError::InvalidHeader`] if `versions` is empty.
pub fn encode_version_negotiation(
    out: &mut [u8],
    dcid: ConnectionId,
    scid: ConnectionId,
    versions: &[u32],
) -> Result<usize, CoreError> {
    if versions.is_empty() {
        return Err(CoreError::InvalidHeader);
    }
    let mut w = BufWriter::new(out);
    w.write_u8(0xc0)?;
    w.write_u32_be(0x0000_0000)?;
    w.write_u8(dcid.len() as u8)?;
    w.write_bytes(dcid.as_slice())?;
    w.write_u8(scid.len() as u8)?;
    w.write_bytes(scid.as_slice())?;
    for &v in versions {
        w.write_u32_be(v)?;
    }
    Ok(w.written())
}

/// Parses an RFC 9000 §17.2.1 Version Negotiation packet.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHeader`] or [`CoreError::UnexpectedEof`] if the packet is malformed.
pub fn parse_version_negotiation(buf: &[u8]) -> Result<VersionNegotiationPacket, CoreError> {
    let mut r = BufReader::new(buf);
    let first = r.read_u8()?;
    if (first & 0x80) == 0 {
        return Err(CoreError::InvalidHeader);
    }
    let version = r.read_u32_be()?;
    if version != 0 {
        return Err(CoreError::InvalidHeader);
    }
    let dcid_len = usize::from(r.read_u8()?);
    let dcid = ConnectionId::try_from_slice(r.read_bytes(dcid_len)?)?;
    let scid_len = usize::from(r.read_u8()?);
    let scid = ConnectionId::try_from_slice(r.read_bytes(scid_len)?)?;
    let rem = r.remaining();
    if rem == 0 || !rem.is_multiple_of(4) {
        return Err(CoreError::InvalidHeader);
    }
    let mut versions = [0u32; MAX_VN_VERSIONS];
    let mut version_count = 0usize;
    while r.remaining() >= 4 {
        let v = r.read_u32_be()?;
        if version_count < MAX_VN_VERSIONS {
            versions[version_count] = v;
            version_count += 1;
        }
    }
    Ok(VersionNegotiationPacket {
        dcid,
        scid,
        versions,
        version_count,
    })
}

/// Parsed RFC 9000 §17.2.5 / RFC 9369 Retry packet borrowing its token slice directly from the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPacket<'a> {
    /// QUIC version of the Retry packet.
    pub version: QuicVersion,
    /// Destination Connection ID (echoes client's SCID).
    pub dcid: ConnectionId,
    /// New server-chosen Source Connection ID that the client must adopt as DCID.
    pub scid: ConnectionId,
    /// Opaque address validation token to echo in the client's next Initial packet.
    pub token: &'a [u8],
    /// 16-byte RFC 9001 §5.8 / RFC 9369 §3.3.3 Retry Integrity Tag.
    pub integrity_tag: [u8; RETRY_TAG_LEN],
}

/// Encodes an authenticated RFC 9000 §17.2.5 / RFC 9369 Retry packet into `out`.
///
/// Computes and appends the exact 16-byte AEAD Retry Integrity Tag bound to `original_dcid`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHeader`] if `token` is empty, [`CoreError::BufferTooShort`] if `out`
/// is too small, or [`CoreError::Crypto`] if tag computation fails.
pub fn encode_retry_packet(
    out: &mut [u8],
    version: QuicVersion,
    original_dcid: ConnectionId,
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &[u8],
) -> Result<usize, CoreError> {
    if token.is_empty() {
        return Err(CoreError::InvalidHeader);
    }
    let type_bits = LongPacketType::Retry.to_wire_bits(version);
    let first = 0xc0 | (type_bits << 4);
    let mut w = BufWriter::new(out);
    w.write_u8(first)?;
    w.write_u32_be(version.to_u32())?;
    w.write_u8(dcid.len() as u8)?;
    w.write_bytes(dcid.as_slice())?;
    w.write_u8(scid.len() as u8)?;
    w.write_bytes(scid.as_slice())?;
    w.write_bytes(token)?;
    let without_tag_len = w.written();
    let tag =
        compute_retry_integrity_tag(version, original_dcid.as_slice(), &out[..without_tag_len])?;
    if without_tag_len + RETRY_TAG_LEN > out.len() {
        return Err(CoreError::BufferTooShort);
    }
    out[without_tag_len..without_tag_len + RETRY_TAG_LEN].copy_from_slice(&tag);
    Ok(without_tag_len + RETRY_TAG_LEN)
}

/// Parses and cryptographically verifies an RFC 9000 §17.2.5 / RFC 9369 Retry packet against
/// `original_dcid`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHeader`] on framing errors or [`CoreError::Crypto`] if the
/// Retry Integrity Tag does not verify.
pub fn parse_and_verify_retry_packet<'a>(
    buf: &'a [u8],
    original_dcid: ConnectionId,
) -> Result<RetryPacket<'a>, CoreError> {
    let mut r = BufReader::new(buf);
    let first = r.read_u8()?;
    if (first & 0xc0) != 0xc0 {
        return Err(CoreError::InvalidHeader);
    }
    let raw_ver = r.read_u32_be()?;
    let version = QuicVersion::from_u32(raw_ver).ok_or(CoreError::UnsupportedVersion(raw_ver))?;
    let pkt_type = LongPacketType::from_wire_bits(version, (first >> 4) & 0b11);
    if pkt_type != LongPacketType::Retry {
        return Err(CoreError::InvalidHeader);
    }
    let dcid_len = usize::from(r.read_u8()?);
    let dcid = ConnectionId::try_from_slice(r.read_bytes(dcid_len)?)?;
    let scid_len = usize::from(r.read_u8()?);
    let scid = ConnectionId::try_from_slice(r.read_bytes(scid_len)?)?;

    if r.remaining() <= RETRY_TAG_LEN {
        return Err(CoreError::InvalidHeader);
    }
    let token_len = r.remaining() - RETRY_TAG_LEN;
    let token = r.read_bytes(token_len)?;
    let integrity_tag = r.read_array::<RETRY_TAG_LEN>()?;

    verify_retry_integrity_tag(
        version,
        original_dcid.as_slice(),
        &buf[..buf.len() - RETRY_TAG_LEN],
        &integrity_tag,
    )?;

    Ok(RetryPacket {
        version,
        dcid,
        scid,
        token,
        integrity_tag,
    })
}

/// Decoded stateless address-validation token issued via Retry or `NEW_TOKEN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedToken {
    /// Whether this token came from a Retry packet (`true`) vs `NEW_TOKEN` (`false`).
    pub is_retry: bool,
    /// Issuance timestamp in seconds.
    pub issued_at_secs: u64,
    /// Original client Destination Connection ID (present for Retry tokens).
    pub original_dcid: ConnectionId,
}

/// Stateless pure-Rust HKDF-SHA256 Retry / `NEW_TOKEN` address-validation token codec.
///
/// Format: `[flags:1][issued_at_secs:8][odcid_len:1][odcid:0..20][mac:16]` (26..=46 bytes).
#[derive(Clone, Copy)]
pub struct RetryTokenCodec {
    secret: [u8; 32],
    max_age_secs: u64,
}

impl core::fmt::Debug for RetryTokenCodec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RetryTokenCodec")
            .field("secret", &"<redacted>")
            .field("max_age_secs", &self.max_age_secs)
            .finish()
    }
}

impl RetryTokenCodec {
    /// Creates a stateless token codec with `secret` and validity window `max_age_secs`.
    #[must_use]
    pub const fn new(secret: [u8; 32], max_age_secs: u64) -> Self {
        Self {
            secret,
            max_age_secs,
        }
    }

    /// Encodes a signed address-validation token bound to `client_addr_bytes` into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if `out` cannot hold the encoded token.
    pub fn issue(
        &self,
        is_retry: bool,
        issued_at_secs: u64,
        client_addr_bytes: &[u8],
        original_dcid: ConnectionId,
        out: &mut [u8],
    ) -> Result<usize, CoreError> {
        let body_len = {
            let mut w = BufWriter::new(out);
            w.write_u8(u8::from(is_retry))?;
            w.write_bytes(&issued_at_secs.to_be_bytes())?;
            w.write_u8(original_dcid.len() as u8)?;
            w.write_bytes(original_dcid.as_slice())?;
            w.written()
        };
        if body_len + 16 > out.len() {
            return Err(CoreError::BufferTooShort);
        }
        let mac = self.compute_mac(&out[..body_len], client_addr_bytes);
        out[body_len..body_len + 16].copy_from_slice(&mac);
        Ok(body_len + 16)
    }

    /// Validates an incoming address-validation token against `client_addr_bytes` and `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidHeader`] if the token is malformed, expired, or fails MAC verification.
    pub fn verify(
        &self,
        token: &[u8],
        client_addr_bytes: &[u8],
        now_secs: u64,
    ) -> Result<ValidatedToken, CoreError> {
        if token.len() < 10 + 16 || token.len() > 30 + 16 {
            return Err(CoreError::InvalidHeader);
        }
        let body_len = token.len() - 16;
        let body = &token[..body_len];
        let provided_mac = &token[body_len..];
        let expected_mac = self.compute_mac(body, client_addr_bytes);

        let mut diff = 0u8;
        for i in 0..16 {
            diff |= provided_mac[i] ^ expected_mac[i];
        }
        if diff != 0 {
            return Err(CoreError::InvalidHeader);
        }

        let mut r = BufReader::new(body);
        let flags = r.read_u8()?;
        let ts_bytes = r.read_array::<8>()?;
        let issued_at_secs = u64::from_be_bytes(ts_bytes);
        let odcid_len = usize::from(r.read_u8()?);
        if odcid_len != r.remaining() {
            return Err(CoreError::InvalidHeader);
        }
        let original_dcid = ConnectionId::try_from_slice(r.read_bytes(odcid_len)?)?;

        if now_secs < issued_at_secs || now_secs - issued_at_secs > self.max_age_secs {
            return Err(CoreError::InvalidHeader);
        }

        Ok(ValidatedToken {
            is_retry: (flags & 1) != 0,
            issued_at_secs,
            original_dcid,
        })
    }

    fn compute_mac(&self, body: &[u8], client_addr_bytes: &[u8]) -> [u8; 16] {
        let mut msg = [0u8; 96];
        let body_n = body.len().min(48);
        let addr_n = client_addr_bytes.len().min(48);
        msg[..body_n].copy_from_slice(&body[..body_n]);
        msg[body_n..body_n + addr_n].copy_from_slice(&client_addr_bytes[..addr_n]);
        compute_token_mac(
            &self.secret,
            b"quic-retry-token-v1",
            &msg[..body_n + addr_n],
        )
    }
}

/// Encodes an RFC 9000 §10.3 Stateless Reset packet into `out`.
///
/// The first byte has fixed bit `0x40` set and long-header bit `0x80` cleared so it is
/// indistinguishable from a 1-RTT Short Header packet. `unpredictable_prefix` supplies random
/// padding bytes (at least 5 bytes); the final 16 bytes carry `reset_token`.
///
/// # Errors
///
/// Returns [`CoreError::BufferTooShort`] if `out.len() < MIN_STATELESS_RESET_LEN` or if
/// `unpredictable_prefix.len() < 5`.
pub fn encode_stateless_reset(
    out: &mut [u8],
    unpredictable_prefix: &[u8],
    reset_token: [u8; 16],
) -> Result<usize, CoreError> {
    if unpredictable_prefix.len() < 5 {
        return Err(CoreError::BufferTooShort);
    }
    let total = unpredictable_prefix.len() + 16;
    if total < MIN_STATELESS_RESET_LEN || out.len() < total {
        return Err(CoreError::BufferTooShort);
    }
    out[..unpredictable_prefix.len()].copy_from_slice(unpredictable_prefix);
    out[0] = (out[0] & 0x3f) | 0x40;
    out[unpredictable_prefix.len()..total].copy_from_slice(&reset_token);
    Ok(total)
}

/// Checks in constant time whether `datagram` terminates with any known RFC 9000 §10.3
/// 16-byte Stateless Reset Token.
#[must_use]
pub fn detect_stateless_reset(datagram: &[u8], known_tokens: &[[u8; 16]]) -> bool {
    if datagram.len() < MIN_STATELESS_RESET_LEN || (datagram[0] & 0x80) != 0 {
        return false;
    }
    let tail = &datagram[datagram.len() - 16..];
    for token in known_tokens {
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= tail[i] ^ token[i];
        }
        if diff == 0 {
            return true;
        }
    }
    false
}
