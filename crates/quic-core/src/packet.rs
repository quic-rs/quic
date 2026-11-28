//! RFC 9000 §17 & RFC 9369 packet headers, packet number codec, and in-place seal/open.

use quic_crypto::{
    AEAD_TAG_LEN, HeaderProtectionKey, KeySet, PacketKey, QuicVersion, apply_hp, remove_hp,
};

use crate::cid::ConnectionId;
use crate::error::CoreError;
use crate::varint::{BufReader, BufWriter, VarInt};

/// QUIC Long Header packet types (version-independent semantic enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LongPacketType {
    /// Initial packet (v1 wire bits `0b00`, v2 wire bits `0b01`).
    Initial,
    /// 0-RTT packet (v1 wire bits `0b01`, v2 wire bits `0b10`).
    ZeroRtt,
    /// Handshake packet (v1 wire bits `0b10`, v2 wire bits `0b11`).
    Handshake,
    /// Retry packet (v1 wire bits `0b11`, v2 wire bits `0b00`).
    Retry,
}

impl LongPacketType {
    /// Converts a 2-bit wire type into [`LongPacketType`] according to `version` (RFC 9369 §3.2).
    #[must_use]
    pub const fn from_wire_bits(version: QuicVersion, bits: u8) -> Self {
        match (version, bits & 0b11) {
            (QuicVersion::V1, 0b00) | (QuicVersion::V2, 0b01) => Self::Initial,
            (QuicVersion::V1, 0b01) | (QuicVersion::V2, 0b10) => Self::ZeroRtt,
            (QuicVersion::V1, 0b10) | (QuicVersion::V2, 0b11) => Self::Handshake,
            _ => Self::Retry,
        }
    }

    /// Converts this semantic packet type into its 2-bit wire representation for `version`.
    #[must_use]
    pub const fn to_wire_bits(self, version: QuicVersion) -> u8 {
        match (version, self) {
            (QuicVersion::V1, Self::Initial) | (QuicVersion::V2, Self::Retry) => 0b00,
            (QuicVersion::V1, Self::ZeroRtt) | (QuicVersion::V2, Self::Initial) => 0b01,
            (QuicVersion::V1, Self::Handshake) | (QuicVersion::V2, Self::ZeroRtt) => 0b10,
            (QuicVersion::V1, Self::Retry) | (QuicVersion::V2, Self::Handshake) => 0b11,
        }
    }
}

/// Parsed QUIC Long Header fields (before or after header unprotection).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongHeader {
    /// Wire QUIC version (v1 or v2).
    pub version: QuicVersion,
    /// Semantic long packet type.
    pub packet_type: LongPacketType,
    /// Destination Connection ID.
    pub dcid: ConnectionId,
    /// Source Connection ID.
    pub scid: ConnectionId,
    /// Byte offset where the packet number begins inside the packet buffer.
    pub pn_offset: usize,
    /// Total length of the packet (header + packet number + ciphertext + tag).
    pub packet_len: usize,
}

/// Parsed QUIC 1-RTT Short Header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortHeader {
    /// Spin bit (RFC 9000 §17.4).
    pub spin_bit: bool,
    /// Key phase bit (valid only after header protection removal).
    pub key_phase: bool,
    /// Destination Connection ID.
    pub dcid: ConnectionId,
    /// Byte offset where the packet number begins (`1 + dcid.len()`).
    pub pn_offset: usize,
}

/// Parsed QUIC packet header (Long or 1-RTT Short).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketHeader {
    /// Long header (Initial, 0-RTT, Handshake, or Retry).
    Long(LongHeader),
    /// 1-RTT short header.
    Short(ShortHeader),
}

/// Result of unprotecting and decrypting a QUIC packet in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedPacket {
    /// Parsed header (with `key_phase` populated for Short headers).
    pub header: PacketHeader,
    /// Reconstructed full 62-bit packet number.
    pub packet_number: u64,
    /// Start offset of decrypted plaintext frames within the input buffer.
    pub payload_start: usize,
    /// End offset (exclusive) of decrypted plaintext frames within the input buffer.
    pub payload_end: usize,
    /// Total bytes consumed from the datagram (supports coalesced packets).
    pub packet_len: usize,
}

/// Parses the unprotected prefix of a QUIC packet header so the caller can determine
/// the packet type, DCID, and packet-number offset before removing header protection.
///
/// `local_cid_len` is used when decoding 1-RTT Short Headers (which do not encode DCID length).
///
/// # Errors
///
/// Returns [`CoreError::InvalidHeader`], [`CoreError::UnsupportedVersion`], or
/// [`CoreError::UnexpectedEof`] on malformed packets.
pub fn parse_header_prefix(buf: &[u8], local_cid_len: usize) -> Result<PacketHeader, CoreError> {
    let mut r = BufReader::new(buf);
    let first = r.read_u8()?;
    // RFC 9000 §17.2 & §17.3: Fixed Bit (0x40) must be set on all non-VN packets.
    if first & 0x40 == 0 {
        return Err(CoreError::InvalidHeader);
    }

    if first & 0x80 != 0 {
        // Long header.
        let raw_version = r.read_u32_be()?;
        let version =
            QuicVersion::from_u32(raw_version).ok_or(CoreError::UnsupportedVersion(raw_version))?;
        let packet_type = LongPacketType::from_wire_bits(version, (first >> 4) & 0b11);

        let dcid_len = usize::from(r.read_u8()?);
        let dcid = ConnectionId::try_from_slice(r.read_bytes(dcid_len)?)?;
        let scid_len = usize::from(r.read_u8()?);
        let scid = ConnectionId::try_from_slice(r.read_bytes(scid_len)?)?;

        if packet_type == LongPacketType::Retry {
            return Ok(PacketHeader::Long(LongHeader {
                version,
                packet_type,
                dcid,
                scid,
                pn_offset: r.position(),
                packet_len: buf.len(),
            }));
        }

        if packet_type == LongPacketType::Initial {
            let token_len = usize::try_from(r.read_varint()?.into_inner())
                .map_err(|_| CoreError::InvalidHeader)?;
            let _token = r.read_bytes(token_len)?;
        }

        let remaining_len =
            usize::try_from(r.read_varint()?.into_inner()).map_err(|_| CoreError::InvalidHeader)?;
        let pn_offset = r.position();
        let packet_len = pn_offset
            .checked_add(remaining_len)
            .ok_or(CoreError::InvalidHeader)?;
        if packet_len > buf.len() {
            return Err(CoreError::UnexpectedEof);
        }

        Ok(PacketHeader::Long(LongHeader {
            version,
            packet_type,
            dcid,
            scid,
            pn_offset,
            packet_len,
        }))
    } else {
        // Short (1-RTT) header.
        let dcid = ConnectionId::try_from_slice(r.read_bytes(local_cid_len)?)?;
        let pn_offset = r.position();
        Ok(PacketHeader::Short(ShortHeader {
            spin_bit: (first & 0x20) != 0,
            key_phase: false,
            dcid,
            pn_offset,
        }))
    }
}

/// Computes the minimum encoded byte length (`1..=4`) for `pn` given `largest_acked`
/// per RFC 9000 Appendix A.2.
#[must_use]
pub const fn encoded_pn_len(pn: u64, largest_acked: Option<u64>) -> usize {
    let num_unacked = match largest_acked {
        Some(acked) => pn.saturating_sub(acked),
        None => pn.saturating_add(1),
    };
    if num_unacked < (1 << 7) {
        1
    } else if num_unacked < (1 << 15) {
        2
    } else if num_unacked < (1 << 23) {
        3
    } else {
        4
    }
}

/// Reconstructs a full packet number from a truncated wire packet number per
/// RFC 9000 Appendix A.3.
#[must_use]
pub const fn decode_packet_number(largest_pn: u64, truncated_pn: u64, pn_nbits: u32) -> u64 {
    let expected_pn = largest_pn.saturating_add(1);
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate_pn = (expected_pn & !pn_mask) | (truncated_pn & pn_mask);

    if candidate_pn.saturating_add(pn_hwin) <= expected_pn && candidate_pn < (1u64 << 62) - pn_win {
        candidate_pn + pn_win
    } else if candidate_pn > expected_pn.saturating_add(pn_hwin) && candidate_pn >= pn_win {
        candidate_pn - pn_win
    } else {
        candidate_pn
    }
}

/// Writes an encrypted, header-protected Long Header packet (Initial, 0-RTT, or Handshake)
/// directly into `out`, returning the total packet length written.
///
/// Ensures the ciphertext + packet number occupies at least 20 bytes (by zero-padding
/// plaintext if necessary) so header protection always has a valid 16-byte sample.
///
/// # Errors
///
/// Returns [`CoreError::BufferTooShort`] or [`CoreError::Crypto`] on failure.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit zero-copy packet sealing parameters"
)]
pub fn seal_long_packet(
    out: &mut [u8],
    version: QuicVersion,
    packet_type: LongPacketType,
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &[u8],
    packet_number: u64,
    pn_len: usize,
    plaintext: &[u8],
    min_total_len: usize,
    keys: &KeySet,
) -> Result<usize, CoreError> {
    if !(1..=4).contains(&pn_len) || packet_type == LongPacketType::Retry {
        return Err(CoreError::InvalidHeader);
    }

    // Header protection requires `pn_len + ciphertext_len + tag_len >= 4 + 16 = 20`.
    let min_payload_for_hp = 4usize.saturating_sub(pn_len);
    let mut padded_plaintext_len = plaintext.len().max(min_payload_for_hp);

    // First compute base header size without Length field to honor `min_total_len` (e.g. 1200 B Initial).
    let mut pre_len_size = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
    if packet_type == LongPacketType::Initial {
        pre_len_size += VarInt::try_from(token.len())?.encoded_len() + token.len();
    }

    // Compute exact Length varint and any extra padding required to hit `min_total_len`,
    // accounting for VarInt length-field growth across 1/2/4-byte boundaries.
    let mut length_field_val = pn_len + padded_plaintext_len + AEAD_TAG_LEN;
    let mut length_varint = VarInt::try_from(length_field_val)?;
    let mut total_len = pre_len_size + length_varint.encoded_len() + length_field_val;

    if total_len < min_total_len {
        let extra = min_total_len - total_len;
        let old_vi_len = length_varint.encoded_len();
        padded_plaintext_len += extra;
        length_field_val = pn_len + padded_plaintext_len + AEAD_TAG_LEN;
        length_varint = VarInt::try_from(length_field_val)?;
        let vi_growth = length_varint.encoded_len().saturating_sub(old_vi_len);
        if vi_growth > 0 && padded_plaintext_len >= plaintext.len() + vi_growth {
            let candidate_padded = padded_plaintext_len - vi_growth;
            let candidate_val = pn_len + candidate_padded + AEAD_TAG_LEN;
            let candidate_vi = VarInt::try_from(candidate_val)?;
            let candidate_total = pre_len_size + candidate_vi.encoded_len() + candidate_val;
            if candidate_total >= min_total_len {
                padded_plaintext_len = candidate_padded;
                length_field_val = candidate_val;
                length_varint = candidate_vi;
            }
        }
        total_len = pre_len_size + length_varint.encoded_len() + length_field_val;
    }

    if total_len > out.len() {
        return Err(CoreError::BufferTooShort);
    }

    let first_byte = 0xc0 | (packet_type.to_wire_bits(version) << 4) | ((pn_len as u8) - 1);
    let mut w = BufWriter::new(out);
    w.write_u8(first_byte)?;
    w.write_u32_be(version.to_u32())?;
    w.write_u8(dcid.len() as u8)?;
    w.write_bytes(dcid.as_slice())?;
    w.write_u8(scid.len() as u8)?;
    w.write_bytes(scid.as_slice())?;
    if packet_type == LongPacketType::Initial {
        w.write_varint(VarInt::try_from(token.len())?)?;
        w.write_bytes(token)?;
    }
    w.write_varint(length_varint)?;

    let pn_offset = w.written();
    let pn_bytes = packet_number.to_be_bytes();
    w.write_bytes(&pn_bytes[8 - pn_len..])?;

    let header_end = w.written();
    w.write_bytes(plaintext)?;
    if padded_plaintext_len > plaintext.len() {
        w.write_zeros(padded_plaintext_len - plaintext.len())?;
    }
    let payload_end = w.written();

    let (aad, rest) = out.split_at_mut(header_end);
    let payload_len = payload_end - header_end;
    let (payload_mut, tag_rest) = rest.split_at_mut(payload_len);
    let tag = keys
        .packet
        .encrypt_in_place(packet_number, aad, payload_mut)?;
    tag_rest[..AEAD_TAG_LEN].copy_from_slice(&tag);

    let final_len = payload_end + AEAD_TAG_LEN;
    apply_hp(&keys.header, &mut out[..final_len], pn_offset)?;
    Ok(final_len)
}

/// Writes an encrypted, header-protected 1-RTT Short Header packet directly into `out`,
/// returning the total packet length written.
///
/// # Errors
///
/// Returns [`CoreError::BufferTooShort`] or [`CoreError::Crypto`] on failure.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit zero-copy packet sealing parameters"
)]
pub fn seal_short_packet(
    out: &mut [u8],
    dcid: ConnectionId,
    spin_bit: bool,
    key_phase: bool,
    packet_number: u64,
    pn_len: usize,
    plaintext: &[u8],
    keys: &KeySet,
) -> Result<usize, CoreError> {
    seal_short_packet_for_path(
        out,
        dcid,
        spin_bit,
        key_phase,
        0,
        packet_number,
        pn_len,
        plaintext,
        keys,
    )
}

/// Writes an encrypted, header-protected 1-RTT Short Header packet directly into `out`
/// using the multipath per-path AEAD nonce (`draft-ietf-quic-multipath` §2.4).
///
/// For `path_id == 0`, the wire output is bit-identical to [`seal_short_packet`].
///
/// # Errors
///
/// Returns [`CoreError::BufferTooShort`] or [`CoreError::Crypto`] on failure.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit zero-copy multipath packet sealing parameters"
)]
pub fn seal_short_packet_for_path(
    out: &mut [u8],
    dcid: ConnectionId,
    spin_bit: bool,
    key_phase: bool,
    path_id: u32,
    packet_number: u64,
    pn_len: usize,
    plaintext: &[u8],
    keys: &KeySet,
) -> Result<usize, CoreError> {
    if !(1..=4).contains(&pn_len) {
        return Err(CoreError::InvalidHeader);
    }

    let min_payload_for_hp = 4usize.saturating_sub(pn_len);
    let padded_plaintext_len = plaintext.len().max(min_payload_for_hp);
    let total_len = 1 + dcid.len() + pn_len + padded_plaintext_len + AEAD_TAG_LEN;
    if total_len > out.len() {
        return Err(CoreError::BufferTooShort);
    }

    let mut first_byte = 0x40 | ((pn_len as u8) - 1);
    if spin_bit {
        first_byte |= 0x20;
    }
    if key_phase {
        first_byte |= 0x04;
    }

    let mut w = BufWriter::new(out);
    w.write_u8(first_byte)?;
    w.write_bytes(dcid.as_slice())?;
    let pn_offset = w.written();
    let pn_bytes = packet_number.to_be_bytes();
    w.write_bytes(&pn_bytes[8 - pn_len..])?;

    let header_end = w.written();
    w.write_bytes(plaintext)?;
    if padded_plaintext_len > plaintext.len() {
        w.write_zeros(padded_plaintext_len - plaintext.len())?;
    }
    let payload_end = w.written();

    let (aad, rest) = out.split_at_mut(header_end);
    let payload_len = payload_end - header_end;
    let (payload_mut, tag_rest) = rest.split_at_mut(payload_len);
    let tag = keys
        .packet
        .encrypt_in_place_for_path(path_id, packet_number, aad, payload_mut)?;
    tag_rest[..AEAD_TAG_LEN].copy_from_slice(&tag);

    let final_len = payload_end + AEAD_TAG_LEN;
    apply_hp(&keys.header, &mut out[..final_len], pn_offset)?;
    Ok(final_len)
}

/// Seals a 1-RTT Short Header packet directly in place inside `buf`, where plaintext frames
/// ALREADY occupy `buf[header_len..header_len + plaintext_len]` (`header_len = 1 + dcid.len() + pn_len`).
///
/// Writes the short header into `buf[..header_len]`, encrypts the plaintext in place, writes
/// the 16-byte AEAD tag (plus minimal zero padding if `pn_len + plaintext_len < 4`), and applies
/// RFC 9001 §5.4 header protection without copying any payload bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHeader`], [`CoreError::BufferTooShort`], or [`CoreError::Crypto`].
#[allow(
    clippy::too_many_arguments,
    reason = "explicit zero-copy in-place packet sealing parameters"
)]
pub fn seal_short_packet_in_place_for_path(
    buf: &mut [u8],
    dcid: ConnectionId,
    spin_bit: bool,
    key_phase: bool,
    path_id: u32,
    packet_number: u64,
    pn_len: usize,
    plaintext_len: usize,
    keys: &KeySet,
) -> Result<usize, CoreError> {
    if !(1..=4).contains(&pn_len) {
        return Err(CoreError::InvalidHeader);
    }
    let header_len = 1 + dcid.len() + pn_len;
    let min_payload_for_hp = 4usize.saturating_sub(pn_len);
    let padded_plaintext_len = plaintext_len.max(min_payload_for_hp);
    let total_len = header_len + padded_plaintext_len + AEAD_TAG_LEN;
    if total_len > buf.len() {
        return Err(CoreError::BufferTooShort);
    }

    let mut first_byte = 0x40 | ((pn_len as u8) - 1);
    if spin_bit {
        first_byte |= 0x20;
    }
    if key_phase {
        first_byte |= 0x04;
    }

    let pn_offset = 1 + dcid.len();
    buf[0] = first_byte;
    buf[1..pn_offset].copy_from_slice(dcid.as_slice());
    let pn_bytes = packet_number.to_be_bytes();
    buf[pn_offset..header_len].copy_from_slice(&pn_bytes[8 - pn_len..]);

    if padded_plaintext_len > plaintext_len {
        buf[header_len + plaintext_len..header_len + padded_plaintext_len].fill(0);
    }

    let (aad, rest) = buf.split_at_mut(header_len);
    let (payload_mut, tag_rest) = rest.split_at_mut(padded_plaintext_len);
    let tag = keys
        .packet
        .encrypt_in_place_for_path(path_id, packet_number, aad, payload_mut)?;
    tag_rest[..AEAD_TAG_LEN].copy_from_slice(&tag);

    apply_hp(&keys.header, &mut buf[..total_len], pn_offset)?;
    Ok(total_len)
}

/// Removes header protection and decrypts a single QUIC packet in place inside `buf`.
///
/// `largest_pn` is the highest authenticated packet number previously seen in this
/// packet number space (pass `0` if none has been received yet).
///
/// # Errors
///
/// Returns [`CoreError`] if the header is invalid, header protection fails, or AEAD
/// authentication fails.
pub fn open_packet_in_place(
    buf: &mut [u8],
    local_cid_len: usize,
    largest_pn: u64,
    keys: &KeySet,
) -> Result<OpenedPacket, CoreError> {
    let mut header = parse_header_prefix(buf, local_cid_len)?;
    let (pn_offset, packet_len) = match header {
        PacketHeader::Long(lh) => {
            if lh.packet_type == LongPacketType::Retry {
                return Err(CoreError::InvalidHeader);
            }
            (lh.pn_offset, lh.packet_len)
        }
        PacketHeader::Short(sh) => (sh.pn_offset, buf.len()),
    };

    let packet = &mut buf[..packet_len];
    let pn_len = remove_hp(&keys.header, packet, pn_offset)?;

    // Validate reserved bits (RFC 9000 §17.2 & §17.3) after removing header protection.
    let first = packet[0];
    if let PacketHeader::Short(ref mut sh) = header {
        if first & 0x18 != 0 {
            return Err(CoreError::InvalidHeader);
        }
        sh.key_phase = (first & 0x04) != 0;
    } else if first & 0x0c != 0 {
        return Err(CoreError::InvalidHeader);
    }

    let header_end = pn_offset + pn_len;
    if header_end + AEAD_TAG_LEN > packet_len {
        return Err(CoreError::UnexpectedEof);
    }

    let mut truncated_pn = 0u64;
    for &b in &packet[pn_offset..header_end] {
        truncated_pn = (truncated_pn << 8) | u64::from(b);
    }
    let packet_number = decode_packet_number(largest_pn, truncated_pn, (pn_len * 8) as u32);

    let (aad, ct_and_tag) = packet.split_at_mut(header_end);
    let payload_len = ct_and_tag.len() - AEAD_TAG_LEN;
    let (ct, tag_slice) = ct_and_tag.split_at_mut(payload_len);
    let tag: [u8; AEAD_TAG_LEN] = tag_slice.try_into().map_err(|_| CoreError::InvalidHeader)?;

    keys.packet.open_in_place(packet_number, aad, ct, &tag)?;

    Ok(OpenedPacket {
        header,
        packet_number,
        payload_start: header_end,
        payload_end: header_end + payload_len,
        packet_len,
    })
}

/// Unprotected 1-RTT Short Header metadata returned before AEAD decryption so callers
/// can select the exact [`PacketKey`] (current, previous, or next key phase) per RFC 9001 §6
/// without removing header protection twice or running HKDF on spoofed packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnprotectedShortPacket {
    /// Parsed Short Header with `key_phase` populated.
    pub header: ShortHeader,
    /// Reconstructed full 62-bit packet number.
    pub packet_number: u64,
    /// End of header / start of AEAD ciphertext inside the packet buffer.
    pub header_end: usize,
    /// Total length of the short packet buffer.
    pub packet_len: usize,
}

/// Removes header protection from a 1-RTT Short Header packet in place and validates
/// RFC 9000 §17.3 reserved bits without running AEAD decryption yet.
///
/// # Errors
///
/// Returns [`CoreError`] if the header is not a Short Header, is truncated, or violates
/// reserved bit / header protection invariants.
pub fn unprotect_short_header(
    buf: &mut [u8],
    local_cid_len: usize,
    largest_pn: u64,
    hp: &HeaderProtectionKey,
) -> Result<UnprotectedShortPacket, CoreError> {
    let mut sh = match parse_header_prefix(buf, local_cid_len)? {
        PacketHeader::Short(sh) => sh,
        PacketHeader::Long(_) => return Err(CoreError::InvalidHeader),
    };
    let packet_len = buf.len();
    let pn_len = remove_hp(hp, buf, sh.pn_offset)?;
    let first = buf[0];
    if first & 0x18 != 0 {
        return Err(CoreError::InvalidHeader);
    }
    sh.key_phase = (first & 0x04) != 0;

    let header_end = sh.pn_offset + pn_len;
    if header_end + AEAD_TAG_LEN > packet_len {
        return Err(CoreError::UnexpectedEof);
    }

    let mut truncated_pn = 0u64;
    for &b in &buf[sh.pn_offset..header_end] {
        truncated_pn = (truncated_pn << 8) | u64::from(b);
    }
    let packet_number = decode_packet_number(largest_pn, truncated_pn, (pn_len * 8) as u32);

    Ok(UnprotectedShortPacket {
        header: sh,
        packet_number,
        header_end,
        packet_len,
    })
}

/// Decrypts an already header-unprotected 1-RTT Short Header packet in place with `packet_key`.
///
/// # Errors
///
/// Returns [`CoreError::Crypto`] if AEAD tag verification fails.
pub fn decrypt_short_packet_in_place(
    buf: &mut [u8],
    unprotected: UnprotectedShortPacket,
    packet_key: &PacketKey,
) -> Result<OpenedPacket, CoreError> {
    decrypt_short_packet_in_place_for_path(buf, unprotected, 0, packet_key)
}

/// Decrypts an already header-unprotected Short Header packet in place using the
/// multipath per-path AEAD nonce (`draft-ietf-quic-multipath` §2.4).
///
/// # Errors
///
/// Returns [`CoreError::Crypto`] if AEAD tag verification fails.
pub fn decrypt_short_packet_in_place_for_path(
    buf: &mut [u8],
    unprotected: UnprotectedShortPacket,
    path_id: u32,
    packet_key: &PacketKey,
) -> Result<OpenedPacket, CoreError> {
    let (aad, ct_and_tag) = buf[..unprotected.packet_len].split_at_mut(unprotected.header_end);
    let payload_len = ct_and_tag.len() - AEAD_TAG_LEN;
    let (ct, tag_slice) = ct_and_tag.split_at_mut(payload_len);
    let tag: [u8; AEAD_TAG_LEN] = tag_slice.try_into().map_err(|_| CoreError::InvalidHeader)?;

    packet_key.open_in_place_for_path(path_id, unprotected.packet_number, aad, ct, &tag)?;

    Ok(OpenedPacket {
        header: PacketHeader::Short(unprotected.header),
        packet_number: unprotected.packet_number,
        payload_start: unprotected.header_end,
        payload_end: unprotected.header_end + payload_len,
        packet_len: unprotected.packet_len,
    })
}

#[cfg(test)]
mod tests {
    use quic_crypto::{CipherSuite, TrafficSecret, derive_initial_keys};

    use super::*;

    #[test]
    fn rfc9000_appendix_a3_packet_number_decode() {
        // RFC 9000 Appendix A.3 example: largest_pn = 0xa82f30ea, truncated = 0x9b32 (16-bit)
        // must reconstruct 0xa82f9b32.
        assert_eq!(decode_packet_number(0xa82f_30ea, 0x9b32, 16), 0xa82f_9b32);
        assert_eq!(decode_packet_number(0, 0, 8), 0);
        assert_eq!(decode_packet_number(255, 1, 8), 257);
    }

    #[test]
    fn long_and_short_packet_seal_open_roundtrip_v1_and_v2() {
        let dcid = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("dcid");
        let scid = ConnectionId::try_from_slice(&[9, 10, 11, 12]).expect("scid");

        for version in [QuicVersion::V1, QuicVersion::V2] {
            let init = derive_initial_keys(version, dcid.as_slice()).expect("initial keys");
            let mut buf = [0u8; 1500];
            let written = seal_long_packet(
                &mut buf,
                version,
                LongPacketType::Initial,
                dcid,
                scid,
                b"",
                42,
                2,
                b"\x01hello-initial",
                1200,
                &init.client,
            )
            .expect("seal initial");
            assert_eq!(written, 1200);

            let opened = open_packet_in_place(&mut buf[..written], dcid.len(), 0, &init.client)
                .expect("open initial");
            assert_eq!(opened.packet_number, 42);
            assert_eq!(
                &buf[opened.payload_start..opened.payload_start + 14],
                b"\x01hello-initial"
            );
            assert!(matches!(
                opened.header,
                PacketHeader::Long(LongHeader {
                    packet_type: LongPacketType::Initial,
                    ..
                })
            ));
        }

        // 1-RTT short header with ChaCha20-Poly1305 and key phase bit set.
        let secret = TrafficSecret::new([0x77; 32]);
        let short_keys = secret
            .derive_key_set(QuicVersion::V1, CipherSuite::ChaCha20Poly1305Sha256)
            .expect("chacha keys");
        let mut short_buf = [0u8; 256];
        let written = seal_short_packet(
            &mut short_buf,
            dcid,
            true,
            true,
            1025,
            2,
            b"\x01",
            &short_keys,
        )
        .expect("seal short");
        let opened = open_packet_in_place(&mut short_buf[..written], dcid.len(), 1020, &short_keys)
            .expect("open short");
        assert_eq!(opened.packet_number, 1025);
        assert!(matches!(
            opened.header,
            PacketHeader::Short(ShortHeader {
                spin_bit: true,
                key_phase: true,
                ..
            })
        ));
    }
}
