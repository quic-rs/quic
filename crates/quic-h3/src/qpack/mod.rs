//! RFC 9204 QPACK header compression: static table, dynamic table, encoder/decoder stream
//! instructions, and field section codec.

mod dynamic;
pub mod huffman;
pub mod static_table;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

pub use dynamic::QpackDecodeOutcome;

use crate::conn::Header;
use crate::error::{H3Error, H3ErrorCode};
use crate::qpack::static_table::{STATIC_TABLE, lookup_static};

/// Per-entry overhead in bytes specified by RFC 9204 §3.2.1.
const ENTRY_OVERHEAD: usize = 32;

/// Encodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` (`1..=8`)
/// and high-bit `flags`.
pub fn encode_prefixed_int(mut value: u64, prefix_bits: u8, flags: u8, out: &mut Vec<u8>) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(flags | (value as u8));
        return;
    }
    out.push(flags | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes an RFC 7541 §5.1 prefixed integer starting at `input[0]`, returning `(value, bytes_consumed)`.
///
/// # Errors
///
/// Returns [`H3Error::Incomplete`] or [`H3Error::Protocol`] on truncated/overflowing integer.
pub fn decode_prefixed_int(input: &[u8], prefix_bits: u8) -> Result<(u64, usize), H3Error> {
    if input.is_empty() {
        return Err(H3Error::Incomplete);
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = u64::from(input[0] & mask);
    if val < u64::from(mask) {
        return Ok((val, 1));
    }
    let mut shift = 0u32;
    let mut pos = 1usize;
    loop {
        let b = *input.get(pos).ok_or(H3Error::Incomplete)?;
        pos += 1;
        if shift >= 63 {
            return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
        }
        val = val
            .checked_add(u64::from(b & 0x7f) << shift)
            .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

fn encode_string(data: &[u8], prefix_bits: u8, flags: u8, use_huffman: bool, out: &mut Vec<u8>) {
    let h_bit = 1u8 << prefix_bits;
    if use_huffman {
        let mut huff = Vec::new();
        huffman::encode(data, &mut huff);
        if huff.len() < data.len() {
            encode_prefixed_int(huff.len() as u64, prefix_bits, flags | h_bit, out);
            out.extend_from_slice(&huff);
            return;
        }
    }
    encode_prefixed_int(data.len() as u64, prefix_bits, flags, out);
    out.extend_from_slice(data);
}

fn decode_string(input: &[u8], prefix_bits: u8) -> Result<(Vec<u8>, usize), H3Error> {
    if input.is_empty() {
        return Err(H3Error::Incomplete);
    }
    let h_bit = 1u8 << prefix_bits;
    let is_huffman = (input[0] & h_bit) != 0;
    let (len_u64, hdr_len) = decode_prefixed_int(input, prefix_bits)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
    let end = hdr_len
        .checked_add(len)
        .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
    let raw = input.get(hdr_len..end).ok_or(H3Error::Incomplete)?;
    let decoded = if is_huffman {
        huffman::decode(raw)?
    } else {
        raw.to_vec()
    };
    Ok((decoded, end))
}

/// RFC 9204 §3.2 FIFO QPACK Dynamic Table.
#[derive(Debug, Clone, Default)]
pub struct QpackDynamicTable {
    entries: VecDeque<(u64, Vec<u8>, Vec<u8>)>,
    current_size: usize,
    capacity: usize,
    max_capacity: usize,
    insert_count: u64,
}

impl QpackDynamicTable {
    /// Creates an empty dynamic table bounded by `max_capacity`.
    #[must_use]
    pub const fn new(max_capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            current_size: 0,
            capacity: 0,
            max_capacity,
            insert_count: 0,
        }
    }

    /// Returns the total number of insertions performed so far (`Insert Count`).
    #[must_use]
    pub const fn insert_count(&self) -> u64 {
        self.insert_count
    }

    /// Updates active table capacity, evicting oldest entries as required by RFC 9204 §3.2.2.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error::Protocol`] if `cap > max_capacity`.
    pub fn set_capacity(&mut self, cap: usize) -> Result<(), H3Error> {
        if cap > self.max_capacity {
            return Err(H3Error::Protocol(H3ErrorCode::QpackEncoderStreamError));
        }
        self.capacity = cap;
        while self.current_size > self.capacity {
            if let Some((_, n, v)) = self.entries.pop_front() {
                self.current_size -= n.len() + v.len() + ENTRY_OVERHEAD;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Inserts a new `(name, value)` entry into the dynamic table, returning its absolute index.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error::Protocol`] if the entry size exceeds current `capacity`.
    pub fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<u64, H3Error> {
        let entry_size = name.len() + value.len() + ENTRY_OVERHEAD;
        if entry_size > self.capacity {
            return Err(H3Error::Protocol(H3ErrorCode::QpackEncoderStreamError));
        }
        while self.current_size + entry_size > self.capacity {
            if let Some((_, n, v)) = self.entries.pop_front() {
                self.current_size -= n.len() + v.len() + ENTRY_OVERHEAD;
            } else {
                break;
            }
        }
        let abs = self.insert_count;
        self.insert_count += 1;
        self.current_size += entry_size;
        self.entries.push_back((abs, name, value));
        Ok(abs)
    }

    /// Retrieves an entry by its absolute index.
    #[must_use]
    pub fn get_absolute(&self, abs_index: u64) -> Option<(&[u8], &[u8])> {
        self.entries
            .iter()
            .find(|(idx, _, _)| *idx == abs_index)
            .map(|(_, n, v)| (n.as_slice(), v.as_slice()))
    }
}

/// RFC 9204 QPACK Field Section Encoder.
#[derive(Debug, Clone)]
pub struct QpackEncoder {
    table: QpackDynamicTable,
    peer_max_table_capacity: usize,
    huffman: bool,
    max_blocked_streams: u64,
    known_received_count: u64,
    stream_rics: BTreeMap<u64, Vec<(u64, u64)>>,
}

impl Default for QpackEncoder {
    fn default() -> Self {
        Self::new(0)
    }
}

impl QpackEncoder {
    /// Creates a QPACK encoder with maximum dynamic table capacity `max_capacity`.
    #[must_use]
    pub const fn new(max_capacity: usize) -> Self {
        Self {
            table: QpackDynamicTable::new(max_capacity),
            peer_max_table_capacity: max_capacity,
            huffman: true,
            max_blocked_streams: 0,
            known_received_count: 0,
            stream_rics: BTreeMap::new(),
        }
    }

    /// Encodes a list of HTTP/3 [`Header`]s into a QPACK Encoded Field Section (RFC 9204 §4.5).
    #[must_use]
    pub fn encode_field_section(&self, headers: &[Header]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 24);
        // Encoded Field Section Prefix (RFC 9204 §4.5.1): Required Insert Count = 0, Delta Base = 0.
        out.push(0x00);
        out.push(0x00);

        for h in headers {
            let (exact_static, name_static) = lookup_static(&h.name, &h.value);
            if let Some(idx) = exact_static {
                // Indexed Field Line (static: 1 T=1 Index(6+)).
                encode_prefixed_int(idx as u64, 6, 0xc0, &mut out);
            } else if let Some(idx) = name_static {
                // Literal Field Line With Name Reference (static: 0 1 N=0 T=1 NameIdx(4+)).
                encode_prefixed_int(idx as u64, 4, 0x50, &mut out);
                encode_string(&h.value, 7, 0x00, self.huffman, &mut out);
            } else {
                // Literal Field Line With Literal Name (0 0 1 N=0 H NameLen(3+)).
                encode_string(&h.name, 3, 0x20, self.huffman, &mut out);
                encode_string(&h.value, 7, 0x00, self.huffman, &mut out);
            }
        }
        let _ = &self.table;
        out
    }

    /// Encodes a `Set Dynamic Table Capacity` encoder stream instruction (RFC 9204 §4.3.1).
    #[must_use]
    pub fn encode_set_capacity(capacity: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_prefixed_int(capacity, 5, 0x20, &mut out);
        out
    }

    /// Encodes an `Insert With Literal Name` encoder stream instruction (RFC 9204 §4.3.3).
    #[must_use]
    pub fn encode_insert_literal(name: &[u8], value: &[u8], use_huffman: bool) -> Vec<u8> {
        let mut out = Vec::new();
        encode_string(name, 5, 0x40, use_huffman, &mut out);
        encode_string(value, 7, 0x00, use_huffman, &mut out);
        out
    }
}

/// RFC 9204 QPACK Field Section & Encoder Stream Decoder.
#[derive(Debug, Clone)]
pub struct QpackDecoder {
    table: QpackDynamicTable,
}

impl Default for QpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl QpackDecoder {
    /// Creates a QPACK decoder supporting dynamic table capacity up to `max_capacity`.
    #[must_use]
    pub const fn new(max_capacity: usize) -> Self {
        Self {
            table: QpackDynamicTable::new(max_capacity),
        }
    }

    /// Returns the current dynamic table `Insert Count`.
    #[must_use]
    pub const fn insert_count(&self) -> u64 {
        self.table.insert_count()
    }

    /// Processes QPACK Encoder Stream instructions (RFC 9204 §4.3), updating the dynamic table.
    ///
    /// Returns the number of bytes consumed from `input`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on invalid instruction or table overflow.
    pub fn decode_encoder_stream(&mut self, input: &[u8]) -> Result<usize, H3Error> {
        let mut pos = 0usize;
        while pos < input.len() {
            let b = input[pos];
            if (b & 0x80) != 0 {
                // Insert With Name Reference (1 T NameIdx(6+)).
                let is_static = (b & 0x40) != 0;
                let (idx, n1) = match decode_prefixed_int(&input[pos..], 6) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                let (val, n2) = match decode_string(&input[pos + n1..], 7) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                let name = if is_static {
                    STATIC_TABLE
                        .get(idx as usize)
                        .ok_or(H3Error::InvalidQpackIndex)?
                        .0
                        .as_bytes()
                        .to_vec()
                } else {
                    let delta = idx.checked_add(1).ok_or(H3Error::InvalidQpackIndex)?;
                    let abs = self
                        .table
                        .insert_count()
                        .checked_sub(delta)
                        .ok_or(H3Error::InvalidQpackIndex)?;
                    self.table
                        .get_absolute(abs)
                        .ok_or(H3Error::InvalidQpackIndex)?
                        .0
                        .to_vec()
                };
                self.table.insert(name, val)?;
                pos += n1 + n2;
            } else if (b & 0x40) != 0 {
                // Insert With Literal Name (0 1 H NameLen(5+)).
                let (name, n1) = match decode_string(&input[pos..], 5) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                let (val, n2) = match decode_string(&input[pos + n1..], 7) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                self.table.insert(name, val)?;
                pos += n1 + n2;
            } else if (b & 0x20) != 0 {
                // Set Dynamic Table Capacity (0 0 1 Cap(5+)).
                let (cap, n) = match decode_prefixed_int(&input[pos..], 5) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                let cap_usize = usize::try_from(cap)
                    .map_err(|_| H3Error::Protocol(H3ErrorCode::QpackEncoderStreamError))?;
                self.table.set_capacity(cap_usize)?;
                pos += n;
            } else {
                // Duplicate (0 0 0 Index(5+)).
                let (idx, n) = match decode_prefixed_int(&input[pos..], 5) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                let delta = idx.checked_add(1).ok_or(H3Error::InvalidQpackIndex)?;
                let abs = self
                    .table
                    .insert_count()
                    .checked_sub(delta)
                    .ok_or(H3Error::InvalidQpackIndex)?;
                let (name, val) = self
                    .table
                    .get_absolute(abs)
                    .ok_or(H3Error::InvalidQpackIndex)?;
                let (n_owned, v_owned) = (name.to_vec(), val.to_vec());
                self.table.insert(n_owned, v_owned)?;
                pos += n;
            }
        }
        Ok(pos)
    }

    /// Decodes a QPACK Encoded Field Section (RFC 9204 §4.5) into HTTP/3 [`Header`]s.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on malformed prefix, missing dynamic table entries, or invalid encoding.
    pub fn decode_field_section(&self, input: &[u8]) -> Result<Vec<Header>, H3Error> {
        let (enc_ric, n1) = decode_prefixed_int(input, 8)?;
        let sign_bit = (*input.get(n1).ok_or(H3Error::Incomplete)? & 0x80) != 0;
        let (delta_base, n2) = decode_prefixed_int(&input[n1..], 7)?;

        let req_insert_count = self.decode_required_insert_count(enc_ric)?;
        if req_insert_count > self.table.insert_count() {
            return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
        }

        let base = if !sign_bit {
            req_insert_count
                .checked_add(delta_base)
                .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?
        } else {
            let sub = delta_base
                .checked_add(1)
                .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
            req_insert_count
                .checked_sub(sub)
                .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?
        };

        let mut pos = n1 + n2;
        let mut headers = Vec::new();

        while pos < input.len() {
            let b = input[pos];
            if (b & 0x80) != 0 {
                // Indexed Field Line (1 T Index(6+)).
                let is_static = (b & 0x40) != 0;
                let (idx, n) = decode_prefixed_int(&input[pos..], 6)?;
                pos += n;
                if is_static {
                    let &(name, value) = STATIC_TABLE
                        .get(idx as usize)
                        .ok_or(H3Error::InvalidQpackIndex)?;
                    headers.push(Header::new(name.as_bytes(), value.as_bytes()));
                } else {
                    let delta = idx.checked_add(1).ok_or(H3Error::InvalidQpackIndex)?;
                    let abs = base.checked_sub(delta).ok_or(H3Error::InvalidQpackIndex)?;
                    if abs >= req_insert_count {
                        return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
                    }
                    let (name, value) = self
                        .table
                        .get_absolute(abs)
                        .ok_or(H3Error::InvalidQpackIndex)?;
                    headers.push(Header::new(name, value));
                }
            } else if (b & 0x40) != 0 {
                // Literal Field Line With Name Reference (0 1 N T NameIdx(4+)).
                let is_static = (b & 0x10) != 0;
                let (idx, n1) = decode_prefixed_int(&input[pos..], 4)?;
                let (value, n2) = decode_string(&input[pos + n1..], 7)?;
                pos += n1 + n2;
                let name = if is_static {
                    STATIC_TABLE
                        .get(idx as usize)
                        .ok_or(H3Error::InvalidQpackIndex)?
                        .0
                        .as_bytes()
                        .to_vec()
                } else {
                    let delta = idx.checked_add(1).ok_or(H3Error::InvalidQpackIndex)?;
                    let abs = base.checked_sub(delta).ok_or(H3Error::InvalidQpackIndex)?;
                    if abs >= req_insert_count {
                        return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
                    }
                    self.table
                        .get_absolute(abs)
                        .ok_or(H3Error::InvalidQpackIndex)?
                        .0
                        .to_vec()
                };
                headers.push(Header { name, value });
            } else if (b & 0x20) != 0 {
                // Literal Field Line With Literal Name (0 0 1 N H NameLen(3+)).
                let (name, n1) = decode_string(&input[pos..], 3)?;
                let (value, n2) = decode_string(&input[pos + n1..], 7)?;
                pos += n1 + n2;
                headers.push(Header { name, value });
            } else if (b & 0x10) != 0 {
                // Indexed Field Line With Post-Base Index (0 0 0 1 Index(4+)).
                let (idx, n) = decode_prefixed_int(&input[pos..], 4)?;
                pos += n;
                let abs = base.checked_add(idx).ok_or(H3Error::InvalidQpackIndex)?;
                if abs >= req_insert_count {
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
                }
                let (name, value) = self
                    .table
                    .get_absolute(abs)
                    .ok_or(H3Error::InvalidQpackIndex)?;
                headers.push(Header::new(name, value));
            } else {
                // Literal Field Line With Post-Base Name Reference (0 0 0 0 N NameIdx(3+)).
                let (idx, n1) = decode_prefixed_int(&input[pos..], 3)?;
                let (value, n2) = decode_string(&input[pos + n1..], 7)?;
                pos += n1 + n2;
                let abs = base.checked_add(idx).ok_or(H3Error::InvalidQpackIndex)?;
                if abs >= req_insert_count {
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
                }
                let (name, _) = self
                    .table
                    .get_absolute(abs)
                    .ok_or(H3Error::InvalidQpackIndex)?;
                headers.push(Header {
                    name: name.to_vec(),
                    value,
                });
            }
        }

        Ok(headers)
    }

    /// Decodes RFC 9204 §4.5.1.1 `Encoded Required Insert Count` using checked arithmetic.
    pub(super) fn decode_required_insert_count(&self, enc_ric: u64) -> Result<u64, H3Error> {
        if enc_ric == 0 {
            return Ok(0);
        }
        let max_entries = (self.table.max_capacity / ENTRY_OVERHEAD) as u64;
        if max_entries == 0 {
            return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
        }
        let full_range = max_entries
            .checked_mul(2)
            .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
        if enc_ric > full_range {
            return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
        }
        let max_value = self
            .table
            .insert_count()
            .checked_add(max_entries)
            .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut ric = max_wrapped
            .checked_add(enc_ric - 1)
            .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed))?;
        if ric > max_value {
            if ric <= full_range {
                return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
            }
            ric -= full_range;
        }
        if ric == 0 {
            return Err(H3Error::Protocol(H3ErrorCode::QpackDecompressionFailed));
        }
        Ok(ric)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_static_literal_and_dynamic_table_roundtrip() {
        let enc = QpackEncoder::new(0);
        let mut dec = QpackDecoder::new(4096);

        let headers = alloc::vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"webtransport"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", b"quic-rs.test:443"),
            Header::new(b":path", b"/wt/session"),
            Header::new(b"x-custom-token", b"ultra-low-latency"),
        ];

        let wire = enc.encode_field_section(&headers);
        let decoded = dec.decode_field_section(&wire).expect("decode");
        assert_eq!(decoded, headers);

        // Dynamic table encoder stream instruction test.
        let mut enc_stream = QpackEncoder::encode_set_capacity(256);
        enc_stream.extend_from_slice(&QpackEncoder::encode_insert_literal(
            b"x-dynamic-key",
            b"dynamic-value",
            true,
        ));
        let consumed = dec.decode_encoder_stream(&enc_stream).expect("enc stream");
        assert_eq!(consumed, enc_stream.len());
        assert_eq!(dec.insert_count(), 1);
    }
}
