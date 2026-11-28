//! Dynamic-table QPACK encoder/decoder synchronization, RFC 9204 §4.3/§4.4 stream codecs,
//! and blocked-stream handling.

use alloc::vec::Vec;

use crate::conn::Header;
use crate::error::{H3Error, H3ErrorCode};

use super::static_table::lookup_static;
use super::{
    ENTRY_OVERHEAD, QpackDecoder, QpackDynamicTable, QpackEncoder, decode_prefixed_int,
    encode_prefixed_int, encode_string,
};

/// Result of attempting to decode a QPACK Encoded Field Section (RFC 9204 §4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QpackDecodeOutcome {
    /// Field section decoded cleanly with the given headers and `Required Insert Count`.
    Decoded {
        /// Decoded HTTP headers.
        headers: Vec<Header>,
        /// Required Insert Count (`> 0` requires sending `Section Acknowledgment` on decoder stream).
        required_insert_count: u64,
    },
    /// Stream is blocked waiting for QPACK encoder stream to reach `required_insert_count`.
    Blocked {
        /// Target dynamic table `Insert Count` needed to decode this block.
        required_insert_count: u64,
    },
}

impl QpackDynamicTable {
    /// Returns the configured maximum capacity ceiling.
    #[must_use]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// Returns the currently active dynamic table capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the currently occupied byte size of dynamic table entries.
    #[must_use]
    pub const fn current_size(&self) -> usize {
        self.current_size
    }

    /// Returns the oldest entry's absolute index, if the table is non-empty.
    #[must_use]
    pub fn oldest_absolute(&self) -> Option<u64> {
        self.entries.front().map(|(idx, _, _)| *idx)
    }

    /// Looks up `(exact_abs_index, name_abs_index)` in the dynamic table, preferring the newest
    /// matching entry and optionally restricting matches to entries with `abs < max_abs`.
    #[must_use]
    pub fn lookup(&self, name: &[u8], value: &[u8], max_abs: u64) -> (Option<u64>, Option<u64>) {
        let mut name_match = None;
        for (abs, n, v) in self.entries.iter().rev() {
            if *abs >= max_abs {
                continue;
            }
            if n.as_slice() == name {
                if v.as_slice() == value {
                    return (Some(*abs), Some(*abs));
                }
                if name_match.is_none() {
                    name_match = Some(*abs);
                }
            }
        }
        (None, name_match)
    }

    /// Returns `true` if inserting `(name, value)` would not evict any entry with
    /// `abs >= known_received_count` (or `abs >= min_pinned`).
    #[must_use]
    pub fn can_insert_safely(&self, name: &[u8], value: &[u8], min_pinned: u64) -> bool {
        let entry_size = name.len() + value.len() + ENTRY_OVERHEAD;
        if entry_size > self.capacity {
            return false;
        }
        let mut needed = (self.current_size + entry_size).saturating_sub(self.capacity);
        if needed == 0 {
            return true;
        }
        for (abs, n, v) in &self.entries {
            if *abs >= min_pinned {
                return false;
            }
            let sz = n.len() + v.len() + ENTRY_OVERHEAD;
            if sz >= needed {
                return true;
            }
            needed -= sz;
        }
        false
    }
}

impl QpackEncoder {
    /// Returns the total dynamic table insertions emitted by this encoder.
    #[must_use]
    pub const fn insert_count(&self) -> u64 {
        self.table.insert_count()
    }

    /// Returns the encoder's current `Known Received Count` acknowledged by the peer's decoder stream.
    #[must_use]
    pub const fn known_received_count(&self) -> u64 {
        self.known_received_count
    }

    /// Configures peer QPACK settings after receiving peer `SETTINGS`.
    ///
    /// Returns `Some(encoder_stream_bytes)` containing a `Set Dynamic Table Capacity` instruction
    /// when a non-zero dynamic table capacity is negotiated.
    pub fn configure_peer(
        &mut self,
        peer_max_table_capacity: usize,
        peer_max_blocked_streams: u64,
    ) -> Option<Vec<u8>> {
        self.peer_max_table_capacity = peer_max_table_capacity;
        self.max_blocked_streams = peer_max_blocked_streams;
        let target = self.table.max_capacity().min(peer_max_table_capacity);
        if target > 0 && target != self.table.capacity() && self.table.set_capacity(target).is_ok()
        {
            return Some(Self::encode_set_capacity(target as u64));
        }
        None
    }

    /// Encodes an `Insert With Name Reference` encoder stream instruction (RFC 9204 §4.3.2).
    #[must_use]
    pub fn encode_insert_name_ref(
        is_static: bool,
        index: u64,
        value: &[u8],
        use_huffman: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let flags = if is_static { 0xc0 } else { 0x80 };
        encode_prefixed_int(index, 6, flags, &mut out);
        encode_string(value, 7, 0x00, use_huffman, &mut out);
        out
    }

    /// Encodes `headers` for `stream_id` using the QPACK dynamic table when negotiated, returning
    /// `(encoded_field_section, encoder_stream_instructions)`.
    ///
    /// Respects peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY`, `SETTINGS_QPACK_BLOCKED_STREAMS`, and
    /// `Known Received Count` so evictions never corrupt unacknowledged stream references.
    pub fn encode_field_section_dynamic(
        &mut self,
        stream_id: u64,
        headers: &[Header],
    ) -> (Vec<u8>, Vec<u8>) {
        if self.table.capacity() == 0 {
            return (self.encode_field_section(headers), Vec::new());
        }

        let mut enc_insts = Vec::new();
        let mut body = Vec::with_capacity(headers.len() * 16);
        let mut req_insert_count = 0u64;

        let blocked_count = self
            .stream_rics
            .values()
            .filter(|rics| rics.iter().any(|&(r, _)| r > self.known_received_count))
            .count() as u64;
        let stream_already_blocked = self
            .stream_rics
            .get(&stream_id)
            .is_some_and(|rics| rics.iter().any(|&(r, _)| r > self.known_received_count));
        let can_block_this_stream =
            stream_already_blocked || blocked_count < self.max_blocked_streams;

        let min_pinned = self
            .stream_rics
            .values()
            .flat_map(|v| v.iter().map(|&(_, min_abs)| min_abs))
            .min()
            .unwrap_or(self.known_received_count)
            .min(self.known_received_count);

        // Pass 1: opportunistically insert non-static headers into dynamic table while never
        // evicting any entry referenced by earlier headers in this block or unacked streams.
        let mut min_ref_in_block: Option<u64> = None;
        let mut resolved: Vec<EncodedItem> = Vec::with_capacity(headers.len());
        for h in headers {
            let (exact_static, name_static) = lookup_static(&h.name, &h.value);
            if let Some(idx) = exact_static {
                resolved.push(EncodedItem::StaticIndexed(idx as u64));
                continue;
            }

            let lookup_ceiling = if can_block_this_stream {
                u64::MAX
            } else {
                self.known_received_count
            };
            let (exact_dyn, name_dyn) = self.table.lookup(&h.name, &h.value, lookup_ceiling);
            if let Some(abs) = exact_dyn {
                req_insert_count = req_insert_count.max(abs + 1);
                min_ref_in_block = Some(min_ref_in_block.map_or(abs, |m| m.min(abs)));
                resolved.push(EncodedItem::DynamicIndexed(abs));
                continue;
            }

            // Insert into dynamic table if safe and allowed to reference newly inserted entry.
            let effective_min_pinned = min_ref_in_block.map_or(min_pinned, |m| min_pinned.min(m));
            if can_block_this_stream
                && self
                    .table
                    .can_insert_safely(&h.name, &h.value, effective_min_pinned)
                && let Ok(abs) = self.table.insert(h.name.clone(), h.value.clone())
            {
                if let Some(s_idx) = name_static {
                    enc_insts.extend_from_slice(&Self::encode_insert_name_ref(
                        true,
                        s_idx as u64,
                        &h.value,
                        self.huffman,
                    ));
                } else {
                    enc_insts.extend_from_slice(&Self::encode_insert_literal(
                        &h.name,
                        &h.value,
                        self.huffman,
                    ));
                }
                req_insert_count = req_insert_count.max(abs + 1);
                min_ref_in_block = Some(min_ref_in_block.map_or(abs, |m| m.min(abs)));
                resolved.push(EncodedItem::DynamicIndexed(abs));
                continue;
            }

            if let Some(s_idx) = name_static {
                resolved.push(EncodedItem::StaticNameRef(s_idx as u64));
            } else if let Some(abs) = name_dyn {
                req_insert_count = req_insert_count.max(abs + 1);
                min_ref_in_block = Some(min_ref_in_block.map_or(abs, |m| m.min(abs)));
                resolved.push(EncodedItem::DynamicNameRef(abs));
            } else {
                resolved.push(EncodedItem::Literal);
            }
        }

        // Base = Required Insert Count (Delta Base = 0, Sign = 0) so every dynamic reference
        // with `abs < req_insert_count` uses compact pre-base relative indexing `base - abs - 1`.
        let base = req_insert_count;
        for (item, h) in resolved.into_iter().zip(headers.iter()) {
            match item {
                EncodedItem::StaticIndexed(idx) => {
                    encode_prefixed_int(idx, 6, 0xc0, &mut body);
                }
                EncodedItem::DynamicIndexed(abs) => {
                    let rel = base - abs - 1;
                    encode_prefixed_int(rel, 6, 0x80, &mut body);
                }
                EncodedItem::StaticNameRef(idx) => {
                    encode_prefixed_int(idx, 4, 0x50, &mut body);
                    encode_string(&h.value, 7, 0x00, self.huffman, &mut body);
                }
                EncodedItem::DynamicNameRef(abs) => {
                    let rel = base - abs - 1;
                    encode_prefixed_int(rel, 4, 0x40, &mut body);
                    encode_string(&h.value, 7, 0x00, self.huffman, &mut body);
                }
                EncodedItem::Literal => {
                    encode_string(&h.name, 3, 0x20, self.huffman, &mut body);
                    encode_string(&h.value, 7, 0x00, self.huffman, &mut body);
                }
            }
        }

        // Prefix: Encoded Required Insert Count + Sign(0) Delta Base(0).
        let mut out = Vec::with_capacity(body.len() + 8);
        if req_insert_count == 0 {
            out.push(0x00);
            out.push(0x00);
        } else {
            // RFC 9204 §4.5.1.1: MaxEntries = floor(MaxTableCapacity / 32), where MaxTableCapacity
            // is the decoder's SETTINGS_QPACK_MAX_TABLE_CAPACITY.
            let max_entries = (self.peer_max_table_capacity / ENTRY_OVERHEAD).max(1) as u64;
            let enc_ric = (req_insert_count % (2 * max_entries)) + 1;
            encode_prefixed_int(enc_ric, 8, 0x00, &mut out);
            out.push(0x00); // S=0, Delta Base=0
            self.stream_rics
                .entry(stream_id)
                .or_default()
                .push((req_insert_count, min_ref_in_block.unwrap_or(0)));
        }
        out.extend_from_slice(&body);
        (out, enc_insts)
    }

    /// Processes QPACK Decoder Stream instructions (RFC 9204 §4.4), advancing
    /// `Known Received Count` and releasing pinned references.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error::Protocol`] on malformed decoder instructions.
    pub fn decode_decoder_stream(&mut self, input: &[u8]) -> Result<usize, H3Error> {
        let mut pos = 0usize;
        while pos < input.len() {
            let b = input[pos];
            if (b & 0x80) != 0 {
                // Section Acknowledgment (1 StreamID(7+)).
                let (sid, n) = match decode_prefixed_int(&input[pos..], 7) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                pos += n;
                let Some(rics) = self.stream_rics.get_mut(&sid) else {
                    // RFC 9204 §4.4.1: acknowledging a stream with no unacked section is a decoder stream error.
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecoderStreamError));
                };
                if rics.is_empty() {
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecoderStreamError));
                }
                let (acked_ric, _) = rics.remove(0);
                if acked_ric > self.known_received_count {
                    self.known_received_count = acked_ric;
                }
                if rics.is_empty() {
                    self.stream_rics.remove(&sid);
                }
            } else if (b & 0x40) != 0 {
                // Stream Cancellation (0 1 StreamID(6+)).
                let (sid, n) = match decode_prefixed_int(&input[pos..], 6) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                pos += n;
                self.stream_rics.remove(&sid);
            } else {
                // Insert Count Increment (0 0 Increment(6+)).
                let (inc, n) = match decode_prefixed_int(&input[pos..], 6) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => break,
                    Err(e) => return Err(e),
                };
                if inc == 0 {
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecoderStreamError));
                }
                let next = self
                    .known_received_count
                    .checked_add(inc)
                    .ok_or(H3Error::Protocol(H3ErrorCode::QpackDecoderStreamError))?;
                if next > self.table.insert_count() {
                    return Err(H3Error::Protocol(H3ErrorCode::QpackDecoderStreamError));
                }
                self.known_received_count = next;
                pos += n;
            }
        }
        Ok(pos)
    }
}

enum EncodedItem {
    StaticIndexed(u64),
    DynamicIndexed(u64),
    StaticNameRef(u64),
    DynamicNameRef(u64),
    Literal,
}

impl QpackDecoder {
    /// Encodes an RFC 9204 §4.4.1 `Section Acknowledgment` decoder stream instruction.
    #[must_use]
    pub fn encode_section_ack(stream_id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_prefixed_int(stream_id, 7, 0x80, &mut out);
        out
    }

    /// Encodes an RFC 9204 §4.4.2 `Stream Cancellation` decoder stream instruction.
    #[must_use]
    pub fn encode_stream_cancellation(stream_id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_prefixed_int(stream_id, 6, 0x40, &mut out);
        out
    }

    /// Encodes an RFC 9204 §4.4.3 `Insert Count Increment` decoder stream instruction.
    #[must_use]
    pub fn encode_insert_count_increment(increment: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_prefixed_int(increment, 6, 0x00, &mut out);
        out
    }

    /// Attempts to decode a QPACK field section, returning [`QpackDecodeOutcome::Blocked`]
    /// when `Required Insert Count > self.insert_count()` instead of failing immediately.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on malformed QPACK wire encoding or out-of-bounds indices.
    pub fn try_decode_field_section(&self, input: &[u8]) -> Result<QpackDecodeOutcome, H3Error> {
        if input.len() < 2 {
            return Err(H3Error::Incomplete);
        }
        let (enc_ric, n1) = decode_prefixed_int(input, 8)?;
        if n1 >= input.len() {
            return Err(H3Error::Incomplete);
        }
        let req_insert_count = self.decode_required_insert_count(enc_ric)?;
        if req_insert_count > self.table.insert_count() {
            return Ok(QpackDecodeOutcome::Blocked {
                required_insert_count: req_insert_count,
            });
        }

        let headers = self.decode_field_section(input)?;
        Ok(QpackDecodeOutcome::Decoded {
            headers,
            required_insert_count: req_insert_count,
        })
    }
}
