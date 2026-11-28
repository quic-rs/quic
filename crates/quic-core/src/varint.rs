//! RFC 9000 §16 62-bit variable-length integers and zero-copy byte cursors.

use core::fmt;

use crate::error::CoreError;

/// Maximum value representable by a QUIC variable-length integer ($2^{62} - 1$).
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// RFC 9000 §16 62-bit unsigned variable-length integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct VarInt(u64);

impl VarInt {
    /// Zero (`0`).
    pub const ZERO: Self = Self(0);

    /// Maximum legal QUIC VarInt (`4_611_686_018_427_387_903`).
    pub const MAX: Self = Self(VARINT_MAX);

    /// Constructs a [`VarInt`] if `value <= VARINT_MAX`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::VarIntOverflow`] if `value > VARINT_MAX`.
    pub const fn try_from_u64(value: u64) -> Result<Self, CoreError> {
        if value > VARINT_MAX {
            Err(CoreError::VarIntOverflow)
        } else {
            Ok(Self(value))
        }
    }

    /// Constructs a [`VarInt`] infallibly from a `u32` (always fits in 62 bits).
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        Self(value as u64)
    }

    /// Returns the underlying `u64` value.
    #[must_use]
    pub const fn into_inner(self) -> u64 {
        self.0
    }

    /// Returns the minimal wire-encoded length in bytes (`1`, `2`, `4`, or `8`).
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        if self.0 < (1 << 6) {
            1
        } else if self.0 < (1 << 14) {
            2
        } else if self.0 < (1 << 30) {
            4
        } else {
            8
        }
    }
}

impl From<u8> for VarInt {
    fn from(value: u8) -> Self {
        Self(u64::from(value))
    }
}

impl From<u16> for VarInt {
    fn from(value: u16) -> Self {
        Self(u64::from(value))
    }
}

impl From<u32> for VarInt {
    fn from(value: u32) -> Self {
        Self(u64::from(value))
    }
}

impl TryFrom<u64> for VarInt {
    type Error = CoreError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_from_u64(value)
    }
}

impl TryFrom<usize> for VarInt {
    type Error = CoreError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        let v = u64::try_from(value).map_err(|_| CoreError::VarIntOverflow)?;
        Self::try_from_u64(v)
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Zero-copy read cursor over an immutable byte slice.
#[derive(Debug, Clone, Copy)]
pub struct BufReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    /// Creates a new cursor at offset 0 of `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the current byte offset from the start of the underlying slice.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the number of unread bytes remaining.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Returns `true` if no unread bytes remain.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the unread tail slice without advancing the cursor.
    #[must_use]
    pub fn peek_slice(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Reads a single byte.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnexpectedEof`] if fewer than 1 byte remains.
    pub fn read_u8(&mut self) -> Result<u8, CoreError> {
        let &b = self.buf.get(self.pos).ok_or(CoreError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnexpectedEof`] if fewer than 4 bytes remain.
    pub fn read_u32_be(&mut self) -> Result<u32, CoreError> {
        let slice = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    /// Reads a borrowed slice of `len` bytes without copying.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnexpectedEof`] if `len > self.remaining()`.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CoreError> {
        let end = self.pos.checked_add(len).ok_or(CoreError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(CoreError::UnexpectedEof);
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// Reads a fixed-size byte array of length `N`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnexpectedEof`] if fewer than `N` bytes remain.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        let slice = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Decodes an RFC 9000 §16 variable-length integer.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnexpectedEof`] if the buffer ends mid-integer.
    pub fn read_varint(&mut self) -> Result<VarInt, CoreError> {
        let first = self.read_u8()?;
        let tag = first >> 6;
        let first_bits = u64::from(first & 0x3f);
        let value = match tag {
            0b00 => first_bits,
            0b01 => {
                let b1 = self.read_u8()?;
                (first_bits << 8) | u64::from(b1)
            }
            0b10 => {
                let rest = self.read_bytes(3)?;
                (first_bits << 24)
                    | (u64::from(rest[0]) << 16)
                    | (u64::from(rest[1]) << 8)
                    | u64::from(rest[2])
            }
            _ => {
                let rest = self.read_bytes(7)?;
                (first_bits << 56)
                    | (u64::from(rest[0]) << 48)
                    | (u64::from(rest[1]) << 40)
                    | (u64::from(rest[2]) << 32)
                    | (u64::from(rest[3]) << 24)
                    | (u64::from(rest[4]) << 16)
                    | (u64::from(rest[5]) << 8)
                    | u64::from(rest[6])
            }
        };
        Ok(VarInt(value))
    }
}

/// Zero-copy write cursor over a mutable byte slice.
#[derive(Debug)]
pub struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    /// Creates a new write cursor at offset 0 of `buf`.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of bytes written so far.
    #[must_use]
    pub const fn written(&self) -> usize {
        self.pos
    }

    /// Returns the remaining writable capacity in bytes.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Writes a single byte.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if no space remains.
    pub fn write_u8(&mut self, value: u8) -> Result<(), CoreError> {
        if self.pos >= self.buf.len() {
            return Err(CoreError::BufferTooShort);
        }
        self.buf[self.pos] = value;
        self.pos += 1;
        Ok(())
    }

    /// Writes a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if fewer than 4 bytes remain.
    pub fn write_u32_be(&mut self, value: u32) -> Result<(), CoreError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// Writes `bytes` into the output buffer.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if `bytes.len() > self.remaining()`.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(CoreError::BufferTooShort)?;
        if end > self.buf.len() {
            return Err(CoreError::BufferTooShort);
        }
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    /// Encodes a [`VarInt`] using its shortest RFC 9000 §16 wire representation.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if remaining space is smaller than `v.encoded_len()`.
    pub fn write_varint(&mut self, v: VarInt) -> Result<(), CoreError> {
        let n = v.into_inner();
        match v.encoded_len() {
            1 => self.write_u8(n as u8),
            2 => {
                let raw = (n as u16) | (0b01 << 14);
                self.write_bytes(&raw.to_be_bytes())
            }
            4 => {
                let raw = (n as u32) | (0b10 << 30);
                self.write_bytes(&raw.to_be_bytes())
            }
            _ => {
                let raw = n | (0b11 << 62);
                self.write_bytes(&raw.to_be_bytes())
            }
        }
    }

    /// Writes `count` zero bytes (useful for QUIC PADDING).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BufferTooShort`] if `count > self.remaining()`.
    pub fn write_zeros(&mut self, count: usize) -> Result<(), CoreError> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or(CoreError::BufferTooShort)?;
        if end > self.buf.len() {
            return Err(CoreError::BufferTooShort);
        }
        self.buf[self.pos..end].fill(0);
        self.pos = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_section_a1_varint_examples() {
        // RFC 9000 Appendix A.1 exact wire vectors:
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (37, &[0x25]),
            (63, &[0x3f]),
            (64, &[0x40, 0x40]),
            (15_293, &[0x7b, 0xbd]),
            (16_383, &[0x7f, 0xff]),
            (16_384, &[0x80, 0x00, 0x40, 0x00]),
            (494_878_333, &[0x9d, 0x7f, 0x3e, 0x7d]),
            (1_073_741_823, &[0xbf, 0xff, 0xff, 0xff]),
            (
                151_288_809_941_952_652,
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
            (
                VARINT_MAX,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];

        for &(val, expected_wire) in cases {
            let vi = VarInt::try_from_u64(val).expect("valid varint");
            assert_eq!(vi.encoded_len(), expected_wire.len());
            let mut out = [0u8; 8];
            let mut w = BufWriter::new(&mut out);
            w.write_varint(vi).expect("encode varint");
            let written = w.written();
            assert_eq!(&out[..written], expected_wire, "encode {val}");

            let mut r = BufReader::new(expected_wire);
            let decoded = r.read_varint().expect("decode varint");
            assert_eq!(decoded, vi, "decode {val}");
            assert!(r.is_empty());
        }

        // RFC 9000 allows non-minimal encoding on decode (e.g. 37 encoded in 2 bytes: 0x4025).
        let mut r = BufReader::new(&[0x40, 0x25]);
        assert_eq!(
            r.read_varint().expect("non-minimal decode").into_inner(),
            37
        );

        // Overflow rejection.
        assert_eq!(
            VarInt::try_from_u64(VARINT_MAX + 1),
            Err(CoreError::VarIntOverflow)
        );
    }
}
