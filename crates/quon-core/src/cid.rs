//! Stack-allocated QUIC Connection ID (`0..=20` bytes per RFC 9000 §17.2).

use core::fmt;

use crate::error::CoreError;

/// Maximum QUIC v1/v2 Connection ID length in bytes.
pub const MAX_CID_LEN: usize = 20;

/// Stack-allocated, `Copy` QUIC Connection ID (`0..=20` bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ConnectionId {
    bytes: [u8; MAX_CID_LEN],
    len: u8,
}

impl ConnectionId {
    /// Empty (zero-length) Connection ID.
    pub const EMPTY: Self = Self {
        bytes: [0u8; MAX_CID_LEN],
        len: 0,
    };

    /// Creates a [`ConnectionId`] from `slice`, validating `slice.len() <= 20`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidCidLength`] if `slice.len() > 20`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() > MAX_CID_LEN {
            return Err(CoreError::InvalidCidLength);
        }
        let mut bytes = [0u8; MAX_CID_LEN];
        bytes[..slice.len()].copy_from_slice(slice);
        Ok(Self {
            bytes,
            len: slice.len() as u8,
        })
    }

    /// Returns the Connection ID bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the Connection ID length in bytes (`0..=20`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if this is a zero-length Connection ID.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for ConnectionId {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cid(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
