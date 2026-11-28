//! Explicit Congestion Notification (ECN) codepoints per RFC 3168 / RFC 9000 §13.4.

/// Two-bit IP Explicit Congestion Notification (ECN) codepoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum EcnCodepoint {
    /// Non-ECN-Capable Transport (`0b00`).
    #[default]
    NotEct = 0b00,
    /// ECN-Capable Transport (1) (`0b01`), used by L4S/AccECN.
    Ect1 = 0b01,
    /// ECN-Capable Transport (0) (`0b10`).
    Ect0 = 0b10,
    /// Congestion Experienced (`0b11`).
    Ce = 0b11,
}

impl EcnCodepoint {
    /// Decodes the lowest two bits of an IPv4 TOS or IPv6 Traffic Class octet.
    #[must_use]
    pub const fn from_ip_bits(tos: u8) -> Self {
        match tos & 0b11 {
            0b00 => Self::NotEct,
            0b01 => Self::Ect1,
            0b10 => Self::Ect0,
            _ => Self::Ce,
        }
    }

    /// Encodes the codepoint into the lowest two bits (`0..=3`).
    #[must_use]
    pub const fn to_ip_bits(self) -> u8 {
        self as u8
    }

    /// Returns `true` if the packet was marked Congestion Experienced (CE).
    #[must_use]
    pub const fn is_ce(self) -> bool {
        matches!(self, Self::Ce)
    }

    /// Returns `true` if the packet carries any ECN-capable marking (`ECT(0)`, `ECT(1)`, or `CE`).
    #[must_use]
    pub const fn is_ect(self) -> bool {
        !matches!(self, Self::NotEct)
    }
}
