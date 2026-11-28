//! RFC 9218 Extensible Prioritization Scheme for HTTP/3 (`u=0..7`, `i`).

use alloc::format;
use alloc::string::String;

use crate::error::{H3Error, H3ErrorCode};

/// Default RFC 9218 urgency level (`3`).
pub const DEFAULT_URGENCY: u8 = 3;

/// Maximum RFC 9218 urgency level (`7`, lowest priority).
pub const MAX_URGENCY: u8 = 7;

/// RFC 9218 HTTP/3 stream priority parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority {
    /// Urgency level (`0` = highest priority, `7` = lowest priority, default `3`).
    pub urgency: u8,
    /// Whether the response can be processed incrementally as bytes arrive (default `false`).
    pub incremental: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            urgency: DEFAULT_URGENCY,
            incremental: false,
        }
    }
}

impl Priority {
    /// Constructs a validated [`Priority`] (clamping urgency to `0..=7`).
    #[must_use]
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        let u = if urgency > MAX_URGENCY {
            MAX_URGENCY
        } else {
            urgency
        };
        Self {
            urgency: u,
            incremental,
        }
    }

    /// Parses an RFC 9218 Structured Field Dictionary `Priority` value (e.g. `b"u=1, i"`).
    ///
    /// Unknown dictionary members are ignored per RFC 9218 §4.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error::Protocol`] if the input is not valid ASCII or contains an out-of-range
    /// urgency parameter.
    pub fn parse(input: &[u8]) -> Result<Self, H3Error> {
        let text =
            core::str::from_utf8(input).map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?;
        let mut prio = Self::default();
        for item in text.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Strip any RFC 8941 item parameters (`;...`).
            let member = trimmed.split(';').next().unwrap_or("").trim();
            if member == "i" {
                prio.incremental = true;
            } else if let Some((k, v)) = member.split_once('=') {
                match k.trim() {
                    "u" => {
                        let u: u8 = v
                            .trim()
                            .parse()
                            .map_err(|_| H3Error::Protocol(H3ErrorCode::FrameError))?;
                        if u > MAX_URGENCY {
                            return Err(H3Error::Protocol(H3ErrorCode::FrameError));
                        }
                        prio.urgency = u;
                    }
                    "i" => match v.trim() {
                        "?1" => prio.incremental = true,
                        "?0" => prio.incremental = false,
                        _ => return Err(H3Error::Protocol(H3ErrorCode::FrameError)),
                    },
                    _ => {}
                }
            }
        }
        Ok(prio)
    }

    /// Serializes this [`Priority`] into an RFC 9218 Structured Field Dictionary value.
    #[must_use]
    pub fn to_field_value(&self) -> String {
        let u = self.urgency.min(MAX_URGENCY);
        if self.incremental {
            format!("u={u}, i")
        } else {
            format!("u={u}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9218_priority_roundtrip_and_unknown_members() {
        assert_eq!(Priority::parse(b"").expect("empty"), Priority::default());
        assert_eq!(
            Priority::parse(b"u=0, i").expect("u=0, i"),
            Priority::new(0, true)
        );
        assert_eq!(
            Priority::parse(b"u=5, i=?0, custom=42").expect("ignore unknown"),
            Priority::new(5, false)
        );
        assert_eq!(Priority::new(1, true).to_field_value(), "u=1, i");
        assert_eq!(Priority::new(6, false).to_field_value(), "u=6");
        assert!(Priority::parse(b"u=8").is_err());
    }
}
