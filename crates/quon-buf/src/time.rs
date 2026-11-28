//! Monotonic nanosecond time types for deterministic scheduling and `SO_TXTIME` pacing.

use core::fmt;
use core::ops::{Add, AddAssign, Sub, SubAssign};

/// Monotonic timestamp in nanoseconds since an arbitrary epoch (e.g., `CLOCK_MONOTONIC`
/// or a deterministic simulation clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct InstantNs(u64);

impl InstantNs {
    /// Epoch zero (`0 ns`).
    pub const ZERO: Self = Self(0);

    /// Creates an instant from raw nanoseconds.
    #[must_use]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Creates an instant from microseconds, saturating on overflow.
    #[must_use]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros.saturating_mul(1_000))
    }

    /// Creates an instant from milliseconds, saturating on overflow.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(1_000_000))
    }

    /// Returns the raw nanosecond value.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Returns the elapsed duration since `earlier`, or `None` if `earlier > self`.
    #[must_use]
    pub const fn checked_duration_since(self, earlier: Self) -> Option<DurationNs> {
        match self.0.checked_sub(earlier.0) {
            Some(ns) => Some(DurationNs(ns)),
            None => None,
        }
    }

    /// Returns the elapsed duration since `earlier`, saturating at zero if `earlier > self`.
    #[must_use]
    pub const fn saturating_duration_since(self, earlier: Self) -> DurationNs {
        DurationNs(self.0.saturating_sub(earlier.0))
    }

    /// Advances this instant by `duration`, saturating at `u64::MAX`.
    #[must_use]
    pub const fn saturating_add(self, duration: DurationNs) -> Self {
        Self(self.0.saturating_add(duration.0))
    }

    /// Subtracts `duration` from this instant, saturating at `0`.
    #[must_use]
    pub const fn saturating_sub(self, duration: DurationNs) -> Self {
        Self(self.0.saturating_sub(duration.0))
    }
}

impl Add<DurationNs> for InstantNs {
    type Output = Self;

    fn add(self, rhs: DurationNs) -> Self::Output {
        self.saturating_add(rhs)
    }
}

impl AddAssign<DurationNs> for InstantNs {
    fn add_assign(&mut self, rhs: DurationNs) {
        *self = self.saturating_add(rhs);
    }
}

impl Sub<DurationNs> for InstantNs {
    type Output = Self;

    fn sub(self, rhs: DurationNs) -> Self::Output {
        self.saturating_sub(rhs)
    }
}

impl SubAssign<DurationNs> for InstantNs {
    fn sub_assign(&mut self, rhs: DurationNs) {
        *self = self.saturating_sub(rhs);
    }
}

impl fmt::Display for InstantNs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ns", self.0)
    }
}

/// Non-negative span of time in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct DurationNs(u64);

impl DurationNs {
    /// Zero duration (`0 ns`).
    pub const ZERO: Self = Self(0);

    /// Maximum representable duration.
    pub const MAX: Self = Self(u64::MAX);

    /// Creates a duration from nanoseconds.
    #[must_use]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Creates a duration from microseconds, saturating on overflow.
    #[must_use]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros.saturating_mul(1_000))
    }

    /// Creates a duration from milliseconds, saturating on overflow.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis.saturating_mul(1_000_000))
    }

    /// Creates a duration from seconds, saturating on overflow.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000_000_000))
    }

    /// Returns the total nanoseconds.
    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Returns whole microseconds.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0 / 1_000
    }

    /// Returns whole milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0 / 1_000_000
    }

    /// Returns `true` if this duration is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Adds two durations, saturating on overflow.
    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    /// Subtracts `rhs` from `self`, saturating at zero.
    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }

    /// Multiplies this duration by an integer scalar, saturating on overflow.
    #[must_use]
    pub const fn saturating_mul(self, factor: u64) -> Self {
        Self(self.0.saturating_mul(factor))
    }

    /// Scales this duration by `num / den` using 128-bit intermediate arithmetic.
    ///
    /// Returns `DurationNs::MAX` if `den == 0` or if the result exceeds `u64::MAX`.
    #[must_use]
    pub const fn scale_ratio(self, num: u64, den: u64) -> Self {
        if den == 0 {
            return Self::MAX;
        }
        let scaled = (self.0 as u128 * num as u128) / (den as u128);
        if scaled > u64::MAX as u128 {
            Self::MAX
        } else {
            Self(scaled as u64)
        }
    }

    /// Returns the absolute difference between two durations.
    #[must_use]
    pub const fn abs_diff(self, other: Self) -> Self {
        Self(self.0.abs_diff(other.0))
    }
}

impl Add for DurationNs {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        self.saturating_add(rhs)
    }
}

impl Sub for DurationNs {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self.saturating_sub(rhs)
    }
}

impl fmt::Display for DurationNs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ns", self.0)
    }
}

/// Earliest Departure Time (EDT) timestamp for hardware/kernel packet pacing.
///
/// Maps directly to Linux `SO_TXTIME` / `SCM_TXTIME` (`CLOCK_MONOTONIC` nanoseconds)
/// or software pacing queues in simulators and non-Linux backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct PacingTime(InstantNs);

impl PacingTime {
    /// Creates a pacing release time from a monotonic nanosecond instant.
    #[must_use]
    pub const fn at(instant: InstantNs) -> Self {
        Self(instant)
    }

    /// Returns the underlying monotonic release instant.
    #[must_use]
    pub const fn instant(self) -> InstantNs {
        self.0
    }

    /// Returns the raw nanosecond timestamp for `SCM_TXTIME` control messages.
    #[must_use]
    pub const fn as_txtime_nanos(self) -> u64 {
        self.0.as_nanos()
    }
}

impl From<InstantNs> for PacingTime {
    fn from(value: InstantNs) -> Self {
        Self(value)
    }
}

impl fmt::Display for PacingTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "edt({})", self.0)
    }
}
