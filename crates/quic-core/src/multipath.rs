//! First-class `#![no_std]` Multipath QUIC path table, validation, and schedulers.

use core::fmt;

use quic_buf::{DurationNs, InstantNs};

use crate::cc::CongestionController;
use crate::error::CoreError;
use crate::recovery::RttEstimator;
use crate::varint::VarInt;

/// RFC 9000 §8.1 anti-amplification multiplier before peer address is validated.
pub const ANTI_AMPLIFICATION_FACTOR: u64 = 3;

/// Identifier of a network path within a multipath QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct PathId(pub u32);

impl PathId {
    /// Default initial path established during handshake (`PathId(0)`).
    pub const PRIMARY: Self = Self(0);

    /// Returns the raw `u32` path identifier.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path#{}", self.0)
    }
}

/// Explicit lifecycle state machine for a single multipath QUIC path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    /// Path added and awaiting `PATH_RESPONSE` matching `challenge` (RFC 9000 §8.2).
    Validating {
        /// 8-byte opaque token transmitted in `PATH_CHALLENGE`.
        challenge: [u8; 8],
        /// Timestamp when validation began.
        started_at: InstantNs,
    },
    /// Validated and eligible for primary packet scheduling.
    Active,
    /// Validated backup path used only when no `Active` path is available.
    Standby,
    /// Terminal state after path failure or peer `PATH_ABANDON`.
    Abandoned {
        /// Reason code associated with path retirement.
        error_code: VarInt,
    },
}

impl PathState {
    /// Returns `true` if this path is validated and usable (`Active` or `Standby`).
    #[must_use]
    pub const fn is_validated(self) -> bool {
        matches!(self, Self::Active | Self::Standby)
    }

    /// Returns `true` if this path is permanently abandoned.
    #[must_use]
    pub const fn is_abandoned(self) -> bool {
        matches!(self, Self::Abandoned { .. })
    }
}

/// Per-path observability counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathStats {
    /// Packets transmitted on this path.
    pub tx_packets: u64,
    /// Bytes transmitted on this path.
    pub tx_bytes: u64,
    /// Packets received on this path.
    pub rx_packets: u64,
    /// Bytes received on this path.
    pub rx_bytes: u64,
    /// Packets declared lost on this path.
    pub lost_packets: u64,
    /// ECN Congestion Experienced marks observed on this path.
    pub ecn_ce_events: u64,
}

/// Per-path transport state owning independent RTT, congestion control, and anti-amplification budget.
#[derive(Debug)]
pub struct PathContext<CC> {
    /// Unique identifier for this path.
    pub id: PathId,
    /// Explicit path lifecycle state.
    pub state: PathState,
    /// Independent RFC 9002 RTT estimator for this path.
    pub rtt: RttEstimator,
    /// Independent congestion controller (e.g., [`BbrV3`](crate::BbrV3)) for this path.
    pub cc: CC,
    /// Consecutive PTO count on this path (drives failover detection).
    pub pto_count: u32,
    /// Bytes currently in flight attributed to this path.
    pub bytes_in_flight: u64,
    /// Whether peer address ownership has been validated (lifts 3x anti-amplification cap).
    pub address_validated: bool,
    /// Per-path traffic statistics.
    pub stats: PathStats,
}

impl<CC: CongestionController> PathContext<CC> {
    /// Creates an active initial path.
    #[must_use]
    pub fn new_active(id: PathId, cc: CC, address_validated: bool) -> Self {
        Self {
            id,
            state: PathState::Active,
            rtt: RttEstimator::default(),
            cc,
            pto_count: 0,
            bytes_in_flight: 0,
            address_validated,
            stats: PathStats::default(),
        }
    }

    /// Creates a new path in [`PathState::Validating`] with an 8-byte challenge token.
    #[must_use]
    pub fn new_validating(id: PathId, cc: CC, challenge: [u8; 8], started_at: InstantNs) -> Self {
        Self {
            id,
            state: PathState::Validating {
                challenge,
                started_at,
            },
            rtt: RttEstimator::default(),
            cc,
            pto_count: 0,
            bytes_in_flight: 0,
            address_validated: false,
            stats: PathStats::default(),
        }
    }

    /// Returns `true` if transmitting `bytes` respects RFC 9000 §8.1 anti-amplification limits.
    #[must_use]
    pub const fn can_send_amplification(&self, bytes: u64) -> bool {
        if self.address_validated {
            return true;
        }
        let budget = self
            .stats
            .rx_bytes
            .saturating_mul(ANTI_AMPLIFICATION_FACTOR);
        self.stats.tx_bytes.saturating_add(bytes) <= budget
    }

    /// Returns `true` if the path's congestion window permits sending `bytes`.
    #[must_use]
    pub fn can_send_cwnd(&self, bytes: u64) -> bool {
        self.bytes_in_flight.saturating_add(bytes) <= self.cc.cwnd()
    }

    /// Validates a received `PATH_RESPONSE` payload, transitioning `Validating -> Active`.
    ///
    /// Returns `true` if the challenge matched and the path became `Active`.
    pub fn on_path_response(&mut self, token: [u8; 8]) -> bool {
        if let PathState::Validating { challenge, .. } = self.state
            && challenge == token
        {
            self.state = PathState::Active;
            self.address_validated = true;
            self.pto_count = 0;
            return true;
        }
        false
    }

    /// Transitions a validated path to [`PathState::Standby`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the path is not `Active`.
    pub fn mark_standby(&mut self) -> Result<(), CoreError> {
        match self.state {
            PathState::Active => {
                self.state = PathState::Standby;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Promotes a [`PathState::Standby`] path back to [`PathState::Active`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the path is not `Standby`.
    pub fn mark_active(&mut self) -> Result<(), CoreError> {
        match self.state {
            PathState::Standby => {
                self.state = PathState::Active;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Permanently abandons this path (`* -> Abandoned`).
    pub fn abandon(&mut self, error_code: VarInt) {
        self.state = PathState::Abandoned { error_code };
    }
}

/// Multipath packet scheduling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PathScheduler {
    /// Lowest-RTT validated path with available congestion window (default for throughput & latency).
    #[default]
    MinRtt,
    /// Round-robin across all `Active` paths with available congestion window (bandwidth aggregation).
    RoundRobin,
    /// Prefer standby promotion automatically if all active paths are congested or degraded.
    FailoverFirst,
}

/// Fixed-capacity `#![no_std]` multipath table holding up to `MAX_PATHS` concurrent paths.
#[derive(Debug)]
pub struct PathTable<CC, const MAX_PATHS: usize> {
    entries: [Option<PathContext<CC>>; MAX_PATHS],
    rr_cursor: usize,
}

impl<CC: CongestionController, const MAX_PATHS: usize> Default for PathTable<CC, MAX_PATHS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<CC: CongestionController, const MAX_PATHS: usize> PathTable<CC, MAX_PATHS> {
    /// Creates an empty multipath table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_PATHS],
            rr_cursor: 0,
        }
    }

    /// Inserts a new path context into the table.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CapacityExceeded`] if `MAX_PATHS` slots are full or if `ctx.id`
    /// already exists.
    pub fn insert(&mut self, ctx: PathContext<CC>) -> Result<(), CoreError> {
        if self.get(ctx.id).is_some() {
            return Err(CoreError::InvalidStateTransition);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.is_none())
            .ok_or(CoreError::CapacityExceeded)?;
        *slot = Some(ctx);
        Ok(())
    }

    /// Looks up an immutable reference to path `id`.
    #[must_use]
    pub fn get(&self, id: PathId) -> Option<&PathContext<CC>> {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .find(|p| p.id == id)
    }

    /// Looks up a mutable reference to path `id`.
    pub fn get_mut(&mut self, id: PathId) -> Option<&mut PathContext<CC>> {
        self.entries
            .iter_mut()
            .filter_map(|e| e.as_mut())
            .find(|p| p.id == id)
    }

    /// Iterates over all populated paths.
    pub fn iter(&self) -> impl Iterator<Item = &PathContext<CC>> {
        self.entries.iter().filter_map(|e| e.as_ref())
    }

    /// Iterates mutably over all populated paths.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut PathContext<CC>> {
        self.entries.iter_mut().filter_map(|e| e.as_mut())
    }

    /// Selects the best path for transmitting a packet of `bytes` according to `scheduler`.
    ///
    /// Prefers `Active` paths with open cwnd and anti-amplification headroom, falling back
    /// to `Standby` paths when no `Active` path is usable.
    pub fn select_tx_path(&mut self, scheduler: PathScheduler, bytes: u64) -> Option<PathId> {
        match scheduler {
            PathScheduler::MinRtt | PathScheduler::FailoverFirst => {
                // First pass: Active paths ordered by lowest smoothed RTT.
                let best_active = self
                    .entries
                    .iter()
                    .filter_map(|e| e.as_ref())
                    .filter(|p| {
                        matches!(p.state, PathState::Active)
                            && p.can_send_cwnd(bytes)
                            && p.can_send_amplification(bytes)
                    })
                    .min_by_key(|p| p.rtt.smoothed_rtt())
                    .map(|p| p.id);

                if best_active.is_some() {
                    return best_active;
                }

                // Fallback: validated Standby paths ordered by lowest smoothed RTT.
                self.entries
                    .iter()
                    .filter_map(|e| e.as_ref())
                    .filter(|p| {
                        matches!(p.state, PathState::Standby)
                            && p.can_send_cwnd(bytes)
                            && p.can_send_amplification(bytes)
                    })
                    .min_by_key(|p| p.rtt.smoothed_rtt())
                    .map(|p| p.id)
            }
            PathScheduler::RoundRobin => {
                for offset in 0..MAX_PATHS {
                    let idx = (self.rr_cursor + offset) % MAX_PATHS;
                    if let Some(p) = &self.entries[idx]
                        && matches!(p.state, PathState::Active)
                        && p.can_send_cwnd(bytes)
                        && p.can_send_amplification(bytes)
                    {
                        self.rr_cursor = (idx + 1) % MAX_PATHS;
                        return Some(p.id);
                    }
                }
                // Fallback to Standby if no Active path can send.
                self.entries
                    .iter()
                    .filter_map(|e| e.as_ref())
                    .find(|p| {
                        matches!(p.state, PathState::Standby)
                            && p.can_send_cwnd(bytes)
                            && p.can_send_amplification(bytes)
                    })
                    .map(|p| p.id)
            }
        }
    }

    /// Returns the smallest smoothed RTT across all non-abandoned paths.
    #[must_use]
    pub fn best_rtt(&self) -> DurationNs {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .filter(|p| !p.state.is_abandoned())
            .map(|p| p.rtt.smoothed_rtt())
            .min()
            .unwrap_or(crate::recovery::INITIAL_RTT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cc::BbrV3;

    #[test]
    fn multipath_validation_min_rtt_selection_and_standby_failover() {
        let mut table: PathTable<BbrV3, 4> = PathTable::new();

        let mut p0 = PathContext::new_active(PathId(0), BbrV3::default(), true);
        p0.rtt
            .update(DurationNs::from_millis(50), DurationNs::ZERO, true);
        table.insert(p0).expect("insert p0");

        let mut p1 = PathContext::new_validating(
            PathId(1),
            BbrV3::default(),
            [1, 2, 3, 4, 5, 6, 7, 8],
            InstantNs::ZERO,
        );
        p1.rtt
            .update(DurationNs::from_millis(12), DurationNs::ZERO, true);
        table.insert(p1).expect("insert p1");

        // p1 is still Validating, so MinRtt must pick p0.
        assert_eq!(
            table.select_tx_path(PathScheduler::MinRtt, 1200),
            Some(PathId(0))
        );

        // Wrong token must not validate p1.
        assert!(
            !table
                .get_mut(PathId(1))
                .expect("p1")
                .on_path_response([0; 8])
        );
        // Matching token transitions p1 -> Active.
        assert!(
            table
                .get_mut(PathId(1))
                .expect("p1")
                .on_path_response([1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(
            table.select_tx_path(PathScheduler::MinRtt, 1200),
            Some(PathId(1))
        );

        // Mark p0 Standby and abandon p1 -> scheduler automatically fails over to Standby p0!
        table
            .get_mut(PathId(0))
            .expect("p0")
            .mark_standby()
            .expect("standby");
        table.get_mut(PathId(1)).expect("p1").abandon(VarInt::ZERO);
        assert_eq!(
            table.select_tx_path(PathScheduler::MinRtt, 1200),
            Some(PathId(0))
        );
    }
}
