//! RFC 8899 Datagram Packetization Layer Path MTU Discovery (DPLPMTUD) for QUIC.
//!
//! Strictly `#![no_std]` with zero heap allocation and explicit state transitions.

use quic_buf::{DurationNs, InstantNs};

/// RFC 9000 §14.1 mandatory minimum QUIC UDP payload size.
pub const BASE_PMTU: u16 = 1200;

/// Maximum consecutive probes for a single candidate size before stepping down (RFC 8899 §5.1.2).
const MAX_PROBES: u8 = 3;

/// Number of consecutive non-probe packet losses above `BASE_PMTU` that trigger black-hole
/// fallback to `BASE_PMTU` (RFC 8899 §5.2).
const BLACK_HOLE_THRESHOLD: u8 = 6;

/// Candidate MTU search steps (standard Ethernet / IPv6 / PPPoE / IPv4 UDP payload sizes).
const PROBE_STEPS: [u16; 6] = [1232, 1280, 1350, 1420, 1452, 1472];

/// Cooldown before re-probing after reaching `SearchComplete` (600 s per RFC 8899 §5.1.1).
const RAISE_TIMER_NS: u64 = 600_000_000_000;

/// Minimum interval between consecutive MTU probe packets (1 s).
const PROBE_INTERVAL_NS: u64 = 1_000_000_000;

/// Explicit RFC 8899 DPLPMTUD state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmtudState {
    /// Initial validated base MTU (`1200` B); searching has not yet promoted a larger size.
    Base,
    /// Actively probing candidate MTU sizes toward `max_mtu`.
    Searching,
    /// Largest supported path MTU found; waiting for `RAISE_TIMER` to re-probe.
    SearchComplete,
    /// Path MTU black hole detected; reverted to `BASE_PMTU` pending recovery.
    Error,
}

/// Per-connection / per-path RFC 8899 DPLPMTUD controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dplpmtud {
    state: PmtudState,
    base_mtu: u16,
    current_mtu: u16,
    max_mtu: u16,
    step_idx: u8,
    probe_count: u8,
    inflight_probe: Option<(u64, u16)>,
    consecutive_losses: u8,
    next_probe_at: Option<InstantNs>,
    enabled: bool,
}

impl Dplpmtud {
    /// Creates a new DPLPMTUD controller starting at `BASE_PMTU` (`1200` B) up to `max_mtu`.
    #[must_use]
    pub const fn new(max_mtu: u16, enabled: bool) -> Self {
        let clamped_max = if max_mtu < BASE_PMTU {
            BASE_PMTU
        } else {
            max_mtu
        };
        Self {
            state: PmtudState::Base,
            base_mtu: BASE_PMTU,
            current_mtu: BASE_PMTU,
            max_mtu: clamped_max,
            step_idx: 0,
            probe_count: 0,
            inflight_probe: None,
            consecutive_losses: 0,
            next_probe_at: None,
            enabled,
        }
    }

    /// Returns the current RFC 8899 state.
    #[must_use]
    pub const fn state(&self) -> PmtudState {
        self.state
    }

    /// Returns the currently validated QUIC UDP payload size in bytes.
    #[must_use]
    pub const fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Returns the packet number of the currently in-flight MTU probe, if any.
    #[must_use]
    pub const fn inflight_probe_pn(&self) -> Option<u64> {
        match self.inflight_probe {
            Some((pn, _)) => Some(pn),
            None => None,
        }
    }

    /// Updates the upper bound on candidate probe sizes (e.g. after receiving peer transport params).
    pub fn set_max_mtu(&mut self, max_mtu: u16) {
        self.max_mtu = max_mtu.max(self.base_mtu);
        if self.current_mtu > self.max_mtu {
            self.current_mtu = self.max_mtu;
        }
    }

    /// Enables or disables active MTU probing.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Returns the next probe size to transmit at `now`, if a probe is currently due.
    #[must_use]
    pub fn poll_probe(&mut self, now: InstantNs) -> Option<u16> {
        if !self.enabled || self.inflight_probe.is_some() || self.max_mtu <= self.base_mtu {
            return None;
        }
        if let Some(due) = self.next_probe_at
            && now < due
        {
            return None;
        }
        if self.state == PmtudState::SearchComplete {
            self.state = PmtudState::Searching;
            self.probe_count = 0;
        } else if self.state == PmtudState::Error {
            self.state = PmtudState::Base;
            self.step_idx = 0;
            self.probe_count = 0;
        }

        let candidate = self.next_candidate_size()?;
        self.state = PmtudState::Searching;
        Some(candidate)
    }

    /// Records transmission of a probe packet with packet number `pn` and total UDP size `size`.
    pub fn on_probe_sent(&mut self, pn: u64, size: u16, now: InstantNs) {
        self.inflight_probe = Some((pn, size));
        self.probe_count = self.probe_count.saturating_add(1);
        self.next_probe_at = Some(now.saturating_add(DurationNs::from_nanos(PROBE_INTERVAL_NS)));
    }

    /// Processes acknowledgement of packet `pn`, returning `Some(new_mtu)` if `current_mtu` grew.
    pub fn on_packet_acked(&mut self, pn: u64, now: InstantNs) -> Option<u16> {
        self.consecutive_losses = 0;
        let (probe_pn, probe_size) = self.inflight_probe?;
        if pn != probe_pn {
            return None;
        }
        self.inflight_probe = None;
        self.probe_count = 0;
        let prev = self.current_mtu;
        if probe_size > self.current_mtu {
            self.current_mtu = probe_size.min(self.max_mtu);
        }
        self.step_idx = self.step_idx.saturating_add(1);
        if self.next_candidate_size().is_none() {
            self.state = PmtudState::SearchComplete;
            self.next_probe_at = Some(now.saturating_add(DurationNs::from_nanos(RAISE_TIMER_NS)));
        } else {
            self.next_probe_at = Some(now);
        }
        (self.current_mtu > prev).then_some(self.current_mtu)
    }

    /// Processes loss of packet `pn` (and detects black holes on repeated non-probe losses),
    /// returning `Some(new_mtu)` if a black-hole fallback reduced `current_mtu`.
    pub fn on_packet_lost(&mut self, pn: u64, packet_bytes: u16, now: InstantNs) -> Option<u16> {
        if let Some((probe_pn, _)) = self.inflight_probe
            && pn == probe_pn
        {
            self.inflight_probe = None;
            if self.probe_count >= MAX_PROBES {
                self.state = PmtudState::SearchComplete;
                self.probe_count = 0;
                self.next_probe_at =
                    Some(now.saturating_add(DurationNs::from_nanos(RAISE_TIMER_NS)));
            }
            return None;
        }

        if self.current_mtu > self.base_mtu && packet_bytes > self.base_mtu {
            self.consecutive_losses = self.consecutive_losses.saturating_add(1);
            if self.consecutive_losses >= BLACK_HOLE_THRESHOLD {
                self.consecutive_losses = 0;
                self.current_mtu = self.base_mtu;
                self.state = PmtudState::Error;
                self.inflight_probe = None;
                self.step_idx = 0;
                self.probe_count = 0;
                self.next_probe_at =
                    Some(now.saturating_add(DurationNs::from_nanos(RAISE_TIMER_NS)));
                return Some(self.current_mtu);
            }
        }
        None
    }

    fn next_candidate_size(&self) -> Option<u16> {
        for &step in PROBE_STEPS.iter().skip(usize::from(self.step_idx)) {
            if step > self.current_mtu && step <= self.max_mtu {
                return Some(step);
            }
        }
        if self.max_mtu > self.current_mtu {
            let last_step = *PROBE_STEPS.last().unwrap_or(&BASE_PMTU);
            if self.max_mtu > last_step {
                return Some(self.max_mtu);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmtud_searches_upward_handles_probe_loss_and_detects_black_hole() {
        let mut p = Dplpmtud::new(1452, true);
        let t0 = InstantNs::from_nanos(1_000_000_000);
        assert_eq!(p.current_mtu(), 1200);
        assert_eq!(p.state(), PmtudState::Base);

        let s1 = p.poll_probe(t0).expect("probe 1");
        assert_eq!(s1, 1232);
        p.on_probe_sent(10, s1, t0);
        assert_eq!(p.on_packet_acked(10, t0), Some(1232));
        assert_eq!(p.current_mtu(), 1232);

        let s2 = p.poll_probe(t0).expect("probe 2");
        assert_eq!(s2, 1280);
        p.on_probe_sent(11, s2, t0);
        assert_eq!(p.on_packet_acked(11, t0), Some(1280));

        let mut t = t0;
        for attempt in 0..MAX_PROBES {
            let s = p.poll_probe(t).expect("probe 1350");
            assert_eq!(s, 1350);
            p.on_probe_sent(20 + u64::from(attempt), s, t);
            assert_eq!(p.on_packet_lost(20 + u64::from(attempt), s, t), None);
            t = t.saturating_add(DurationNs::from_nanos(PROBE_INTERVAL_NS));
        }
        assert_eq!(p.state(), PmtudState::SearchComplete);
        assert_eq!(p.current_mtu(), 1280);

        let mut fell_back = None;
        for i in 0..BLACK_HOLE_THRESHOLD {
            fell_back = p.on_packet_lost(100 + u64::from(i), 1280, t);
        }
        assert_eq!(fell_back, Some(1200));
        assert_eq!(p.current_mtu(), 1200);
        assert_eq!(p.state(), PmtudState::Error);
    }
}
