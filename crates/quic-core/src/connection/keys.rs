//! Explicit key-ring and flow-control signaling sub-state machines for [`Connection`](super::Connection).
//!
//! Replaces flat optional/boolean fields with grouped states whose invariants are enforced by
//! construction, making partial key states and contradictory pending/sent flags unrepresentable.

use core::mem;

use quic_crypto::{CipherSuite, KeySet, PacketKey, TrafficSecret};

use crate::error::CoreError;
use crate::packet::{OpenedPacket, decrypt_short_packet_in_place_for_path, unprotect_short_header};

#[derive(Debug)]
pub(super) struct HandshakeKeys {
    pub(super) tx: KeySet,
    pub(super) rx: KeySet,
}

#[allow(
    clippy::large_enum_variant,
    reason = "strict #![no_std] state machine avoids Box; zero_rtt lives inside Connection"
)]
#[derive(Debug)]
pub(super) enum ZeroRttState {
    Inactive,
    Active { keys: KeySet, max_pn: Option<u64> },
}

#[derive(Debug)]
pub(super) struct ReadyAppKeys {
    pub(super) suite: CipherSuite,
    pub(super) tx_secret: TrafficSecret,
    pub(super) rx_secret: TrafficSecret,
    pub(super) tx: KeySet,
    pub(super) rx: KeySet,
    pub(super) rx_prev: Option<PacketKey>,
    pub(super) rx_phase_first_pn: Option<u64>,
    pub(super) tx_key_phase: bool,
    pub(super) rx_key_phase: bool,
}

#[allow(
    clippy::large_enum_variant,
    reason = "strict #![no_std] state machine avoids Box; ReadyAppKeys stays inline on Connection"
)]
#[derive(Debug)]
pub(super) enum AppKeyState {
    Unavailable,
    Ready(ReadyAppKeys),
}

/// Explicit per-encryption-level key lifecycle & RFC 9001 §6 key-phase state machine.
#[derive(Debug)]
pub(super) struct CryptoKeyRing {
    initial_tx: KeySet,
    initial_rx: KeySet,
    handshake: Option<HandshakeKeys>,
    zero_rtt: ZeroRttState,
    app: AppKeyState,
}

impl CryptoKeyRing {
    pub(super) const fn new(initial_tx: KeySet, initial_rx: KeySet) -> Self {
        Self {
            initial_tx,
            initial_rx,
            handshake: None,
            zero_rtt: ZeroRttState::Inactive,
            app: AppKeyState::Unavailable,
        }
    }

    pub(super) fn replace_initial_keys(&mut self, tx: KeySet, rx: KeySet) {
        self.initial_tx = tx;
        self.initial_rx = rx;
    }

    #[inline]
    pub(super) const fn initial_tx(&self) -> &KeySet {
        &self.initial_tx
    }

    #[inline]
    pub(super) const fn initial_rx(&self) -> &KeySet {
        &self.initial_rx
    }

    pub(super) fn install_handshake_keys(&mut self, tx: KeySet, rx: KeySet) {
        self.handshake = Some(HandshakeKeys { tx, rx });
    }

    #[inline]
    pub(super) const fn has_handshake_tx(&self) -> bool {
        self.handshake.is_some()
    }

    #[inline]
    pub(super) const fn handshake_tx(&self) -> Option<&KeySet> {
        match &self.handshake {
            Some(hs) => Some(&hs.tx),
            None => None,
        }
    }

    #[inline]
    pub(super) const fn handshake_rx(&self) -> Option<&KeySet> {
        match &self.handshake {
            Some(hs) => Some(&hs.rx),
            None => None,
        }
    }

    pub(super) fn install_zero_rtt_keys(&mut self, keys: KeySet) {
        self.zero_rtt = ZeroRttState::Active { keys, max_pn: None };
    }

    #[inline]
    pub(super) const fn has_zero_rtt(&self) -> bool {
        matches!(self.zero_rtt, ZeroRttState::Active { .. })
    }

    #[inline]
    pub(super) const fn zero_rtt_keys(&self) -> Option<&KeySet> {
        match &self.zero_rtt {
            ZeroRttState::Active { keys, .. } => Some(keys),
            ZeroRttState::Inactive => None,
        }
    }

    pub(super) fn record_zero_rtt_pn(&mut self, pn: u64) {
        if let ZeroRttState::Active { max_pn, .. } = &mut self.zero_rtt {
            *max_pn = Some(max_pn.map_or(pn, |m| m.max(pn)));
        }
    }

    pub(super) fn discard_zero_rtt(&mut self) -> Option<u64> {
        let prev = mem::replace(&mut self.zero_rtt, ZeroRttState::Inactive);
        match prev {
            ZeroRttState::Active { max_pn, .. } => max_pn,
            ZeroRttState::Inactive => None,
        }
    }

    pub(super) fn clear_zero_rtt(&mut self) {
        self.zero_rtt = ZeroRttState::Inactive;
    }

    pub(super) fn install_app_secrets(
        &mut self,
        version: quic_crypto::QuicVersion,
        suite: CipherSuite,
        tx_secret: TrafficSecret,
        rx_secret: TrafficSecret,
    ) -> Result<(), CoreError> {
        let tx = tx_secret.derive_key_set(version, suite)?;
        let rx = rx_secret.derive_key_set(version, suite)?;
        self.app = AppKeyState::Ready(ReadyAppKeys {
            suite,
            tx_secret,
            rx_secret,
            tx,
            rx,
            rx_prev: None,
            rx_phase_first_pn: None,
            tx_key_phase: false,
            rx_key_phase: false,
        });
        Ok(())
    }

    #[inline]
    pub(super) const fn has_app_tx(&self) -> bool {
        matches!(self.app, AppKeyState::Ready(_))
    }

    #[inline]
    pub(super) const fn app_tx(&self) -> Option<(&KeySet, bool)> {
        match &self.app {
            AppKeyState::Ready(app) => Some((&app.tx, app.tx_key_phase)),
            AppKeyState::Unavailable => None,
        }
    }

    #[inline]
    pub(super) const fn tx_key_phase(&self) -> bool {
        match &self.app {
            AppKeyState::Ready(app) => app.tx_key_phase,
            AppKeyState::Unavailable => false,
        }
    }

    /// Initiates a local RFC 9001 §6.1 1-RTT key update, returning the new `tx_key_phase`.
    ///
    /// Rejects updates before 1-RTT keys exist ([`CoreError::KeysUnavailable`]) or while a
    /// previous key rotation awaits peer confirmation ([`CoreError::InvalidStateTransition`]).
    pub(super) fn initiate_key_update(
        &mut self,
        version: quic_crypto::QuicVersion,
    ) -> Result<bool, CoreError> {
        let AppKeyState::Ready(app) = &mut self.app else {
            return Err(CoreError::KeysUnavailable);
        };
        if app.tx_key_phase != app.rx_key_phase {
            return Err(CoreError::InvalidStateTransition);
        }
        let next_secret = app.tx_secret.next_secret(version)?;
        let next_packet = next_secret.derive_packet_key(version, app.suite)?;
        app.tx.packet = next_packet;
        app.tx_secret = next_secret;
        app.tx_key_phase = !app.tx_key_phase;
        Ok(app.tx_key_phase)
    }

    /// Decrypts a 1-RTT packet in place, transparently handling RFC 9001 §6.2 RX/TX key-phase
    /// rotation and returning `(opened, responder_rotated_tx_phase)`.
    pub(super) fn open_1rtt_in_place(
        &mut self,
        version: quic_crypto::QuicVersion,
        packet_buf: &mut [u8],
        local_cid_len: usize,
        path_id_u32: u32,
        largest_rx: u64,
    ) -> Result<(OpenedPacket, Option<bool>), CoreError> {
        let AppKeyState::Ready(app) = &mut self.app else {
            return Err(CoreError::KeysUnavailable);
        };

        let unprotected =
            unprotect_short_header(packet_buf, local_cid_len, largest_rx, &app.rx.header)?;
        let pkt_phase = unprotected.header.key_phase;
        let pn = unprotected.packet_number;

        if pkt_phase == app.rx_key_phase {
            let opened = decrypt_short_packet_in_place_for_path(
                packet_buf,
                unprotected,
                path_id_u32,
                &app.rx.packet,
            )?;
            app.rx_phase_first_pn = Some(match app.rx_phase_first_pn {
                Some(first) => first.min(pn),
                None => pn,
            });
            return Ok((opened, None));
        }

        // Flipped key phase: check retained previous-phase key for reordered older packets.
        if let Some(prev_key) = &app.rx_prev
            && app.rx_phase_first_pn.is_some_and(|first| pn < first)
        {
            let opened = decrypt_short_packet_in_place_for_path(
                packet_buf,
                unprotected,
                path_id_u32,
                prev_key,
            )?;
            return Ok((opened, None));
        }

        let next_rx_secret = app.rx_secret.next_secret(version)?;
        let next_rx_packet = next_rx_secret.derive_packet_key(version, app.suite)?;
        let opened = decrypt_short_packet_in_place_for_path(
            packet_buf,
            unprotected,
            path_id_u32,
            &next_rx_packet,
        )?;

        let old_packet = mem::replace(&mut app.rx.packet, next_rx_packet);
        app.rx_prev = Some(old_packet);
        app.rx_secret = next_rx_secret;
        app.rx_key_phase = pkt_phase;
        app.rx_phase_first_pn = Some(pn);

        // RFC 9001 §6.2: respond to peer-initiated key update by rotating TX keys to match.
        let rotated_tx = if app.tx_key_phase != app.rx_key_phase {
            let next_tx_secret = app.tx_secret.next_secret(version)?;
            let next_tx_packet = next_tx_secret.derive_packet_key(version, app.suite)?;
            app.tx.packet = next_tx_packet;
            app.tx_secret = next_tx_secret;
            app.tx_key_phase = app.rx_key_phase;
            Some(app.tx_key_phase)
        } else {
            None
        };

        Ok((opened, rotated_tx))
    }
}

/// Explicit control-signal transmission state eliminating contradictory pending/sent booleans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum SignalState {
    /// No frame queued or awaiting acknowledgement.
    #[default]
    Idle,
    /// Queued for emission in the next available 1-RTT packet.
    PendingTx,
    /// Emitted in a tracked packet; suppressed until peer raises the limit or packet is lost.
    InFlight,
}

impl SignalState {
    #[inline]
    pub(super) const fn is_pending(self) -> bool {
        matches!(self, Self::PendingTx)
    }

    #[inline]
    pub(super) const fn can_emit_blocked(self) -> bool {
        matches!(self, Self::Idle)
    }

    #[inline]
    pub(super) fn mark_pending(&mut self) {
        *self = Self::PendingTx;
    }

    #[inline]
    pub(super) fn queue_blocked_if_idle(&mut self) {
        if matches!(*self, Self::Idle) {
            *self = Self::PendingTx;
        }
    }

    #[inline]
    pub(super) fn on_tx(&mut self) {
        *self = Self::InFlight;
    }

    #[inline]
    pub(super) fn reset_idle(&mut self) {
        *self = Self::Idle;
    }

    #[inline]
    pub(super) fn on_credit_loss(&mut self) {
        *self = Self::PendingTx;
    }
}

/// Connection-level RFC 9000 flow-control credit and blocked-signal state machine.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FlowControlSignals {
    pub(super) max_data: SignalState,
    pub(super) max_streams_bidi: SignalState,
    pub(super) max_streams_uni: SignalState,
    pub(super) data_blocked: SignalState,
    pub(super) streams_blocked_bidi: SignalState,
    pub(super) streams_blocked_uni: SignalState,
}

#[cfg(test)]
mod tests {
    use quic_crypto::{QuicVersion, derive_initial_keys};

    use super::*;

    #[test]
    fn key_ring_rejects_early_key_update_and_double_rotation() {
        let pair = derive_initial_keys(QuicVersion::V1, b"keyringtest").expect("init");
        let mut ring = CryptoKeyRing::new(pair.client, pair.server);

        assert_eq!(
            ring.initiate_key_update(QuicVersion::V1),
            Err(CoreError::KeysUnavailable)
        );
        assert!(ring.handshake_tx().is_none());
        assert!(!ring.has_app_tx());

        let tx_secret = TrafficSecret::new([0x11; 32]);
        let rx_secret = TrafficSecret::new([0x22; 32]);
        ring.install_app_secrets(
            QuicVersion::V1,
            CipherSuite::Aes128GcmSha256,
            tx_secret,
            rx_secret,
        )
        .expect("app secrets");

        assert_eq!(ring.initiate_key_update(QuicVersion::V1), Ok(true));
        // Second rotation before peer confirms current phase must be rejected.
        assert_eq!(
            ring.initiate_key_update(QuicVersion::V1),
            Err(CoreError::InvalidStateTransition)
        );
    }

    #[test]
    fn flow_control_signal_transitions() {
        let mut fc = FlowControlSignals::default();
        assert!(fc.data_blocked.can_emit_blocked());
        assert!(!fc.max_data.is_pending());

        fc.streams_blocked_bidi.queue_blocked_if_idle();
        assert!(fc.streams_blocked_bidi.is_pending());
        fc.streams_blocked_bidi.on_tx();
        assert!(!fc.streams_blocked_bidi.is_pending());
        // Already InFlight: repeated blocked opens do not re-queue.
        fc.streams_blocked_bidi.queue_blocked_if_idle();
        assert!(!fc.streams_blocked_bidi.is_pending());
        fc.streams_blocked_bidi.reset_idle();
        fc.streams_blocked_bidi.queue_blocked_if_idle();
        assert!(fc.streams_blocked_bidi.is_pending());

        fc.max_data.mark_pending();
        fc.max_data.on_tx();
        assert!(!fc.max_data.is_pending());
        fc.max_data.on_credit_loss();
        assert!(fc.max_data.is_pending());
    }
}
