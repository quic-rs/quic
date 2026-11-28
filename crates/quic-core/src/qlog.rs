//! Low-overhead `#![no_std]` structured `qlog` event hooks and connection metrics.
//!
//! When `qlog` recording is disabled (the default), emitting a trace point is a single branch on a
//! `bool` flag with zero heap allocation or formatting overhead. Under `alloc`/`std`, events can
//! be formatted directly into RFC 7464 / `application/qlog+json-seq` lines (`\x1e{...}\n`).

#[cfg(feature = "alloc")]
use alloc::format;
#[cfg(feature = "alloc")]
use alloc::string::String;

use quic_buf::InstantNs;

use crate::multipath::PathId;
use crate::recovery::PacketNumberSpace;
use crate::state::ConnectionState;

/// Lightweight per-connection transport metrics updated inline on the data path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectionMetrics {
    /// Total QUIC packets transmitted (across all spaces and paths).
    pub packets_sent: u64,
    /// Total QUIC packets successfully authenticated and processed.
    pub packets_received: u64,
    /// Total UDP payload bytes transmitted.
    pub bytes_sent: u64,
    /// Total UDP payload bytes received.
    pub bytes_received: u64,
    /// Total packets declared lost by RFC 9002 recovery.
    pub packets_lost: u64,
    /// Total packets acknowledged by the peer.
    pub packets_acked: u64,
    /// Total 1-RTT key-phase rotations completed.
    pub key_updates: u32,
    /// Total active peer Connection ID rotations performed.
    pub cid_rotations: u32,
    /// Total DPLPMTUD probe packets transmitted.
    pub pmtud_probes_sent: u32,
    /// Total 0-RTT early-data packets transmitted.
    pub zero_rtt_packets_sent: u32,
    /// Total 0-RTT early-data packets received and accepted.
    pub zero_rtt_packets_received: u32,
    /// Current validated path MTU in bytes.
    pub current_mtu: u16,
    /// Latest smoothed RTT on the primary path in nanoseconds.
    pub smoothed_rtt_ns: u64,
    /// Latest congestion window on the primary path in bytes.
    pub cwnd_bytes: u64,
    /// Latest pacing rate on the primary path in bytes/sec.
    pub pacing_rate_bps: u64,
}

/// Structured, zero-copy `#![no_std]` qlog transport event (`draft-ietf-quic-qlog-quic-events`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QlogEvent {
    /// A QUIC packet was sealed and queued for transmission.
    PacketSent {
        /// Monotonic timestamp of packet emission.
        time: InstantNs,
        /// Packet number space.
        space: PacketNumberSpace,
        /// Path identifier.
        path_id: PathId,
        /// Packet number.
        pn: u64,
        /// Sealed datagram byte length.
        bytes: u16,
        /// Whether this packet was a 0-RTT packet.
        is_zero_rtt: bool,
    },
    /// A QUIC packet was received and authenticated.
    PacketReceived {
        /// Monotonic timestamp of packet reception.
        time: InstantNs,
        /// Packet number space.
        space: PacketNumberSpace,
        /// Path identifier.
        path_id: PathId,
        /// Decoded packet number.
        pn: u64,
        /// Datagram byte length.
        bytes: u16,
    },
    /// A sent QUIC packet was declared lost by RFC 9002 recovery.
    PacketLost {
        /// Monotonic timestamp of loss detection.
        time: InstantNs,
        /// Packet number space.
        space: PacketNumberSpace,
        /// Path identifier.
        path_id: PathId,
        /// Lost packet number.
        pn: u64,
    },
    /// Connection state transitioned.
    StateUpdated {
        /// Monotonic timestamp of transition.
        time: InstantNs,
        /// New connection state.
        state: ConnectionState,
    },
    /// 1-RTT key phase rotated.
    KeyUpdated {
        /// New key phase bit.
        key_phase: bool,
    },
    /// DPLPMTUD validated MTU changed (promoted or black-hole fallback).
    PmtudUpdated {
        /// Monotonic timestamp.
        time: InstantNs,
        /// New active MTU in bytes.
        mtu: u16,
    },
    /// Peer Destination Connection ID rotated to a new sequence number.
    CidRotated {
        /// Newly active peer CID sequence number.
        sequence: u64,
    },
    /// Peer `ACK_FREQUENCY` parameters updated.
    AckFrequencyUpdated {
        /// New ack-eliciting packet threshold.
        ack_eliciting_threshold: u64,
        /// New requested max ACK delay in microseconds.
        max_ack_delay_us: u64,
    },
    /// Recovery / congestion control metrics snapshot updated.
    MetricsUpdated {
        /// Monotonic timestamp.
        time: InstantNs,
        /// Smoothed RTT in nanoseconds.
        smoothed_rtt_ns: u64,
        /// Congestion window in bytes.
        cwnd_bytes: u64,
        /// Pacing rate in bytes/sec.
        pacing_rate_bps: u64,
    },
}

/// Sink interface for consuming structured [`QlogEvent`] records.
pub trait QlogSink {
    /// Handles a single emitted [`QlogEvent`].
    fn on_event(&mut self, event: &QlogEvent);
}

/// No-op [`QlogSink`] that discards all events with zero overhead.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopQlogSink;

impl QlogSink for NoopQlogSink {
    #[inline]
    fn on_event(&mut self, _event: &QlogEvent) {}
}

#[cfg(feature = "alloc")]
impl QlogEvent {
    /// Serializes this event into a single RFC 7464 / `application/qlog+json-seq` record
    /// (`\x1e{...}\n`).
    #[must_use]
    pub fn to_json_seq(&self) -> String {
        match *self {
            Self::PacketSent {
                time,
                space,
                path_id,
                pn,
                bytes,
                is_zero_rtt,
            } => format!(
                "\x1e{{\"time\":{},\"name\":\"quic:packet_sent\",\"data\":{{\"space\":\"{:?}\",\"path_id\":{},\"pn\":{},\"bytes\":{},\"zero_rtt\":{}}}}}\n",
                time.as_nanos(),
                space,
                path_id.as_u32(),
                pn,
                bytes,
                is_zero_rtt
            ),
            Self::PacketReceived {
                time,
                space,
                path_id,
                pn,
                bytes,
            } => format!(
                "\x1e{{\"time\":{},\"name\":\"quic:packet_received\",\"data\":{{\"space\":\"{:?}\",\"path_id\":{},\"pn\":{},\"bytes\":{}}}}}\n",
                time.as_nanos(),
                space,
                path_id.as_u32(),
                pn,
                bytes
            ),
            Self::PacketLost {
                time,
                space,
                path_id,
                pn,
            } => format!(
                "\x1e{{\"time\":{},\"name\":\"quic:packet_lost\",\"data\":{{\"space\":\"{:?}\",\"path_id\":{},\"pn\":{}}}}}\n",
                time.as_nanos(),
                space,
                path_id.as_u32(),
                pn
            ),
            Self::StateUpdated { time, state } => format!(
                "\x1e{{\"time\":{},\"name\":\"quic:connection_state_updated\",\"data\":{{\"new\":\"{:?}\"}}}}\n",
                time.as_nanos(),
                state
            ),
            Self::KeyUpdated { key_phase } => format!(
                "\x1e{{\"name\":\"security:key_updated\",\"data\":{{\"key_phase\":{}}}}}\n",
                u8::from(key_phase)
            ),
            Self::PmtudUpdated { time, mtu } => format!(
                "\x1e{{\"time\":{},\"name\":\"quic:mtu_updated\",\"data\":{{\"mtu\":{}}}}}\n",
                time.as_nanos(),
                mtu
            ),
            Self::CidRotated { sequence } => format!(
                "\x1e{{\"name\":\"quic:connection_id_updated\",\"data\":{{\"sequence\":{}}}}}\n",
                sequence
            ),
            Self::AckFrequencyUpdated {
                ack_eliciting_threshold,
                max_ack_delay_us,
            } => format!(
                "\x1e{{\"name\":\"quic:ack_frequency_updated\",\"data\":{{\"ack_eliciting_threshold\":{},\"max_ack_delay_us\":{}}}}}\n",
                ack_eliciting_threshold, max_ack_delay_us
            ),
            Self::MetricsUpdated {
                time,
                smoothed_rtt_ns,
                cwnd_bytes,
                pacing_rate_bps,
            } => format!(
                "\x1e{{\"time\":{},\"name\":\"quic:metrics_updated\",\"data\":{{\"smoothed_rtt_ns\":{},\"cwnd\":{},\"pacing_rate\":{}}}}}\n",
                time.as_nanos(),
                smoothed_rtt_ns,
                cwnd_bytes,
                pacing_rate_bps
            ),
        }
    }
}
