//! Explicit, illegal-state-unrepresentable QUIC connection and stream state machines.

use quic_buf::InstantNs;

use crate::error::CoreError;
use crate::varint::VarInt;

/// Endpoint role in a QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Initiator of the QUIC connection (even stream IDs).
    Client,
    /// Responder accepting the QUIC connection (odd stream IDs).
    Server,
}

/// Directionality of a QUIC stream (RFC 9000 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamDirection {
    /// Bidirectional stream (bit 1 = 0).
    Bidirectional,
    /// Unidirectional stream (bit 1 = 1).
    Unidirectional,
}

/// Type-safe QUIC Stream Identifier encoding initiator role, direction, and sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct StreamId(VarInt);

impl StreamId {
    /// Constructs a [`StreamId`] from its semantic components.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::VarIntOverflow`] if `sequence` overflows the 60-bit stream sequence.
    pub const fn new(
        initiator: Role,
        direction: StreamDirection,
        sequence: u64,
    ) -> Result<Self, CoreError> {
        if sequence >= (1 << 60) {
            return Err(CoreError::VarIntOverflow);
        }
        let initiator_bit = match initiator {
            Role::Client => 0,
            Role::Server => 1,
        };
        let dir_bit = match direction {
            StreamDirection::Bidirectional => 0,
            StreamDirection::Unidirectional => 2,
        };
        match VarInt::try_from_u64((sequence << 2) | initiator_bit | dir_bit) {
            Ok(v) => Ok(Self(v)),
            Err(e) => Err(e),
        }
    }

    /// Wraps a decoded wire [`VarInt`] as a [`StreamId`].
    #[must_use]
    pub const fn from_varint(v: VarInt) -> Self {
        Self(v)
    }

    /// Returns the wire [`VarInt`] representation.
    #[must_use]
    pub const fn into_varint(self) -> VarInt {
        self.0
    }

    /// Returns the raw `u64` stream ID.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0.into_inner()
    }

    /// Returns the [`Role`] that opened this stream.
    #[must_use]
    pub const fn initiator(self) -> Role {
        if self.0.into_inner() & 0x01 == 0 {
            Role::Client
        } else {
            Role::Server
        }
    }

    /// Returns the [`StreamDirection`] of this stream.
    #[must_use]
    pub const fn direction(self) -> StreamDirection {
        if self.0.into_inner() & 0x02 == 0 {
            StreamDirection::Bidirectional
        } else {
            StreamDirection::Unidirectional
        }
    }

    /// Returns the zero-based stream sequence number within its `(initiator, direction)` class.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.0.into_inner() >> 2
    }
}

/// Explicit connection lifecycle state machine (RFC 9000 §5 & §10).
///
/// Illegal transitions (e.g. reviving a `Closed` connection or jumping from `Initial`
/// directly to `Established` without handshaking) are rejected with
/// [`CoreError::InvalidStateTransition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Initial packets are being exchanged; handshake keys not yet active.
    Initial,
    /// Handshake keys are active; awaiting handshake completion/confirmation.
    Handshaking,
    /// 1-RTT application keys are active and handshake is confirmed.
    Established,
    /// Local endpoint initiated close; sending CONNECTION_CLOSE until `drain_until`.
    Closing {
        /// Close error code sent to the peer.
        error_code: VarInt,
        /// Timestamp when closing period ends (typically `3 * PTO`).
        drain_until: InstantNs,
    },
    /// Peer sent CONNECTION_CLOSE; silently draining until `drain_until` without transmitting.
    Draining {
        /// Timestamp when draining period ends.
        drain_until: InstantNs,
    },
    /// Terminal closed state; no further packets are accepted or emitted.
    Closed,
}

impl ConnectionState {
    /// Transitions `Initial -> Handshaking`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in [`ConnectionState::Initial`].
    pub fn start_handshake(&mut self) -> Result<(), CoreError> {
        match self {
            Self::Initial => {
                *self = Self::Handshaking;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Transitions `Handshaking -> Established`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in [`ConnectionState::Handshaking`].
    pub fn confirm_handshake(&mut self) -> Result<(), CoreError> {
        match self {
            Self::Handshaking => {
                *self = Self::Established;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Transitions any active state (`Initial`, `Handshaking`, `Established`) to `Closing`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if already closing, draining, or closed.
    pub fn begin_closing(
        &mut self,
        error_code: VarInt,
        drain_until: InstantNs,
    ) -> Result<(), CoreError> {
        match self {
            Self::Initial | Self::Handshaking | Self::Established => {
                *self = Self::Closing {
                    error_code,
                    drain_until,
                };
                Ok(())
            }
            Self::Closing { .. } | Self::Draining { .. } | Self::Closed => {
                Err(CoreError::InvalidStateTransition)
            }
        }
    }

    /// Transitions any non-closed state into `Draining` upon receiving peer `CONNECTION_CLOSE`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if already `Closed`.
    pub fn enter_draining(&mut self, drain_until: InstantNs) -> Result<(), CoreError> {
        match self {
            Self::Closed => Err(CoreError::InvalidStateTransition),
            _ => {
                *self = Self::Draining { drain_until };
                Ok(())
            }
        }
    }

    /// Advances `Closing` or `Draining` to `Closed` once `now >= drain_until`.
    pub fn poll_drain(&mut self, now: InstantNs) -> bool {
        match *self {
            Self::Closing { drain_until, .. } | Self::Draining { drain_until }
                if now >= drain_until =>
            {
                *self = Self::Closed;
                true
            }
            _ => false,
        }
    }

    /// Returns `true` if 1-RTT application data may be sent and received.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self, Self::Established)
    }

    /// Returns `true` if the connection is in its terminal `Closed` state.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self, Self::Closed)
    }
}

/// RFC 9000 §3.1 Sending Stream State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStreamState {
    /// Stream created, no data buffered or sent yet.
    Ready,
    /// Data is being transmitted; FIN not yet sent.
    Send {
        /// Next byte offset to send.
        next_offset: u64,
    },
    /// All data including FIN has been sent; awaiting acknowledgements.
    DataSent {
        /// Final stream length.
        final_size: u64,
    },
    /// Terminal happy state: all data and FIN acknowledged.
    DataRecvd,
    /// RESET_STREAM sent; awaiting acknowledgement.
    ResetSent {
        /// Error code sent in RESET_STREAM.
        error_code: VarInt,
        /// Final size reported in RESET_STREAM.
        final_size: u64,
    },
    /// Terminal reset state: RESET_STREAM acknowledged.
    ResetRecvd,
}

impl SendStreamState {
    /// Advances state on queuing/sending `bytes` (and optional `fin`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if stream already finished or reset.
    pub fn on_send(&mut self, bytes: u64, fin: bool) -> Result<u64, CoreError> {
        let start = match *self {
            Self::Ready => 0,
            Self::Send { next_offset } => next_offset,
            _ => return Err(CoreError::InvalidStateTransition),
        };
        let end = start.saturating_add(bytes);
        *self = if fin {
            Self::DataSent { final_size: end }
        } else {
            Self::Send { next_offset: end }
        };
        Ok(start)
    }

    /// Marks all sent data + FIN as acknowledged (`DataSent -> DataRecvd`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in `DataSent`.
    pub fn on_all_data_acked(&mut self) -> Result<(), CoreError> {
        match self {
            Self::DataSent { .. } => {
                *self = Self::DataRecvd;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Resets the send stream (`Ready | Send | DataSent -> ResetSent`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if already terminal or reset.
    pub fn on_reset(&mut self, error_code: VarInt) -> Result<u64, CoreError> {
        let final_size = match *self {
            Self::Ready => 0,
            Self::Send { next_offset } => next_offset,
            Self::DataSent { final_size } => final_size,
            _ => return Err(CoreError::InvalidStateTransition),
        };
        *self = Self::ResetSent {
            error_code,
            final_size,
        };
        Ok(final_size)
    }

    /// Marks `RESET_STREAM` as acknowledged (`ResetSent -> ResetRecvd`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in `ResetSent`.
    pub fn on_reset_acked(&mut self) -> Result<(), CoreError> {
        match self {
            Self::ResetSent { .. } => {
                *self = Self::ResetRecvd;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }
}

/// RFC 9000 §3.2 Receiving Stream State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvStreamState {
    /// Receiving frames; final stream size not yet known.
    Recv {
        /// Highest byte offset received so far.
        highest_offset: u64,
    },
    /// FIN received so `final_size` is fixed; awaiting any missing gaps.
    SizeKnown {
        /// Exact final byte length of the stream.
        final_size: u64,
    },
    /// All bytes up to `final_size` received; awaiting application read.
    DataRecvd {
        /// Exact final byte length of the stream.
        final_size: u64,
    },
    /// Terminal happy state: application has consumed all stream bytes.
    DataRead,
    /// Peer sent `RESET_STREAM`; awaiting application observation.
    ResetRecvd {
        /// Application error code from peer.
        error_code: VarInt,
        /// Final size reported by peer.
        final_size: u64,
    },
    /// Terminal reset state: application has observed the reset.
    ResetRead,
}

impl RecvStreamState {
    /// Records receipt of a stream segment `[offset..offset+len]` with optional `fin`.
    ///
    /// Validates RFC 9000 §4.5 final-size consistency invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if the final size changes or the
    /// stream is already terminal/reset.
    pub fn on_data(&mut self, offset: u64, len: u64, fin: bool) -> Result<(), CoreError> {
        let end = offset.saturating_add(len);
        match *self {
            Self::Recv { highest_offset } => {
                if fin {
                    if end < highest_offset {
                        return Err(CoreError::InvalidStateTransition);
                    }
                    *self = Self::SizeKnown { final_size: end };
                } else {
                    *self = Self::Recv {
                        highest_offset: highest_offset.max(end),
                    };
                }
                Ok(())
            }
            Self::SizeKnown { final_size } => {
                if end > final_size || (fin && end != final_size) {
                    return Err(CoreError::InvalidStateTransition);
                }
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Marks contiguous receipt up to `final_size` (`SizeKnown -> DataRecvd`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in `SizeKnown`.
    pub fn on_all_data_received(&mut self) -> Result<(), CoreError> {
        match *self {
            Self::SizeKnown { final_size } => {
                *self = Self::DataRecvd { final_size };
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Marks stream as completely read by the application (`DataRecvd -> DataRead`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if not in `DataRecvd`.
    pub fn on_all_data_read(&mut self) -> Result<(), CoreError> {
        match self {
            Self::DataRecvd { .. } => {
                *self = Self::DataRead;
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }

    /// Handles a peer `RESET_STREAM` frame, enforcing final-size consistency.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if `final_size` conflicts with prior
    /// observed data or FIN.
    pub fn on_reset(&mut self, error_code: VarInt, final_size: u64) -> Result<(), CoreError> {
        match *self {
            Self::Recv { highest_offset } if final_size >= highest_offset => {
                *self = Self::ResetRecvd {
                    error_code,
                    final_size,
                };
                Ok(())
            }
            Self::SizeKnown {
                final_size: known_size,
            } if known_size == final_size => {
                *self = Self::ResetRecvd {
                    error_code,
                    final_size,
                };
                Ok(())
            }
            _ => Err(CoreError::InvalidStateTransition),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_state_enforces_valid_transitions() {
        let mut s = ConnectionState::Initial;
        // Cannot skip directly to Established.
        assert_eq!(
            s.confirm_handshake(),
            Err(CoreError::InvalidStateTransition)
        );

        s.start_handshake().expect("Initial -> Handshaking");
        s.confirm_handshake().expect("Handshaking -> Established");
        assert!(s.is_established());

        let deadline = InstantNs::from_millis(500);
        s.begin_closing(VarInt::ZERO, deadline)
            .expect("Established -> Closing");
        assert!(!s.poll_drain(InstantNs::from_millis(499)));
        assert!(s.poll_drain(InstantNs::from_millis(500)));
        assert!(s.is_closed());

        // Cannot revive Closed connection.
        assert_eq!(
            s.enter_draining(InstantNs::from_millis(900)),
            Err(CoreError::InvalidStateTransition)
        );
    }

    #[test]
    fn stream_states_enforce_rfc9000_invariants() {
        let mut tx = SendStreamState::Ready;
        assert_eq!(tx.on_send(10, false), Ok(0));
        assert_eq!(tx.on_send(5, true), Ok(10));
        // Sending after FIN is illegal.
        assert_eq!(tx.on_send(1, false), Err(CoreError::InvalidStateTransition));
        tx.on_all_data_acked().expect("DataSent -> DataRecvd");

        let mut rx = RecvStreamState::Recv { highest_offset: 0 };
        rx.on_data(0, 10, false).expect("recv chunk");
        // Final size cannot shrink below already received offset (10).
        assert_eq!(
            rx.on_data(0, 5, true),
            Err(CoreError::InvalidStateTransition)
        );
        rx.on_data(10, 5, true).expect("recv fin at 15");
        // Final size mismatch on reset must be rejected.
        assert_eq!(
            rx.on_reset(VarInt::ZERO, 14),
            Err(CoreError::InvalidStateTransition)
        );
        rx.on_all_data_received().expect("SizeKnown -> DataRecvd");
        rx.on_all_data_read().expect("DataRecvd -> DataRead");
    }
}
