//! Completion-first datagram descriptors referencing pooled buffers.

use crate::ecn::EcnCodepoint;
use crate::pool::BufId;
use crate::time::{InstantNs, PacingTime};

/// Descriptor for an outbound UDP datagram queued for completion-based transmission.
///
/// The payload bytes live in the [`SlabPool`](crate::SlabPool) slot identified by `buf`.
/// The I/O driver (`io_uring`, IOCP, or simulator) submits the registered buffer and
/// releases `buf` once the send completion arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxDatagram {
    /// Generational buffer handle in the thread-local slab pool.
    pub buf: BufId,
    /// Length of the serialized datagram payload in bytes.
    pub len: u16,
    /// Multipath path identifier selecting the local/remote tuple.
    pub path_id: u32,
    /// Optional Earliest Departure Time (`SO_TXTIME`) computed by the pacer.
    pub tx_time: Option<PacingTime>,
    /// ECN codepoint to stamp on the outgoing IP packet.
    pub ecn: EcnCodepoint,
}

/// Descriptor for an inbound UDP datagram delivered by a completion ring.
///
/// The packet bytes live in the [`SlabPool`](crate::SlabPool) slot identified by `buf`.
/// The protocol engine processes the packet in place (including decryption) and releases
/// or recycles the slot when finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxDatagram {
    /// Generational buffer handle in the thread-local slab pool.
    pub buf: BufId,
    /// Number of bytes received into the slot.
    pub len: u16,
    /// Multipath path identifier on which the datagram arrived.
    pub path_id: u32,
    /// Arrival timestamp recorded by kernel/NIC (`SO_TIMESTAMPNS`) or simulator.
    pub rx_time: InstantNs,
    /// ECN codepoint observed on the received IP packet.
    pub ecn: EcnCodepoint,
}
