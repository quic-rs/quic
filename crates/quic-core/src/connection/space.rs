//! Per-space sent-frame metadata and `draft-ietf-quic-multipath` per-path 1-RTT packet number spaces.

use crate::connection::queue::RxAckTracker;
use crate::multipath::PathId;
use crate::recovery::SentPacketTracker;
use crate::state::StreamId;
use crate::varint::VarInt;

/// Compact control bitflags carried in addition to a primary [`SentFrameTag`].
pub(super) const CTRL_HANDSHAKE_DONE: u8 = 1 << 0;
pub(super) const CTRL_MAX_DATA: u8 = 1 << 1;
pub(super) const CTRL_MAX_STREAMS_BIDI: u8 = 1 << 2;
pub(super) const CTRL_MAX_STREAMS_UNI: u8 = 1 << 3;
pub(super) const CTRL_DATA_BLOCKED: u8 = 1 << 4;
pub(super) const CTRL_STREAM_DATA_BLOCKED: u8 = 1 << 5;
pub(super) const CTRL_STREAMS_BLOCKED_BIDI: u8 = 1 << 6;
pub(super) const CTRL_STREAMS_BLOCKED_UNI: u8 = 1 << 7;

/// Compact tag describing a reliable frame transmitted inside a specific packet so exact
/// acknowledgement or retransmission can occur when the packet is ACKed or declared lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SentFrameTag {
    /// Reliable `CRYPTO` frame range at encryption level `0=Initial, 1=Handshake, 2=AppData`.
    Crypto { level: u8, offset: u32, len: u16 },
    /// Reliable `STREAM` frame range.
    Stream {
        stream_id: StreamId,
        offset: u64,
        len: u16,
        fin: bool,
    },
    /// Server `HANDSHAKE_DONE` frame.
    HandshakeDone,
    /// Connection-level `MAX_DATA` credit update.
    MaxData,
    /// Stream-level `MAX_STREAM_DATA` credit update.
    MaxStreamData(StreamId),
    /// `MAX_STREAMS` credit update (bidi or uni).
    MaxStreams { bidirectional: bool },
    /// Connection-level `DATA_BLOCKED` signal.
    DataBlocked,
    /// Stream-level `STREAM_DATA_BLOCKED` signal.
    StreamDataBlocked,
    /// `STREAMS_BLOCKED` signal (bidi or uni).
    StreamsBlocked { bidirectional: bool },
    /// `RESET_STREAM` frame.
    ResetStream {
        stream_id: StreamId,
        error_code: VarInt,
        final_size: u64,
    },
    /// `STOP_SENDING` frame.
    StopSending {
        stream_id: StreamId,
        error_code: VarInt,
    },
    /// Multipath `PATH_ABANDON` frame.
    PathAbandon { path_id: PathId, error_code: VarInt },
}

/// Reliable frames recorded for a single in-flight packet number.
#[derive(Debug, Clone, Copy)]
pub(super) struct SentPacketFrames {
    pub(super) packet_number: u64,
    pub(super) primary: Option<SentFrameTag>,
    pub(super) ctrl_flags: u8,
}

impl SentPacketFrames {
    pub(super) const fn new(packet_number: u64) -> Self {
        Self {
            packet_number,
            primary: None,
            ctrl_flags: 0,
        }
    }

    pub(super) fn push(&mut self, tag: SentFrameTag) {
        match tag {
            SentFrameTag::HandshakeDone => self.ctrl_flags |= CTRL_HANDSHAKE_DONE,
            SentFrameTag::MaxData => self.ctrl_flags |= CTRL_MAX_DATA,
            SentFrameTag::MaxStreams {
                bidirectional: true,
            } => self.ctrl_flags |= CTRL_MAX_STREAMS_BIDI,
            SentFrameTag::MaxStreams {
                bidirectional: false,
            } => self.ctrl_flags |= CTRL_MAX_STREAMS_UNI,
            SentFrameTag::DataBlocked => self.ctrl_flags |= CTRL_DATA_BLOCKED,
            SentFrameTag::StreamDataBlocked => self.ctrl_flags |= CTRL_STREAM_DATA_BLOCKED,
            SentFrameTag::StreamsBlocked {
                bidirectional: true,
            } => self.ctrl_flags |= CTRL_STREAMS_BLOCKED_BIDI,
            SentFrameTag::StreamsBlocked {
                bidirectional: false,
            } => self.ctrl_flags |= CTRL_STREAMS_BLOCKED_UNI,
            other => {
                debug_assert!(
                    self.primary.is_none(),
                    "SentPacketFrames primary tag overwritten"
                );
                self.primary = Some(other);
            }
        }
    }

    pub(super) const fn has_primary(&self) -> bool {
        self.primary.is_some()
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.primary.is_none() && self.ctrl_flags == 0
    }

    pub(super) fn for_each(&self, mut f: impl FnMut(SentFrameTag)) {
        if (self.ctrl_flags & CTRL_HANDSHAKE_DONE) != 0 {
            f(SentFrameTag::HandshakeDone);
        }
        if (self.ctrl_flags & CTRL_MAX_DATA) != 0 {
            f(SentFrameTag::MaxData);
        }
        if (self.ctrl_flags & CTRL_MAX_STREAMS_BIDI) != 0 {
            f(SentFrameTag::MaxStreams {
                bidirectional: true,
            });
        }
        if (self.ctrl_flags & CTRL_MAX_STREAMS_UNI) != 0 {
            f(SentFrameTag::MaxStreams {
                bidirectional: false,
            });
        }
        if (self.ctrl_flags & CTRL_DATA_BLOCKED) != 0 {
            f(SentFrameTag::DataBlocked);
        }
        if (self.ctrl_flags & CTRL_STREAM_DATA_BLOCKED) != 0 {
            f(SentFrameTag::StreamDataBlocked);
        }
        if (self.ctrl_flags & CTRL_STREAMS_BLOCKED_BIDI) != 0 {
            f(SentFrameTag::StreamsBlocked {
                bidirectional: true,
            });
        }
        if (self.ctrl_flags & CTRL_STREAMS_BLOCKED_UNI) != 0 {
            f(SentFrameTag::StreamsBlocked {
                bidirectional: false,
            });
        }
        if let Some(tag) = self.primary {
            f(tag);
        }
    }
}

/// Fixed-capacity map of in-flight packet numbers to their reliable [`SentFrameTag`]s.
///
/// Parallel arrays avoid 7 bytes of per-entry tail padding from `ctrl_flags` and `occupied`,
/// keeping `Connection<2, 32>` strictly within the 32 KiB embedded SRAM budget.
#[derive(Debug)]
pub(super) struct SentFrameLog<const MAX_INFLIGHT: usize> {
    packet_numbers: [u64; MAX_INFLIGHT],
    primaries: [Option<SentFrameTag>; MAX_INFLIGHT],
    ctrl_flags: [u8; MAX_INFLIGHT],
    occupied: [bool; MAX_INFLIGHT],
}

impl<const MAX_INFLIGHT: usize> SentFrameLog<MAX_INFLIGHT> {
    pub(super) const fn new() -> Self {
        Self {
            packet_numbers: [0; MAX_INFLIGHT],
            primaries: [None; MAX_INFLIGHT],
            ctrl_flags: [0; MAX_INFLIGHT],
            occupied: [false; MAX_INFLIGHT],
        }
    }

    pub(super) fn insert(&mut self, rec: SentPacketFrames) {
        if rec.is_empty() {
            return;
        }
        for i in 0..MAX_INFLIGHT {
            if !self.occupied[i] {
                self.packet_numbers[i] = rec.packet_number;
                self.primaries[i] = rec.primary;
                self.ctrl_flags[i] = rec.ctrl_flags;
                self.occupied[i] = true;
                return;
            }
        }
    }

    pub(super) fn take(&mut self, packet_number: u64) -> Option<SentPacketFrames> {
        for i in 0..MAX_INFLIGHT {
            if self.occupied[i] && self.packet_numbers[i] == packet_number {
                self.occupied[i] = false;
                return Some(SentPacketFrames {
                    packet_number: self.packet_numbers[i],
                    primary: self.primaries[i],
                    ctrl_flags: self.ctrl_flags[i],
                });
            }
        }
        None
    }

    pub(super) fn clear(&mut self) {
        self.occupied.fill(false);
    }
}

/// Per-path 1-RTT packet number space (`draft-ietf-quic-multipath`).
///
/// Isolates packet number allocation, in-flight loss tracking, and received ACK ranges per path
/// so heterogeneous RTT links never suffer cross-path false packet-threshold losses.
#[derive(Debug)]
pub(super) struct AppPathSpace<const MAX_INFLIGHT: usize> {
    pub(super) path_id: PathId,
    pub(super) next_pn: u64,
    pub(super) sent: SentPacketTracker<MAX_INFLIGHT>,
    pub(super) frames: SentFrameLog<MAX_INFLIGHT>,
    pub(super) rx_acks: RxAckTracker,
    pub(super) pto_probe: bool,
    pub(super) last_peer_ecn_ce: u64,
}

impl<const MAX_INFLIGHT: usize> AppPathSpace<MAX_INFLIGHT> {
    pub(super) const fn new(path_id: PathId) -> Self {
        Self {
            path_id,
            next_pn: 0,
            sent: SentPacketTracker::new(),
            frames: SentFrameLog::new(),
            rx_acks: RxAckTracker::new(),
            pto_probe: false,
            last_peer_ecn_ce: 0,
        }
    }
}
