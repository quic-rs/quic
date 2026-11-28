//! Per-space sent-frame metadata and `draft-ietf-quic-multipath` per-path 1-RTT packet number spaces.

#[cfg(feature = "alloc")]
use alloc::{collections::VecDeque, vec::Vec};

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
    /// `NEW_CONNECTION_ID` frame carrying local sequence number.
    NewConnectionId(u64),
    /// `RETIRE_CONNECTION_ID` frame carrying peer sequence number.
    RetireConnectionId(u64),
    /// Server `NEW_TOKEN` address-validation frame.
    NewToken,
    /// `draft-ietf-quic-ack-frequency` `ACK_FREQUENCY` frame.
    AckFrequency,
    /// `draft-ietf-quic-ack-frequency` `IMMEDIATE_ACK` frame.
    ImmediateAck,
}

/// Maximum additional coalesced `STREAM` frames tracked per 1-RTT packet beyond `primary`.
///
/// With `alloc`, up to `8` `STREAM` frames (`1` primary + `7` extra) can be coalesced into one
/// 1-RTT packet. In zero-`alloc` `#![no_std]` builds, up to `4` (`1` primary + `3` extra) can
/// be coalesced while keeping `Connection<2, 32>` strictly within the 32 KiB embedded SRAM budget.
#[cfg(feature = "alloc")]
pub(super) const MAX_EXTRA_STREAM_TAGS: usize = 7;
/// Maximum additional coalesced `STREAM` frames tracked per 1-RTT packet in zero-`alloc` `#![no_std]`.
#[cfg(not(feature = "alloc"))]
pub(super) const MAX_EXTRA_STREAM_TAGS: usize = 3;

/// Compact reliable `STREAM` frame range metadata for coalesced 1-RTT packet tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StreamFrameTag {
    pub(super) stream_id: StreamId,
    pub(super) offset: u64,
    pub(super) len: u16,
    pub(super) fin: bool,
}

impl StreamFrameTag {
    const EMPTY: Self = Self {
        stream_id: StreamId::from_varint(VarInt::ZERO),
        offset: 0,
        len: 0,
        fin: false,
    };
}

/// Reliable frames recorded for a single in-flight packet number.
#[derive(Debug, Clone, Copy)]
pub(super) struct SentPacketFrames {
    pub(super) packet_number: u64,
    pub(super) primary: Option<SentFrameTag>,
    pub(super) extra_streams: [StreamFrameTag; MAX_EXTRA_STREAM_TAGS],
    pub(super) extra_stream_count: u8,
    pub(super) ctrl_flags: u8,
}

impl SentPacketFrames {
    pub(super) const fn new(packet_number: u64) -> Self {
        Self {
            packet_number,
            primary: None,
            extra_streams: [StreamFrameTag::EMPTY; MAX_EXTRA_STREAM_TAGS],
            extra_stream_count: 0,
            ctrl_flags: 0,
        }
    }

    pub(super) const fn can_push_stream(&self, max_extra: usize) -> bool {
        self.primary.is_none()
            || ((self.extra_stream_count as usize) < MAX_EXTRA_STREAM_TAGS
                && (self.extra_stream_count as usize) < max_extra)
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
            SentFrameTag::Stream {
                stream_id,
                offset,
                len,
                fin,
            } => {
                if self.primary.is_none() {
                    self.primary = Some(tag);
                } else if (self.extra_stream_count as usize) < MAX_EXTRA_STREAM_TAGS {
                    let idx = usize::from(self.extra_stream_count);
                    self.extra_streams[idx] = StreamFrameTag {
                        stream_id,
                        offset,
                        len,
                        fin,
                    };
                    self.extra_stream_count += 1;
                } else {
                    debug_assert!(false, "SentPacketFrames extra stream capacity exceeded");
                }
            }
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
        self.primary.is_none() && self.extra_stream_count == 0 && self.ctrl_flags == 0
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
        for &st in self
            .extra_streams
            .iter()
            .take(usize::from(self.extra_stream_count).min(MAX_EXTRA_STREAM_TAGS))
        {
            f(SentFrameTag::Stream {
                stream_id: st.stream_id,
                offset: st.offset,
                len: st.len,
                fin: st.fin,
            });
        }
    }
}

/// Fixed-capacity map of in-flight packet numbers to their reliable [`SentFrameTag`]s.
///
/// Parallel arrays avoid 7 bytes of per-entry tail padding from `ctrl_flags` and `occupied`,
/// keeping `Connection<2, 32>` strictly within the 32 KiB embedded SRAM budget.
/// Under `alloc`, uses an O(1) `VecDeque` ring keyed by `packet_number - base_pn` + sparse overflow.
#[derive(Debug)]
pub(super) struct SentFrameLog<const MAX_INFLIGHT: usize> {
    #[cfg(not(feature = "alloc"))]
    packet_numbers: [u64; MAX_INFLIGHT],
    #[cfg(not(feature = "alloc"))]
    primaries: [Option<SentFrameTag>; MAX_INFLIGHT],
    #[cfg(not(feature = "alloc"))]
    ctrl_flags: [u8; MAX_INFLIGHT],
    #[cfg(not(feature = "alloc"))]
    occupied: [bool; MAX_INFLIGHT],
    #[cfg(feature = "alloc")]
    ring: VecDeque<Option<(Option<SentFrameTag>, u8)>>,
    #[cfg(feature = "alloc")]
    base_pn: u64,
    #[cfg(feature = "alloc")]
    overflow: Vec<(u64, Option<SentFrameTag>, u8)>,
    #[cfg(feature = "alloc")]
    count: usize,
    #[cfg(feature = "alloc")]
    max_cap: usize,
}

impl<const MAX_INFLIGHT: usize> SentFrameLog<MAX_INFLIGHT> {
    pub(super) const fn new() -> Self {
        Self::with_capacity(MAX_INFLIGHT)
    }

    pub(super) const fn with_capacity(max_inflight: usize) -> Self {
        #[cfg(not(feature = "alloc"))]
        let _ = max_inflight;
        Self {
            #[cfg(not(feature = "alloc"))]
            packet_numbers: [0; MAX_INFLIGHT],
            #[cfg(not(feature = "alloc"))]
            primaries: [None; MAX_INFLIGHT],
            #[cfg(not(feature = "alloc"))]
            ctrl_flags: [0; MAX_INFLIGHT],
            #[cfg(not(feature = "alloc"))]
            occupied: [false; MAX_INFLIGHT],
            #[cfg(feature = "alloc")]
            ring: VecDeque::new(),
            #[cfg(feature = "alloc")]
            base_pn: 0,
            #[cfg(feature = "alloc")]
            overflow: Vec::new(),
            #[cfg(feature = "alloc")]
            count: 0,
            #[cfg(feature = "alloc")]
            max_cap: if max_inflight == 0 { 1 } else { max_inflight },
        }
    }

    #[cfg(feature = "alloc")]
    #[inline]
    fn trim_front(&mut self) {
        while matches!(self.ring.front(), Some(None)) {
            let _ = self.ring.pop_front();
            self.base_pn = self.base_pn.saturating_add(1);
        }
    }

    pub(super) fn insert(&mut self, rec: SentPacketFrames) -> Option<usize> {
        if rec.is_empty() {
            return None;
        }
        #[cfg(not(feature = "alloc"))]
        {
            for i in 0..MAX_INFLIGHT {
                if !self.occupied[i] {
                    self.packet_numbers[i] = rec.packet_number;
                    self.primaries[i] = rec.primary;
                    self.ctrl_flags[i] = rec.ctrl_flags;
                    self.occupied[i] = true;
                    return Some(i);
                }
            }
            None
        }
        #[cfg(feature = "alloc")]
        {
            if self.count >= self.max_cap {
                return None;
            }
            self.trim_front();
            let entry = (rec.primary, rec.ctrl_flags);
            if self.ring.is_empty() {
                self.base_pn = rec.packet_number;
                self.ring.push_back(Some(entry));
            } else if let Some(off_u64) = rec.packet_number.checked_sub(self.base_pn) {
                let gap_limit = self.max_cap.saturating_mul(2).max(64);
                if let Ok(off) = usize::try_from(off_u64)
                    && off <= gap_limit
                {
                    if off < self.ring.len() {
                        if self.ring[off].is_none() {
                            self.ring[off] = Some(entry);
                        } else {
                            self.overflow.push((rec.packet_number, entry.0, entry.1));
                        }
                    } else {
                        while self.ring.len() < off {
                            self.ring.push_back(None);
                        }
                        self.ring.push_back(Some(entry));
                    }
                } else {
                    self.overflow.push((rec.packet_number, entry.0, entry.1));
                }
            } else {
                self.overflow.push((rec.packet_number, entry.0, entry.1));
            }
            self.count += 1;
            Some(0)
        }
    }

    pub(super) fn take(&mut self, packet_number: u64) -> Option<SentPacketFrames> {
        self.take_with_slot(packet_number).map(|(_, rec)| rec)
    }

    fn take_with_slot(&mut self, packet_number: u64) -> Option<(usize, SentPacketFrames)> {
        #[cfg(not(feature = "alloc"))]
        {
            for i in 0..MAX_INFLIGHT {
                if self.occupied[i] && self.packet_numbers[i] == packet_number {
                    self.occupied[i] = false;
                    return Some((
                        i,
                        SentPacketFrames {
                            packet_number: self.packet_numbers[i],
                            primary: self.primaries[i],
                            extra_streams: [StreamFrameTag::EMPTY; MAX_EXTRA_STREAM_TAGS],
                            extra_stream_count: 0,
                            ctrl_flags: self.ctrl_flags[i],
                        },
                    ));
                }
            }
            None
        }
        #[cfg(feature = "alloc")]
        {
            if let Some(off_u64) = packet_number.checked_sub(self.base_pn)
                && let Ok(off) = usize::try_from(off_u64)
                && off < self.ring.len()
                && let Some((primary, ctrl_flags)) = self.ring[off].take()
            {
                self.count = self.count.saturating_sub(1);
                self.trim_front();
                return Some((
                    0,
                    SentPacketFrames {
                        packet_number,
                        primary,
                        extra_streams: [StreamFrameTag::EMPTY; MAX_EXTRA_STREAM_TAGS],
                        extra_stream_count: 0,
                        ctrl_flags,
                    },
                ));
            }
            if let Some(pos) = self
                .overflow
                .iter()
                .position(|&(pn, _, _)| pn == packet_number)
            {
                let (pn, primary, ctrl_flags) = self.overflow.swap_remove(pos);
                self.count = self.count.saturating_sub(1);
                return Some((
                    0,
                    SentPacketFrames {
                        packet_number: pn,
                        primary,
                        extra_streams: [StreamFrameTag::EMPTY; MAX_EXTRA_STREAM_TAGS],
                        extra_stream_count: 0,
                        ctrl_flags,
                    },
                ));
            }
            None
        }
    }

    pub(super) fn clear(&mut self) {
        #[cfg(not(feature = "alloc"))]
        self.occupied.fill(false);
        #[cfg(feature = "alloc")]
        {
            self.ring.clear();
            self.overflow.clear();
            self.base_pn = 0;
            self.count = 0;
        }
    }
}

/// Sidecar storage for coalesced extra `STREAM` frame tags on 1-RTT packets.
///
/// Uses a lazy `Vec` (zero allocations when packets carry a single full-MTU `STREAM` frame)
/// when `alloc` is enabled, and a compact 64-byte inline sidecar in zero-`alloc` `#![no_std]`
/// so `Connection<2, 32>` stays strictly under 32 KiB.
#[derive(Debug)]
pub(super) struct AppFrameLog<const MAX_INFLIGHT: usize> {
    base: SentFrameLog<MAX_INFLIGHT>,
    #[cfg(feature = "alloc")]
    extra_streams: Vec<(u64, StreamFrameTag)>,
    #[cfg(not(feature = "alloc"))]
    extra_stream_ids: [StreamId; MAX_EXTRA_STREAM_TAGS],
    #[cfg(not(feature = "alloc"))]
    extra_offsets: [u64; MAX_EXTRA_STREAM_TAGS],
    #[cfg(not(feature = "alloc"))]
    extra_len_fin: [u16; MAX_EXTRA_STREAM_TAGS],
    #[cfg(not(feature = "alloc"))]
    extra_slot_indices: [u16; MAX_EXTRA_STREAM_TAGS],
}

impl<const MAX_INFLIGHT: usize> AppFrameLog<MAX_INFLIGHT> {
    #[allow(dead_code, reason = "used in no_std and unit tests")]
    pub(super) const fn new() -> Self {
        Self::with_capacity(MAX_INFLIGHT)
    }

    pub(super) const fn with_capacity(max_inflight: usize) -> Self {
        Self {
            base: SentFrameLog::with_capacity(max_inflight),
            #[cfg(feature = "alloc")]
            extra_streams: Vec::new(),
            #[cfg(not(feature = "alloc"))]
            extra_stream_ids: [StreamId::from_varint(VarInt::ZERO); MAX_EXTRA_STREAM_TAGS],
            #[cfg(not(feature = "alloc"))]
            extra_offsets: [0; MAX_EXTRA_STREAM_TAGS],
            #[cfg(not(feature = "alloc"))]
            extra_len_fin: [0; MAX_EXTRA_STREAM_TAGS],
            #[cfg(not(feature = "alloc"))]
            extra_slot_indices: [u16::MAX; MAX_EXTRA_STREAM_TAGS],
        }
    }

    /// Maximum number of additional coalesced `STREAM` frames that can be recorded right now.
    #[must_use]
    pub(super) fn available_extra_stream_slots(&self) -> usize {
        #[cfg(feature = "alloc")]
        {
            MAX_EXTRA_STREAM_TAGS
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.extra_slot_indices
                .iter()
                .filter(|&&slot| slot == u16::MAX)
                .count()
        }
    }

    pub(super) fn insert(&mut self, rec: SentPacketFrames) {
        let Some(slot_idx) = self.base.insert(rec) else {
            return;
        };
        let extra_count = usize::from(rec.extra_stream_count).min(MAX_EXTRA_STREAM_TAGS);
        if extra_count == 0 {
            return;
        }
        #[cfg(feature = "alloc")]
        {
            let _ = slot_idx;
            for &st in rec.extra_streams.iter().take(extra_count) {
                self.extra_streams.push((rec.packet_number, st));
            }
        }
        #[cfg(not(feature = "alloc"))]
        {
            let slot_u16 = slot_idx as u16;
            let mut written = 0usize;
            for k in 0..MAX_EXTRA_STREAM_TAGS {
                if written >= extra_count {
                    break;
                }
                if self.extra_slot_indices[k] == u16::MAX {
                    let st = rec.extra_streams[written];
                    self.extra_stream_ids[k] = st.stream_id;
                    self.extra_offsets[k] = st.offset;
                    self.extra_len_fin[k] = (st.len & 0x7fff) | (u16::from(st.fin) << 15);
                    self.extra_slot_indices[k] = slot_u16;
                    written += 1;
                }
            }
            debug_assert_eq!(
                written, extra_count,
                "no_std extra stream sidecar exhausted"
            );
        }
    }

    pub(super) fn take(&mut self, packet_number: u64) -> Option<SentPacketFrames> {
        let (slot_idx, mut rec) = self.base.take_with_slot(packet_number)?;
        #[cfg(feature = "alloc")]
        {
            let _ = slot_idx;
            let mut i = 0;
            while i < self.extra_streams.len() {
                if self.extra_streams[i].0 == packet_number {
                    let (_, st) = self.extra_streams.swap_remove(i);
                    let idx = usize::from(rec.extra_stream_count);
                    if idx < MAX_EXTRA_STREAM_TAGS {
                        rec.extra_streams[idx] = st;
                        rec.extra_stream_count += 1;
                    }
                } else {
                    i += 1;
                }
            }
        }
        #[cfg(not(feature = "alloc"))]
        {
            let slot_u16 = slot_idx as u16;
            for k in 0..MAX_EXTRA_STREAM_TAGS {
                if self.extra_slot_indices[k] == slot_u16 {
                    self.extra_slot_indices[k] = u16::MAX;
                    let idx = usize::from(rec.extra_stream_count);
                    if idx < MAX_EXTRA_STREAM_TAGS {
                        let packed = self.extra_len_fin[k];
                        rec.extra_streams[idx] = StreamFrameTag {
                            stream_id: self.extra_stream_ids[k],
                            offset: self.extra_offsets[k],
                            len: packed & 0x7fff,
                            fin: (packed & 0x8000) != 0,
                        };
                        rec.extra_stream_count += 1;
                    }
                }
            }
        }
        Some(rec)
    }

    #[allow(dead_code, reason = "symmetry with SentFrameLog::clear")]
    pub(super) fn clear(&mut self) {
        self.base.clear();
        #[cfg(feature = "alloc")]
        self.extra_streams.clear();
        #[cfg(not(feature = "alloc"))]
        self.extra_slot_indices.fill(u16::MAX);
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
    pub(super) frames: AppFrameLog<MAX_INFLIGHT>,
    pub(super) rx_acks: RxAckTracker,
    pub(super) pto_probe: bool,
    pub(super) last_peer_ecn_ce: u64,
}

impl<const MAX_INFLIGHT: usize> AppPathSpace<MAX_INFLIGHT> {
    #[allow(dead_code, reason = "retained for no_std / tests")]
    pub(super) const fn new(path_id: PathId) -> Self {
        Self::new_with_capacity(path_id, MAX_INFLIGHT)
    }

    pub(super) const fn new_with_capacity(path_id: PathId, max_inflight: usize) -> Self {
        Self {
            path_id,
            next_pn: 0,
            sent: SentPacketTracker::with_capacity(max_inflight),
            frames: AppFrameLog::with_capacity(max_inflight),
            rx_acks: RxAckTracker::new(),
            pto_probe: false,
            last_peer_ecn_ce: 0,
        }
    }
}
