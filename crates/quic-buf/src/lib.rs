//! Completion-first, zero-copy buffer pool and pacing primitives for `#![no_std]` QUIC.
//!
//! This crate provides deterministic, heap-free buffer management designed for both
//! bare-metal/embedded environments and thread-per-core `io_uring`/IOCP data planes:
//!
//! - [`SlabPool`]: O(1) fixed-capacity slab allocator issuing generational [`BufId`] handles
//!   that prevent ABA and use-after-release bugs across asynchronous I/O completions.
//! - [`TxDatagram`] and [`RxDatagram`]: completion descriptors carrying registered buffer
//!   handles, multipath IDs, ECN markings, and `SO_TXTIME`-compatible [`PacingTime`] timestamps.
//! - [`InstantNs`] and [`DurationNs`]: monotonic nanosecond time primitives shared by real
//!   clocks and deterministic network simulators.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

mod datagram;
mod ecn;
mod pool;
mod time;

pub use datagram::{RxDatagram, TxDatagram};
pub use ecn::EcnCodepoint;
pub use pool::{BufId, PoolError, SlabPool, SlotView, SlotViewMut};
pub use time::{DurationNs, InstantNs, PacingTime};
