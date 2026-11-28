//! Completion-first, thread-per-core zero-copy UDP data plane for `quic-rs`.
//!
//! Features:
//! - **Linux `io_uring` zero-copy registered buffers**: pins a [`SlabPool`]
//!   and registers every slab slot with `IORING_REGISTER_BUFFERS`, mapping `BufId::slot_index()`
//!   1-to-1 to kernel fixed buffers for `IORING_OP_SENDMSG` / `IORING_OP_RECVMSG`.
//! - **`SO_TXTIME` (`SCM_TXTIME`) pacing & `UDP_GSO` / `UDP_GRO`**: stamps Earliest Departure
//!   Time from BBRv3 [`PacingTime`](quon_buf::PacingTime), ECN `IP_TOS`/`IPV6_TCLASS`, and
//!   `UDP_SEGMENT` coalesced transmission directly in ancillary control messages.
//! - **Kernel `SO_REUSEPORT` QUIC-LB routing ([`ebpf`])**: generates and attaches QUIC-LB
//!   `SO_ATTACH_REUSEPORT_CBPF` programs (plus `BPF_PROG_TYPE_SK_REUSEPORT` eBPF bytecode) so the
//!   kernel steers incoming QUIC datagrams directly to the owning core's socket without locks.
//! - **Cross-platform fallback**: cleanly falls back to non-blocking UDP (`PollUdpDriver`, plus
//!   Windows IOCP abstraction target) when `io_uring` is unavailable or on non-Linux platforms.

mod driver;
pub mod ebpf;
pub mod endpoint;
mod fallback;
#[cfg(windows)]
mod iocp;
#[cfg(target_os = "linux")]
mod pbuf_ring;
#[cfg(target_os = "linux")]
mod send_zc;
mod udp_opts;
#[cfg(target_os = "linux")]
mod uring;
#[cfg(target_os = "linux")]
mod uring_slots;
mod waker;

use std::fmt;
use std::io;
use std::net::SocketAddr;

use quon_buf::{BufId, EcnCodepoint, InstantNs, PoolError, RxDatagram, SlabPool};

pub use driver::{CompletionDriver, CoreWorker, ThreadPerCoreConfig};
pub use endpoint::{
    ConnHandle, ConnectionProfile, Endpoint, EndpointConfig, EndpointError, EndpointEvent,
    TimerWheel,
};
pub use fallback::PollUdpDriver;
#[cfg(windows)]
pub use iocp::IocpDriver;
#[cfg(target_os = "linux")]
pub use uring::UringDriver;
pub use waker::IoWaker;

/// Active I/O backend selected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoBackendKind {
    /// Native Linux `io_uring` with registered [`SlabPool`] buffers.
    LinuxIoUring,
    /// Native Windows IOCP overlapped UDP backend (`CreateIoCompletionPort` / `WSARecvFrom` / `WSASendMsg`).
    WindowsIocp,
    /// Portable non-blocking UDP socket fallback.
    PollUdp,
}

/// Kernel/socket offload capabilities enabled on an active driver instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SocketCapabilities {
    /// Selected I/O backend.
    pub backend: Option<IoBackendKind>,
    /// Whether `SlabPool` slots were registered via `IORING_REGISTER_BUFFERS`.
    pub registered_buffers: bool,
    /// Whether `SO_TXTIME` (`CLOCK_MONOTONIC`) was accepted by the kernel socket.
    pub so_txtime: bool,
    /// Whether `UDP_GRO` receive offload was enabled on the socket.
    pub udp_gro: bool,
    /// Whether `UDP_GSO` (`UDP_SEGMENT`) transmit segmentation is supported.
    pub udp_gso: bool,
    /// Whether `IP_RECVTOS` / `IPV6_RECVTCLASS` ECN metadata is enabled.
    pub ecn_metadata: bool,
    /// Whether `SO_REUSEPORT` was enabled for thread-per-core sharding.
    pub reuseport: bool,
    /// Whether the Linux kernel supports `IORING_OP_RECVMSG_MULTISHOT`.
    pub recvmsg_multishot: bool,
    /// Whether `IORING_REGISTER_PBUF_RING` + `RecvMsgMulti` zero-copy RX is active.
    pub pbuf_ring: bool,
    /// Whether `IORING_OP_SENDMSG_ZC` zero-copy TX with `IORING_CQE_F_NOTIF` tracking is active.
    pub sendmsg_zc: bool,
}

/// Configuration for binding a completion-first UDP driver.
#[derive(Debug, Clone, Copy)]
pub struct IoConfig {
    /// Local UDP bind address (use `127.0.0.1:0` or `[::1]:0` for ephemeral port).
    pub bind_addr: SocketAddr,
    /// Submission/completion ring depth for `io_uring` (power of two, e.g. `128`).
    pub ring_entries: u32,
    /// Number of RX slots to pre-post into the completion ring.
    pub rx_ring_depth: usize,
    /// Enable `SO_REUSEPORT` for thread-per-core socket groups.
    pub reuseport: bool,
    /// Request `SO_TXTIME` (`CLOCK_MONOTONIC`) hardware/qdisc pacing when kernel supports it.
    pub enable_txtime: bool,
    /// Request `UDP_GRO` receive coalescing when kernel supports it.
    pub enable_gro: bool,
    /// Request `UDP_GSO` (`UDP_SEGMENT`) send coalescing when kernel supports it.
    pub enable_gso: bool,
    /// Request `IORING_OP_SENDMSG_ZC` zero-copy TX when the Linux kernel supports it.
    pub enable_sendmsg_zc: bool,
    /// Prefer Linux `io_uring` when available (set false to force fallback testing).
    pub prefer_io_uring: bool,
}

impl IoConfig {
    /// Creates an [`IoConfig`] bound to `bind_addr` with production completion-first defaults.
    #[must_use]
    pub const fn new(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            ring_entries: 128,
            rx_ring_depth: 16,
            reuseport: false,
            enable_txtime: true,
            enable_gro: true,
            enable_gso: true,
            enable_sendmsg_zc: true,
            prefer_io_uring: true,
        }
    }
}

/// Inbound datagram delivered by a completion driver alongside its source UDP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedPacket {
    /// Completion-first [`RxDatagram`] referencing a slot inside the driver's [`SlabPool`].
    pub datagram: RxDatagram,
    /// Remote UDP socket address that sent this datagram.
    pub peer: SocketAddr,
}

/// Completion event produced by [`CompletionDriver::poll_completions`].
#[derive(Debug)]
pub enum IoCompletion {
    /// Inbound UDP datagram written directly into a registered `SlabPool` slot.
    Rx(ReceivedPacket),
    /// Outbound transmission finished and its `BufId` has already been released back to `SlabPool`.
    TxComplete {
        /// Released buffer handle.
        buf: BufId,
        /// Bytes transmitted on success or OS error on failure.
        result: io::Result<usize>,
    },
}

/// Errors returned by [`quon-uring`](crate) driver setup and submission operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum IoError {
    /// Operating system I/O or syscall error.
    Os(io::Error),
    /// Underlying [`SlabPool`] error (exhaustion or stale handle).
    Pool(PoolError),
    /// Submission queue is temporarily full; caller should harvest completions and retry.
    SubmissionQueueFull,
    /// Attempted to submit a buffer handle whose slot already has an in-flight kernel operation.
    BufferInFlight,
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os(e) => write!(f, "os io error: {e}"),
            Self::Pool(e) => write!(f, "slab pool error: {e}"),
            Self::SubmissionQueueFull => f.write_str("io_uring submission queue full"),
            Self::BufferInFlight => f.write_str("slab buffer slot already has an in-flight io op"),
        }
    }
}

impl std::error::Error for IoError {}

impl From<io::Error> for IoError {
    fn from(value: io::Error) -> Self {
        Self::Os(value)
    }
}

impl From<PoolError> for IoError {
    fn from(value: PoolError) -> Self {
        Self::Pool(value)
    }
}

/// Splits a `UDP_GRO` coalesced receive buffer into individual [`IoCompletion::Rx`] datagrams.
///
/// The first segment reuses `buf` in place (zero copy); any trailing segments (`segment_size`
/// bytes each, with a possibly smaller final segment) are copied into freshly allocated
/// [`SlabPool`] slots so upper layers receive normal per-datagram completions in wire order.
#[allow(
    clippy::too_many_arguments,
    reason = "internal zero-copy GRO completion splitter"
)]
pub fn split_gro_payload<const SLOTS: usize, const SLOT_SIZE: usize>(
    pool: &SlabPool<SLOTS, SLOT_SIZE>,
    buf: BufId,
    total_len: usize,
    segment_size: Option<u16>,
    peer: SocketAddr,
    rx_time: InstantNs,
    ecn: EcnCodepoint,
    out: &mut Vec<IoCompletion>,
) -> usize {
    split_gro_payload_at(
        pool,
        buf,
        0,
        total_len,
        segment_size,
        peer,
        rx_time,
        ecn,
        out,
    )
}

/// Splits a `UDP_GRO` coalesced receive buffer starting at `base_offset` inside `buf`.
///
/// Allows `RecvMsgMulti` (`IORING_REGISTER_PBUF_RING`) payloads positioned after the kernel
/// `io_uring_recvmsg_out` header to deliver segment 0 completely zero-copy in place.
#[allow(
    clippy::too_many_arguments,
    reason = "internal zero-copy GRO completion splitter with base offset"
)]
pub fn split_gro_payload_at<const SLOTS: usize, const SLOT_SIZE: usize>(
    pool: &SlabPool<SLOTS, SLOT_SIZE>,
    buf: BufId,
    base_offset: usize,
    total_len: usize,
    segment_size: Option<u16>,
    peer: SocketAddr,
    rx_time: InstantNs,
    ecn: EcnCodepoint,
    out: &mut Vec<IoCompletion>,
) -> usize {
    let clamped_total = total_len.min(SLOT_SIZE.saturating_sub(base_offset));
    let seg = usize::from(segment_size.unwrap_or(0));
    if seg == 0 || clamped_total <= seg {
        if pool
            .set_slot_range(buf, base_offset, base_offset + clamped_total)
            .is_ok()
        {
            out.push(IoCompletion::Rx(ReceivedPacket {
                datagram: RxDatagram {
                    buf,
                    len: clamped_total as u16,
                    path_id: 0,
                    rx_time,
                    ecn,
                },
                peer,
            }));
            return 1;
        }
        let _ = pool.release(buf);
        return 0;
    }

    if pool
        .set_slot_range(buf, base_offset, base_offset + clamped_total)
        .is_err()
    {
        let _ = pool.release(buf);
        return 0;
    }

    let mut trailing: Vec<IoCompletion> = Vec::new();
    let mut offset = seg;
    while offset < clamped_total {
        let end = (offset + seg).min(clamped_total);
        let seg_len = end - offset;
        let Ok(tail_buf) = pool.alloc() else {
            break;
        };
        let copy_ok = (|| {
            let src = pool.view(buf).ok()?;
            let mut dst = pool.view_mut(tail_buf).ok()?;
            dst.extend_tail(seg_len)
                .ok()?
                .copy_from_slice(&src[offset..end]);
            Some(())
        })()
        .is_some();
        if copy_ok {
            trailing.push(IoCompletion::Rx(ReceivedPacket {
                datagram: RxDatagram {
                    buf: tail_buf,
                    len: seg_len as u16,
                    path_id: 0,
                    rx_time,
                    ecn,
                },
                peer,
            }));
        } else {
            let _ = pool.release(tail_buf);
            break;
        }
        offset = end;
    }

    let mut emitted = 0usize;
    if pool
        .set_slot_range(buf, base_offset, base_offset + seg)
        .is_ok()
    {
        out.push(IoCompletion::Rx(ReceivedPacket {
            datagram: RxDatagram {
                buf,
                len: seg as u16,
                path_id: 0,
                rx_time,
                ecn,
            },
            peer,
        }));
        emitted += 1;
    } else {
        let _ = pool.release(buf);
    }
    emitted += trailing.len();
    out.extend(trailing);
    emitted
}

/// Returns current monotonic timestamp in nanoseconds (`CLOCK_MONOTONIC` on Linux, matching
/// `SO_TXTIME` clock domain).
#[must_use]
pub fn monotonic_now_ns() -> InstantNs {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid aligned `libc::timespec` stack allocation for `clock_gettime`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            let ns = (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
            return InstantNs::from_nanos(ns);
        }
    }
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed = START.get_or_init(std::time::Instant::now).elapsed();
    InstantNs::from_nanos(elapsed.as_nanos().min(u128::from(u64::MAX)) as u64)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use quon_buf::{EcnCodepoint, InstantNs, SlabPool};

    use super::*;

    #[test]
    fn split_gro_payload_splits_coalesced_segments_preserving_order_and_zero_copy_head() {
        let pool: SlabPool<16, 4096> = SlabPool::new();
        let buf = pool.alloc().expect("alloc");
        {
            let mut view = pool.view_mut(buf).expect("view");
            let slice = view.extend_tail(3000).expect("extend");
            slice[0..1200].fill(0x11);
            slice[1200..2400].fill(0x22);
            slice[2400..3000].fill(0x33);
        }

        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
        let mut out = Vec::new();
        let count = split_gro_payload(
            &pool,
            buf,
            3000,
            Some(1200),
            peer,
            InstantNs::from_nanos(42),
            EcnCodepoint::Ect0,
            &mut out,
        );
        assert_eq!(count, 3);
        assert_eq!(out.len(), 3);

        let expected = [(1200usize, 0x11u8), (1200, 0x22), (600, 0x33)];
        for (i, (exp_len, marker)) in expected.into_iter().enumerate() {
            match &out[i] {
                IoCompletion::Rx(pkt) => {
                    assert_eq!(usize::from(pkt.datagram.len), exp_len);
                    assert_eq!(pkt.datagram.ecn, EcnCodepoint::Ect0);
                    if i == 0 {
                        assert_eq!(pkt.datagram.buf, buf, "first segment must reuse head slot");
                    }
                    {
                        let slice = pool.view(pkt.datagram.buf).expect("view seg");
                        assert_eq!(slice.len(), exp_len);
                        assert!(slice.iter().all(|&b| b == marker));
                    }
                    pool.release(pkt.datagram.buf).expect("release");
                }
                IoCompletion::TxComplete { .. } => panic!("expected Rx completion"),
            }
        }
        assert_eq!(pool.allocated_count(), 0);
    }
}
