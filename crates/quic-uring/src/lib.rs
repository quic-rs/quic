//! Completion-first, thread-per-core zero-copy UDP data plane for `quic-rs`.
//!
//! Features:
//! - **Linux `io_uring` zero-copy registered buffers**: pins a [`SlabPool`](quic_buf::SlabPool)
//!   and registers every slab slot with `IORING_REGISTER_BUFFERS`, mapping `BufId::slot_index()`
//!   1-to-1 to kernel fixed buffers for `IORING_OP_SENDMSG` / `IORING_OP_RECVMSG`.
//! - **`SO_TXTIME` (`SCM_TXTIME`) pacing & `UDP_GSO` / `UDP_GRO`**: stamps Earliest Departure
//!   Time from BBRv3 [`PacingTime`](quic_buf::PacingTime), ECN `IP_TOS`/`IPV6_TCLASS`, and
//!   `UDP_SEGMENT` coalesced transmission directly in ancillary control messages.
//! - **Kernel `SO_REUSEPORT` QUIC-LB routing ([`ebpf`])**: generates and attaches QUIC-LB
//!   `SO_ATTACH_REUSEPORT_CBPF` programs (plus `BPF_PROG_TYPE_SK_REUSEPORT` eBPF bytecode) so the
//!   kernel steers incoming QUIC datagrams directly to the owning core's socket without locks.
//! - **Cross-platform fallback**: cleanly falls back to non-blocking UDP (`PollUdpDriver`, plus
//!   Windows IOCP abstraction target) when `io_uring` is unavailable or on non-Linux platforms.

mod driver;
pub mod ebpf;
mod fallback;
#[cfg(windows)]
mod iocp;
mod udp_opts;
#[cfg(target_os = "linux")]
mod uring;

use std::fmt;
use std::io;
use std::net::SocketAddr;

use quic_buf::{BufId, InstantNs, PoolError, RxDatagram};

pub use driver::{CompletionDriver, CoreWorker, ThreadPerCoreConfig};
pub use fallback::PollUdpDriver;
#[cfg(windows)]
pub use iocp::IocpDriver;
#[cfg(target_os = "linux")]
pub use uring::UringDriver;

/// Active I/O backend selected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoBackendKind {
    /// Native Linux `io_uring` with registered [`SlabPool`](quic_buf::SlabPool) buffers.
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
            prefer_io_uring: true,
        }
    }
}

/// Inbound datagram delivered by a completion driver alongside its source UDP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedPacket {
    /// Completion-first [`RxDatagram`] referencing a slot inside the driver's [`SlabPool`](quic_buf::SlabPool).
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

/// Errors returned by [`quic-uring`](crate) driver setup and submission operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum IoError {
    /// Operating system I/O or syscall error.
    Os(io::Error),
    /// Underlying [`SlabPool`](quic_buf::SlabPool) error (exhaustion or stale handle).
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
