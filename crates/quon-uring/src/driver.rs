//! Unified completion-first driver and Thread-per-Core shared-nothing worker scaffolding.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use quon_buf::{SlabPool, TxDatagram};
use quon_lb::{CidRouter, LbConfig, LbError, RouteDecision};

use crate::ebpf::attach_quic_lb_reuseport_bpf;
use crate::fallback::PollUdpDriver;
#[cfg(windows)]
use crate::iocp::IocpDriver;
#[cfg(target_os = "linux")]
use crate::uring::UringDriver;
use crate::{IoCompletion, IoConfig, IoError, IoWaker, SocketCapabilities};

/// Cross-platform completion-first UDP driver that automatically selects native Linux `io_uring`
/// or native Windows IOCP (with pinned [`SlabPool`] buffers) when supported and falls back to
/// [`PollUdpDriver`].
#[derive(Debug)]
pub enum CompletionDriver<const SLOTS: usize, const SLOT_SIZE: usize> {
    /// Native Linux `io_uring` backend with zero-copy registered `SlabPool` buffers.
    #[cfg(target_os = "linux")]
    Uring(Box<UringDriver<SLOTS, SLOT_SIZE>>),
    /// Native Windows IOCP overlapped UDP backend with pinned `SlabPool` buffers.
    #[cfg(windows)]
    Iocp(Box<IocpDriver<SLOTS, SLOT_SIZE>>),
    /// Portable non-blocking UDP fallback backend.
    PollUdp(Box<PollUdpDriver<SLOTS, SLOT_SIZE>>),
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> CompletionDriver<SLOTS, SLOT_SIZE> {
    /// Binds a completion-first driver, attempting the platform-native completion backend first
    /// (Linux `io_uring` or Windows IOCP) when `prefer_io_uring` is enabled and falling back
    /// cleanly to [`PollUdpDriver`] if unavailable.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if binding fails on all available backends.
    pub fn bind(config: IoConfig) -> Result<Self, IoError> {
        #[cfg(target_os = "linux")]
        if config.prefer_io_uring {
            match UringDriver::bind(config) {
                Ok(drv) => return Ok(Self::Uring(Box::new(drv))),
                Err(IoError::Os(e))
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ENOSYS | libc::EPERM | libc::EACCES)
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        #[cfg(windows)]
        if config.prefer_io_uring {
            return Ok(Self::Iocp(Box::new(IocpDriver::bind(config)?)));
        }
        Ok(Self::PollUdp(Box::new(PollUdpDriver::bind(config)?)))
    }

    /// Returns the local bound UDP socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.local_addr(),
            #[cfg(windows)]
            Self::Iocp(i) => i.local_addr(),
            Self::PollUdp(p) => p.local_addr(),
        }
    }

    /// Returns a reference to the underlying `UdpSocket`.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.socket(),
            #[cfg(windows)]
            Self::Iocp(i) => i.socket(),
            Self::PollUdp(p) => p.socket(),
        }
    }

    /// Returns active kernel/socket offload capabilities.
    #[must_use]
    pub fn capabilities(&self) -> SocketCapabilities {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.capabilities(),
            #[cfg(windows)]
            Self::Iocp(i) => i.capabilities(),
            Self::PollUdp(p) => p.capabilities(),
        }
    }

    /// Returns total `IORING_CQE_F_NOTIF` zero-copy TX notifications received (0 on non-uring).
    #[must_use]
    pub const fn sendmsg_zc_notifs(&self) -> u64 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.sendmsg_zc_notifs(),
            #[cfg(windows)]
            Self::Iocp(_) => 0,
            Self::PollUdp(_) => 0,
        }
    }

    /// Returns a shared reference to the owned [`SlabPool`].
    #[must_use]
    pub fn pool(&self) -> &SlabPool<SLOTS, SLOT_SIZE> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.pool(),
            #[cfg(windows)]
            Self::Iocp(i) => i.pool(),
            Self::PollUdp(p) => p.pool(),
        }
    }

    /// Submits an outbound [`TxDatagram`] to `peer`.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on invalid handle or full submission queue.
    pub fn submit_send(&mut self, tx: TxDatagram, peer: SocketAddr) -> Result<(), IoError> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.submit_send(tx, peer),
            #[cfg(windows)]
            Self::Iocp(i) => i.submit_send(tx, peer),
            Self::PollUdp(p) => p.submit_send(tx, peer),
        }
    }

    /// Returns a thread-safe [`IoWaker`] for waking this driver out of a blocking wait.
    #[must_use]
    pub fn waker(&mut self) -> IoWaker {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.waker(),
            #[cfg(windows)]
            Self::Iocp(_) => IoWaker::noop(),
            Self::PollUdp(_) => IoWaker::noop(),
        }
    }

    /// Returns `true` if this driver supports zero-sleep blocking wait with an active waker.
    #[must_use]
    pub fn supports_blocking_wait(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.has_waker(),
            #[cfg(windows)]
            Self::Iocp(_) => false,
            Self::PollUdp(_) => false,
        }
    }

    /// Returns and clears whether a wakeup notification was harvested since the last check.
    pub fn take_woken(&mut self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.take_woken(),
            #[cfg(windows)]
            Self::Iocp(_) => false,
            Self::PollUdp(_) => false,
        }
    }

    /// Polls ready TX/RX completions into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on fatal OS error.
    pub fn poll_completions(
        &mut self,
        wait_min: usize,
        out: &mut Vec<IoCompletion>,
    ) -> Result<usize, IoError> {
        self.poll_completions_timeout(wait_min, None, out)
    }

    /// Polls ready TX/RX completions into `out`, optionally waiting up to `timeout` for
    /// `wait_min` completions on backends that support blocking waits.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on fatal OS error.
    pub fn poll_completions_timeout(
        &mut self,
        wait_min: usize,
        timeout: Option<Duration>,
        out: &mut Vec<IoCompletion>,
    ) -> Result<usize, IoError> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.poll_completions_timeout(wait_min, timeout, out),
            #[cfg(windows)]
            Self::Iocp(i) => {
                let _ = timeout;
                i.poll_completions(wait_min, out)
            }
            Self::PollUdp(p) => {
                let _ = (wait_min, timeout);
                p.poll_completions(out)
            }
        }
    }
}

/// Configuration for a shared-nothing Thread-per-Core QUIC-LB worker group.
#[derive(Debug, Clone, Copy)]
pub struct ThreadPerCoreConfig {
    /// Base bind address shared across all workers via `SO_REUSEPORT`.
    pub bind_addr: SocketAddr,
    /// Number of shard cores (`>= 1`).
    pub num_cores: u32,
    /// QUIC-LB Server ID byte length (`1`, `2`, or `4`) used for kernel BPF steering.
    pub lb_server_id_len: usize,
    /// Whether to attach the kernel `SO_ATTACH_REUSEPORT_CBPF` QUIC-LB filter.
    pub attach_reuseport_bpf: bool,
}

/// Shared-nothing per-core worker owning its own `SO_REUSEPORT` completion driver, pinned
/// [`SlabPool`], and stateless [`CidRouter`].
#[derive(Debug)]
pub struct CoreWorker<const SLOTS: usize, const SLOT_SIZE: usize> {
    core_id: u32,
    driver: CompletionDriver<SLOTS, SLOT_SIZE>,
    router: CidRouter,
    bpf_attached: bool,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> CoreWorker<SLOTS, SLOT_SIZE> {
    /// Creates a per-core worker shard bound with `SO_REUSEPORT` and optional QUIC-LB BPF steering.
    ///
    /// Call with `core_id = 0` first on an ephemeral port (`127.0.0.1:0`), then pass
    /// `worker0.local_addr()` to `core_id = 1..num_cores` so all sockets join the same
    /// kernel `SO_REUSEPORT` group.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if binding fails.
    pub fn bind(
        core_id: u32,
        tpc: ThreadPerCoreConfig,
        lb_cfg: Option<LbConfig>,
    ) -> Result<Self, IoError> {
        let mut io_cfg = IoConfig::new(tpc.bind_addr);
        io_cfg.reuseport = true;
        Self::bind_with_io_config(core_id, io_cfg, tpc, lb_cfg)
    }

    /// Creates a per-core worker shard honoring explicit [`IoConfig`] flags (such as
    /// `prefer_io_uring`, ring depth, and offload toggles) alongside `tpc` sharding settings.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if binding fails.
    pub fn bind_with_io_config(
        core_id: u32,
        mut io_cfg: IoConfig,
        tpc: ThreadPerCoreConfig,
        lb_cfg: Option<LbConfig>,
    ) -> Result<Self, IoError> {
        io_cfg.bind_addr = tpc.bind_addr;
        if tpc.num_cores > 1 {
            io_cfg.reuseport = true;
        }
        let driver = CompletionDriver::bind(io_cfg)?;

        let mut bpf_attached = false;
        if tpc.attach_reuseport_bpf && core_id == 0 {
            bpf_attached =
                attach_quic_lb_reuseport_bpf(driver.socket(), tpc.num_cores, tpc.lb_server_id_len)
                    .is_ok();
        }

        let mut router = CidRouter::new();
        if let Some(cfg) = lb_cfg {
            router.install_config(cfg);
        }

        Ok(Self {
            core_id,
            driver,
            router,
            bpf_attached,
        })
    }

    /// Returns active kernel/socket capabilities for this worker's completion driver.
    #[must_use]
    pub fn capabilities(&self) -> SocketCapabilities {
        self.driver.capabilities()
    }

    /// Returns this worker's shard/core identifier.
    #[must_use]
    pub const fn core_id(&self) -> u32 {
        self.core_id
    }

    /// Returns `true` if the kernel QUIC-LB `SO_ATTACH_REUSEPORT_CBPF` filter was attached.
    #[must_use]
    pub const fn bpf_attached(&self) -> bool {
        self.bpf_attached
    }

    /// Returns the shared `SO_REUSEPORT` UDP socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.driver.local_addr()
    }

    /// Returns a reference to this core's underlying `UdpSocket`.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        self.driver.socket()
    }

    /// Returns a shared reference to this core's pinned [`SlabPool`].
    #[must_use]
    pub fn pool(&self) -> &SlabPool<SLOTS, SLOT_SIZE> {
        self.driver.pool()
    }

    /// Returns a mutable reference to this core's completion driver.
    pub fn driver_mut(&mut self) -> &mut CompletionDriver<SLOTS, SLOT_SIZE> {
        &mut self.driver
    }

    /// Statically routes a raw QUIC DCID via this core's [`CidRouter`].
    ///
    /// # Errors
    ///
    /// Returns [`LbError`] if the CID is malformed for the configured QUIC-LB algorithm.
    pub fn route_dcid(&self, dcid: &[u8]) -> Result<RouteDecision, LbError> {
        self.router.route(dcid)
    }
}
