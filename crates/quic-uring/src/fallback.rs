//! Portable non-blocking UDP fallback driver (used on macOS, Windows IOCP targets, and
//! seccomp-restricted Linux containers where `io_uring_setup` is unavailable).

use std::io;
use std::net::{SocketAddr, UdpSocket};

use quic_buf::{EcnCodepoint, RxDatagram, SlabPool, TxDatagram};

use crate::udp_opts::bind_udp_socket;
use crate::{
    IoBackendKind, IoCompletion, IoConfig, IoError, ReceivedPacket, SocketCapabilities,
    monotonic_now_ns,
};

/// Cross-platform completion-shaped UDP driver backed by a [`SlabPool`].
pub struct PollUdpDriver<const SLOTS: usize, const SLOT_SIZE: usize> {
    socket: UdpSocket,
    local_addr: SocketAddr,
    pool: Box<SlabPool<SLOTS, SLOT_SIZE>>,
    caps: SocketCapabilities,
    pending_completions: Vec<IoCompletion>,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> std::fmt::Debug
    for PollUdpDriver<SLOTS, SLOT_SIZE>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PollUdpDriver")
            .field("local_addr", &self.local_addr)
            .field("caps", &self.caps)
            .field("pool_allocated", &self.pool.allocated_count())
            .finish()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> PollUdpDriver<SLOTS, SLOT_SIZE> {
    /// Binds a non-blocking UDP socket with a dedicated [`SlabPool`].
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] if binding fails.
    pub fn bind(mut config: IoConfig) -> Result<Self, IoError> {
        // `std::net::UdpSocket::recv_from` does not surface `SOL_UDP`/`UDP_GRO` cmsg metadata,
        // so GRO must stay disabled on the portable fallback driver to prevent unsplit coalesced
        // datagrams from reaching QUIC framing.
        config.enable_gro = false;
        let (socket, mut caps) = bind_udp_socket(config)?;
        let local_addr = socket.local_addr()?;
        caps.backend = Some(IoBackendKind::PollUdp);
        Ok(Self {
            socket,
            local_addr,
            pool: SlabPool::<SLOTS, SLOT_SIZE>::new_boxed(),
            caps,
            pending_completions: Vec::new(),
        })
    }

    /// Returns the bound local UDP address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a reference to the underlying `UdpSocket`.
    #[must_use]
    pub const fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Returns enabled socket capabilities.
    #[must_use]
    pub const fn capabilities(&self) -> SocketCapabilities {
        self.caps
    }

    /// Returns a shared reference to the [`SlabPool`].
    #[must_use]
    pub fn pool(&self) -> &SlabPool<SLOTS, SLOT_SIZE> {
        &self.pool
    }

    /// Sends `tx` to `peer`, immediately releasing `tx.buf` back to `SlabPool` and queuing a
    /// completion entry.
    ///
    /// # Errors
    ///
    /// Returns [`IoError::Pool`] if `tx.buf` is invalid.
    pub fn submit_send(&mut self, tx: TxDatagram, peer: SocketAddr) -> Result<(), IoError> {
        let send_res = {
            let slice = self.pool.view(tx.buf)?;
            let n = usize::from(tx.len).min(slice.len());
            self.socket.send_to(&slice[..n], peer)
        };
        let _ = self.pool.release(tx.buf);
        self.pending_completions.push(IoCompletion::TxComplete {
            buf: tx.buf,
            result: send_res,
        });
        Ok(())
    }

    /// Drains pending TX completions and reads all currently ready inbound UDP datagrams directly
    /// into freshly allocated [`SlabPool`] slots.
    ///
    /// # Errors
    ///
    /// Returns [`IoError`] on fatal OS socket error.
    pub fn poll_completions(&mut self, out: &mut Vec<IoCompletion>) -> Result<usize, IoError> {
        let mut count = self.pending_completions.len();
        out.append(&mut self.pending_completions);

        let now = monotonic_now_ns();
        while let Ok(buf) = self.pool.alloc() {
            let recv_res = {
                let Ok(mut view) = self.pool.view_mut(buf) else {
                    let _ = self.pool.release(buf);
                    break;
                };
                self.socket.recv_from(view.raw_slot_mut())
            };
            match recv_res {
                Ok((n, peer)) => {
                    if self.pool.set_slot_range(buf, 0, n).is_ok() {
                        out.push(IoCompletion::Rx(ReceivedPacket {
                            datagram: RxDatagram {
                                buf,
                                len: n as u16,
                                path_id: 0,
                                rx_time: now,
                                ecn: EcnCodepoint::NotEct,
                            },
                            peer,
                        }));
                        count += 1;
                    } else {
                        let _ = self.pool.release(buf);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let _ = self.pool.release(buf);
                    break;
                }
                Err(e) => {
                    let _ = self.pool.release(buf);
                    return Err(IoError::Os(e));
                }
            }
        }
        Ok(count)
    }
}
