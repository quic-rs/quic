//! Strict `#![no_std]` reliable send buffers, ordered receive reassembly, and stream flow control.
//!
//! All buffers use fixed-capacity sliding ring windows with zero heap allocation, allowing
//! arbitrarily large streams to transfer reliably across bounded memory as bytes are
//! acknowledged (TX) and consumed (RX).

mod app;
mod ranges;
mod recv;
mod send;
#[cfg(test)]
mod tests;

pub(crate) use app::{AppRecvBuf, AppSendBuf};
pub use ranges::ByteRange;
pub use recv::RecvStreamBuf;
pub use send::SendStreamBuf;

use crate::state::{RecvStreamState, Role, SendStreamState, StreamDirection, StreamId};
use crate::varint::VarInt;

/// Sliding receive buffer capacity for Initial `CRYPTO` streams (2,048 B accommodates
/// full-MTU and post-quantum `X25519MLKEM768` TLS 1.3 ClientHello flights from external QUIC
/// peers such as OpenSSL/`curl` while fitting within the 32 KiB embedded `Connection<2, 32>` budget).
pub const CRYPTO_BUF_CAP: usize = 2048;

/// Sliding receive buffer capacity for Handshake `CRYPTO` streams (1,024 B covers TLS 1.3
/// EncryptedExtensions + Certificate + CertificateVerify + Finished flights).
pub const CRYPTO_HS_RECV_BUF_CAP: usize = 1024;

/// Sliding send buffer capacity for Initial and Handshake `CRYPTO` streams.
pub const CRYPTO_SEND_BUF_CAP: usize = 384;

/// Sliding receive buffer capacity for 1-RTT ApplicationData `CRYPTO` streams (`NewSessionTicket`).
pub const CRYPTO_APP_RECV_BUF_CAP: usize = 256;

/// Sliding send buffer capacity for 1-RTT ApplicationData `CRYPTO` streams.
pub const CRYPTO_APP_SEND_BUF_CAP: usize = 128;

/// Sliding buffer capacity for each application `STREAM` direction (400 B sliding ring streams
/// multi-megabyte payloads reliably via flow-control window updates).
pub const STREAM_BUF_CAP: usize = 400;

/// Maximum concurrent active QUIC application streams in the `#![no_std]` fixed table
/// (fits full HTTP/3 Control + QPACK Encoder/Decoder streams in both directions plus
/// concurrent HTTP/3 requests, WebTransport sessions/streams, and MASQUE tunnels).
pub const MAX_ACTIVE_STREAMS: usize = 9;

/// Maximum tracked disjoint SACK / reassembly ranges per application stream.
pub const MAX_STREAM_RANGES: usize = 4;

/// Maximum tracked disjoint reassembly ranges for Initial `CRYPTO` streams (accommodates
/// anti-DPI shuffled multi-fragment ClientHello packets emitted by peers such as `ngtcp2`/`curl`).
pub const MAX_CRYPTO_INIT_RANGES: usize = 16;

/// Maximum tracked disjoint reassembly ranges for Handshake `CRYPTO` streams.
pub const MAX_CRYPTO_HS_RANGES: usize = 12;

/// Bidirectional reliable `CRYPTO` stream state for one encryption level.
#[derive(Debug, Clone)]
pub(crate) struct CryptoStream<
    const SEND_CAP: usize,
    const RECV_CAP: usize,
    const RECV_RANGES: usize,
> {
    pub(crate) send: SendStreamBuf<SEND_CAP, MAX_STREAM_RANGES>,
    pub(crate) recv: RecvStreamBuf<RECV_CAP, RECV_RANGES>,
}

impl<const SEND_CAP: usize, const RECV_CAP: usize, const RECV_RANGES: usize>
    CryptoStream<SEND_CAP, RECV_CAP, RECV_RANGES>
{
    pub(crate) const fn new() -> Self {
        Self {
            send: SendStreamBuf::new(),
            recv: RecvStreamBuf::new(),
        }
    }
}

/// All three encryption-level `CRYPTO` streams sized for external TLS 1.3 interoperability
/// within a strict `< 32 KiB` embedded `Connection<2, 32>` footprint.
#[derive(Debug, Clone)]
pub(crate) struct CryptoStreams {
    pub(crate) initial: CryptoStream<CRYPTO_SEND_BUF_CAP, CRYPTO_BUF_CAP, MAX_CRYPTO_INIT_RANGES>,
    pub(crate) handshake:
        CryptoStream<CRYPTO_SEND_BUF_CAP, CRYPTO_HS_RECV_BUF_CAP, MAX_CRYPTO_HS_RANGES>,
    pub(crate) app:
        CryptoStream<CRYPTO_APP_SEND_BUF_CAP, CRYPTO_APP_RECV_BUF_CAP, MAX_STREAM_RANGES>,
}

impl CryptoStreams {
    pub(crate) const fn new() -> Self {
        Self {
            initial: CryptoStream::new(),
            handshake: CryptoStream::new(),
            app: CryptoStream::new(),
        }
    }

    pub(crate) fn write_send(
        &mut self,
        level_idx: usize,
        data: &[u8],
    ) -> Result<usize, crate::error::CoreError> {
        match level_idx {
            0 => self.initial.send.write(data, false),
            1 => self.handshake.send.write(data, false),
            _ => self.app.send.write(data, false),
        }
    }

    pub(crate) fn read_recv(&mut self, level_idx: usize, dst: &mut [u8]) -> usize {
        match level_idx {
            0 => self.initial.recv.read(dst).0,
            1 => self.handshake.recv.read(dst).0,
            _ => self.app.recv.read(dst).0,
        }
    }

    pub(crate) fn contiguous_readable_len(&self, level_idx: usize) -> usize {
        match level_idx {
            0 => self.initial.recv.contiguous_readable_len(),
            1 => self.handshake.recv.contiguous_readable_len(),
            _ => self.app.recv.contiguous_readable_len(),
        }
    }

    pub(crate) fn on_recv_frame(
        &mut self,
        level_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, crate::error::CoreError> {
        match level_idx {
            0 => {
                let limit = self
                    .initial
                    .recv
                    .read_offset()
                    .saturating_add(CRYPTO_BUF_CAP as u64);
                self.initial.recv.on_frame(offset, data, false, limit)
            }
            1 => {
                let limit = self
                    .handshake
                    .recv
                    .read_offset()
                    .saturating_add(CRYPTO_HS_RECV_BUF_CAP as u64);
                self.handshake.recv.on_frame(offset, data, false, limit)
            }
            _ => {
                let limit = self
                    .app
                    .recv
                    .read_offset()
                    .saturating_add(CRYPTO_APP_RECV_BUF_CAP as u64);
                self.app.recv.on_frame(offset, data, false, limit)
            }
        }
    }

    pub(crate) fn on_send_ack(&mut self, level_idx: usize, offset: u64, len: usize) {
        match level_idx {
            0 => self.initial.send.on_ack(offset, len, false),
            1 => self.handshake.send.on_ack(offset, len, false),
            _ => self.app.send.on_ack(offset, len, false),
        }
    }

    pub(crate) fn on_send_loss(&mut self, level_idx: usize, offset: u64, len: usize) {
        match level_idx {
            0 => self.initial.send.on_loss(offset, len, false),
            1 => self.handshake.send.on_loss(offset, len, false),
            _ => self.app.send.on_loss(offset, len, false),
        }
    }

    pub(crate) fn requeue_unacked_for_pto(&mut self, level_idx: usize) {
        match level_idx {
            0 => self.initial.send.requeue_unacked_for_pto(),
            1 => self.handshake.send.requeue_unacked_for_pto(),
            _ => self.app.send.requeue_unacked_for_pto(),
        }
    }
}

/// Complete per-stream state combining explicit RFC 9000 state machines, sliding send/recv
/// buffers, and stream-level flow control (`MAX_STREAM_DATA`, `RESET_STREAM`, `STOP_SENDING`).
#[derive(Debug, Clone)]
pub(crate) struct QuicStream {
    pub(crate) id: StreamId,
    pub(crate) send_state: SendStreamState,
    pub(crate) recv_state: RecvStreamState,
    pub(crate) send: AppSendBuf,
    pub(crate) recv: AppRecvBuf,
    pub(crate) local_max_data: u64,
    pub(crate) peer_max_data: u64,
    pub(crate) max_stream_data_pending: bool,
    pub(crate) stream_data_blocked_sent: bool,
    pub(crate) reset_pending: Option<(VarInt, u64)>,
    pub(crate) stop_sending_pending: Option<VarInt>,
    pub(crate) readable_notified: bool,
    pub(crate) fin_emitted: bool,
}

impl QuicStream {
    pub(crate) fn new(
        id: StreamId,
        local_max_data: u64,
        peer_max_data: u64,
        buf_cap: usize,
    ) -> Self {
        Self {
            id,
            send_state: SendStreamState::Ready,
            recv_state: RecvStreamState::Recv { highest_offset: 0 },
            send: AppSendBuf::with_capacity(buf_cap),
            recv: AppRecvBuf::with_capacity(buf_cap),
            local_max_data,
            peer_max_data,
            max_stream_data_pending: false,
            stream_data_blocked_sent: false,
            reset_pending: None,
            stop_sending_pending: None,
            readable_notified: false,
            fin_emitted: false,
        }
    }

    /// Returns `true` if the local endpoint is allowed to send on this stream.
    #[must_use]
    pub(crate) const fn can_local_send(&self, local_role: Role) -> bool {
        matches!(self.id.direction(), StreamDirection::Bidirectional)
            || self.id.initiator() as u8 == local_role as u8
    }

    /// Returns `true` if the local endpoint is allowed to receive on this stream.
    #[must_use]
    pub(crate) const fn can_local_recv(&self, local_role: Role) -> bool {
        matches!(self.id.direction(), StreamDirection::Bidirectional)
            || self.id.initiator() as u8 != local_role as u8
    }

    /// Returns `true` if both send and receive sides have reached terminal states and the slot
    /// can be reclaimed for future streams.
    #[must_use]
    pub(crate) const fn is_reclaimable(&self, local_role: Role) -> bool {
        let send_done = if self.can_local_send(local_role) {
            matches!(
                self.send_state,
                SendStreamState::DataRecvd | SendStreamState::ResetRecvd
            )
        } else {
            true
        };
        let recv_done = if self.can_local_recv(local_role) {
            matches!(
                self.recv_state,
                RecvStreamState::DataRead | RecvStreamState::ResetRead
            ) && self.fin_emitted
        } else {
            true
        };
        send_done
            && recv_done
            && !self.max_stream_data_pending
            && self.reset_pending.is_none()
            && self.stop_sending_pending.is_none()
    }

    /// Updates `local_max_data` window after the caller reads bytes and marks `MAX_STREAM_DATA`
    /// pending once half the receive window has been consumed.
    pub(crate) fn maybe_replenish_recv_window(&mut self) {
        if self.recv.final_size().is_some() {
            return;
        }
        let cap = self.recv.capacity() as u64;
        let target = self.recv.read_offset().saturating_add(cap);
        let threshold = (cap / 2).max(1);
        if target.saturating_sub(self.local_max_data) >= threshold {
            self.local_max_data = target;
            self.max_stream_data_pending = true;
        }
    }
}
