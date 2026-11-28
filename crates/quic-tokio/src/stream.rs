//! Tokio [`AsyncWrite`](tokio::io::AsyncWrite) / [`AsyncRead`](tokio::io::AsyncRead) stream adapters.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use quic_core::StreamId;
use quic_uring::{ConnHandle, IoWaker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::TokioQuicError;
use crate::driver::{CmdTx, Command};

pub(crate) enum RecvChunk {
    Data(Vec<u8>),
    Fin,
    Reset,
}

type PendingCmdFuture =
    Pin<Box<dyn Future<Output = Result<(), mpsc::error::SendError<Command>>> + Send>>;

/// Async outbound QUIC stream implementing [`tokio::io::AsyncWrite`].
pub struct SendStream {
    conn: ConnHandle,
    stream_id: StreamId,
    cmd_tx: CmdTx,
    pending_cmd: Option<PendingCmdFuture>,
    in_flight_write: Option<oneshot::Receiver<Result<usize, TokioQuicError>>>,
    finished: bool,
}

impl std::fmt::Debug for SendStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendStream")
            .field("conn", &self.conn)
            .field("stream_id", &self.stream_id)
            .field("finished", &self.finished)
            .finish()
    }
}

impl SendStream {
    pub(crate) fn new(conn: ConnHandle, stream_id: StreamId, cmd_tx: CmdTx) -> Self {
        Self {
            conn,
            stream_id,
            cmd_tx,
            pending_cmd: None,
            in_flight_write: None,
            finished: false,
        }
    }

    fn dispatch_cmd(
        &mut self,
        cmd: Command,
        reply_rx: oneshot::Receiver<Result<usize, TokioQuicError>>,
    ) -> io::Result<()> {
        match self.cmd_tx.try_send(cmd) {
            Ok(()) => {
                self.in_flight_write = Some(reply_rx);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                let cmd_tx = self.cmd_tx.clone();
                self.pending_cmd = Some(Box::pin(async move { cmd_tx.send(cmd).await }));
                self.in_flight_write = Some(reply_rx);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "endpoint closed"))
            }
        }
    }

    fn poll_pending_cmd(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(fut) = self.pending_cmd.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    self.pending_cmd = None;
                }
                Poll::Ready(Err(_)) => {
                    self.pending_cmd = None;
                    self.in_flight_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "endpoint closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Returns the QUIC [`StreamId`] of this stream.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.stream_id
    }

    /// Writes all bytes in `data` reliably to the stream without shadowing [`tokio::io::AsyncWriteExt::write_all`].
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError`] if the connection or stream is closed.
    pub async fn write_all_bytes(&mut self, data: &[u8]) -> Result<(), TokioQuicError> {
        if self.finished {
            return Err(TokioQuicError::ConnectionClosed);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::WriteStream {
                conn: self.conn,
                stream_id: self.stream_id,
                data: data.to_vec(),
                fin: false,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)?;
        let _ = reply_rx
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)??;
        Ok(())
    }

    /// Sends the stream `FIN` marker, cleanly closing the local send side.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError`] if the connection or endpoint is closed.
    pub async fn finish(&mut self) -> Result<(), TokioQuicError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::WriteStream {
                conn: self.conn,
                stream_id: self.stream_id,
                data: Vec::new(),
                fin: true,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)?;
        let _ = reply_rx
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)??;
        Ok(())
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream finished",
            )));
        }
        if buf.is_empty() && self.in_flight_write.is_none() && self.pending_cmd.is_none() {
            return Poll::Ready(Ok(0));
        }
        if self.in_flight_write.is_none() && self.pending_cmd.is_none() {
            let (reply_tx, reply_rx) = oneshot::channel();
            let cmd = Command::WriteStream {
                conn: self.conn,
                stream_id: self.stream_id,
                data: buf.to_vec(),
                fin: false,
                reply: reply_tx,
            };
            if let Err(e) = self.dispatch_cmd(cmd, reply_rx) {
                return Poll::Ready(Err(e));
            }
        }
        match self.poll_pending_cmd(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        if let Some(rx) = self.in_flight_write.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => {
                    self.in_flight_write = None;
                    match res {
                        Ok(Ok(n)) => Poll::Ready(Ok(n.min(buf.len()))),
                        Ok(Err(e)) => Poll::Ready(Err(io::Error::other(e.to_string()))),
                        Err(_) => Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "endpoint closed",
                        ))),
                    }
                }
            }
        } else {
            Poll::Pending
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished && self.in_flight_write.is_none() && self.pending_cmd.is_none() {
            self.finished = true;
            let (reply_tx, reply_rx) = oneshot::channel();
            let cmd = Command::WriteStream {
                conn: self.conn,
                stream_id: self.stream_id,
                data: Vec::new(),
                fin: true,
                reply: reply_tx,
            };
            if let Err(e) = self.dispatch_cmd(cmd, reply_rx) {
                return Poll::Ready(Err(e));
            }
        }
        match self.poll_pending_cmd(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if let Some(rx) = self.in_flight_write.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => {
                    self.in_flight_write = None;
                    match res {
                        Ok(Ok(_)) => Poll::Ready(Ok(())),
                        Ok(Err(e)) => Poll::Ready(Err(io::Error::other(e.to_string()))),
                        Err(_) => Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "endpoint closed",
                        ))),
                    }
                }
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

/// Async inbound QUIC stream implementing [`tokio::io::AsyncRead`].
#[derive(Debug)]
pub struct RecvStream {
    stream_id: StreamId,
    rx: mpsc::Receiver<RecvChunk>,
    waker: Option<IoWaker>,
    buf: VecDeque<u8>,
    eof: bool,
    reset: bool,
}

impl RecvStream {
    pub(crate) fn new(
        stream_id: StreamId,
        rx: mpsc::Receiver<RecvChunk>,
        waker: Option<IoWaker>,
    ) -> Self {
        Self {
            stream_id,
            rx,
            waker,
            buf: VecDeque::new(),
            eof: false,
            reset: false,
        }
    }

    #[inline]
    fn wake_driver(&self) {
        if let Some(ref w) = self.waker {
            w.wake();
        }
    }

    /// Returns the QUIC [`StreamId`] of this stream.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.stream_id
    }

    /// Reads the entire remaining stream until `FIN`, bounded by `max_bytes`, without shadowing
    /// [`tokio::io::AsyncReadExt::read_to_end`].
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError::ReadLimitExceeded`] if the peer sends more than `max_bytes`, or
    /// [`TokioQuicError::ConnectionClosed`] if the stream is reset.
    pub async fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, TokioQuicError> {
        let mut out = Vec::new();
        if !self.buf.is_empty() {
            out.extend(self.buf.drain(..));
            if out.len() > max_bytes {
                return Err(TokioQuicError::ReadLimitExceeded);
            }
        }
        if self.eof {
            return Ok(out);
        }
        if self.reset {
            return Err(TokioQuicError::ConnectionClosed);
        }
        while let Some(chunk) = self.rx.recv().await {
            self.wake_driver();
            match chunk {
                RecvChunk::Data(bytes) => {
                    if out.len().saturating_add(bytes.len()) > max_bytes {
                        return Err(TokioQuicError::ReadLimitExceeded);
                    }
                    out.extend_from_slice(&bytes);
                }
                RecvChunk::Fin => {
                    self.eof = true;
                    return Ok(out);
                }
                RecvChunk::Reset => {
                    self.reset = true;
                    return Err(TokioQuicError::ConnectionClosed);
                }
            }
        }
        self.eof = true;
        Ok(out)
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buf.is_empty() {
            let mut want = self.buf.len().min(buf.remaining());
            while want > 0 {
                let (head, _) = self.buf.as_slices();
                if head.is_empty() {
                    self.buf.make_contiguous();
                    continue;
                }
                let take = head.len().min(want);
                buf.put_slice(&head[..take]);
                self.buf.drain(..take);
                want -= take;
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        if self.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "stream reset",
            )));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(RecvChunk::Fin)) => {
                self.wake_driver();
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(RecvChunk::Reset)) => {
                self.wake_driver();
                self.reset = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "stream reset",
                )))
            }
            Poll::Ready(Some(RecvChunk::Data(bytes))) => {
                self.wake_driver();
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.buf.extend(&bytes[take..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}
