//! Ergonomic `Send + Sync` Tokio async adapter over [`quon-uring`](quon_uring)'s thread-per-core
//! [`Endpoint`](quon_uring::Endpoint) runtime.
//!
//! Runs the shared-nothing completion-first I/O loop (`io_uring` / IOCP / `PollUdp`) on a
//! dedicated worker thread while exposing standard async [`QuicEndpoint`], [`QuicConnection`],
//! [`SendStream`] (`tokio::io::AsyncWrite`), and [`RecvStream`] (`tokio::io::AsyncRead`) handles
//! to any Tokio runtime.

mod driver;
mod stream;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use quon_core::{StreamDirection, VarInt};
use quon_tls_rustls::{ClientConfig, ServerConfig, ServerName};
use quon_uring::{ConnHandle, EndpointConfig, EndpointError};
use tokio::sync::{Mutex, mpsc, oneshot};

use driver::{CmdTx, Command, ConnChannels, spawn_endpoint_thread};
pub use stream::{RecvStream, SendStream};

/// Errors returned by [`quon-tokio`](crate) async QUIC operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum TokioQuicError {
    /// Underlying [`quon_uring::EndpointError`].
    Endpoint(EndpointError),
    /// The background endpoint worker thread exited or was shut down.
    EndpointClosed,
    /// The QUIC connection was closed or reset.
    ConnectionClosed,
    /// Read buffer exceeded caller's maximum allowed length.
    ReadLimitExceeded,
}

impl fmt::Display for TokioQuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Endpoint(e) => write!(f, "quic endpoint error: {e}"),
            Self::EndpointClosed => f.write_str("quic endpoint worker closed"),
            Self::ConnectionClosed => f.write_str("quic connection closed"),
            Self::ReadLimitExceeded => f.write_str("stream read exceeded max_bytes limit"),
        }
    }
}

impl std::error::Error for TokioQuicError {}

impl From<EndpointError> for TokioQuicError {
    fn from(value: EndpointError) -> Self {
        Self::Endpoint(value)
    }
}

/// Async Tokio handle to a running QUIC endpoint worker thread.
#[derive(Clone)]
pub struct QuicEndpoint {
    local_addr: SocketAddr,
    cmd_tx: CmdTx,
    accept_rx: Arc<Mutex<mpsc::Receiver<QuicConnection>>>,
}

impl fmt::Debug for QuicEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicEndpoint")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl QuicEndpoint {
    /// Starts a Tokio-compatible QUIC server endpoint on a dedicated completion-first I/O thread.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError::Endpoint`] if binding fails.
    pub fn server(
        config: EndpointConfig,
        server_tls: ServerConfig,
    ) -> Result<Self, TokioQuicError> {
        let (local_addr, cmd_tx, accept_rx) =
            spawn_endpoint_thread(config, Some(server_tls), None)?;
        Ok(Self {
            local_addr,
            cmd_tx,
            accept_rx: Arc::new(Mutex::new(accept_rx)),
        })
    }

    /// Starts a Tokio-compatible QUIC client endpoint on a dedicated completion-first I/O thread.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError::Endpoint`] if binding fails.
    pub fn client(
        config: EndpointConfig,
        client_tls: ClientConfig,
    ) -> Result<Self, TokioQuicError> {
        let (local_addr, cmd_tx, accept_rx) =
            spawn_endpoint_thread(config, None, Some(client_tls))?;
        Ok(Self {
            local_addr,
            cmd_tx,
            accept_rx: Arc::new(Mutex::new(accept_rx)),
        })
    }

    /// Returns the local UDP socket address bound by the endpoint.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accepts the next incoming TLS-established client [`QuicConnection`].
    pub async fn accept(&self) -> Option<QuicConnection> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv().await
    }

    /// Connects asynchronously to `remote` with TLS SNI `server_name`, resolving once the TLS 1.3
    /// QUIC handshake completes.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError`] if connecting fails or the endpoint shuts down.
    pub async fn connect(
        &self,
        remote: SocketAddr,
        server_name: ServerName<'static>,
    ) -> Result<QuicConnection, TokioQuicError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Connect {
                remote,
                server_name,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)?;
        reply_rx.await.map_err(|_| TokioQuicError::EndpointClosed)?
    }

    /// Requests graceful shutdown of the background I/O worker thread.
    pub fn shutdown(&self) {
        let _ = self.cmd_tx.try_send(Command::Shutdown);
    }
}

/// Async Tokio handle to an established QUIC connection.
#[derive(Clone)]
pub struct QuicConnection {
    handle: ConnHandle,
    remote: SocketAddr,
    cmd_tx: CmdTx,
    channels: Arc<ConnChannels>,
}

impl fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnection")
            .field("handle", &self.handle)
            .field("remote", &self.remote)
            .finish()
    }
}

impl QuicConnection {
    pub(crate) fn new(
        handle: ConnHandle,
        remote: SocketAddr,
        cmd_tx: CmdTx,
        channels: Arc<ConnChannels>,
    ) -> Self {
        Self {
            handle,
            remote,
            cmd_tx,
            channels,
        }
    }

    /// Returns the underlying per-core [`ConnHandle`].
    #[must_use]
    pub const fn handle(&self) -> ConnHandle {
        self.handle
    }

    /// Returns the remote peer UDP address.
    #[must_use]
    pub const fn remote_address(&self) -> SocketAddr {
        self.remote
    }

    /// Opens a new bidirectional QUIC stream.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError`] if the connection is closed or stream limits are exhausted.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), TokioQuicError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::OpenStream {
                conn: self.handle,
                dir: StreamDirection::Bidirectional,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)?;
        let (stream_id, rx_chan) = reply_rx
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)??;
        let waker = Some(self.cmd_tx.waker());
        Ok((
            SendStream::new(self.handle, stream_id, self.cmd_tx.clone()),
            RecvStream::new(stream_id, rx_chan, waker),
        ))
    }

    /// Opens a new unidirectional outbound QUIC stream.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError`] if the connection is closed or stream limits are exhausted.
    pub async fn open_uni(&self) -> Result<SendStream, TokioQuicError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::OpenStream {
                conn: self.handle,
                dir: StreamDirection::Unidirectional,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)?;
        let (stream_id, _) = reply_rx
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)??;
        Ok(SendStream::new(self.handle, stream_id, self.cmd_tx.clone()))
    }

    /// Accepts the next peer-initiated bidirectional QUIC stream.
    pub async fn accept_bi(&self) -> Option<(SendStream, RecvStream)> {
        let mut rx = self.channels.bi_rx.lock().await;
        rx.recv().await
    }

    /// Accepts the next peer-initiated unidirectional QUIC stream.
    pub async fn accept_uni(&self) -> Option<RecvStream> {
        let mut rx = self.channels.uni_rx.lock().await;
        rx.recv().await
    }

    /// Sends an unreliable RFC 9221 `DATAGRAM` payload on this connection.
    ///
    /// # Errors
    ///
    /// Returns [`TokioQuicError`] if the datagram exceeds MTU or the connection is closed.
    pub async fn send_datagram(&self, data: Vec<u8>) -> Result<(), TokioQuicError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::SendDatagram {
                conn: self.handle,
                data,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TokioQuicError::EndpointClosed)?;
        reply_rx.await.map_err(|_| TokioQuicError::EndpointClosed)?
    }

    /// Receives the next inbound RFC 9221 `DATAGRAM` payload on this connection.
    pub async fn recv_datagram(&self) -> Option<Vec<u8>> {
        let mut rx = self.channels.dgram_rx.lock().await;
        rx.recv().await
    }

    /// Closes the connection with `error_code`.
    pub fn close(&self, error_code: VarInt) {
        let _ = self.cmd_tx.try_send(Command::Close {
            conn: self.handle,
            error_code,
        });
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    const fn assert_send<T: Send>() {}
    assert_send_sync::<QuicEndpoint>();
    assert_send_sync::<QuicConnection>();
    assert_send::<SendStream>();
    assert_send::<RecvStream>();
};
