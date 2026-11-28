//! Dedicated per-core I/O worker thread bridging [`quic_uring::Endpoint`] and Tokio channels.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use quic_core::{StreamDirection, StreamId, VarInt};
use quic_tls_rustls::{ClientConfig, ServerConfig, ServerName};
use quic_uring::{ConnHandle, Endpoint, EndpointConfig, EndpointEvent, IoWaker, monotonic_now_ns};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::stream::{RecvChunk, RecvStream, SendStream};
use crate::{QuicConnection, TokioQuicError};

#[derive(Debug)]
struct CmdTxInner {
    tx: Option<mpsc::UnboundedSender<Command>>,
    waker: IoWaker,
}

impl Drop for CmdTxInner {
    fn drop(&mut self) {
        // Drop the channel sender BEFORE waking the worker so `cmd_rx.try_recv()` immediately
        // observes `TryRecvError::Disconnected` upon wakeup.
        self.tx = None;
        self.waker.wake();
    }
}

/// Command channel sender paired with an [`IoWaker`] so every Tokio command (and final handle
/// drop) wakes a blocked Linux `io_uring` worker immediately without polling delay.
#[derive(Debug, Clone)]
pub(crate) struct CmdTx {
    inner: Arc<CmdTxInner>,
}

impl CmdTx {
    pub(crate) fn send(&self, cmd: Command) -> Result<(), mpsc::error::SendError<Command>> {
        if let Some(tx) = &self.inner.tx {
            tx.send(cmd)?;
            self.inner.waker.wake();
            Ok(())
        } else {
            Err(mpsc::error::SendError(cmd))
        }
    }
}

pub(crate) struct ConnChannels {
    pub(crate) bi_rx: Mutex<mpsc::UnboundedReceiver<(SendStream, RecvStream)>>,
    pub(crate) uni_rx: Mutex<mpsc::UnboundedReceiver<RecvStream>>,
    pub(crate) dgram_rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

struct ConnState {
    bi_tx: mpsc::UnboundedSender<(SendStream, RecvStream)>,
    uni_tx: mpsc::UnboundedSender<RecvStream>,
    dgram_tx: mpsc::UnboundedSender<Vec<u8>>,
    streams: HashMap<StreamId, mpsc::UnboundedSender<RecvChunk>>,
    pending_writes: Vec<PendingWrite>,
}

struct PendingWrite {
    stream_id: StreamId,
    data: Vec<u8>,
    offset: usize,
    fin: bool,
    reply: oneshot::Sender<Result<usize, TokioQuicError>>,
}

pub(crate) enum Command {
    Connect {
        remote: SocketAddr,
        server_name: ServerName<'static>,
        reply: oneshot::Sender<Result<QuicConnection, TokioQuicError>>,
    },
    OpenStream {
        conn: ConnHandle,
        dir: StreamDirection,
        reply:
            oneshot::Sender<Result<(StreamId, mpsc::UnboundedReceiver<RecvChunk>), TokioQuicError>>,
    },
    WriteStream {
        conn: ConnHandle,
        stream_id: StreamId,
        data: Vec<u8>,
        fin: bool,
        reply: oneshot::Sender<Result<usize, TokioQuicError>>,
    },
    SendDatagram {
        conn: ConnHandle,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), TokioQuicError>>,
    },
    Close {
        conn: ConnHandle,
        error_code: VarInt,
    },
    Shutdown,
}

pub(crate) fn spawn_endpoint_thread(
    config: EndpointConfig,
    server_tls: Option<ServerConfig>,
    client_tls: Option<ClientConfig>,
) -> Result<(SocketAddr, CmdTx, mpsc::UnboundedReceiver<QuicConnection>), TokioQuicError> {
    let (cmd_tx_raw, mut cmd_rx) = mpsc::unbounded_channel::<Command>();
    let (accept_tx, accept_rx) = mpsc::unbounded_channel::<QuicConnection>();
    let (init_tx, init_rx) =
        std::sync::mpsc::sync_channel::<Result<(SocketAddr, CmdTx), TokioQuicError>>(1);

    thread::Builder::new()
        .name("quic-tokio-io".to_string())
        .spawn(move || {
            let endpoint_res: Result<Endpoint<128, 2048>, _> = match (server_tls, client_tls) {
                (Some(s), Some(c)) => Endpoint::bind_dual(config, s, c),
                (Some(s), None) => Endpoint::bind_server(config, s),
                (None, Some(c)) => Endpoint::bind_client(config, c),
                (None, None) => Err(quic_uring::EndpointError::MissingTlsConfig),
            };

            let mut endpoint = match endpoint_res {
                Ok(ep) => ep,
                Err(e) => {
                    let _ = init_tx.send(Err(TokioQuicError::Endpoint(e)));
                    return;
                }
            };

            let waker = endpoint.waker();
            let blocking_wait = waker.is_active();
            // Hold only a weak reference inside the worker thread so dropping all user handles
            // (`QuicEndpoint`, `QuicConnection`, `SendStream`) drops `CmdTxInner`, disconnects
            // `cmd_rx`, and wakes the `eventfd` so the worker exits immediately.
            let cmd_tx_inner = Arc::new(CmdTxInner {
                tx: Some(cmd_tx_raw),
                waker,
            });
            let cmd_tx_weak = Arc::downgrade(&cmd_tx_inner);
            if init_tx
                .send(Ok((
                    endpoint.local_addr(),
                    CmdTx {
                        inner: cmd_tx_inner,
                    },
                )))
                .is_err()
            {
                return;
            }

            let mut conns: HashMap<ConnHandle, ConnState> = HashMap::new();
            let mut pending_connects: HashMap<
                ConnHandle,
                (
                    SocketAddr,
                    oneshot::Sender<Result<QuicConnection, TokioQuicError>>,
                ),
            > = HashMap::new();
            let mut idle_wait = false;

            loop {
                if idle_wait {
                    let wait_dur = match endpoint.next_timeout() {
                        Some(dl) => {
                            let now = monotonic_now_ns();
                            if dl <= now {
                                Some(Duration::ZERO)
                            } else {
                                Some(Duration::from_nanos(dl.as_nanos() - now.as_nanos()))
                            }
                        }
                        None => None,
                    };
                    if wait_dur != Some(Duration::ZERO) {
                        if blocking_wait {
                            let _ = endpoint.drive_wait(wait_dur);
                        } else {
                            let sleep_for = wait_dur.map_or(Duration::from_micros(200), |d| {
                                d.min(Duration::from_micros(200))
                            });
                            thread::sleep(sleep_for);
                        }
                    }
                    idle_wait = false;
                }

                // Clear any wakeup consumed by `drive_wait` before draining `cmd_rx`; any wakeup
                // harvested later during step 3 will set `woken` and prevent sleeping before the
                // next `cmd_rx` drain (zero lost-wakeup guarantee).
                let _ = endpoint.take_woken();
                let mut did_work = false;

                // 1. Drain commands from Tokio tasks.
                let mut shutdown = false;
                loop {
                    match cmd_rx.try_recv() {
                        Ok(cmd) => {
                            did_work = true;
                            match cmd {
                                Command::Connect {
                                    remote,
                                    server_name,
                                    reply,
                                } => match endpoint.connect(remote, server_name) {
                                    Ok(handle) => {
                                        pending_connects.insert(handle, (remote, reply));
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(TokioQuicError::Endpoint(e)));
                                    }
                                },
                                Command::OpenStream { conn, dir, reply } => {
                                    match endpoint.open_stream(conn, dir) {
                                        Ok(sid) => {
                                            let (tx, rx) = mpsc::unbounded_channel();
                                            if let Some(st) = conns.get_mut(&conn) {
                                                st.streams.insert(sid, tx);
                                            }
                                            let _ = reply.send(Ok((sid, rx)));
                                        }
                                        Err(e) => {
                                            let _ = reply.send(Err(TokioQuicError::Endpoint(e)));
                                        }
                                    }
                                }
                                Command::WriteStream {
                                    conn,
                                    stream_id,
                                    data,
                                    fin,
                                    reply,
                                } => {
                                    if let Some(st) = conns.get_mut(&conn) {
                                        st.pending_writes.push(PendingWrite {
                                            stream_id,
                                            data,
                                            offset: 0,
                                            fin,
                                            reply,
                                        });
                                    } else {
                                        let _ = reply.send(Err(TokioQuicError::ConnectionClosed));
                                    }
                                }
                                Command::SendDatagram { conn, data, reply } => {
                                    let res = endpoint
                                        .send_datagram(conn, &data)
                                        .map_err(TokioQuicError::Endpoint);
                                    let _ = reply.send(res);
                                }
                                Command::Close { conn, error_code } => {
                                    let _ = endpoint.close_connection(conn, error_code);
                                }
                                Command::Shutdown => {
                                    shutdown = true;
                                    break;
                                }
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            shutdown = true;
                            break;
                        }
                    }
                }
                if shutdown {
                    break;
                }

                // 2. Pump pending writes respecting strict per-stream FIFO ordering and sliding-window backpressure.
                let handles: Vec<ConnHandle> = conns.keys().copied().collect();
                for handle in handles {
                    if let Some(st) = conns.get_mut(&handle) {
                        let mut blocked_streams: Vec<StreamId> = Vec::new();
                        let mut i = 0;
                        while i < st.pending_writes.len() {
                            let sid = st.pending_writes[i].stream_id;
                            if blocked_streams.contains(&sid) {
                                i += 1;
                                continue;
                            }
                            let pw = &mut st.pending_writes[i];
                            let rem = &pw.data[pw.offset..];
                            match endpoint.stream_write(handle, pw.stream_id, rem, pw.fin) {
                                Ok(written) => {
                                    if written > 0 {
                                        did_work = true;
                                    }
                                    pw.offset += written;
                                    let done = pw.offset >= pw.data.len()
                                        && (!pw.fin || written == rem.len());
                                    if done {
                                        did_work = true;
                                        let finished = st.pending_writes.remove(i);
                                        let _ = finished.reply.send(Ok(finished.offset));
                                    } else {
                                        blocked_streams.push(sid);
                                        i += 1;
                                    }
                                }
                                Err(e) => {
                                    did_work = true;
                                    let failed = st.pending_writes.remove(i);
                                    let _ = failed.reply.send(Err(TokioQuicError::Endpoint(e)));
                                }
                            }
                        }
                    }
                }

                // 3. Drive per-core Endpoint I/O & timers.
                let io_count = endpoint.drive().unwrap_or(0);

                // 4. Dispatch EndpointEvents to Tokio channels.
                while let Some(ev) = endpoint.poll_event() {
                    did_work = true;
                    match ev {
                        EndpointEvent::Accepted { conn, remote } => {
                            if let Some(inner) = cmd_tx_weak.upgrade() {
                                let (qconn, state) =
                                    make_conn_channels(conn, remote, CmdTx { inner });
                                conns.insert(conn, state);
                                let _ = accept_tx.send(qconn);
                            }
                        }
                        EndpointEvent::Connected { conn } => {
                            if let Some((remote, reply)) = pending_connects.remove(&conn) {
                                if let Some(inner) = cmd_tx_weak.upgrade() {
                                    let (qconn, state) =
                                        make_conn_channels(conn, remote, CmdTx { inner });
                                    conns.insert(conn, state);
                                    let _ = reply.send(Ok(qconn));
                                } else {
                                    let _ = reply.send(Err(TokioQuicError::EndpointClosed));
                                }
                            }
                        }
                        EndpointEvent::StreamReadable { conn, stream_id } => {
                            if let Some(st) = conns.get_mut(&conn) {
                                let Some(inner) = cmd_tx_weak.upgrade() else {
                                    continue;
                                };
                                let tx = st
                                    .streams
                                    .entry(stream_id)
                                    .or_insert_with(|| {
                                        let (stx, srx) = mpsc::unbounded_channel();
                                        let recv = RecvStream::new(stream_id, srx);
                                        if stream_id.direction() == StreamDirection::Bidirectional {
                                            let send =
                                                SendStream::new(conn, stream_id, CmdTx { inner });
                                            let _ = st.bi_tx.send((send, recv));
                                        } else {
                                            let _ = st.uni_tx.send(recv);
                                        }
                                        stx
                                    })
                                    .clone();

                                if tx.is_closed() {
                                    st.streams.remove(&stream_id);
                                    let _ = endpoint.stop_sending(conn, stream_id, VarInt::ZERO);
                                    continue;
                                }

                                let mut scratch = [0u8; 16_384];
                                let mut remove_stream = false;
                                loop {
                                    match endpoint.read_stream(conn, stream_id, &mut scratch) {
                                        Ok((n, fin)) => {
                                            if n > 0
                                                && tx
                                                    .send(RecvChunk::Data(scratch[..n].to_vec()))
                                                    .is_err()
                                            {
                                                remove_stream = true;
                                                let _ = endpoint.stop_sending(
                                                    conn,
                                                    stream_id,
                                                    VarInt::ZERO,
                                                );
                                                break;
                                            }
                                            if fin {
                                                let _ = tx.send(RecvChunk::Fin);
                                                remove_stream = true;
                                                break;
                                            }
                                            if n == 0 {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                if remove_stream {
                                    st.streams.remove(&stream_id);
                                }
                            }
                        }
                        EndpointEvent::StreamReset {
                            conn, stream_id, ..
                        } => {
                            if let Some(st) = conns.get_mut(&conn)
                                && let Some(tx) = st.streams.remove(&stream_id)
                            {
                                let _ = tx.send(RecvChunk::Reset);
                            }
                        }
                        EndpointEvent::DatagramReceived { conn, data } => {
                            if let Some(st) = conns.get(&conn) {
                                let _ = st.dgram_tx.send(data);
                            }
                        }
                        EndpointEvent::Closed { conn, .. } => {
                            if let Some((_, reply)) = pending_connects.remove(&conn) {
                                let _ = reply.send(Err(TokioQuicError::ConnectionClosed));
                            }
                            if let Some(st) = conns.remove(&conn) {
                                for pw in st.pending_writes {
                                    let _ = pw.reply.send(Err(TokioQuicError::ConnectionClosed));
                                }
                            }
                        }
                        _ => {}
                    }
                }

                if endpoint.take_woken() {
                    did_work = true;
                }
                if io_count == 0 && !did_work {
                    idle_wait = true;
                }
            }
        })
        .map_err(|_| TokioQuicError::EndpointClosed)?;

    let (local_addr, cmd_tx) = init_rx
        .recv()
        .map_err(|_| TokioQuicError::EndpointClosed)??;
    Ok((local_addr, cmd_tx, accept_rx))
}

fn make_conn_channels(
    conn: ConnHandle,
    remote: SocketAddr,
    cmd_tx: CmdTx,
) -> (QuicConnection, ConnState) {
    let (bi_tx, bi_rx) = mpsc::unbounded_channel();
    let (uni_tx, uni_rx) = mpsc::unbounded_channel();
    let (dgram_tx, dgram_rx) = mpsc::unbounded_channel();
    let channels = Arc::new(ConnChannels {
        bi_rx: Mutex::new(bi_rx),
        uni_rx: Mutex::new(uni_rx),
        dgram_rx: Mutex::new(dgram_rx),
    });
    let qconn = QuicConnection::new(conn, remote, cmd_tx, channels);
    let state = ConnState {
        bi_tx,
        uni_tx,
        dgram_tx,
        streams: HashMap::new(),
        pending_writes: Vec::new(),
    };
    (qconn, state)
}
