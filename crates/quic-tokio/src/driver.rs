//! Dedicated per-core I/O worker thread bridging [`quic_uring::Endpoint`] and Tokio channels.

use std::collections::{HashMap, VecDeque};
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

const CMD_CHAN_CAP: usize = 256;
const ACCEPT_CHAN_CAP: usize = 64;
const STREAM_ACCEPT_CAP: usize = 64;
const DGRAM_CHAN_CAP: usize = 128;
const STREAM_RECV_CAP: usize = 8;

#[derive(Debug)]
struct CmdTxInner {
    tx: Option<mpsc::Sender<Command>>,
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
    pub(crate) fn waker(&self) -> IoWaker {
        self.inner.waker.clone()
    }

    pub(crate) async fn send(&self, cmd: Command) -> Result<(), mpsc::error::SendError<Command>> {
        if let Some(tx) = &self.inner.tx {
            tx.send(cmd).await?;
            self.inner.waker.wake();
            Ok(())
        } else {
            Err(mpsc::error::SendError(cmd))
        }
    }

    pub(crate) fn try_send(&self, cmd: Command) -> Result<(), mpsc::error::TrySendError<Command>> {
        if let Some(tx) = &self.inner.tx {
            tx.try_send(cmd)?;
            self.inner.waker.wake();
            Ok(())
        } else {
            Err(mpsc::error::TrySendError::Closed(cmd))
        }
    }
}

pub(crate) struct ConnChannels {
    pub(crate) bi_rx: Mutex<mpsc::Receiver<(SendStream, RecvStream)>>,
    pub(crate) uni_rx: Mutex<mpsc::Receiver<RecvStream>>,
    pub(crate) dgram_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

struct StreamRxState {
    tx: mpsc::Sender<RecvChunk>,
    pending_fin: bool,
}

struct ConnState {
    bi_tx: mpsc::Sender<(SendStream, RecvStream)>,
    uni_tx: mpsc::Sender<RecvStream>,
    dgram_tx: mpsc::Sender<Vec<u8>>,
    streams: HashMap<StreamId, StreamRxState>,
    readable_streams: VecDeque<StreamId>,
    pending_bi_accept: VecDeque<(SendStream, RecvStream)>,
    pending_uni_accept: VecDeque<RecvStream>,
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
        reply: oneshot::Sender<Result<(StreamId, mpsc::Receiver<RecvChunk>), TokioQuicError>>,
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
) -> Result<(SocketAddr, CmdTx, mpsc::Receiver<QuicConnection>), TokioQuicError> {
    let (cmd_tx_raw, mut cmd_rx) = mpsc::channel::<Command>(CMD_CHAN_CAP);
    let (accept_tx, accept_rx) = mpsc::channel::<QuicConnection>(ACCEPT_CHAN_CAP);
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
            let mut pending_accepts: VecDeque<QuicConnection> = VecDeque::new();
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
                                            let (tx, rx) = mpsc::channel(STREAM_RECV_CAP);
                                            if let Some(st) = conns.get_mut(&conn) {
                                                st.streams.insert(
                                                    sid,
                                                    StreamRxState {
                                                        tx,
                                                        pending_fin: false,
                                                    },
                                                );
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
                                if let Err(mpsc::error::TrySendError::Full(qc)) =
                                    accept_tx.try_send(qconn)
                                {
                                    pending_accepts.push_back(qc);
                                }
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
                                if !st.streams.contains_key(&stream_id) {
                                    let (stx, srx) = mpsc::channel(STREAM_RECV_CAP);
                                    let cmd_tx = CmdTx { inner };
                                    let recv =
                                        RecvStream::new(stream_id, srx, Some(cmd_tx.waker()));
                                    if stream_id.direction() == StreamDirection::Bidirectional {
                                        let send = SendStream::new(conn, stream_id, cmd_tx);
                                        if let Err(mpsc::error::TrySendError::Full(pair)) =
                                            st.bi_tx.try_send((send, recv))
                                        {
                                            st.pending_bi_accept.push_back(pair);
                                        }
                                    } else if let Err(mpsc::error::TrySendError::Full(r)) =
                                        st.uni_tx.try_send(recv)
                                    {
                                        st.pending_uni_accept.push_back(r);
                                    }
                                    st.streams.insert(
                                        stream_id,
                                        StreamRxState {
                                            tx: stx,
                                            pending_fin: false,
                                        },
                                    );
                                }
                                if !st.readable_streams.contains(&stream_id) {
                                    st.readable_streams.push_back(stream_id);
                                }
                            }
                        }
                        EndpointEvent::StreamReset {
                            conn, stream_id, ..
                        } => {
                            if let Some(st) = conns.get_mut(&conn) {
                                st.readable_streams.retain(|&id| id != stream_id);
                                if let Some(entry) = st.streams.remove(&stream_id) {
                                    let _ = entry.tx.try_send(RecvChunk::Reset);
                                }
                            }
                        }
                        EndpointEvent::DatagramReceived { conn, data } => {
                            if let Some(st) = conns.get(&conn) {
                                // RFC 9221 datagrams are unreliable; drop if bounded receiver queue is full.
                                let _ = st.dgram_tx.try_send(data);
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

                // 5. Flush parked accepts and readable streams only when bounded channel slots exist.
                while let Some(qc) = pending_accepts.pop_front() {
                    match accept_tx.try_send(qc) {
                        Ok(()) => did_work = true,
                        Err(mpsc::error::TrySendError::Full(qc)) => {
                            pending_accepts.push_front(qc);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                let mut scratch = [0u8; 16_384];
                for (&handle, st) in &mut conns {
                    while let Some(pair) = st.pending_bi_accept.pop_front() {
                        match st.bi_tx.try_send(pair) {
                            Ok(()) => did_work = true,
                            Err(mpsc::error::TrySendError::Full(p)) => {
                                st.pending_bi_accept.push_front(p);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    while let Some(r) = st.pending_uni_accept.pop_front() {
                        match st.uni_tx.try_send(r) {
                            Ok(()) => did_work = true,
                            Err(mpsc::error::TrySendError::Full(r)) => {
                                st.pending_uni_accept.push_front(r);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    let mut parked = std::mem::take(&mut st.readable_streams);
                    while let Some(stream_id) = parked.pop_front() {
                        let Some((tx, mut pending_fin)) = st
                            .streams
                            .get(&stream_id)
                            .map(|e| (e.tx.clone(), e.pending_fin))
                        else {
                            continue;
                        };
                        loop {
                            match tx.try_reserve() {
                                Ok(permit) => {
                                    if pending_fin {
                                        permit.send(RecvChunk::Fin);
                                        st.streams.remove(&stream_id);
                                        did_work = true;
                                        break;
                                    }
                                    match endpoint.read_stream(handle, stream_id, &mut scratch) {
                                        Ok((n, fin)) => {
                                            if n > 0 {
                                                permit.send(RecvChunk::Data(scratch[..n].to_vec()));
                                                did_work = true;
                                                if fin {
                                                    pending_fin = true;
                                                    if let Some(entry) =
                                                        st.streams.get_mut(&stream_id)
                                                    {
                                                        entry.pending_fin = true;
                                                    }
                                                }
                                            } else if fin {
                                                permit.send(RecvChunk::Fin);
                                                st.streams.remove(&stream_id);
                                                did_work = true;
                                                break;
                                            } else {
                                                drop(permit);
                                                break;
                                            }
                                        }
                                        Err(_) => {
                                            drop(permit);
                                            break;
                                        }
                                    }
                                }
                                Err(mpsc::error::TrySendError::Full(())) => {
                                    // Halts `read_stream` so QUIC receive window enforces flow-control backpressure.
                                    if !st.readable_streams.contains(&stream_id) {
                                        st.readable_streams.push_back(stream_id);
                                    }
                                    break;
                                }
                                Err(mpsc::error::TrySendError::Closed(())) => {
                                    st.streams.remove(&stream_id);
                                    let _ = endpoint.stop_sending(handle, stream_id, VarInt::ZERO);
                                    break;
                                }
                            }
                        }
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
    let (bi_tx, bi_rx) = mpsc::channel(STREAM_ACCEPT_CAP);
    let (uni_tx, uni_rx) = mpsc::channel(STREAM_ACCEPT_CAP);
    let (dgram_tx, dgram_rx) = mpsc::channel(DGRAM_CHAN_CAP);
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
        readable_streams: VecDeque::new(),
        pending_bi_accept: VecDeque::new(),
        pending_uni_accept: VecDeque::new(),
        pending_writes: Vec::new(),
    };
    (qconn, state)
}
