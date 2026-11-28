//! Production multi-connection Thread-per-Core QUIC `Endpoint` runtime built on [`CoreWorker`].
//!
//! Wires together:
//! - [`CoreWorker`] zero-copy `SlabPool` + `io_uring`/IOCP/`PollUdp` socket I/O + QUIC-LB routing,
//! - Per-core `ConnectionId -> ConnHandle` lookup table (automatically updated on CID rotation/retirement),
//! - [`quon_core::Connection`] + [`quon_tls_rustls::TlsSession`] lifecycle driving,
//! - Optional stateless RFC 9000 `Retry` address validation & `VersionNegotiation`,
//! - [`TimerWheel`] for O(log N) multi-connection timeout dispatch.

mod config;
mod rx;
mod slab;
mod timer_wheel;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use quon_buf::InstantNs;
use quon_core::{
    Connection, ConnectionConfig, ConnectionEvent, ConnectionId, ConnectionMetrics,
    ConnectionState, MAX_PEER_RESET_TOKENS, RetryTokenCodec, Role, StreamDirection, StreamId,
    VarInt,
};
use quon_crypto::derive_stateless_reset_token;
use quon_tls_rustls::{ClientConfig, ServerConfig, ServerName, TlsSession};

use crate::{CoreWorker, IoCompletion, IoWaker, ThreadPerCoreConfig, monotonic_now_ns};

pub use config::{ConnHandle, ConnectionProfile, EndpointConfig, EndpointError, EndpointEvent};
use slab::ConnSlab;
pub use timer_wheel::TimerWheel;

struct ManagedConn {
    conn: Box<Connection<4, 128>>,
    tls: TlsSession,
    remote: SocketAddr,
    role: Role,
    local_cids: Vec<ConnectionId>,
    peer_reset_tokens: Vec<[u8; 16]>,
    established_notified: bool,
    closed_notified: bool,
    dirty: bool,
}

/// Single-core shared-nothing multi-connection QUIC Endpoint runtime backed by [`CoreWorker`].
pub struct Endpoint<const SLOTS: usize = 256, const SLOT_SIZE: usize = 2048> {
    config: EndpointConfig,
    worker: CoreWorker<SLOTS, SLOT_SIZE>,
    server_tls: Option<ServerConfig>,
    client_tls: Option<ClientConfig>,
    retry_codec: Option<RetryTokenCodec>,
    conns: ConnSlab<ManagedConn>,
    cid_table: HashMap<ConnectionId, ConnHandle>,
    reset_token_table: HashMap<[u8; 16], ConnHandle>,
    timer_wheel: TimerWheel<ConnHandle>,
    dirty_queue: VecDeque<ConnHandle>,
    last_drive_polled_conns: usize,
    events: VecDeque<EndpointEvent>,
    completions: Vec<IoCompletion>,
    cid_nonce: u64,
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> fmt::Debug for Endpoint<SLOTS, SLOT_SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("local_addr", &self.worker.local_addr())
            .field("core_id", &self.worker.core_id())
            .field("active_connections", &self.conns.len())
            .field("cid_entries", &self.cid_table.len())
            .finish()
    }
}

impl<const SLOTS: usize, const SLOT_SIZE: usize> Endpoint<SLOTS, SLOT_SIZE> {
    /// Binds a server-capable [`Endpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::Io`] if socket or completion-ring binding fails.
    pub fn bind_server(
        config: EndpointConfig,
        server_tls: ServerConfig,
    ) -> Result<Self, EndpointError> {
        Self::bind_internal(config, Some(server_tls), None)
    }

    /// Binds a client-capable [`Endpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::Io`] if socket or completion-ring binding fails.
    pub fn bind_client(
        config: EndpointConfig,
        client_tls: ClientConfig,
    ) -> Result<Self, EndpointError> {
        Self::bind_internal(config, None, Some(client_tls))
    }

    /// Binds a dual client+server [`Endpoint`] on a single UDP socket.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::Io`] if socket or completion-ring binding fails.
    pub fn bind_dual(
        config: EndpointConfig,
        server_tls: ServerConfig,
        client_tls: ClientConfig,
    ) -> Result<Self, EndpointError> {
        Self::bind_internal(config, Some(server_tls), Some(client_tls))
    }

    fn bind_internal(
        config: EndpointConfig,
        server_tls: Option<ServerConfig>,
        client_tls: Option<ClientConfig>,
    ) -> Result<Self, EndpointError> {
        let tpc = ThreadPerCoreConfig {
            bind_addr: config.io.bind_addr,
            num_cores: config.num_cores.max(1),
            lb_server_id_len: 2,
            attach_reuseport_bpf: config.io.reuseport && config.num_cores > 1,
        };
        let worker = CoreWorker::bind_with_io_config(
            config.core_id,
            config.io,
            tpc,
            config.lb_config.clone(),
        )?;
        let retry_codec = config
            .retry_secret
            .map(|secret| RetryTokenCodec::new(secret, 60));

        Ok(Self {
            config,
            worker,
            server_tls,
            client_tls,
            retry_codec,
            conns: ConnSlab::new(),
            cid_table: HashMap::new(),
            reset_token_table: HashMap::new(),
            timer_wheel: TimerWheel::new(),
            dirty_queue: VecDeque::new(),
            last_drive_polled_conns: 0,
            events: VecDeque::new(),
            completions: Vec::with_capacity(64),
            cid_nonce: 1,
        })
    }

    /// Returns the bound local UDP address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.worker.local_addr()
    }

    /// Returns the number of currently active connections.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.conns.len()
    }

    /// Returns the number of dirty connections processed in the most recent [`Self::drive`] tick.
    #[must_use]
    pub const fn last_drive_polled_conns(&self) -> usize {
        self.last_drive_polled_conns
    }

    fn mark_dirty(&mut self, handle: ConnHandle) {
        if let Some(mc) = self.conns.get_mut(handle)
            && !mc.dirty
        {
            mc.dirty = true;
            self.dirty_queue.push_back(handle);
        }
    }

    /// Returns a shared reference to the underlying [`CoreWorker`].
    #[must_use]
    pub const fn core_worker(&self) -> &CoreWorker<SLOTS, SLOT_SIZE> {
        &self.worker
    }

    /// Returns a thread-safe [`IoWaker`] that immediately wakes [`Endpoint::drive_wait`] when
    /// backed by Linux `io_uring` + `eventfd`.
    #[must_use]
    pub fn waker(&mut self) -> IoWaker {
        self.worker.driver_mut().waker()
    }

    /// Returns and clears whether a wakeup notification was harvested since the last check.
    pub fn take_woken(&mut self) -> bool {
        self.worker.driver_mut().take_woken()
    }

    /// Initiates a new outbound QUIC client connection to `remote` with SNI `server_name`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if no client TLS config was provided, capacity is reached, or
    /// TLS/QUIC initialization fails.
    pub fn connect(
        &mut self,
        remote: SocketAddr,
        server_name: ServerName<'static>,
    ) -> Result<ConnHandle, EndpointError> {
        let client_tls_cfg = self
            .client_tls
            .as_ref()
            .ok_or(EndpointError::MissingTlsConfig)?
            .clone();
        if self.conns.len() >= self.config.max_connections {
            return Err(EndpointError::MaxConnectionsReached);
        }

        let local_cid = self.alloc_cid();
        let initial_dcid = self.alloc_cid();
        let conn_cfg = self.build_conn_config(Role::Client, local_cid, initial_dcid, None);

        let now = monotonic_now_ns();
        let mut conn = Box::new(Connection::new(conn_cfg, initial_dcid, now)?);
        let mut tls = TlsSession::new_client(
            &client_tls_cfg,
            self.config.version,
            server_name,
            conn.config().local_transport_params,
        )?;
        tls.drive(&mut conn)?;

        let mc = ManagedConn {
            conn,
            tls,
            remote,
            role: Role::Client,
            local_cids: vec![local_cid],
            peer_reset_tokens: Vec::new(),
            established_notified: false,
            closed_notified: false,
            dirty: false,
        };
        let handle = self.conns.insert(mc);
        self.cid_table.insert(local_cid, handle);
        if let Some(mut taken) = self.conns.take_slot(handle) {
            self.sync_peer_reset_tokens(handle, &mut taken);
            let more_tx = self.flush_conn_tx(&mut taken, now);
            self.update_timer(handle, &taken);
            self.conns.put_slot(handle, taken);
            if more_tx {
                self.mark_dirty(handle);
            }
        }
        Ok(handle)
    }

    /// Runs one non-blocking tick of the per-core event loop, returning I/O completions processed.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::Io`] on fatal completion-driver errors.
    pub fn drive(&mut self) -> Result<usize, EndpointError> {
        self.drive_inner(0, None)
    }

    /// Blocks up to `wait_timeout` waiting for socket I/O or an [`IoWaker::wake`] notification
    /// (on Linux `io_uring` with an initialized waker), then drives RX, timers, TLS, and TX.
    ///
    /// On backends without blocking wakeup (`PollUdp` / non-Linux), this performs a non-blocking
    /// tick identically to [`Endpoint::drive`].
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::Io`] on fatal completion-driver errors.
    pub fn drive_wait(&mut self, wait_timeout: Option<Duration>) -> Result<usize, EndpointError> {
        let wait_min = usize::from(
            self.worker.driver_mut().supports_blocking_wait()
                && wait_timeout != Some(Duration::ZERO),
        );
        self.drive_inner(wait_min, wait_timeout)
    }

    fn drive_inner(
        &mut self,
        wait_min: usize,
        wait_timeout: Option<Duration>,
    ) -> Result<usize, EndpointError> {
        self.completions.clear();
        let n = self.worker.driver_mut().poll_completions_timeout(
            wait_min,
            wait_timeout,
            &mut self.completions,
        )?;
        let now = monotonic_now_ns();
        let drained = std::mem::take(&mut self.completions);

        for comp in &drained {
            if let IoCompletion::Rx(pkt) = *comp {
                self.handle_rx_packet(pkt.datagram, pkt.peer, now);
            }
        }
        self.completions = drained;
        self.completions.clear();

        let expired = self.timer_wheel.pop_expired(now);
        for handle in expired {
            if let Some(mc) = self.conns.get_mut(handle) {
                mc.conn.on_timeout(now);
                self.mark_dirty(handle);
            }
        }

        let mut polled_conns = 0usize;
        let batch = self.dirty_queue.len();
        for _ in 0..batch {
            let Some(handle) = self.dirty_queue.pop_front() else {
                break;
            };
            let Some(mut mc) = self.conns.take_slot(handle) else {
                continue;
            };
            mc.dirty = false;
            polled_conns += 1;
            if let Err(tls_err) = mc.tls.drive(&mut mc.conn) {
                let alert_code = match tls_err {
                    quon_tls_rustls::TlsError::Rustls { alert, .. } => alert.unwrap_or(80),
                    _ => 80,
                };
                let crypto_err = VarInt::from(0x0100u16 + u16::from(alert_code));
                let _ = mc.conn.close(crypto_err, now);
                if !mc.closed_notified {
                    mc.closed_notified = true;
                    self.events.push_back(EndpointEvent::Closed {
                        conn: handle,
                        error_code: crypto_err,
                    });
                }
            }
            self.sync_peer_reset_tokens(handle, &mut mc);
            self.drain_conn_events(handle, &mut mc);
            let more_tx = self.flush_conn_tx(&mut mc, now);
            if mc.conn.state() == ConnectionState::Closed {
                self.timer_wheel.cancel(handle);
                for cid in mc.local_cids {
                    self.cid_table.remove(&cid);
                }
                for tok in mc.peer_reset_tokens {
                    if self.reset_token_table.get(&tok) == Some(&handle) {
                        self.reset_token_table.remove(&tok);
                    }
                }
                let _ = self.conns.remove_taken(handle);
                if !mc.closed_notified {
                    self.events.push_back(EndpointEvent::Closed {
                        conn: handle,
                        error_code: VarInt::ZERO,
                    });
                }
            } else {
                self.update_timer(handle, &mc);
                self.conns.put_slot(handle, mc);
                if more_tx {
                    self.mark_dirty(handle);
                }
            }
        }
        self.last_drive_polled_conns = polled_conns;

        Ok(n)
    }

    /// Pops the next queued [`EndpointEvent`], if any.
    pub fn poll_event(&mut self) -> Option<EndpointEvent> {
        self.events.pop_front()
    }

    /// Returns the earliest scheduled timer deadline across all connections.
    #[must_use]
    pub fn next_timeout(&self) -> Option<InstantNs> {
        self.timer_wheel.next_deadline()
    }

    /// Opens a new bidirectional or unidirectional stream on `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` is unknown or stream limits are exceeded.
    pub fn open_stream(
        &mut self,
        conn: ConnHandle,
        dir: StreamDirection,
    ) -> Result<StreamId, EndpointError> {
        let sid = self
            .conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?
            .conn
            .open_stream(dir)?;
        self.mark_dirty(conn);
        Ok(sid)
    }

    /// Writes `data` (and optional `fin`) onto `stream_id`, returning accepted bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` is unknown or the stream cannot accept data.
    pub fn stream_write(
        &mut self,
        conn: ConnHandle,
        stream_id: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, EndpointError> {
        let written = self
            .conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?
            .conn
            .stream_write(stream_id, data, fin)?;
        if written > 0 || fin {
            self.mark_dirty(conn);
        }
        Ok(written)
    }

    /// Reads ordered bytes from `stream_id` into `dst`, returning `(bytes_read, fin_reached)`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` or `stream_id` is unknown.
    pub fn read_stream(
        &mut self,
        conn: ConnHandle,
        stream_id: StreamId,
        dst: &mut [u8],
    ) -> Result<(usize, bool), EndpointError> {
        let res = self
            .conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?
            .conn
            .read_stream(stream_id, dst)?;
        if res.0 > 0 || res.1 {
            self.mark_dirty(conn);
        }
        Ok(res)
    }

    /// Queues an unreliable RFC 9221 `DATAGRAM` payload on `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` is unknown or the datagram exceeds MTU/queue bounds.
    pub fn send_datagram(&mut self, conn: ConnHandle, data: &[u8]) -> Result<(), EndpointError> {
        self.conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?
            .conn
            .send_datagram(None, data)?;
        self.mark_dirty(conn);
        Ok(())
    }

    /// Requests that the peer stop sending on `stream_id` by queuing `STOP_SENDING`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` or `stream_id` is unknown.
    pub fn stop_sending(
        &mut self,
        conn: ConnHandle,
        stream_id: StreamId,
        error_code: VarInt,
    ) -> Result<(), EndpointError> {
        self.conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?
            .conn
            .stop_sending(stream_id, error_code)?;
        self.mark_dirty(conn);
        Ok(())
    }

    /// Rotates the active remote Destination Connection ID on `conn` to the next peer-issued CID.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` is unknown or no spare peer CID is available.
    pub fn rotate_peer_cid(&mut self, conn: ConnHandle) -> Result<ConnectionId, EndpointError> {
        let Some(mut mc) = self.conns.take_slot(conn) else {
            return Err(EndpointError::UnknownConnection);
        };
        let res = mc.conn.rotate_peer_cid().map_err(EndpointError::Core);
        self.sync_peer_reset_tokens(conn, &mut mc);
        self.conns.put_slot(conn, mc);
        if res.is_ok() {
            self.mark_dirty(conn);
        }
        res
    }

    /// Initiates graceful `CONNECTION_CLOSE` on `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::UnknownConnection`] if `conn` is not active.
    pub fn close_connection(
        &mut self,
        conn: ConnHandle,
        error_code: VarInt,
    ) -> Result<(), EndpointError> {
        let now = monotonic_now_ns();
        let mc = self
            .conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?;
        let _ = mc.conn.close(error_code, now);
        self.mark_dirty(conn);
        Ok(())
    }

    /// Issues an additional local CID on `conn` and registers it in the per-core CID table.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if `conn` is unknown or CID issuance fails.
    pub fn issue_connection_id(&mut self, conn: ConnHandle) -> Result<ConnectionId, EndpointError> {
        let new_cid = self.alloc_cid();
        let token =
            derive_stateless_reset_token(&self.config.stateless_reset_secret, new_cid.as_slice());
        let mc = self
            .conns
            .get_mut(conn)
            .ok_or(EndpointError::UnknownConnection)?;
        mc.conn.issue_new_connection_id(new_cid, token, 0)?;
        mc.local_cids.push(new_cid);
        self.cid_table.insert(new_cid, conn);
        self.mark_dirty(conn);
        Ok(new_cid)
    }

    /// Returns the remote UDP address of `conn`.
    #[must_use]
    pub fn peer_addr(&self, conn: ConnHandle) -> Option<SocketAddr> {
        self.conns.get(conn).map(|mc| mc.remote)
    }

    /// Returns live transport metrics for `conn`.
    #[must_use]
    pub fn connection_metrics(&self, conn: ConnHandle) -> Option<ConnectionMetrics> {
        self.conns.get(conn).map(|mc| mc.conn.metrics())
    }

    fn sync_peer_reset_tokens(&mut self, handle: ConnHandle, mc: &mut ManagedConn) {
        let mut current = [[0u8; 16]; MAX_PEER_RESET_TOKENS];
        let count = mc.conn.peer_reset_tokens(&mut current);
        let active = &current[..count];
        if mc.peer_reset_tokens.as_slice() == active {
            return;
        }
        for old in &mc.peer_reset_tokens {
            if !active.contains(old) && self.reset_token_table.get(old) == Some(&handle) {
                self.reset_token_table.remove(old);
            }
        }
        mc.peer_reset_tokens.clear();
        for &tok in active {
            mc.peer_reset_tokens.push(tok);
            // Never allow a later/untrusted connection advertising a colliding reset token to
            // hijack or subsequently delete an existing connection's table entry.
            self.reset_token_table.entry(tok).or_insert(handle);
        }
    }

    fn drain_conn_events(&mut self, handle: ConnHandle, mc: &mut ManagedConn) {
        if !mc.established_notified
            && mc.tls.is_complete()
            && mc.conn.state() == ConnectionState::Established
        {
            mc.established_notified = true;
            match mc.role {
                Role::Server => self.events.push_back(EndpointEvent::Accepted {
                    conn: handle,
                    remote: mc.remote,
                }),
                Role::Client => self
                    .events
                    .push_back(EndpointEvent::Connected { conn: handle }),
            }
        }

        while let Some(ev) = mc.conn.poll_event() {
            match ev {
                ConnectionEvent::StreamReadable(stream_id) => {
                    self.events.push_back(EndpointEvent::StreamReadable {
                        conn: handle,
                        stream_id,
                    });
                }
                ConnectionEvent::StreamReset {
                    stream_id,
                    error_code,
                } => {
                    self.events.push_back(EndpointEvent::StreamReset {
                        conn: handle,
                        stream_id,
                        error_code,
                    });
                }
                ConnectionEvent::StopSending {
                    stream_id,
                    error_code,
                } => {
                    self.events.push_back(EndpointEvent::StopSending {
                        conn: handle,
                        stream_id,
                        error_code,
                    });
                }
                ConnectionEvent::DatagramReadable => {
                    let cap = mc.conn.max_datagram_payload().max(1500);
                    let mut scratch = vec![0u8; cap];
                    while let Some((_, len)) = mc.conn.recv_datagram(&mut scratch) {
                        self.events.push_back(EndpointEvent::DatagramReceived {
                            conn: handle,
                            data: scratch[..len].to_vec(),
                        });
                    }
                }
                ConnectionEvent::LocalCidRetired { cid, .. } => {
                    self.cid_table.remove(&cid);
                    mc.local_cids.retain(|&c| c != cid);
                }
                ConnectionEvent::NewTokenReceived => {
                    if let Some(tok) = mc.conn.last_new_token() {
                        self.events.push_back(EndpointEvent::NewToken {
                            conn: handle,
                            token: tok.to_vec(),
                        });
                    }
                }
                ConnectionEvent::Closed { error_code } => {
                    mc.closed_notified = true;
                    self.events.push_back(EndpointEvent::Closed {
                        conn: handle,
                        error_code,
                    });
                }
                _ => {}
            }
        }
    }

    fn flush_conn_tx(&mut self, mc: &mut ManagedConn, now: InstantNs) -> bool {
        for _ in 0..32 {
            match mc.conn.poll_transmit(self.worker.pool(), now) {
                Ok(Some(tx)) => {
                    let buf = tx.buf;
                    if self.worker.driver_mut().submit_send(tx, mc.remote).is_err() {
                        let _ = self.worker.pool().release(buf);
                        return true;
                    }
                }
                Ok(None) | Err(_) => return false,
            }
        }
        true
    }

    fn update_timer(&mut self, handle: ConnHandle, mc: &ManagedConn) {
        if let Some(dl) = mc.conn.next_timeout() {
            self.timer_wheel.schedule(handle, dl);
        } else {
            self.timer_wheel.cancel(handle);
        }
    }

    fn build_conn_config(
        &self,
        role: Role,
        local_cid: ConnectionId,
        remote_cid: ConnectionId,
        retry_scid: Option<ConnectionId>,
    ) -> ConnectionConfig {
        let mut cfg = ConnectionConfig::new(role, self.config.version, local_cid, remote_cid)
            .with_external_tls();
        if matches!(self.config.profile, ConnectionProfile::HighThroughput) {
            cfg = cfg.with_high_throughput_profile();
        }
        if matches!(role, Role::Server) {
            cfg.local_transport_params.stateless_reset_token = Some(derive_stateless_reset_token(
                &self.config.stateless_reset_secret,
                local_cid.as_slice(),
            ));
            cfg.local_transport_params.retry_source_connection_id = retry_scid;
        }
        cfg
    }

    fn alloc_cid(&mut self) -> ConnectionId {
        let len = self.config.local_cid_len.clamp(4, 20);
        let mut bytes = [0u8; 20];
        let core_byte = (self.config.core_id & 0xff) as u8;
        // SplitMix64 mixing so every CID is distinct across connections and endpoints.
        self.cid_nonce = self.cid_nonce.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.cid_nonce ^ monotonic_now_ns().as_nanos();
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let lo = z.to_le_bytes();
        let hi = z.wrapping_mul(0x517c_c1b7_2722_0a95).to_le_bytes();
        bytes[0] = core_byte;
        for (i, b) in bytes[1..len].iter_mut().enumerate() {
            *b = if i < 8 { lo[i] } else { hi[(i - 8) % 8] };
        }
        ConnectionId::try_from_slice(&bytes[..len]).expect("clamped cid length is valid")
    }
}
