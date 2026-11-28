//! Completion-first `#![no_std]` Sans-I/O QUIC Connection engine.
//!
//! Operates directly on [`SlabPool`](quic_buf::SlabPool) buffers without heap allocations,
//! tying together pure-Rust encryption (`quic-crypto`), wire codecs, explicit state machines,
//! reliable `CRYPTO`/`STREAM` buffers with flow control, RFC 9002 recovery, per-path multipath
//! packet number spaces (`draft-ietf-quic-multipath`), and BBRv3 `SO_TXTIME` pacing.

mod ack;
mod cid_mgr;
mod config;
mod ext;
mod lifecycle;
mod queue;
mod rx;
mod rx_frame;
mod space;
mod stream_table;
mod streams;
mod timer;
mod tx;
mod tx_app;

pub use cid_mgr::MAX_PEER_RESET_TOKENS;
pub use config::{
    ConnectionConfig, ConnectionEvent, CryptoLevel, MAX_DATAGRAM_PAYLOAD, MAX_INLINE_PAYLOAD,
    StreamDelivery, TlsMode,
};

use config::{QueuedDatagram, ReceivedDatagram};
use quic_buf::{BufId, DurationNs, InstantNs};
use quic_crypto::{CipherSuite, KeySet, PacketKey, TrafficSecret, derive_initial_keys};

use crate::cc::BbrV3;
use crate::cid::ConnectionId;
use crate::connection::cid_mgr::CidManager;
use crate::connection::ext::{AckFrequencyState, InlineTokenBuf};
use crate::connection::queue::{InlineQueue, RxAckTracker};
use crate::connection::space::{AppPathSpace, SentFrameLog};
use crate::connection::stream_table::{BoundedQueue, StreamTable};
use crate::error::CoreError;
use crate::multipath::{PathContext, PathId, PathTable};
use crate::pmtud::Dplpmtud;
use crate::qlog::{ConnectionMetrics, QlogEvent};
use crate::recovery::SentPacketTracker;
use crate::state::{ConnectionState, RecvStreamState, Role, StreamId};
use crate::stream::CryptoStreams;
use crate::transport_params::TransportParameters;
use crate::varint::VarInt;

/// Maximum queued outbound datagrams in zero-`alloc` `#![no_std]` mode.
const MAX_QUEUED_TX_DGRAMS: usize = 4;

/// Maximum queued inbound datagrams in pull-buffer mode.
const MAX_QUEUED_RX_DGRAMS: usize = 2;

/// Maximum buffered discrete connection events awaiting caller polling.
const MAX_EVENTS: usize = 6;

/// Fixed in-flight tracker capacity for Initial and Handshake packet number spaces.
const MAX_INIT_HS_INFLIGHT: usize = 8;

/// Maximum queued path control items (challenges, responses, abandons).
const MAX_PATH_CTRL: usize = 4;

/// Fixed `#![no_std]` queue depth for zero-copy [`SlabPool`](quic_buf::SlabPool) datagram handles.
const MAX_POOLED_DGRAMS: usize = 32;

/// Zero-copy RFC 9221 `DATAGRAM` payload descriptor referencing an owned [`SlabPool`](quic_buf::SlabPool) slot.
///
/// Returned by [`Connection::recv_datagram_buf`] with the slot's active view already advanced and
/// truncated to the exact datagram payload (retaining QUIC header bytes as headroom for zero-copy
/// in-place re-framing and forwarding via [`Connection::send_datagram_buf`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PooledDatagram {
    /// Generational buffer handle owned by the caller until forwarded or released.
    pub buf: BufId,
    /// Active payload length in bytes.
    pub len: u16,
    /// Multipath path on which this datagram arrived.
    pub path_id: PathId,
}

/// Strict `#![no_std]` completion-first Sans-I/O QUIC Connection.
#[derive(Debug)]
pub struct Connection<const MAX_PATHS: usize = 4, const MAX_INFLIGHT: usize = 64> {
    config: ConnectionConfig,
    state: ConnectionState,
    paths: PathTable<BbrV3, MAX_PATHS>,

    // Per-encryption-level keys.
    initial_tx: KeySet,
    initial_rx: KeySet,
    zero_rtt_keys: Option<KeySet>,
    zero_rtt_max_pn: Option<u64>,
    handshake_tx: Option<KeySet>,
    handshake_rx: Option<KeySet>,
    app_suite: CipherSuite,
    app_tx_secret: Option<TrafficSecret>,
    app_rx_secret: Option<TrafficSecret>,
    app_tx: Option<KeySet>,
    app_rx: Option<KeySet>,
    app_rx_prev: Option<PacketKey>,
    app_rx_phase_first_pn: Option<u64>,
    tx_key_phase: bool,
    rx_key_phase: bool,

    // Initial (0) and Handshake (1) packet number, recovery, sent-frame, and ACK state.
    next_pn_init_hs: [u64; 2],
    sent_init_hs: [SentPacketTracker<MAX_INIT_HS_INFLIGHT>; 2],
    sent_frames_init_hs: [SentFrameLog<MAX_INIT_HS_INFLIGHT>; 2],
    rx_acks_init_hs: [RxAckTracker; 2],
    pto_probe_init_hs: [bool; 2],
    last_peer_ecn_ce_init_hs: [u64; 2],

    // Per-path 1-RTT packet number spaces (`draft-ietf-quic-multipath`).
    app_spaces: [Option<AppPathSpace<MAX_INFLIGHT>>; MAX_PATHS],

    // Reliable CRYPTO streams per encryption level (Initial, Handshake, ApplicationData).
    crypto_streams: CryptoStreams,

    // Reliable application streams and RFC 9000 §2.1/§4 flow control state.
    streams: StreamTable,
    next_local_bidi_seq: u64,
    next_local_uni_seq: u64,
    next_peer_bidi_seq: u64,
    next_peer_uni_seq: u64,
    peer_max_data: u64,
    tx_data_sent: u64,
    local_max_data: u64,
    rx_data_highest: u64,
    rx_data_consumed: u64,
    max_data_pending: bool,
    peer_max_stream_data_bidi_local: u64,
    peer_max_stream_data_bidi_remote: u64,
    peer_max_stream_data_uni: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    max_streams_bidi_pending: bool,
    max_streams_uni_pending: bool,
    data_blocked_sent: bool,
    streams_blocked_bidi_pending: bool,
    streams_blocked_bidi_sent: bool,
    streams_blocked_uni_pending: bool,
    streams_blocked_uni_sent: bool,
    peer_transport_params: Option<TransportParameters>,

    // Handshake & control signals.
    server_synthetic_initial_sent: bool,
    handshake_done_pending: bool,
    handshake_done_acked: bool,
    close_frame_pending: Option<VarInt>,

    // Outbound & inbound datagram queues and path control queues.
    datagram_queue: BoundedQueue<QueuedDatagram, MAX_QUEUED_TX_DGRAMS>,
    rx_datagrams: BoundedQueue<ReceivedDatagram, MAX_QUEUED_RX_DGRAMS>,
    tx_datagram_bufs: InlineQueue<(Option<PathId>, BufId, u16), MAX_POOLED_DGRAMS>,
    rx_datagram_bufs: InlineQueue<PooledDatagram, MAX_POOLED_DGRAMS>,
    path_challenges: InlineQueue<(PathId, [u8; 8]), MAX_PATH_CTRL>,
    path_responses: InlineQueue<(PathId, [u8; 8]), MAX_PATH_CTRL>,
    path_abandons: InlineQueue<(PathId, VarInt), MAX_PATH_CTRL>,

    // Non-dropping event delivery: coalesced control flags + explicit-backpressure discrete queue.
    pending_established: bool,
    pending_key_phase: Option<bool>,
    pending_closed: Option<VarInt>,
    pending_crypto_readable: [bool; 3],
    pending_datagram_readable: bool,
    events: InlineQueue<ConnectionEvent, MAX_EVENTS>,

    // RFC 9000 CID lifecycle, Retry/VersionNegotiation/NEW_TOKEN, DPLPMTUD, ACK_FREQUENCY, qlog/metrics.
    original_dcid: ConnectionId,
    retry_source_cid: Option<ConnectionId>,
    received_retry: bool,
    received_valid_packet: bool,
    new_token_buf: InlineTokenBuf,
    new_token_pending_tx: bool,
    cid_mgr: CidManager,
    pmtud: Dplpmtud,
    ack_freq: AckFrequencyState,
    metrics: ConnectionMetrics,
    qlog_enabled: bool,
    qlog_events: BoundedQueue<QlogEvent, 4>,
}

impl<const MAX_PATHS: usize, const MAX_INFLIGHT: usize> Connection<MAX_PATHS, MAX_INFLIGHT> {
    /// Creates a new [`Connection`] and derives RFC 9001 / RFC 9369 Initial keys.
    ///
    /// `initial_dcid` is the Client's initial Destination Connection ID (used by both client
    /// and server to derive matching Initial keys).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] or [`CoreError::CapacityExceeded`] if initialization fails.
    pub fn new(
        config: ConnectionConfig,
        initial_dcid: ConnectionId,
        now: InstantNs,
    ) -> Result<Self, CoreError> {
        let init_pair = derive_initial_keys(config.version, initial_dcid.as_slice())?;
        let (initial_tx, initial_rx) = match config.role {
            Role::Client => (init_pair.client, init_pair.server),
            Role::Server => (init_pair.server, init_pair.client),
        };

        let mut paths = PathTable::new();
        let primary_validated = matches!(config.role, Role::Client);
        let primary = PathContext::new_active(
            PathId::PRIMARY,
            BbrV3::new(config.max_datagram_size as u64, now),
            primary_validated,
        );
        paths.insert(primary)?;

        let mut app_spaces = [const { None }; MAX_PATHS];
        if MAX_PATHS > 0 {
            app_spaces[0] = Some(AppPathSpace::new(PathId::PRIMARY));
        }

        let mut crypto_streams = CryptoStreams::new();
        if matches!(config.tls_mode, TlsMode::BuiltInSynthetic)
            && matches!(config.role, Role::Client)
        {
            let _ = crypto_streams
                .initial
                .send
                .write(b"QUIC-CLIENT-HELLO", false);
        }

        let local_tp = config.local_transport_params;
        let default_peer_max_data = match config.tls_mode {
            TlsMode::BuiltInSynthetic => local_tp.initial_max_data,
            TlsMode::ExternalTls => 0,
        };
        let eff_buf_cap = config.effective_stream_buf_capacity();
        let eff_max_streams = config.effective_max_active_streams();
        let default_peer_stream_data = match config.tls_mode {
            TlsMode::BuiltInSynthetic => eff_buf_cap as u64,
            TlsMode::ExternalTls => 0,
        };
        let default_peer_streams = match config.tls_mode {
            TlsMode::BuiltInSynthetic => eff_max_streams as u64,
            TlsMode::ExternalTls => 0,
        };
        let tx_dg_cap = config.max_tx_datagrams.max(MAX_QUEUED_TX_DGRAMS);
        let rx_dg_cap = config.max_rx_datagrams.max(MAX_QUEUED_RX_DGRAMS);

        let cid_mgr = CidManager::new(config.local_cid);
        let pmtud_max = (local_tp.max_udp_payload_size as usize)
            .max(config.max_datagram_size)
            .min(1500) as u16;
        let pmtud = Dplpmtud::new(pmtud_max, config.enable_pmtud);
        let ack_freq = AckFrequencyState::new(local_tp.max_ack_delay_ms);
        let metrics = ConnectionMetrics {
            current_mtu: pmtud.current_mtu(),
            ..ConnectionMetrics::default()
        };

        Ok(Self {
            config,
            state: ConnectionState::Initial,
            paths,
            initial_tx,
            initial_rx,
            zero_rtt_keys: None,
            zero_rtt_max_pn: None,
            handshake_tx: None,
            handshake_rx: None,
            app_suite: CipherSuite::Aes128GcmSha256,
            app_tx_secret: None,
            app_rx_secret: None,
            app_tx: None,
            app_rx: None,
            app_rx_prev: None,
            app_rx_phase_first_pn: None,
            tx_key_phase: false,
            rx_key_phase: false,
            next_pn_init_hs: [0; 2],
            sent_init_hs: [SentPacketTracker::new(), SentPacketTracker::new()],
            sent_frames_init_hs: [SentFrameLog::new(), SentFrameLog::new()],
            rx_acks_init_hs: [RxAckTracker::new(); 2],
            pto_probe_init_hs: [false; 2],
            last_peer_ecn_ce_init_hs: [0; 2],
            app_spaces,
            crypto_streams,
            streams: StreamTable::new(eff_max_streams),
            next_local_bidi_seq: 0,
            next_local_uni_seq: 0,
            next_peer_bidi_seq: 0,
            next_peer_uni_seq: 0,
            peer_max_data: default_peer_max_data,
            tx_data_sent: 0,
            local_max_data: local_tp.initial_max_data,
            rx_data_highest: 0,
            rx_data_consumed: 0,
            max_data_pending: false,
            peer_max_stream_data_bidi_local: default_peer_stream_data,
            peer_max_stream_data_bidi_remote: default_peer_stream_data,
            peer_max_stream_data_uni: default_peer_stream_data,
            peer_max_streams_bidi: default_peer_streams,
            peer_max_streams_uni: default_peer_streams,
            local_max_streams_bidi: local_tp.initial_max_streams_bidi,
            local_max_streams_uni: local_tp.initial_max_streams_uni,
            max_streams_bidi_pending: false,
            max_streams_uni_pending: false,
            data_blocked_sent: false,
            streams_blocked_bidi_pending: false,
            streams_blocked_bidi_sent: false,
            streams_blocked_uni_pending: false,
            streams_blocked_uni_sent: false,
            peer_transport_params: None,
            server_synthetic_initial_sent: false,
            handshake_done_pending: false,
            handshake_done_acked: false,
            close_frame_pending: None,
            datagram_queue: BoundedQueue::new(tx_dg_cap),
            rx_datagrams: BoundedQueue::new(rx_dg_cap),
            tx_datagram_bufs: InlineQueue::new(),
            rx_datagram_bufs: InlineQueue::new(),
            path_challenges: InlineQueue::new(),
            path_responses: InlineQueue::new(),
            path_abandons: InlineQueue::new(),
            pending_established: false,
            pending_key_phase: None,
            pending_closed: None,
            pending_crypto_readable: [false; 3],
            pending_datagram_readable: false,
            events: InlineQueue::new(),
            original_dcid: initial_dcid,
            retry_source_cid: None,
            received_retry: false,
            received_valid_packet: false,
            new_token_buf: InlineTokenBuf::empty(),
            new_token_pending_tx: false,
            cid_mgr,
            pmtud,
            ack_freq,
            metrics,
            qlog_enabled: false,
            qlog_events: BoundedQueue::new(128),
        })
    }

    /// Returns the effective maximum RFC 9221 `DATAGRAM` payload length for this connection.
    #[must_use]
    pub const fn max_datagram_payload(&self) -> usize {
        self.config.effective_max_datagram_payload()
    }

    /// Returns the effective per-stream sliding buffer capacity for this connection.
    #[must_use]
    pub const fn stream_buf_capacity(&self) -> usize {
        self.config.effective_stream_buf_capacity()
    }

    /// Returns the active [`ConnectionConfig`].
    #[must_use]
    pub const fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// Returns the current explicit [`ConnectionState`].
    #[must_use]
    pub const fn state(&self) -> ConnectionState {
        self.state
    }

    /// Returns the endpoint [`Role`].
    #[must_use]
    pub const fn role(&self) -> Role {
        self.config.role
    }

    /// Returns an immutable reference to the multipath [`PathTable`].
    #[must_use]
    pub const fn paths(&self) -> &PathTable<BbrV3, MAX_PATHS> {
        &self.paths
    }

    /// Returns the active 1-RTT transmit key phase bit.
    #[must_use]
    pub const fn key_phase(&self) -> bool {
        self.tx_key_phase
    }

    /// Returns the negotiated peer [`TransportParameters`], if installed by the TLS layer.
    #[must_use]
    pub const fn peer_transport_params(&self) -> Option<&TransportParameters> {
        self.peer_transport_params.as_ref()
    }

    /// Updates the remote Destination Connection ID (e.g., when a client learns the server's
    /// chosen Source Connection ID from the first server Initial packet).
    pub fn set_remote_cid(&mut self, cid: ConnectionId) {
        self.config.remote_cid = cid;
    }

    /// Initiates graceful connection closure by scheduling a `CONNECTION_CLOSE` frame.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidStateTransition`] if already closed.
    pub fn close(&mut self, error_code: VarInt, now: InstantNs) -> Result<(), CoreError> {
        let rto = self
            .paths
            .get(PathId::PRIMARY)
            .map_or(DurationNs::from_millis(300), |p| {
                DurationNs::from_nanos(p.rtt.pto(0, true).as_nanos().saturating_mul(3))
            });
        self.state
            .begin_closing(error_code, now.saturating_add(rto))?;
        self.close_frame_pending = Some(error_code);
        Ok(())
    }

    /// Pops the next application-observable [`ConnectionEvent`].
    ///
    /// Control/state events are coalesced and never dropped; in [`StreamDelivery::EventChunks`]
    /// mode, ordered `STREAM` chunks are lazily pulled directly from each stream's reassembly
    /// buffer so bursty receive traffic never overflows the event queue.
    pub fn poll_event(&mut self) -> Option<ConnectionEvent> {
        if self.pending_established {
            self.pending_established = false;
            return Some(ConnectionEvent::Established);
        }

        for level in [
            CryptoLevel::Initial,
            CryptoLevel::Handshake,
            CryptoLevel::ApplicationData,
        ] {
            if self.pending_crypto_readable[level.index()] {
                self.pending_crypto_readable[level.index()] = false;
                return Some(ConnectionEvent::CryptoReadable(level));
            }
        }

        if let Some(kp) = self.pending_key_phase.take() {
            return Some(ConnectionEvent::KeyPhaseUpdated { key_phase: kp });
        }

        if let Some(ev) = self.events.pop() {
            return Some(ev);
        }

        if self.pending_datagram_readable {
            self.pending_datagram_readable = false;
            return Some(ConnectionEvent::DatagramReadable);
        }

        // Deliver ordered stream data or coalesced readable notifications.
        match self.config.stream_delivery {
            StreamDelivery::EventChunks => {
                let mut produced = None;
                let mut consumed_delta = 0u64;
                for slot in self.streams.as_mut_slice() {
                    let Some(st) = slot else {
                        continue;
                    };
                    let has_bytes = st.recv.contiguous_readable_len() > 0;
                    let fin_only = !has_bytes && st.recv.is_fin_ready() && !st.fin_emitted;
                    if !has_bytes && !fin_only {
                        continue;
                    }
                    let offset = st.recv.read_offset();
                    let mut payload = [0u8; MAX_INLINE_PAYLOAD];
                    let (len, fin) = st.recv.read(&mut payload);
                    if len > 0 {
                        st.maybe_replenish_recv_window();
                        consumed_delta = len as u64;
                    }
                    if fin {
                        st.fin_emitted = true;
                        if matches!(st.recv_state, RecvStreamState::SizeKnown { .. }) {
                            let _ = st.recv_state.on_all_data_received();
                        }
                        if matches!(st.recv_state, RecvStreamState::DataRecvd { .. }) {
                            let _ = st.recv_state.on_all_data_read();
                        }
                    }
                    produced = Some(ConnectionEvent::StreamDataReceived {
                        stream_id: st.id,
                        offset,
                        fin,
                        payload,
                        len,
                    });
                    break;
                }
                if consumed_delta > 0 {
                    self.on_conn_data_consumed(consumed_delta);
                }
                if produced.is_some() {
                    self.reclaim_closed_streams();
                    return produced;
                }
            }
            StreamDelivery::PullBuffer => {
                for slot in self.streams.as_mut_slice() {
                    let Some(st) = slot else {
                        continue;
                    };
                    let ready = st.recv.contiguous_readable_len() > 0
                        || (st.recv.is_fin_ready() && !st.fin_emitted);
                    if ready && !st.readable_notified {
                        st.readable_notified = true;
                        return Some(ConnectionEvent::StreamReadable(st.id));
                    }
                }
            }
        }

        if let Some(error_code) = self.pending_closed.take() {
            return Some(ConnectionEvent::Closed { error_code });
        }

        None
    }

    /// Returns the remaining discrete event queue headroom before backpressure triggers.
    #[must_use]
    pub const fn event_queue_remaining(&self) -> usize {
        self.events.remaining_capacity()
    }

    /// Iterates over all active streams that currently have contiguous unread bytes or an
    /// unobserved `FIN`, independent of [`Self::poll_event`].
    pub fn readable_streams(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.streams.iter().flatten().filter_map(|st| {
            let ready = st.recv.contiguous_readable_len() > 0
                || (st.recv.is_fin_ready() && !st.fin_emitted);
            ready.then_some(st.id)
        })
    }

    // --- Internal helpers shared by `rx` and `tx` ---

    fn push_discrete_event(&mut self, ev: ConnectionEvent) -> Result<(), CoreError> {
        self.events.push(ev).map_err(|_| CoreError::EventQueueFull)
    }

    fn ensure_app_space(
        &mut self,
        path_id: PathId,
    ) -> Result<&mut AppPathSpace<MAX_INFLIGHT>, CoreError> {
        if let Some(idx) = self
            .app_spaces
            .iter()
            .position(|s| s.as_ref().is_some_and(|sp| sp.path_id == path_id))
        {
            return self.app_spaces[idx].as_mut().ok_or(CoreError::UnknownPath);
        }
        let free_idx = self
            .app_spaces
            .iter()
            .position(Option::is_none)
            .ok_or(CoreError::CapacityExceeded)?;
        self.app_spaces[free_idx] = Some(AppPathSpace::new(path_id));
        self.app_spaces[free_idx]
            .as_mut()
            .ok_or(CoreError::CapacityExceeded)
    }

    fn app_space(&self, path_id: PathId) -> Option<&AppPathSpace<MAX_INFLIGHT>> {
        self.app_spaces
            .iter()
            .flatten()
            .find(|sp| sp.path_id == path_id)
    }

    fn app_space_mut(&mut self, path_id: PathId) -> Option<&mut AppPathSpace<MAX_INFLIGHT>> {
        self.app_spaces
            .iter_mut()
            .flatten()
            .find(|sp| sp.path_id == path_id)
    }
}
