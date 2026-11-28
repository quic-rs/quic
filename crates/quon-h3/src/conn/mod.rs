//! Sans-I/O HTTP/3 connection engine directly driving [`quon_core::Connection`].

mod rx;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use quon_core::{BufWriter, Connection, ConnectionEvent, Role, StreamDirection, StreamId, VarInt};

use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{
    H3Frame, H3Settings, STREAM_TYPE_CONTROL, STREAM_TYPE_QPACK_DECODER, STREAM_TYPE_QPACK_ENCODER,
    encode_h3_datagram,
};
use crate::priority::Priority;
use crate::qpack::{QpackDecoder, QpackEncoder};

/// An HTTP/3 header field name/value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Lowercase ASCII header field name (or `:pseudo-header`).
    pub name: Vec<u8>,
    /// Header field value bytes.
    pub value: Vec<u8>,
}

impl Header {
    /// Creates a new [`Header`] from byte slices.
    #[must_use]
    pub fn new(name: &[u8], value: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            value: value.to_vec(),
        }
    }
}

/// Application-observable HTTP/3 events produced by [`H3Connection::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum H3Event {
    /// Peer advertised its HTTP/3 [`H3Settings`] on its control stream.
    SettingsReceived(H3Settings),
    /// Decoded `HEADERS` frame on request/CONNECT stream `stream_id`.
    Headers {
        /// Request/CONNECT bidirectional stream ID.
        stream_id: StreamId,
        /// Decoded HTTP headers.
        headers: Vec<Header>,
        /// Whether the peer closed the stream with `FIN`.
        fin: bool,
    },
    /// Decoded trailing `HEADERS` frame (HTTP Trailers) on `stream_id` (RFC 9114 §4.1).
    Trailers {
        /// Request/response bidirectional stream ID.
        stream_id: StreamId,
        /// Decoded trailing HTTP header fields.
        headers: Vec<Header>,
        /// Whether the peer closed the stream with `FIN`.
        fin: bool,
    },
    /// Received an RFC 9218 `PRIORITY_UPDATE` frame on the peer's control stream.
    PriorityUpdate {
        /// Target request stream ID.
        stream_id: StreamId,
        /// Updated RFC 9218 priority parameters.
        priority: Priority,
    },
    /// Decoded `DATA` frame payload on `stream_id`.
    Data {
        /// Request/CONNECT bidirectional stream ID.
        stream_id: StreamId,
        /// Payload bytes.
        data: Vec<u8>,
        /// Whether `FIN` was reached after this frame.
        fin: bool,
    },
    /// Stream `stream_id` reached clean `FIN` after prior frames.
    Finished(StreamId),
    /// Decoded RFC 9297 HTTP/3 Datagram associated with CONNECT stream `stream_id`.
    Datagram {
        /// Target bidirectional stream ID (`quarter_stream_id * 4`).
        stream_id: StreamId,
        /// Datagram payload after the Quarter Stream ID prefix.
        payload: Vec<u8>,
    },
    /// Incoming WebTransport unidirectional stream (`0x54`) bound to `session_id`.
    WebTransportUniStream {
        /// Newly opened unidirectional stream ID.
        stream_id: StreamId,
        /// Owning WebTransport CONNECT session stream ID.
        session_id: StreamId,
    },
    /// Incoming WebTransport bidirectional stream (`0x41` signal) bound to `session_id`.
    WebTransportBidiStream {
        /// Newly opened bidirectional stream ID.
        stream_id: StreamId,
        /// Owning WebTransport CONNECT session stream ID.
        session_id: StreamId,
    },
    /// Peer sent `GOAWAY` with the last processed stream/push ID.
    GoAway(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UniStreamRole {
    Unknown,
    Control { settings_received: bool },
    QpackEncoder,
    QpackDecoder,
    WebTransport { session_id: StreamId },
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BidiStreamKind {
    Unknown,
    HttpRequest,
    WebTransport { session_id: StreamId },
}

#[derive(Debug, Default)]
struct StreamBuffer {
    rx: Vec<u8>,
    fin_received: bool,
    headers_received: bool,
    blocked_headers: VecDeque<(Vec<u8>, bool)>,
    tx: VecDeque<u8>,
    tx_fin: bool,
}

/// Sans-I/O HTTP/3 connection engine directly owning HTTP/3 framing, QPACK, RFC 9297 datagrams,
/// and WebTransport stream demultiplexing on top of [`quon_core::Connection`].
#[derive(Debug)]
pub struct H3Connection {
    local_settings: H3Settings,
    peer_settings: Option<H3Settings>,
    initialized: bool,
    control_tx_stream: Option<StreamId>,
    qpack_enc_tx_stream: Option<StreamId>,
    qpack_dec_tx_stream: Option<StreamId>,
    qpack_encoder: QpackEncoder,
    qpack_decoder: QpackDecoder,
    peer_control_stream: Option<StreamId>,
    peer_qpack_enc_stream: Option<StreamId>,
    peer_qpack_dec_stream: Option<StreamId>,
    uni_roles: BTreeMap<StreamId, UniStreamRole>,
    bidi_kinds: BTreeMap<StreamId, BidiStreamKind>,
    streams: BTreeMap<StreamId, StreamBuffer>,
    stream_priorities: BTreeMap<StreamId, Priority>,
    events: VecDeque<H3Event>,
}

impl H3Connection {
    /// Creates a new Sans-I/O HTTP/3 connection with `local_settings`.
    #[must_use]
    pub fn new(local_settings: H3Settings) -> Self {
        Self {
            local_settings,
            peer_settings: None,
            initialized: false,
            control_tx_stream: None,
            qpack_enc_tx_stream: None,
            qpack_dec_tx_stream: None,
            qpack_encoder: QpackEncoder::new(local_settings.qpack_max_table_capacity as usize),
            qpack_decoder: QpackDecoder::new(local_settings.qpack_max_table_capacity as usize),
            peer_control_stream: None,
            peer_qpack_enc_stream: None,
            peer_qpack_dec_stream: None,
            uni_roles: BTreeMap::new(),
            bidi_kinds: BTreeMap::new(),
            streams: BTreeMap::new(),
            stream_priorities: BTreeMap::new(),
            events: VecDeque::new(),
        }
    }

    /// Returns the QPACK encoder's current dynamic table insert count.
    #[must_use]
    pub const fn qpack_encoder_insert_count(&self) -> u64 {
        self.qpack_encoder.insert_count()
    }

    /// Returns the QPACK encoder's `Known Received Count` acknowledged by the peer's decoder stream.
    #[must_use]
    pub const fn qpack_encoder_known_received_count(&self) -> u64 {
        self.qpack_encoder.known_received_count()
    }

    /// Returns the QPACK decoder's current dynamic table insert count.
    #[must_use]
    pub const fn qpack_decoder_insert_count(&self) -> u64 {
        self.qpack_decoder.insert_count()
    }

    /// Returns the effective RFC 9218 [`Priority`] for `stream_id` (or default `u=3, i=false`).
    #[must_use]
    pub fn stream_priority(&self, stream_id: StreamId) -> Priority {
        self.stream_priorities
            .get(&stream_id)
            .copied()
            .unwrap_or_default()
    }

    /// Returns peer's advertised [`H3Settings`], once received on the peer's control stream.
    #[must_use]
    pub const fn peer_settings(&self) -> Option<&H3Settings> {
        self.peer_settings.as_ref()
    }

    /// Ensures the local HTTP/3 Control unidirectional stream (and QPACK streams when dynamic
    /// table capacity is non-zero) are opened and `SETTINGS` is queued on `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] if stream opening or frame encoding fails.
    pub fn ensure_initialized<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), H3Error> {
        if self.initialized {
            return Ok(());
        }
        let ctrl_sid = conn.open_stream(StreamDirection::Unidirectional)?;
        let mut wire = Vec::new();
        write_varint_vec(&mut wire, STREAM_TYPE_CONTROL)?;
        H3Frame::Settings(self.local_settings).encode(&mut wire)?;
        self.queue_raw_write(ctrl_sid, &wire, false);
        self.control_tx_stream = Some(ctrl_sid);

        if self.local_settings.qpack_max_table_capacity > 0 {
            let enc_sid = conn.open_stream(StreamDirection::Unidirectional)?;
            let mut enc_hdr = Vec::new();
            write_varint_vec(&mut enc_hdr, STREAM_TYPE_QPACK_ENCODER)?;
            self.queue_raw_write(enc_sid, &enc_hdr, false);
            self.qpack_enc_tx_stream = Some(enc_sid);

            let dec_sid = conn.open_stream(StreamDirection::Unidirectional)?;
            let mut dec_hdr = Vec::new();
            write_varint_vec(&mut dec_hdr, STREAM_TYPE_QPACK_DECODER)?;
            self.queue_raw_write(dec_sid, &dec_hdr, false);
            self.qpack_dec_tx_stream = Some(dec_sid);
        }

        self.initialized = true;
        self.flush_writes(conn)?;
        Ok(())
    }

    /// Opens a new client HTTP/3 request (or Extended CONNECT) bidirectional stream and queues
    /// its QPACK-encoded `HEADERS` frame.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] if stream opening or header encoding fails.
    pub fn send_request<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        headers: &[Header],
        fin: bool,
    ) -> Result<StreamId, H3Error> {
        self.ensure_initialized(conn)?;
        let sid = conn.open_stream(StreamDirection::Bidirectional)?;
        self.bidi_kinds.insert(sid, BidiStreamKind::HttpRequest);
        self.send_headers(conn, sid, headers, fin)?;
        Ok(sid)
    }

    /// Encodes and queues a `HEADERS` frame on an existing bidirectional stream `stream_id`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on frame encoding or QUIC write error.
    pub fn send_headers<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        headers: &[Header],
        fin: bool,
    ) -> Result<(), H3Error> {
        self.ensure_initialized(conn)?;
        let (qpack, enc_insts) = if self.qpack_enc_tx_stream.is_some() {
            self.qpack_encoder
                .encode_field_section_dynamic(stream_id.as_u64(), headers)
        } else {
            (self.qpack_encoder.encode_field_section(headers), Vec::new())
        };
        if !enc_insts.is_empty()
            && let Some(enc_sid) = self.qpack_enc_tx_stream
        {
            self.queue_raw_write(enc_sid, &enc_insts, false);
        }
        let mut wire = Vec::new();
        H3Frame::Headers(qpack).encode(&mut wire)?;
        self.queue_raw_write(stream_id, &wire, fin);
        self.flush_writes(conn)?;
        Ok(())
    }

    /// Encodes and queues HTTP trailing headers (RFC 9114 §4.1 Trailers) on `stream_id` with `FIN`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on frame encoding or QUIC write error.
    pub fn send_trailers<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        trailers: &[Header],
    ) -> Result<(), H3Error> {
        self.send_headers(conn, stream_id, trailers, true)
    }

    /// Sends an RFC 9218 `PRIORITY_UPDATE` frame for request stream `stream_id` on our control stream.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] if control stream initialization or encoding fails.
    pub fn send_priority_update<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        priority: Priority,
    ) -> Result<(), H3Error> {
        self.ensure_initialized(conn)?;
        self.stream_priorities.insert(stream_id, priority);
        let Some(ctrl_sid) = self.control_tx_stream else {
            return Err(H3Error::Protocol(H3ErrorCode::InternalError));
        };
        let mut wire = Vec::new();
        H3Frame::PriorityUpdate {
            prioritized_element_id: stream_id.as_u64(),
            priority_field_value: priority.to_field_value().into_bytes(),
            is_push: false,
        }
        .encode(&mut wire)?;
        self.queue_raw_write(ctrl_sid, &wire, false);
        self.flush_writes(conn)?;
        Ok(())
    }

    /// Encodes and queues an HTTP/3 `DATA` frame on `stream_id`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on frame encoding or QUIC write error.
    pub fn send_data<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<(), H3Error> {
        let mut wire = Vec::new();
        if !data.is_empty() {
            H3Frame::Data(data.to_vec()).encode(&mut wire)?;
        }
        self.queue_raw_write(stream_id, &wire, fin);
        self.flush_writes(conn)?;
        Ok(())
    }

    /// Sends an RFC 9297 HTTP/3 Datagram associated with client-initiated bidirectional stream
    /// `stream_id` (prefixing `quarter_stream_id = stream_id / 4`).
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] if `stream_id` is not a client bidirectional stream or datagram
    /// transmission fails.
    pub fn send_datagram<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        payload: &[u8],
    ) -> Result<(), H3Error> {
        if stream_id.initiator() != Role::Client
            || stream_id.direction() != StreamDirection::Bidirectional
        {
            return Err(H3Error::Protocol(H3ErrorCode::IdError));
        }
        let qsid = stream_id.as_u64() / 4;
        let framed = encode_h3_datagram(qsid, payload)?;
        conn.send_datagram(None, &framed)?;
        Ok(())
    }

    /// Sends a `GOAWAY` frame on the local HTTP/3 control stream.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] if the control stream is unavailable or encoding fails.
    pub fn send_goaway<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        id: u64,
    ) -> Result<(), H3Error> {
        self.ensure_initialized(conn)?;
        let ctrl_sid = self
            .control_tx_stream
            .ok_or(H3Error::Protocol(H3ErrorCode::StreamCreationError))?;
        let mut wire = Vec::new();
        H3Frame::GoAway(id).encode(&mut wire)?;
        self.queue_raw_write(ctrl_sid, &wire, false);
        self.flush_writes(conn)?;
        Ok(())
    }

    /// Registers a locally-opened WebTransport stream (`stream_id`) so `H3Connection` writes its
    /// header prefix and leaves subsequent payload reads/writes directly to `quon-wt`.
    pub fn register_webtransport_stream(
        &mut self,
        stream_id: StreamId,
        session_id: StreamId,
        is_bidi: bool,
    ) {
        if is_bidi {
            self.bidi_kinds
                .insert(stream_id, BidiStreamKind::WebTransport { session_id });
        } else {
            self.uni_roles
                .insert(stream_id, UniStreamRole::WebTransport { session_id });
        }
    }

    /// Reads any buffered leftover bytes already pulled off `conn` for a WebTransport stream
    /// (bytes that arrived in the same QUIC chunk immediately after the WebTransport stream header).
    pub fn take_webtransport_buffered(&mut self, stream_id: StreamId) -> (Vec<u8>, bool) {
        if let Some(sb) = self.streams.get_mut(&stream_id) {
            let bytes = core::mem::take(&mut sb.rx);
            (bytes, sb.fin_received)
        } else {
            (Vec::new(), false)
        }
    }

    /// Polls `conn` for readable streams and datagrams, flushes pending HTTP/3 writes into
    /// `conn`'s sliding stream buffers, and parses incoming HTTP/3 frames into [`H3Event`]s.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on RFC 9114 / QPACK protocol violation.
    pub fn poll<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), H3Error> {
        if conn.state().is_established() {
            self.ensure_initialized(conn)?;
        }
        self.flush_writes(conn)?;

        // Discover readable streams directly from `conn` (resilient even if an outer loop
        // already drained `conn.poll_event()`) as well as via connection events.
        let mut readable_sids: Vec<StreamId> = conn.readable_streams().collect();
        while let Some(ev) = conn.poll_event() {
            match ev {
                ConnectionEvent::StreamReadable(sid) => {
                    if !readable_sids.contains(&sid) {
                        readable_sids.push(sid);
                    }
                }
                ConnectionEvent::DatagramReadable => {
                    self.drain_datagrams(conn)?;
                }
                ConnectionEvent::StreamReset { stream_id, .. } => {
                    let had_blocked = self.streams.get_mut(&stream_id).is_some_and(|sb| {
                        let had = !sb.blocked_headers.is_empty();
                        sb.blocked_headers.clear();
                        sb.rx.clear();
                        had
                    });
                    if had_blocked && let Some(dec_sid) = self.qpack_dec_tx_stream {
                        let cancel = QpackDecoder::encode_stream_cancellation(stream_id.as_u64());
                        self.queue_raw_write(dec_sid, &cancel, false);
                    }
                }
                _ => {}
            }
        }
        // Always drain any queued datagrams even if event was consumed earlier.
        self.drain_datagrams(conn)?;

        // Also re-check already-known streams in case sliding window delivered more data.
        let known_sids: Vec<StreamId> = self.streams.keys().copied().collect();
        for sid in known_sids {
            if !readable_sids.contains(&sid) {
                readable_sids.push(sid);
            }
        }

        let mut scratch = [0u8; 512];
        for sid in readable_sids {
            // Skip reading streams handed off to WebTransport so `quon-wt` reads them directly.
            if matches!(
                self.uni_roles.get(&sid),
                Some(UniStreamRole::WebTransport { .. })
            ) || matches!(
                self.bidi_kinds.get(&sid),
                Some(BidiStreamKind::WebTransport { .. })
            ) {
                continue;
            }

            loop {
                match conn.read_stream(sid, &mut scratch) {
                    Ok((0, false)) => break,
                    Ok((n, fin)) => {
                        let entry = self.streams.entry(sid).or_default();
                        if n > 0 {
                            entry.rx.extend_from_slice(&scratch[..n]);
                        }
                        if fin {
                            entry.fin_received = true;
                        }
                        if n == 0 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            match sid.direction() {
                StreamDirection::Unidirectional => self.process_uni_stream(sid)?,
                StreamDirection::Bidirectional => self.process_bidi_stream(sid)?,
            }
        }

        self.flush_writes(conn)?;
        Ok(())
    }

    /// Pops the next queued [`H3Event`].
    pub fn poll_event(&mut self) -> Option<H3Event> {
        self.events.pop_front()
    }

    /// Queues raw bytes onto a stream's outbound staging queue (flushed incrementally into
    /// `quon-core`'s bounded sliding stream send buffer).
    pub fn queue_raw_write(&mut self, stream_id: StreamId, data: &[u8], fin: bool) {
        let entry = self.streams.entry(stream_id).or_default();
        entry.tx.extend(data);
        if fin {
            entry.tx_fin = true;
        }
    }

    /// Flushes staged outbound bytes into `conn.stream_write`.
    ///
    /// # Errors
    ///
    /// Returns [`H3Error`] on transport stream write failure.
    pub fn flush_writes<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), H3Error> {
        let sids: Vec<StreamId> = self.streams.keys().copied().collect();
        for sid in sids {
            let Some(sb) = self.streams.get_mut(&sid) else {
                continue;
            };
            while !sb.tx.is_empty() || sb.tx_fin {
                let (head, tail) = sb.tx.as_slices();
                if head.is_empty() && !tail.is_empty() {
                    sb.tx.make_contiguous();
                    continue;
                }
                let head_len = head.len();
                let is_last_chunk = tail.is_empty();
                let send_fin = sb.tx_fin && is_last_chunk;
                let written = conn.stream_write(sid, head, send_fin)?;
                if written > 0 {
                    sb.tx.drain(..written);
                }
                if send_fin && written == head_len {
                    sb.tx_fin = false;
                }
                if written == 0 {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn write_varint_vec(out: &mut Vec<u8>, v: u64) -> Result<(), H3Error> {
    let vi = VarInt::try_from_u64(v)?;
    let mut tmp = [0u8; 8];
    let mut w = BufWriter::new(&mut tmp);
    w.write_varint(vi)?;
    let n = w.written();
    out.extend_from_slice(&tmp[..n]);
    Ok(())
}
