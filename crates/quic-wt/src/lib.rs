//! Sans-I/O WebTransport over HTTP/3 (`draft-ietf-webtrans-http3`, RFC 9220, RFC 9297)
//! integrated directly with [`quic-h3`](quic_h3) and [`quic-core`](quic_core).
//!
//! Supports:
//! - Extended `CONNECT` (`:protocol = webtransport`) session negotiation.
//! - WebTransport bidirectional streams (`0x41 || session_id`) and unidirectional streams
//!   (`0x54 || session_id`).
//! - Unreliable WebTransport datagrams directly over RFC 9297 HTTP/3 Datagrams (`quarter_stream_id`).
//! - `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) and `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) capsules.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;

use quic_core::{BufWriter, Connection, CoreError, StreamDirection, StreamId, VarInt};
use quic_h3::{
    Capsule, H3Connection, H3Error, H3Event, H3Settings, Header, STREAM_TYPE_WEBTRANSPORT_UNI,
    WT_BIDI_SIGNAL,
};

/// Capsule type for `CLOSE_WEBTRANSPORT_SESSION` (`draft-ietf-webtrans-http3`).
pub const CAPSULE_CLOSE_WEBTRANSPORT_SESSION: u64 = 0x2843;

/// Capsule type for `DRAIN_WEBTRANSPORT_SESSION` (`draft-ietf-webtrans-http3`).
pub const CAPSULE_DRAIN_WEBTRANSPORT_SESSION: u64 = 0x78ae;

/// Errors returned by WebTransport over HTTP/3 operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WtError {
    /// Underlying HTTP/3 error.
    H3(H3Error),
    /// Underlying QUIC transport error.
    Transport(CoreError),
    /// Referenced WebTransport session is unknown or not open.
    UnknownSession,
    /// Invalid or malformed WebTransport capsule payload.
    InvalidCapsule,
}

impl From<H3Error> for WtError {
    fn from(value: H3Error) -> Self {
        Self::H3(value)
    }
}

impl From<CoreError> for WtError {
    fn from(value: CoreError) -> Self {
        Self::Transport(value)
    }
}

impl fmt::Display for WtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::H3(e) => write!(f, "http/3 error: {e}"),
            Self::Transport(e) => write!(f, "quic error: {e}"),
            Self::UnknownSession => f.write_str("unknown webtransport session"),
            Self::InvalidCapsule => f.write_str("invalid webtransport capsule"),
        }
    }
}

impl core::error::Error for WtError {}

/// WebTransport session identifier (identical to its HTTP/3 Extended CONNECT stream ID).
pub type SessionId = StreamId;

/// Events emitted by [`WebTransportEndpoint::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WtEvent {
    /// Server received an incoming Extended CONNECT request for WebTransport.
    SessionRequest {
        /// Session identifier (CONNECT stream ID).
        session_id: SessionId,
        /// Requested `:authority`.
        authority: Vec<u8>,
        /// Requested `:path`.
        path: Vec<u8>,
    },
    /// Client's WebTransport session was accepted (`200 OK`).
    SessionEstablished(SessionId),
    /// Peer opened a WebTransport bidirectional stream associated with `session_id`.
    BidiStreamOpened {
        /// Owning session ID.
        session_id: SessionId,
        /// Newly opened QUIC bidirectional stream ID.
        stream_id: StreamId,
    },
    /// Peer opened a WebTransport unidirectional stream associated with `session_id`.
    UniStreamOpened {
        /// Owning session ID.
        session_id: SessionId,
        /// Newly opened QUIC unidirectional stream ID.
        stream_id: StreamId,
    },
    /// Received an unreliable WebTransport datagram on `session_id`.
    DatagramReceived {
        /// Owning session ID.
        session_id: SessionId,
        /// Datagram payload bytes.
        payload: Vec<u8>,
    },
    /// Peer sent `DRAIN_WEBTRANSPORT_SESSION` capsule.
    SessionDraining(SessionId),
    /// Peer sent `CLOSE_WEBTRANSPORT_SESSION` capsule.
    SessionClosed {
        /// Closed session ID.
        session_id: SessionId,
        /// Application 32-bit error code.
        error_code: u32,
        /// UTF-8 reason message bytes.
        reason: Vec<u8>,
    },
}

/// Sans-I/O WebTransport over HTTP/3 endpoint directly owning an [`H3Connection`].
#[derive(Debug)]
pub struct WebTransportEndpoint {
    h3: H3Connection,
    active_sessions: BTreeMap<SessionId, Vec<u8>>,
    wt_stream_rx_prefix: BTreeMap<StreamId, (Vec<u8>, bool)>,
    events: VecDeque<WtEvent>,
}

impl WebTransportEndpoint {
    /// Creates a new WebTransport endpoint with HTTP/3 Extended CONNECT, Datagrams, and
    /// WebTransport settings enabled.
    #[must_use]
    pub fn new() -> Self {
        let settings = H3Settings {
            enable_connect_protocol: true,
            h3_datagram: true,
            enable_webtransport: true,
            webtransport_max_sessions: 4,
            ..H3Settings::default()
        };
        Self {
            h3: H3Connection::new(settings),
            active_sessions: BTreeMap::new(),
            wt_stream_rx_prefix: BTreeMap::new(),
            events: VecDeque::new(),
        }
    }

    /// Returns a reference to the underlying [`H3Connection`].
    #[must_use]
    pub const fn h3(&self) -> &H3Connection {
        &self.h3
    }

    /// Initiates a client WebTransport session via Extended CONNECT (`:protocol = webtransport`).
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if stream opening or header encoding fails.
    pub fn connect<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        authority: &[u8],
        path: &[u8],
    ) -> Result<SessionId, WtError> {
        let headers = [
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"webtransport"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", authority),
            Header::new(b":path", path),
            Header::new(b"sec-webtransport-http3-draft02", b"1"),
        ];
        let sid = self.h3.send_request(conn, &headers, false)?;
        self.active_sessions.insert(sid, Vec::new());
        Ok(sid)
    }

    /// Accepts an incoming server WebTransport session request with HTTP `200 OK`.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if response encoding fails.
    pub fn accept_session<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        session_id: SessionId,
    ) -> Result<(), WtError> {
        let headers = [
            Header::new(b":status", b"200"),
            Header::new(b"sec-webtransport-http3-draft", b"draft02"),
        ];
        self.h3.send_headers(conn, session_id, &headers, false)?;
        self.active_sessions.insert(session_id, Vec::new());
        Ok(())
    }

    /// Opens a new WebTransport bidirectional stream (`0x41 || session_id`) directly on `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if `session_id` is unknown or stream creation fails.
    pub fn open_bidi_stream<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        session_id: SessionId,
    ) -> Result<StreamId, WtError> {
        if !self.active_sessions.contains_key(&session_id) {
            return Err(WtError::UnknownSession);
        }
        let sid = conn.open_stream(StreamDirection::Bidirectional)?;
        self.h3.register_webtransport_stream(sid, session_id, true);
        let mut hdr = Vec::new();
        push_varint(&mut hdr, WT_BIDI_SIGNAL)?;
        push_varint(&mut hdr, session_id.as_u64())?;
        self.h3.queue_raw_write(sid, &hdr, false);
        self.h3.flush_writes(conn)?;
        Ok(sid)
    }

    /// Opens a new WebTransport unidirectional stream (`0x54 || session_id`) directly on `conn`.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if `session_id` is unknown or stream creation fails.
    pub fn open_uni_stream<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        session_id: SessionId,
    ) -> Result<StreamId, WtError> {
        if !self.active_sessions.contains_key(&session_id) {
            return Err(WtError::UnknownSession);
        }
        let sid = conn.open_stream(StreamDirection::Unidirectional)?;
        self.h3.register_webtransport_stream(sid, session_id, false);
        let mut hdr = Vec::new();
        push_varint(&mut hdr, STREAM_TYPE_WEBTRANSPORT_UNI)?;
        push_varint(&mut hdr, session_id.as_u64())?;
        self.h3.queue_raw_write(sid, &hdr, false);
        self.h3.flush_writes(conn)?;
        Ok(sid)
    }

    /// Writes payload bytes directly onto an opened WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] on QUIC stream write error.
    pub fn write_stream<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        data: &[u8],
        fin: bool,
    ) -> Result<(), WtError> {
        self.h3.queue_raw_write(stream_id, data, fin);
        self.h3.flush_writes(conn)?;
        Ok(())
    }

    /// Reads payload bytes from a WebTransport stream (draining any initial bytes buffered
    /// immediately after the WebTransport stream header, then pulling directly from `conn`).
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if reading from `conn` fails.
    pub fn read_stream<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        dst: &mut [u8],
    ) -> Result<(usize, bool), WtError> {
        let mut written = 0usize;
        let mut prefix_fin_complete = false;
        if let Some((prefix, fin)) = self.wt_stream_rx_prefix.get_mut(&stream_id) {
            if !prefix.is_empty() {
                let take = prefix.len().min(dst.len());
                dst[..take].copy_from_slice(&prefix[..take]);
                prefix.drain(..take);
                written += take;
            }
            if *fin && prefix.is_empty() {
                prefix_fin_complete = true;
            } else if written == dst.len() && !dst.is_empty() {
                return Ok((written, false));
            }
        }
        if prefix_fin_complete {
            self.wt_stream_rx_prefix.remove(&stream_id);
            return Ok((written, true));
        }
        match conn.read_stream(stream_id, &mut dst[written..]) {
            Ok((n, fin)) => Ok((written + n, fin)),
            Err(CoreError::InvalidStreamId) if written > 0 => Ok((written, false)),
            Err(e) => Err(WtError::Transport(e)),
        }
    }

    /// Sends an unreliable WebTransport datagram on `session_id` via RFC 9297 H3 Datagrams.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if `session_id` is unknown or datagram transmission fails.
    pub fn send_datagram<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        session_id: SessionId,
        payload: &[u8],
    ) -> Result<(), WtError> {
        if !self.active_sessions.contains_key(&session_id) {
            return Err(WtError::UnknownSession);
        }
        self.h3.send_datagram(conn, session_id, payload)?;
        Ok(())
    }

    /// Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule (`0x2843`) and finishes the CONNECT stream.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] if `session_id` is unknown or capsule encoding fails.
    pub fn close_session<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        session_id: SessionId,
        error_code: u32,
        reason: &[u8],
    ) -> Result<(), WtError> {
        if !self.active_sessions.contains_key(&session_id) {
            return Err(WtError::UnknownSession);
        }
        let mut val = Vec::with_capacity(4 + reason.len());
        val.extend_from_slice(&error_code.to_be_bytes());
        val.extend_from_slice(reason);
        let cap = Capsule {
            capsule_type: CAPSULE_CLOSE_WEBTRANSPORT_SESSION,
            value: val,
        };
        let mut wire = Vec::new();
        cap.encode(&mut wire)?;
        self.h3.send_data(conn, session_id, &wire, true)?;
        self.active_sessions.remove(&session_id);
        Ok(())
    }

    /// Drives the underlying HTTP/3 engine and translates WebTransport events into [`WtEvent`]s.
    ///
    /// # Errors
    ///
    /// Returns [`WtError`] on HTTP/3 or capsule protocol violation.
    pub fn poll<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), WtError> {
        self.h3.poll(conn)?;
        while let Some(ev) = self.h3.poll_event() {
            match ev {
                H3Event::Headers {
                    stream_id, headers, ..
                } => {
                    let method = find_header(&headers, b":method");
                    let protocol = find_header(&headers, b":protocol");
                    let status = find_header(&headers, b":status");
                    if method == Some(b"CONNECT".as_slice())
                        && protocol == Some(b"webtransport".as_slice())
                    {
                        let authority = find_header(&headers, b":authority")
                            .unwrap_or_default()
                            .to_vec();
                        let path = find_header(&headers, b":path").unwrap_or(b"/").to_vec();
                        self.events.push_back(WtEvent::SessionRequest {
                            session_id: stream_id,
                            authority,
                            path,
                        });
                    } else if status == Some(b"200".as_slice())
                        && self.active_sessions.contains_key(&stream_id)
                    {
                        self.events
                            .push_back(WtEvent::SessionEstablished(stream_id));
                    }
                }
                H3Event::Data {
                    stream_id, data, ..
                } => {
                    if let Some(buf) = self.active_sessions.get_mut(&stream_id) {
                        buf.extend_from_slice(&data);
                        while !buf.is_empty() {
                            match Capsule::decode(buf) {
                                Ok((cap, consumed)) => {
                                    buf.drain(..consumed);
                                    match cap.capsule_type {
                                        CAPSULE_DRAIN_WEBTRANSPORT_SESSION => {
                                            self.events
                                                .push_back(WtEvent::SessionDraining(stream_id));
                                        }
                                        CAPSULE_CLOSE_WEBTRANSPORT_SESSION => {
                                            if cap.value.len() < 4 {
                                                return Err(WtError::InvalidCapsule);
                                            }
                                            let code = u32::from_be_bytes([
                                                cap.value[0],
                                                cap.value[1],
                                                cap.value[2],
                                                cap.value[3],
                                            ]);
                                            let reason = cap.value[4..].to_vec();
                                            self.events.push_back(WtEvent::SessionClosed {
                                                session_id: stream_id,
                                                error_code: code,
                                                reason,
                                            });
                                        }
                                        _ => {}
                                    }
                                }
                                Err(H3Error::Incomplete) => break,
                                Err(e) => return Err(WtError::H3(e)),
                            }
                        }
                    }
                }
                H3Event::Datagram { stream_id, payload } => {
                    if self.active_sessions.contains_key(&stream_id) {
                        self.events.push_back(WtEvent::DatagramReceived {
                            session_id: stream_id,
                            payload,
                        });
                    }
                }
                H3Event::WebTransportBidiStream {
                    stream_id,
                    session_id,
                } => {
                    if !self.active_sessions.contains_key(&session_id) {
                        return Err(WtError::UnknownSession);
                    }
                    let buffered = self.h3.take_webtransport_buffered(stream_id);
                    if !buffered.0.is_empty() || buffered.1 {
                        self.wt_stream_rx_prefix.insert(stream_id, buffered);
                    }
                    self.events.push_back(WtEvent::BidiStreamOpened {
                        session_id,
                        stream_id,
                    });
                }
                H3Event::WebTransportUniStream {
                    stream_id,
                    session_id,
                } => {
                    if !self.active_sessions.contains_key(&session_id) {
                        return Err(WtError::UnknownSession);
                    }
                    let buffered = self.h3.take_webtransport_buffered(stream_id);
                    if !buffered.0.is_empty() || buffered.1 {
                        self.wt_stream_rx_prefix.insert(stream_id, buffered);
                    }
                    self.events.push_back(WtEvent::UniStreamOpened {
                        session_id,
                        stream_id,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Pops the next queued [`WtEvent`].
    pub fn poll_event(&mut self) -> Option<WtEvent> {
        self.events.pop_front()
    }
}

impl Default for WebTransportEndpoint {
    fn default() -> Self {
        Self::new()
    }
}

fn find_header<'a>(headers: &'a [Header], name: &[u8]) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|h| h.name.as_slice() == name)
        .map(|h| h.value.as_slice())
}

fn push_varint(out: &mut Vec<u8>, v: u64) -> Result<(), WtError> {
    let vi = VarInt::try_from_u64(v)?;
    let mut tmp = [0u8; 8];
    let mut w = BufWriter::new(&mut tmp);
    w.write_varint(vi)?;
    let n = w.written();
    out.extend_from_slice(&tmp[..n]);
    Ok(())
}
