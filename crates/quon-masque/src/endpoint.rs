//! Sans-I/O MASQUE endpoint managing CONNECT-UDP (RFC 9298) and CONNECT-IP (RFC 9484) tunnels.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use quon_buf::{BufId, SlabPool};
use quon_core::varint::{BufReader, BufWriter, VarInt};
use quon_core::{Connection, Role, StreamDirection, StreamId};
use quon_h3::{Capsule, H3Connection, H3Error, H3Event, H3Settings, Header};

use crate::codec::{
    CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, CAPSULE_DATAGRAM, CAPSULE_ROUTE_ADVERTISEMENT,
    CONTEXT_ID_RAW, IpAddressEntry, IpRouteEntry, decode_address_capsule, decode_context_payload,
    decode_route_capsule, encode_context_payload, format_connect_udp_path,
};
use crate::{MasqueError, MasqueProtocol};

/// Application-observable MASQUE events emitted by [`MasqueEndpoint::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MasqueEvent {
    /// Server received an incoming CONNECT-UDP or CONNECT-IP request.
    TunnelRequest {
        /// Tunnel CONNECT stream ID.
        stream_id: StreamId,
        /// Requested MASQUE protocol (`ConnectUdp` or `ConnectIp`).
        protocol: MasqueProtocol,
        /// Requested `:authority`.
        authority: Vec<u8>,
        /// Requested `:path`.
        path: Vec<u8>,
    },
    /// Client's MASQUE tunnel request was accepted (`200 OK`).
    TunnelEstablished {
        /// Tunnel CONNECT stream ID.
        stream_id: StreamId,
        /// Negotiated protocol.
        protocol: MasqueProtocol,
    },
    /// Received a proxied UDP payload (CONNECT-UDP) or raw IP packet (CONNECT-IP) over HTTP/3
    /// Datagrams or `DATAGRAM` capsule fallback.
    PacketReceived {
        /// Tunnel stream ID.
        stream_id: StreamId,
        /// Tunnel protocol.
        protocol: MasqueProtocol,
        /// Raw UDP payload or IP packet bytes (with Context ID `0` stripped).
        payload: Vec<u8>,
    },
    /// Received RFC 9484 `ADDRESS_ASSIGN` capsule entries on a CONNECT-IP tunnel.
    AddressAssign {
        /// Tunnel stream ID.
        stream_id: StreamId,
        /// Assigned IP prefixes.
        entries: Vec<IpAddressEntry>,
    },
    /// Received RFC 9484 `ADDRESS_REQUEST` capsule entries on a CONNECT-IP tunnel.
    AddressRequest {
        /// Tunnel stream ID.
        stream_id: StreamId,
        /// Requested IP prefixes.
        entries: Vec<IpAddressEntry>,
    },
    /// Received RFC 9484 `ROUTE_ADVERTISEMENT` capsule entries on a CONNECT-IP tunnel.
    RouteAdvertisement {
        /// Tunnel stream ID.
        stream_id: StreamId,
        /// Advertised IP routes.
        routes: Vec<IpRouteEntry>,
    },
}

#[derive(Debug)]
struct TunnelState {
    protocol: MasqueProtocol,
    capsule_rx: Vec<u8>,
}

/// Sans-I/O MASQUE endpoint handling both CONNECT-UDP (RFC 9298) and CONNECT-IP (RFC 9484)
/// tunnels directly over [`H3Connection`] and [`quon_core::Connection`].
#[derive(Debug)]
pub struct MasqueEndpoint {
    h3: H3Connection,
    tunnels: BTreeMap<StreamId, TunnelState>,
    events: VecDeque<MasqueEvent>,
}

impl MasqueEndpoint {
    /// Creates a new MASQUE endpoint with Extended CONNECT and HTTP/3 Datagrams enabled.
    #[must_use]
    pub fn new() -> Self {
        let settings = H3Settings {
            enable_connect_protocol: true,
            h3_datagram: true,
            enable_webtransport: false,
            webtransport_max_sessions: 0,
            ..H3Settings::default()
        };
        Self {
            h3: H3Connection::new(settings),
            tunnels: BTreeMap::new(),
            events: VecDeque::new(),
        }
    }

    /// Initiates a CONNECT-UDP (RFC 9298) tunnel to `target_host:target_port` via `proxy_authority`.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if request encoding or stream opening fails.
    pub fn connect_udp<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        proxy_authority: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<StreamId, MasqueError> {
        let path = format_connect_udp_path(target_host, target_port);
        let headers = [
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"connect-udp"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", proxy_authority.as_bytes()),
            Header::new(b":path", path.as_bytes()),
            Header::new(b"capsule-protocol", b"?1"),
        ];
        let sid = self.h3.send_request(conn, &headers, false)?;
        self.tunnels.insert(
            sid,
            TunnelState {
                protocol: MasqueProtocol::ConnectUdp,
                capsule_rx: Vec::new(),
            },
        );
        Ok(sid)
    }

    /// Initiates a CONNECT-IP (RFC 9484) IP tunnel at `path` (e.g., `"/.well-known/masque/ip/*/*/"`).
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if request encoding or stream opening fails.
    pub fn connect_ip<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        proxy_authority: &str,
        path: &str,
    ) -> Result<StreamId, MasqueError> {
        let headers = [
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"connect-ip"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", proxy_authority.as_bytes()),
            Header::new(b":path", path.as_bytes()),
            Header::new(b"capsule-protocol", b"?1"),
        ];
        let sid = self.h3.send_request(conn, &headers, false)?;
        self.tunnels.insert(
            sid,
            TunnelState {
                protocol: MasqueProtocol::ConnectIp,
                capsule_rx: Vec::new(),
            },
        );
        Ok(sid)
    }

    /// Accepts an incoming CONNECT-UDP or CONNECT-IP tunnel request with HTTP `200 OK` and
    /// `Capsule-Protocol: ?1`.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if response encoding fails.
    pub fn accept_tunnel<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        protocol: MasqueProtocol,
    ) -> Result<(), MasqueError> {
        let headers = [
            Header::new(b":status", b"200"),
            Header::new(b"capsule-protocol", b"?1"),
        ];
        self.h3.send_headers(conn, stream_id, &headers, false)?;
        self.tunnels.insert(
            stream_id,
            TunnelState {
                protocol,
                capsule_rx: Vec::new(),
            },
        );
        Ok(())
    }

    /// Sends a UDP payload (CONNECT-UDP) or raw IP packet (CONNECT-IP) via RFC 9297 HTTP/3
    /// Datagrams with Context ID `0`.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if `stream_id` is unknown or datagram transmission fails.
    pub fn send_packet_datagram<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        payload: &[u8],
    ) -> Result<(), MasqueError> {
        if !self.tunnels.contains_key(&stream_id) {
            return Err(MasqueError::UnknownTunnel);
        }
        let framed = encode_context_payload(CONTEXT_ID_RAW, payload)?;
        self.h3.send_datagram(conn, stream_id, &framed)?;
        Ok(())
    }

    /// Sends a UDP payload (CONNECT-UDP) or raw IP packet (CONNECT-IP) via RFC 9297 HTTP/3
    /// Datagrams with Context ID `0`, prepending headers directly into `buf`'s [`SlabPool`]
    /// headroom and transferring ownership of `buf` to `conn` with zero payload copies.
    ///
    /// On `Err(_)`, ownership of `buf` remains with the caller with its active payload restored
    /// unchanged so retries never double-frame.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if `stream_id` is unknown, `buf` lacks headroom for the HTTP/3
    /// + MASQUE varint prefix, or datagram queueing fails.
    pub fn send_packet_datagram_zero_copy<
        const MAX_PATHS: usize,
        const MAX_INFLIGHT: usize,
        const SLOTS: usize,
        const SLOT_SIZE: usize,
    >(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        stream_id: StreamId,
        buf: BufId,
    ) -> Result<(), MasqueError> {
        let (total_len, prefix_len) =
            self.frame_datagram_in_place_with_prefix_len(pool, stream_id, buf)?;
        if let Err(e) = conn.send_datagram_buf(None, buf, total_len) {
            if let Ok(mut v) = pool.view_mut(buf) {
                let _ = v.advance(prefix_len);
            }
            return Err(e.into());
        }
        Ok(())
    }

    /// Strips the RFC 9297 HTTP/3 `quarter_stream_id` and MASQUE `Context ID` varints directly
    /// in place inside `buf` using [`SlotViewMut::advance`](quon_buf::SlotViewMut::advance)
    /// (zero payload copies), returning `(stream_id, context_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError::InvalidFormat`] on truncated varints,
    /// [`MasqueError::UnsupportedContextId`] if Context ID is non-zero, or [`MasqueError::Pool`]
    /// if `buf` is invalid.
    pub fn strip_datagram_in_place<const SLOTS: usize, const SLOT_SIZE: usize>(
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        buf: BufId,
    ) -> Result<(StreamId, u64), MasqueError> {
        let mut view = pool.view_mut(buf)?;
        let (qsid, ctx_id, header_len) = {
            let mut r = BufReader::new(view.as_slice());
            let qsid = r
                .read_varint()
                .map_err(|_| MasqueError::InvalidFormat)?
                .into_inner();
            let ctx_id = r
                .read_varint()
                .map_err(|_| MasqueError::InvalidFormat)?
                .into_inner();
            (qsid, ctx_id, r.position())
        };
        if ctx_id != CONTEXT_ID_RAW {
            return Err(MasqueError::UnsupportedContextId(ctx_id));
        }
        let stream_raw = qsid.checked_mul(4).ok_or(MasqueError::InvalidFormat)?;
        let stream_id = StreamId::from_varint(
            VarInt::try_from_u64(stream_raw).map_err(|_| MasqueError::InvalidFormat)?,
        );
        view.advance(header_len)?;
        Ok((stream_id, ctx_id))
    }

    /// Prepends the RFC 9297 HTTP/3 `quarter_stream_id` and MASQUE `Context ID = 0` varints
    /// directly into `buf`'s reserved headroom (zero payload copies), returning the new active
    /// datagram length in bytes.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError::UnknownTunnel`] if `stream_id` is not an active tunnel,
    /// [`MasqueError::InvalidFormat`] if `stream_id` is not a client bidirectional stream, or
    /// [`MasqueError::Pool`] if `buf` lacks headroom.
    pub fn frame_datagram_in_place<const SLOTS: usize, const SLOT_SIZE: usize>(
        &self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        stream_id: StreamId,
        buf: BufId,
    ) -> Result<u16, MasqueError> {
        self.frame_datagram_in_place_with_prefix_len(pool, stream_id, buf)
            .map(|(total_len, _)| total_len)
    }

    fn frame_datagram_in_place_with_prefix_len<const SLOTS: usize, const SLOT_SIZE: usize>(
        &self,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        stream_id: StreamId,
        buf: BufId,
    ) -> Result<(u16, usize), MasqueError> {
        if !self.tunnels.contains_key(&stream_id) {
            return Err(MasqueError::UnknownTunnel);
        }
        if stream_id.initiator() != Role::Client
            || stream_id.direction() != StreamDirection::Bidirectional
        {
            return Err(MasqueError::InvalidFormat);
        }
        let mut prefix = [0u8; 16];
        let prefix_len = {
            let mut w = BufWriter::new(&mut prefix);
            w.write_varint(
                VarInt::try_from_u64(stream_id.as_u64() / 4)
                    .map_err(|_| MasqueError::InvalidFormat)?,
            )
            .map_err(|_| MasqueError::InvalidFormat)?;
            w.write_varint(
                VarInt::try_from_u64(CONTEXT_ID_RAW).map_err(|_| MasqueError::InvalidFormat)?,
            )
            .map_err(|_| MasqueError::InvalidFormat)?;
            w.written()
        };
        let mut view = pool.view_mut(buf)?;
        view.prepend(&prefix[..prefix_len])?;
        let total_len = u16::try_from(view.len()).map_err(|_| MasqueError::InvalidFormat)?;
        Ok((total_len, prefix_len))
    }

    /// Forwards one zero-copy RFC 9221 `DATAGRAM` from `inbound_conn` (validated against
    /// `inbound_endpoint`'s registered tunnels) to `outbound_conn` (framed using `self`'s
    /// `outbound_stream_id`) using the **same [`BufId`]** with zero heap allocations and zero
    /// payload copies.
    ///
    /// Pops a [`PooledDatagram`](quon_core::PooledDatagram) from `inbound_conn`, strips inbound
    /// HTTP/3 + MASQUE headers in place via `advance()`, validates that the inbound stream is a
    /// registered tunnel on `inbound_endpoint`, prepends outbound headers for `outbound_stream_id`
    /// in place via `prepend()`, and enqueues the same `BufId` on `outbound_conn`. On error, `buf`
    /// is released back to `pool` automatically so slab slots never leak.
    ///
    /// Returns `Ok(Some((inbound_stream_id, buf)))` when a datagram was forwarded, or `Ok(None)`
    /// if no zero-copy datagram was pending on `inbound_conn`.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] on malformed framing, unknown tunnel, or outbound queue backpressure.
    pub fn forward_datagram_zero_copy<
        const MAX_PATHS: usize,
        const MAX_INFLIGHT: usize,
        const SLOTS: usize,
        const SLOT_SIZE: usize,
    >(
        &mut self,
        inbound_endpoint: &Self,
        inbound_conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        outbound_conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        pool: &SlabPool<SLOTS, SLOT_SIZE>,
        outbound_stream_id: StreamId,
    ) -> Result<Option<(StreamId, BufId)>, MasqueError> {
        let Some(dg) = inbound_conn.recv_datagram_buf() else {
            return Ok(None);
        };
        let res = (|| -> Result<StreamId, MasqueError> {
            let (in_stream_id, _) = Self::strip_datagram_in_place(pool, dg.buf)?;
            if !inbound_endpoint.tunnels.contains_key(&in_stream_id) {
                return Err(MasqueError::UnknownTunnel);
            }
            let new_len = self.frame_datagram_in_place(pool, outbound_stream_id, dg.buf)?;
            outbound_conn.send_datagram_buf(None, dg.buf, new_len)?;
            Ok(in_stream_id)
        })();
        match res {
            Ok(in_stream_id) => Ok(Some((in_stream_id, dg.buf))),
            Err(e) => {
                let _ = pool.release(dg.buf);
                Err(e)
            }
        }
    }

    /// Sends a UDP payload or raw IP packet via the RFC 9297 `DATAGRAM` (`0x00`) capsule
    /// fallback over the tunnel's reliable HTTP/3 `DATA` stream.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if `stream_id` is unknown or capsule encoding fails.
    pub fn send_packet_capsule<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        payload: &[u8],
    ) -> Result<(), MasqueError> {
        let framed = encode_context_payload(CONTEXT_ID_RAW, payload)?;
        self.send_capsule(
            conn,
            stream_id,
            &Capsule {
                capsule_type: CAPSULE_DATAGRAM,
                value: framed,
            },
        )
    }

    /// Sends an arbitrary RFC 9297 / RFC 9484 [`Capsule`] (`ADDRESS_ASSIGN`, `ADDRESS_REQUEST`,
    /// `ROUTE_ADVERTISEMENT`, `DATAGRAM`) on tunnel `stream_id`.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] if `stream_id` is unknown or encoding fails.
    pub fn send_capsule<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
        stream_id: StreamId,
        capsule: &Capsule,
    ) -> Result<(), MasqueError> {
        if !self.tunnels.contains_key(&stream_id) {
            return Err(MasqueError::UnknownTunnel);
        }
        let mut wire = Vec::new();
        capsule.encode(&mut wire)?;
        self.h3.send_data(conn, stream_id, &wire, false)?;
        Ok(())
    }

    /// Drives the underlying HTTP/3 engine and translates incoming MASQUE requests, datagrams,
    /// and capsules into [`MasqueEvent`]s.
    ///
    /// # Errors
    ///
    /// Returns [`MasqueError`] on HTTP/3, context ID, or capsule decoding errors.
    pub fn poll<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), MasqueError> {
        self.h3.poll(conn)?;
        while let Some(ev) = self.h3.poll_event() {
            match ev {
                H3Event::Headers {
                    stream_id, headers, ..
                } => {
                    let method = find_header(&headers, b":method");
                    let protocol = find_header(&headers, b":protocol");
                    let status = find_header(&headers, b":status");
                    if method == Some(b"CONNECT".as_slice()) {
                        let proto = match protocol {
                            Some(b"connect-udp") => Some(MasqueProtocol::ConnectUdp),
                            Some(b"connect-ip") => Some(MasqueProtocol::ConnectIp),
                            _ => None,
                        };
                        if let Some(proto) = proto {
                            self.events.push_back(MasqueEvent::TunnelRequest {
                                stream_id,
                                protocol: proto,
                                authority: find_header(&headers, b":authority")
                                    .unwrap_or_default()
                                    .to_vec(),
                                path: find_header(&headers, b":path").unwrap_or_default().to_vec(),
                            });
                        }
                    } else if status == Some(b"200".as_slice())
                        && let Some(t) = self.tunnels.get(&stream_id)
                    {
                        self.events.push_back(MasqueEvent::TunnelEstablished {
                            stream_id,
                            protocol: t.protocol,
                        });
                    }
                }
                H3Event::Datagram { stream_id, payload } => {
                    if let Some(t) = self.tunnels.get(&stream_id) {
                        let (cid, inner) = decode_context_payload(&payload)?;
                        if cid != CONTEXT_ID_RAW {
                            return Err(MasqueError::UnsupportedContextId(cid));
                        }
                        self.events.push_back(MasqueEvent::PacketReceived {
                            stream_id,
                            protocol: t.protocol,
                            payload: inner.to_vec(),
                        });
                    }
                }
                H3Event::Data {
                    stream_id, data, ..
                } => {
                    if let Some(t) = self.tunnels.get_mut(&stream_id) {
                        let protocol = t.protocol;
                        t.capsule_rx.extend_from_slice(&data);
                        while !t.capsule_rx.is_empty() {
                            match Capsule::decode(&t.capsule_rx) {
                                Ok((cap, consumed)) => {
                                    t.capsule_rx.drain(..consumed);
                                    match cap.capsule_type {
                                        CAPSULE_DATAGRAM => {
                                            let (cid, inner) = decode_context_payload(&cap.value)?;
                                            if cid != CONTEXT_ID_RAW {
                                                return Err(MasqueError::UnsupportedContextId(cid));
                                            }
                                            self.events.push_back(MasqueEvent::PacketReceived {
                                                stream_id,
                                                protocol,
                                                payload: inner.to_vec(),
                                            });
                                        }
                                        CAPSULE_ADDRESS_ASSIGN => {
                                            let entries = decode_address_capsule(&cap.value)?;
                                            self.events.push_back(MasqueEvent::AddressAssign {
                                                stream_id,
                                                entries,
                                            });
                                        }
                                        CAPSULE_ADDRESS_REQUEST => {
                                            let entries = decode_address_capsule(&cap.value)?;
                                            self.events.push_back(MasqueEvent::AddressRequest {
                                                stream_id,
                                                entries,
                                            });
                                        }
                                        CAPSULE_ROUTE_ADVERTISEMENT => {
                                            let routes = decode_route_capsule(&cap.value)?;
                                            self.events.push_back(
                                                MasqueEvent::RouteAdvertisement {
                                                    stream_id,
                                                    routes,
                                                },
                                            );
                                        }
                                        _ => {}
                                    }
                                }
                                Err(H3Error::Incomplete) => break,
                                Err(e) => return Err(MasqueError::H3(e)),
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Pops the next queued [`MasqueEvent`].
    pub fn poll_event(&mut self) -> Option<MasqueEvent> {
        self.events.pop_front()
    }
}

impl Default for MasqueEndpoint {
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
