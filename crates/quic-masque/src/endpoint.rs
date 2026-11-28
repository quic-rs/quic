//! Sans-I/O MASQUE endpoint managing CONNECT-UDP (RFC 9298) and CONNECT-IP (RFC 9484) tunnels.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use quic_core::{Connection, StreamId};
use quic_h3::{Capsule, H3Connection, H3Error, H3Event, H3Settings, Header};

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
/// tunnels directly over [`H3Connection`] and [`quic_core::Connection`].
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
