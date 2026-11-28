//! Inbound datagram demultiplexing, Initial acceptance, stateless `Retry`, and
//! `VersionNegotiation` dispatch for [`Endpoint`].

use std::net::SocketAddr;

use quic_buf::InstantNs;
use quic_core::packet::{LongHeader, LongPacketType, PacketHeader, parse_header_prefix};
use quic_core::{
    BufReader, Connection, ConnectionId, CoreError, MIN_STATELESS_RESET_LEN, Role,
    encode_retry_packet, encode_version_negotiation, parse_version_negotiation,
};
use quic_crypto::QuicVersion;
use quic_tls_rustls::TlsSession;

use super::{Endpoint, EndpointError, EndpointEvent, ManagedConn};
use crate::IoError;

impl<const SLOTS: usize, const SLOT_SIZE: usize> Endpoint<SLOTS, SLOT_SIZE> {
    pub(super) fn handle_rx_packet(
        &mut self,
        datagram: quic_buf::RxDatagram,
        peer: SocketAddr,
        now: InstantNs,
    ) {
        let (parsed, raw_version, datagram_len, vn_dcid) = {
            let Ok(view) = self.worker.pool().view(datagram.buf) else {
                let _ = self.worker.pool().release(datagram.buf);
                return;
            };
            let slice = &view[..usize::from(datagram.len).min(view.len())];
            let parsed = parse_header_prefix(slice, self.config.local_cid_len);
            let raw_version = if slice.len() >= 5 && (slice[0] & 0x80) != 0 {
                Some(u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]))
            } else {
                None
            };
            let vn_dcid = if matches!(parsed, Err(CoreError::UnsupportedVersion(0))) {
                parse_version_negotiation(slice).ok().map(|vn| vn.dcid)
            } else {
                None
            };
            (parsed, raw_version, slice.len(), vn_dcid)
        };

        let dcid = match parsed {
            Ok(PacketHeader::Long(LongHeader { dcid, .. })) => dcid,
            Ok(PacketHeader::Short(sh)) => sh.dcid,
            Err(CoreError::UnsupportedVersion(0)) => {
                // RFC 9000 §17.2.1: route incoming Version Negotiation to the owning client conn.
                if let Some(vn_dcid) = vn_dcid
                    && let Some(&handle) = self.cid_table.get(&vn_dcid)
                    && let Some(mc) = self.conns.get_mut(handle)
                {
                    let _ = mc.conn.on_rx_datagram(self.worker.pool(), datagram);
                    self.mark_dirty(handle);
                    return;
                }
                let _ = self.worker.pool().release(datagram.buf);
                return;
            }
            Err(CoreError::UnsupportedVersion(_)) => {
                if self.server_tls.is_some()
                    && raw_version.is_some_and(|v| v != 0)
                    && datagram_len >= 7
                    && let Some(raw_vn) = self
                        .worker
                        .pool()
                        .view(datagram.buf)
                        .ok()
                        .map(|view| view[..datagram_len.min(view.len())].to_vec())
                {
                    let _ = self.send_version_negotiation_for(&raw_vn, peer);
                }
                let _ = self.worker.pool().release(datagram.buf);
                return;
            }
            Err(_) => {
                let _ = self.worker.pool().release(datagram.buf);
                return;
            }
        };

        if let Some(&handle) = self.cid_table.get(&dcid)
            && let Some(mut mc) = self.conns.take_slot(handle)
        {
            // Authenticate/decrypt BEFORE accepting peer address migration to prevent
            // off-path unauthenticated connection hijacking.
            let rx_ok = mc.conn.on_rx_datagram(self.worker.pool(), datagram).is_ok();
            if rx_ok {
                self.sync_peer_reset_tokens(handle, &mut mc);
                if mc.remote != peer {
                    mc.remote = peer;
                    self.events.push_back(EndpointEvent::Migrated {
                        conn: handle,
                        remote: peer,
                    });
                }
            }
            self.conns.put_slot(handle, mc);
            if rx_ok {
                self.mark_dirty(handle);
            }
            return;
        }

        // RFC 9000 §10.3.1: Stateless Reset packets have an unpredictable prefix (not a tracked
        // DCID) and terminate with a 16-byte stateless reset token; look up in O(1).
        if matches!(parsed, Ok(PacketHeader::Short(_))) && datagram_len >= MIN_STATELESS_RESET_LEN {
            let mut reset_handle = None;
            if let Ok(view) = self.worker.pool().view(datagram.buf) {
                let slice = &view[..datagram_len.min(view.len())];
                if slice.len() >= MIN_STATELESS_RESET_LEN {
                    let mut token = [0u8; 16];
                    token.copy_from_slice(&slice[slice.len() - 16..]);
                    if let Some(&handle) = self.reset_token_table.get(&token)
                        && let Some(mc) = self.conns.get_mut(handle)
                    {
                        let _ = mc.conn.handle_possible_stateless_reset(slice, now);
                        reset_handle = Some(handle);
                    }
                }
            }
            if let Some(handle) = reset_handle {
                self.mark_dirty(handle);
            }
            let _ = self.worker.pool().release(datagram.buf);
            return;
        }

        if let Ok(PacketHeader::Long(LongHeader {
            version,
            packet_type: LongPacketType::Initial,
            dcid: client_dcid,
            scid: client_scid,
            ..
        })) = parsed
            && self.server_tls.is_some()
        {
            if let Some(retry_codec) = self.retry_codec {
                let now_secs = now.as_nanos() / 1_000_000_000;
                let verify_res = {
                    let Ok(view) = self.worker.pool().view(datagram.buf) else {
                        let _ = self.worker.pool().release(datagram.buf);
                        return;
                    };
                    let slice = &view[..datagram_len.min(view.len())];
                    let token = extract_initial_token(slice, client_dcid.len(), client_scid.len());
                    let (addr_buf, addr_len) = encode_peer_addr(peer);
                    retry_codec.verify(token, &addr_buf[..addr_len], now_secs)
                };
                match verify_res {
                    Ok(validated) => {
                        let retry_scid = validated.is_retry.then_some(client_dcid);
                        let odcid = if validated.is_retry {
                            validated.original_dcid
                        } else {
                            client_dcid
                        };
                        self.accept_initial(
                            version,
                            client_dcid,
                            odcid,
                            client_scid,
                            retry_scid,
                            datagram,
                            peer,
                            now,
                        );
                    }
                    Err(_) => {
                        let _ =
                            self.send_retry_for(version, client_dcid, client_scid, peer, now_secs);
                        let _ = self.worker.pool().release(datagram.buf);
                    }
                }
            } else {
                self.accept_initial(
                    version,
                    client_dcid,
                    client_dcid,
                    client_scid,
                    None,
                    datagram,
                    peer,
                    now,
                );
            }
            return;
        }

        let _ = self.worker.pool().release(datagram.buf);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal server Initial acceptance helper"
    )]
    fn accept_initial(
        &mut self,
        version: QuicVersion,
        initial_dcid: ConnectionId,
        original_dcid: ConnectionId,
        client_scid: ConnectionId,
        retry_scid: Option<ConnectionId>,
        datagram: quic_buf::RxDatagram,
        peer: SocketAddr,
        now: InstantNs,
    ) {
        let Some(server_tls_cfg) = self.server_tls.clone() else {
            let _ = self.worker.pool().release(datagram.buf);
            return;
        };
        if self.conns.len() >= self.config.max_connections {
            let _ = self.worker.pool().release(datagram.buf);
            return;
        }

        let local_cid = self.alloc_cid();
        let mut conn_cfg = self.build_conn_config(Role::Server, local_cid, client_scid, retry_scid);
        conn_cfg.version = version;
        conn_cfg
            .local_transport_params
            .original_destination_connection_id = Some(original_dcid);

        let Ok(conn) = Connection::new(conn_cfg, initial_dcid, now) else {
            let _ = self.worker.pool().release(datagram.buf);
            return;
        };
        let mut conn = Box::new(conn);
        let Ok(mut tls) = TlsSession::new_server(
            &server_tls_cfg,
            version,
            conn.config().local_transport_params,
        ) else {
            let _ = self.worker.pool().release(datagram.buf);
            return;
        };

        if conn.on_rx_datagram(self.worker.pool(), datagram).is_err() {
            return;
        }
        let _ = tls.drive(&mut conn);

        let mut mc = ManagedConn {
            conn,
            tls,
            remote: peer,
            role: Role::Server,
            local_cids: vec![local_cid],
            peer_reset_tokens: Vec::new(),
            established_notified: false,
            closed_notified: false,
            dirty: false,
        };
        if initial_dcid != local_cid && !self.cid_table.contains_key(&initial_dcid) {
            mc.local_cids.push(initial_dcid);
        }
        let handle = self.conns.insert(mc);
        self.cid_table.insert(local_cid, handle);
        // Also route retransmitted client Initials & 0-RTT packets addressed to `initial_dcid`
        // to this connection instead of spawning duplicate server connections.
        if initial_dcid != local_cid && !self.cid_table.contains_key(&initial_dcid) {
            self.cid_table.insert(initial_dcid, handle);
        }
        if let Some(mut taken) = self.conns.take_slot(handle) {
            self.sync_peer_reset_tokens(handle, &mut taken);
            self.drain_conn_events(handle, &mut taken);
            let more_tx = self.flush_conn_tx(&mut taken, now);
            self.update_timer(handle, &taken);
            self.conns.put_slot(handle, taken);
            if more_tx {
                self.mark_dirty(handle);
            }
        }
    }

    fn send_retry_for(
        &mut self,
        version: QuicVersion,
        original_dcid: ConnectionId,
        client_scid: ConnectionId,
        peer: SocketAddr,
        now_secs: u64,
    ) -> Result<(), EndpointError> {
        let Some(codec) = self.retry_codec else {
            return Ok(());
        };
        let retry_scid = self.alloc_cid();
        let (addr_buf, addr_len) = encode_peer_addr(peer);
        let mut token = [0u8; 64];
        let token_len = codec.issue(
            true,
            now_secs,
            &addr_buf[..addr_len],
            original_dcid,
            &mut token,
        )?;
        let buf = self.worker.pool().alloc().map_err(IoError::Pool)?;
        let write_res: Result<usize, EndpointError> = (|| {
            let mut view = self.worker.pool().view_mut(buf).map_err(IoError::Pool)?;
            let dst = view.extend_tail(256).map_err(IoError::Pool)?;
            let n = encode_retry_packet(
                dst,
                version,
                original_dcid,
                client_scid,
                retry_scid,
                &token[..token_len],
            )?;
            view.truncate(n);
            Ok(n)
        })();
        let written = match write_res {
            Ok(n) => n,
            Err(e) => {
                let _ = self.worker.pool().release(buf);
                return Err(e);
            }
        };
        let tx = quic_buf::TxDatagram {
            buf,
            len: written as u16,
            path_id: 0,
            tx_time: None,
            ecn: quic_buf::EcnCodepoint::NotEct,
        };
        if let Err(e) = self.worker.driver_mut().submit_send(tx, peer) {
            let _ = self.worker.pool().release(buf);
            return Err(e.into());
        }
        Ok(())
    }

    fn send_version_negotiation_for(
        &mut self,
        raw_pkt: &[u8],
        peer: SocketAddr,
    ) -> Result<(), EndpointError> {
        let dcid_len = usize::from(*raw_pkt.get(5).ok_or(CoreError::UnexpectedEof)?);
        let dcid_end = 6 + dcid_len;
        let client_dcid = ConnectionId::try_from_slice(
            raw_pkt.get(6..dcid_end).ok_or(CoreError::UnexpectedEof)?,
        )?;
        let scid_len = usize::from(*raw_pkt.get(dcid_end).ok_or(CoreError::UnexpectedEof)?);
        let client_scid = ConnectionId::try_from_slice(
            raw_pkt
                .get(dcid_end + 1..dcid_end + 1 + scid_len)
                .ok_or(CoreError::UnexpectedEof)?,
        )?;
        let buf = self.worker.pool().alloc().map_err(IoError::Pool)?;
        let write_res: Result<usize, EndpointError> = (|| {
            let mut view = self.worker.pool().view_mut(buf).map_err(IoError::Pool)?;
            let dst = view.extend_tail(128).map_err(IoError::Pool)?;
            let n = encode_version_negotiation(
                dst,
                client_scid,
                client_dcid,
                &[QuicVersion::V1.to_u32(), QuicVersion::V2.to_u32()],
            )?;
            view.truncate(n);
            Ok(n)
        })();
        let written = match write_res {
            Ok(n) => n,
            Err(e) => {
                let _ = self.worker.pool().release(buf);
                return Err(e);
            }
        };
        let tx = quic_buf::TxDatagram {
            buf,
            len: written as u16,
            path_id: 0,
            tx_time: None,
            ecn: quic_buf::EcnCodepoint::NotEct,
        };
        if let Err(e) = self.worker.driver_mut().submit_send(tx, peer) {
            let _ = self.worker.pool().release(buf);
            return Err(e.into());
        }
        Ok(())
    }
}

/// Encodes a [`SocketAddr`] into a deterministic, zero-allocation stack buffer (`1` IP-version
/// tag byte + `4`/`16` IP bytes + `2` big-endian port bytes <= 19 B) for Retry token binding.
fn encode_peer_addr(peer: SocketAddr) -> ([u8; 19], usize) {
    let mut buf = [0u8; 19];
    match peer {
        SocketAddr::V4(v4) => {
            buf[0] = 4;
            buf[1..5].copy_from_slice(&v4.ip().octets());
            buf[5..7].copy_from_slice(&v4.port().to_be_bytes());
            (buf, 7)
        }
        SocketAddr::V6(v6) => {
            buf[0] = 6;
            buf[1..17].copy_from_slice(&v6.ip().octets());
            buf[17..19].copy_from_slice(&v6.port().to_be_bytes());
            (buf, 19)
        }
    }
}

fn extract_initial_token(raw_pkt: &[u8], dcid_len: usize, scid_len: usize) -> &[u8] {
    let offset = 6 + dcid_len + 1 + scid_len;
    let Some(tail) = raw_pkt.get(offset..) else {
        return &[];
    };
    let mut r = BufReader::new(tail);
    let Ok(tok_len_vi) = r.read_varint() else {
        return &[];
    };
    let Ok(tok_len) = usize::try_from(tok_len_vi.into_inner()) else {
        return &[];
    };
    r.read_bytes(tok_len).unwrap_or(&[])
}
