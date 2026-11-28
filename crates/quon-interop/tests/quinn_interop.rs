//! Real localhost UDP (`io_uring` / `PollUdp`) wire interoperability tests between `quic-rs`
//! (100% pure-Rust TLS 1.3 + QUIC) and `quinn-proto` (independent Rust QUIC implementation).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig as QuinnClientConfig, Connection as QuinnConnection, ConnectionHandle,
    DatagramEvent, Dir, Endpoint, EndpointConfig, Event as QuinnEvent,
    ServerConfig as QuinnServerConfig, StreamEvent, TransportConfig, VarInt as QuinnVarInt,
};
use quon_buf::{DurationNs, InstantNs};
use quon_core::packet::{LongHeader, LongPacketType, PacketHeader, parse_header_prefix};
use quon_core::{
    Connection as QrsConnection, ConnectionConfig, ConnectionId, ConnectionState, PathId, Role,
    StreamDirection, StreamId,
};
use quon_crypto::{CipherSuite, QuicVersion};
use quon_tls_rustls::pure_rust_quic_provider_for_suite;
use quon_tls_rustls::test_certs::generate_ed25519_cert;
use quon_tls_rustls::{HandshakeStatus, ServerName, TlsSession};
use quon_uring::{CompletionDriver, IoCompletion, IoConfig, monotonic_now_ns};
use rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
};

/// Builds a matched `(quic_rs_client, quinn_server, quinn_client, quic_rs_server)` TLS 1.3 config
/// tuple sharing one pure-Rust Ed25519 identity:
/// - `quic-rs` uses `pure_rust_quic_provider_for_suite(suite)` pinned to `suite`.
/// - `quinn-proto` uses `rustls::crypto::ring::default_provider()` (completely independent crypto
///   implementation supporting AES-128-GCM Initial keys + both AES-128-GCM and ChaCha20Poly1305).
fn build_cross_stack_tls_configs(
    alpn: &[u8],
    suite: CipherSuite,
) -> (
    RustlsClientConfig,
    RustlsServerConfig,
    RustlsClientConfig,
    RustlsServerConfig,
) {
    let id = generate_ed25519_cert(&["localhost"]);
    let qrs_provider = Arc::new(pure_rust_quic_provider_for_suite(suite));
    let quinn_provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut roots = RootCertStore::empty();
    roots.add(id.cert_der.clone()).expect("add root cert");

    let mut qrs_client = RustlsClientConfig::builder_with_provider(qrs_provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    qrs_client.alpn_protocols = vec![alpn.to_vec()];

    let mut quinn_server = RustlsServerConfig::builder_with_provider(quinn_provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der.clone()], id.key_der.clone_key())
        .expect("quinn server cert");
    quinn_server.alpn_protocols = vec![alpn.to_vec()];

    let mut quinn_client = RustlsClientConfig::builder_with_provider(quinn_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    quinn_client.alpn_protocols = vec![alpn.to_vec()];

    let mut qrs_server = RustlsServerConfig::builder_with_provider(qrs_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("qrs server cert");
    qrs_server.alpn_protocols = vec![alpn.to_vec()];

    (qrs_client, quinn_server, quinn_client, qrs_server)
}

fn build_quinn_transport() -> Arc<TransportConfig> {
    let mut tp = TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(65_536));
    tp.datagram_send_buffer_size(65_536);
    tp.max_concurrent_bidi_streams(QuinnVarInt::from_u32(16));
    tp.max_concurrent_uni_streams(QuinnVarInt::from_u32(16));
    Arc::new(tp)
}

fn quinn_pump_tx(sock: &UdpSocket, conn: &mut QuinnConnection, now: Instant, tx_buf: &mut Vec<u8>) {
    for _ in 0..32 {
        tx_buf.clear();
        let Some(transmit) = conn.poll_transmit(now, 1, tx_buf) else {
            break;
        };
        let _ = sock.send_to(&tx_buf[..transmit.size], transmit.destination);
    }
}

fn quinn_pump_endpoint_events(
    endpoint: &mut Endpoint,
    ch: ConnectionHandle,
    conn: &mut QuinnConnection,
) {
    while let Some(ev) = conn.poll_endpoint_events() {
        if let Some(cev) = endpoint.handle_event(ch, ev) {
            conn.handle_event(cev);
        }
    }
}

fn qrs_pump_tx<const S: usize, const N: usize>(
    drv: &mut CompletionDriver<S, N>,
    conn: &mut QrsConnection<4, 64>,
    tls: &mut TlsSession,
    peer: SocketAddr,
    now_ns: InstantNs,
) {
    let _ = tls.drive(conn);
    if let Some(t) = conn.next_timeout()
        && now_ns >= t
    {
        conn.on_timeout(now_ns);
    }
    for _ in 0..16 {
        match conn.poll_transmit(drv.pool(), now_ns) {
            Ok(Some(tx)) => {
                if drv.submit_send(tx, peer).is_err() {
                    let _ = drv.pool().release(tx.buf);
                    break;
                }
            }
            _ => break,
        }
    }
}

fn run_quic_rs_client_with_quinn_server(suite: CipherSuite) {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut client_drv: CompletionDriver<64, 1500> =
        CompletionDriver::bind(IoConfig::new(loopback)).expect("bind qrs client");
    let server_sock = UdpSocket::bind(loopback).expect("bind quinn server");
    server_sock.set_nonblocking(true).expect("nonblocking");
    let server_addr = server_sock.local_addr().expect("server addr");

    let (client_tls_cfg, server_tls_cfg, _, _) =
        build_cross_stack_tls_configs(b"hq-interop", suite);

    // Configure independent quinn-proto server using the shared test cert.
    let quinn_crypto = QuicServerConfig::try_from(server_tls_cfg).expect("quinn server crypto");
    let mut quinn_server_cfg = QuinnServerConfig::with_crypto(Arc::new(quinn_crypto));
    quinn_server_cfg.transport_config(build_quinn_transport());
    let mut quinn_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(quinn_server_cfg)),
        false,
        None,
    );

    // Configure quic-rs client.
    let c_cid =
        ConnectionId::try_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]).expect("c");
    let init_dcid =
        ConnectionId::try_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]).expect("d");
    let mut c_cfg =
        ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, init_dcid).with_external_tls();
    c_cfg.local_transport_params.max_datagram_frame_size = Some(1200);
    let mut qrs_tls = TlsSession::new_client(
        &client_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        c_cfg.local_transport_params,
    )
    .expect("qrs tls");
    let start_ns = monotonic_now_ns();
    let mut qrs_conn: QrsConnection<4, 64> =
        QrsConnection::new(c_cfg, init_dcid, start_ns).expect("qrs conn");
    qrs_tls.drive(&mut qrs_conn).expect("qrs init drive");

    let mut quinn_conn: Option<(ConnectionHandle, QuinnConnection)> = None;
    let mut qrs_completions = Vec::new();
    let mut quinn_rx_buf = [0u8; 2048];
    let mut quinn_tx_buf = Vec::with_capacity(2048);
    let mut quinn_resp_buf = Vec::new();

    let mut client_sent_req = false;
    let mut client_bidi_id: Option<StreamId> = None;
    let mut client_bidi_resp = Vec::new();
    let mut client_bidi_done = false;

    let mut server_sent_uni = false;
    let mut client_uni_resp = Vec::new();
    let mut client_uni_done = false;

    let mut client_sent_dgram = false;
    let mut server_got_dgram = false;
    let mut client_got_dgram = false;

    let mut server_bidi_buf = Vec::new();
    let mut server_bidi_id = None;
    let mut server_bidi_replied = false;

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let now = Instant::now();
        let now_ns = monotonic_now_ns();

        // 1. Drive quic-rs client TX + completions.
        qrs_pump_tx(
            &mut client_drv,
            &mut qrs_conn,
            &mut qrs_tls,
            server_addr,
            now_ns,
        );
        qrs_completions.clear();
        let _ = client_drv.poll_completions(0, &mut qrs_completions);
        for ev in qrs_completions.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                let _ = qrs_conn.on_rx_datagram(client_drv.pool(), pkt.datagram);
                let _ = qrs_tls.drive(&mut qrs_conn);
            }
        }
        while qrs_conn.poll_event().is_some() {}

        // 2. Drive quinn-proto server RX + events + TX.
        loop {
            match server_sock.recv_from(&mut quinn_rx_buf) {
                Ok((n, from)) => {
                    quinn_resp_buf.clear();
                    let data = BytesMut::from(&quinn_rx_buf[..n]);
                    match quinn_ep.handle(now, from, None, None, data, &mut quinn_resp_buf) {
                        Some(DatagramEvent::NewConnection(incoming)) => {
                            let (ch, conn) = quinn_ep
                                .accept(incoming, now, &mut quinn_resp_buf, None)
                                .expect("quinn accept");
                            if !quinn_resp_buf.is_empty() {
                                let _ = server_sock.send_to(&quinn_resp_buf, from);
                            }
                            quinn_conn = Some((ch, conn));
                        }
                        Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                            if let Some((active_ch, conn)) = quinn_conn.as_mut()
                                && *active_ch == ch
                            {
                                conn.handle_event(cev);
                            }
                        }
                        Some(DatagramEvent::Response(tx)) => {
                            let _ = server_sock.send_to(&quinn_resp_buf[..tx.size], tx.destination);
                        }
                        None => {}
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("server recv error: {e}"),
            }
        }

        if let Some((ch, conn)) = quinn_conn.as_mut() {
            if let Some(t) = conn.poll_timeout()
                && now >= t
            {
                conn.handle_timeout(now);
            }
            quinn_pump_endpoint_events(&mut quinn_ep, *ch, conn);

            while let Some(ev) = conn.poll() {
                match ev {
                    QuinnEvent::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                        if let Some(sid) = conn.streams().accept(Dir::Bi) {
                            server_bidi_id = Some(sid);
                        }
                    }
                    QuinnEvent::DatagramReceived => {
                        while let Some(dg) = conn.datagrams().recv() {
                            if dg.as_ref() == b"dgram-from-quic-rs" {
                                server_got_dgram = true;
                                conn.datagrams()
                                    .send(Bytes::from_static(b"dgram-from-quinn"), false)
                                    .expect("quinn send dgram");
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some(sid) = server_bidi_id
                && !server_bidi_replied
            {
                if let Ok(mut chunks) = conn.recv_stream(sid).read(true) {
                    while let Ok(Some(chunk)) = chunks.next(4096) {
                        server_bidi_buf.extend_from_slice(&chunk.bytes);
                    }
                    let _ = chunks.finalize();
                }
                if server_bidi_buf == b"hello quinn from quic-rs!" {
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&server_bidi_buf);
                    let mut send = conn.send_stream(sid);
                    send.write(&reply).expect("quinn write reply");
                    send.finish().expect("quinn finish reply");
                    server_bidi_replied = true;
                }
            }

            if !conn.is_handshaking()
                && !server_sent_uni
                && let Some(uni_id) = conn.streams().open(Dir::Uni)
            {
                let mut send = conn.send_stream(uni_id);
                send.write(b"uni-from-quinn-server")
                    .expect("quinn uni write");
                send.finish().expect("quinn uni finish");
                server_sent_uni = true;
            }

            quinn_pump_endpoint_events(&mut quinn_ep, *ch, conn);
            quinn_pump_tx(&server_sock, conn, now, &mut quinn_tx_buf);
        }

        // 3. Once quic-rs client handshake is complete, drive streams & datagrams!
        if qrs_tls.drive(&mut qrs_conn).expect("qrs drive") == HandshakeStatus::Complete
            && qrs_conn.state() == ConnectionState::Established
        {
            if !client_sent_req {
                let sid = qrs_conn
                    .open_stream(StreamDirection::Bidirectional)
                    .expect("qrs open bidi");
                qrs_conn
                    .stream_write(sid, b"hello quinn from quic-rs!", true)
                    .expect("qrs stream write");
                client_bidi_id = Some(sid);
                client_sent_req = true;
            }
            if !client_sent_dgram {
                qrs_conn
                    .send_datagram(Some(PathId::PRIMARY), b"dgram-from-quic-rs")
                    .expect("qrs send dgram");
                client_sent_dgram = true;
            }

            if let Some(sid) = client_bidi_id
                && !client_bidi_done
            {
                let mut tmp = [0u8; 512];
                if let Ok((n, fin)) = qrs_conn.read_stream(sid, &mut tmp) {
                    if n > 0 {
                        client_bidi_resp.extend_from_slice(&tmp[..n]);
                    }
                    if fin {
                        client_bidi_done = true;
                    }
                }
            }

            // Read server-initiated unidirectional stream (stream ID 3 in RFC 9000).
            if !client_uni_done {
                let readable: Vec<StreamId> = qrs_conn.readable_streams().collect();
                for sid in readable {
                    if sid.direction() == StreamDirection::Unidirectional {
                        let mut tmp = [0u8; 512];
                        if let Ok((n, fin)) = qrs_conn.read_stream(sid, &mut tmp) {
                            if n > 0 {
                                client_uni_resp.extend_from_slice(&tmp[..n]);
                            }
                            if fin {
                                client_uni_done = true;
                            }
                        }
                    }
                }
            }

            let mut dgram_buf = [0u8; 1200];
            while let Some((_, len)) = qrs_conn.recv_datagram(&mut dgram_buf) {
                if &dgram_buf[..len] == b"dgram-from-quinn" {
                    client_got_dgram = true;
                }
            }
        }

        if client_bidi_done && client_uni_done && server_got_dgram && client_got_dgram {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(
        client_bidi_done,
        "quic-rs client <-> quinn server bidi stream must complete (state={:?})",
        qrs_conn.state()
    );
    assert_eq!(client_bidi_resp, b"echo:hello quinn from quic-rs!");
    assert!(
        client_uni_done,
        "quinn server -> quic-rs client uni stream must complete"
    );
    assert_eq!(client_uni_resp, b"uni-from-quinn-server");
    assert!(
        server_got_dgram,
        "quinn server must receive quic-rs datagram"
    );
    assert!(
        client_got_dgram,
        "quic-rs client must receive quinn datagram"
    );

    // Graceful close.
    let close_ns = monotonic_now_ns() + DurationNs::from_millis(1);
    qrs_conn
        .close(quon_core::VarInt::ZERO, close_ns)
        .expect("qrs close");
    qrs_pump_tx(
        &mut client_drv,
        &mut qrs_conn,
        &mut qrs_tls,
        server_addr,
        close_ns,
    );
}

#[test]
fn quic_rs_client_interops_with_quinn_server() {
    run_quic_rs_client_with_quinn_server(CipherSuite::Aes128GcmSha256);
}

#[test]
fn quic_rs_client_interops_with_quinn_server_chacha20() {
    run_quic_rs_client_with_quinn_server(CipherSuite::ChaCha20Poly1305Sha256);
}

#[test]
fn quic_rs_client_interops_with_quinn_server_aes256() {
    run_quic_rs_client_with_quinn_server(CipherSuite::Aes256GcmSha384);
}

fn run_quinn_client_with_quic_rs_server(suite: CipherSuite) {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut server_drv: CompletionDriver<64, 1500> =
        CompletionDriver::bind(IoConfig::new(loopback)).expect("bind qrs server");
    let server_addr = server_drv.local_addr();

    let client_sock = UdpSocket::bind(loopback).expect("bind quinn client");
    client_sock.set_nonblocking(true).expect("nonblocking");
    let client_addr = client_sock.local_addr().expect("client addr");

    let (_, _, client_tls_cfg, server_tls_cfg) =
        build_cross_stack_tls_configs(b"hq-interop", suite);

    // Configure independent quinn-proto client.
    let quinn_crypto = QuicClientConfig::try_from(client_tls_cfg).expect("quinn client crypto");
    let mut quinn_client_cfg = QuinnClientConfig::new(Arc::new(quinn_crypto));
    quinn_client_cfg.transport_config(build_quinn_transport());
    let mut quinn_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let (quinn_ch, mut quinn_conn) = quinn_ep
        .connect(Instant::now(), quinn_client_cfg, server_addr, "localhost")
        .expect("quinn connect");

    // Server creates quic-rs Connection + TlsSession dynamically from quinn's Initial packet!
    let mut qrs_server: Option<(QrsConnection<4, 64>, TlsSession)> = None;
    let s_cid =
        ConnectionId::try_from_slice(&[0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58]).expect("s");

    let mut srv_completions = Vec::new();
    let mut quinn_rx_buf = [0u8; 2048];
    let mut quinn_tx_buf = Vec::with_capacity(2048);
    let mut quinn_resp_buf = Vec::new();

    // Multi-chunk 4 KiB payload to also exercise flow-control window updates across stacks.
    let expected_bidi_req: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
    let mut quinn_bidi_id = None;
    let mut quinn_bidi_written = 0usize;
    let mut quinn_bidi_finished = false;
    let mut quinn_bidi_resp = Vec::new();
    let mut quinn_bidi_done = false;

    let mut quinn_sent_uni = false;
    let mut server_uni_data = Vec::new();
    let mut server_uni_done = false;

    let mut quinn_sent_dgram = false;
    let mut server_got_dgram = false;
    let mut quinn_got_dgram = false;

    let mut server_bidi_buf = Vec::new();
    let mut server_bidi_replied = false;
    let mut server_bidi_written = 0usize;
    let mut server_bidi_sid: Option<StreamId> = None;

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let now = Instant::now();
        let now_ns = monotonic_now_ns();

        // 1. Drive quinn-proto client TX + RX.
        if let Some(t) = quinn_conn.poll_timeout()
            && now >= t
        {
            quinn_conn.handle_timeout(now);
        }
        quinn_pump_endpoint_events(&mut quinn_ep, quinn_ch, &mut quinn_conn);
        quinn_pump_tx(&client_sock, &mut quinn_conn, now, &mut quinn_tx_buf);

        loop {
            match client_sock.recv_from(&mut quinn_rx_buf) {
                Ok((n, from)) => {
                    quinn_resp_buf.clear();
                    let data = BytesMut::from(&quinn_rx_buf[..n]);
                    if let Some(DatagramEvent::ConnectionEvent(ch, cev)) =
                        quinn_ep.handle(now, from, None, None, data, &mut quinn_resp_buf)
                        && ch == quinn_ch
                    {
                        quinn_conn.handle_event(cev);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("client recv error: {e}"),
            }
        }

        while let Some(ev) = quinn_conn.poll() {
            if let QuinnEvent::DatagramReceived = ev {
                while let Some(dg) = quinn_conn.datagrams().recv() {
                    if dg.as_ref() == b"dgram-reply-from-qrs" {
                        quinn_got_dgram = true;
                    }
                }
            }
        }

        if !quinn_conn.is_handshaking() {
            if quinn_bidi_id.is_none()
                && let Some(sid) = quinn_conn.streams().open(Dir::Bi)
            {
                quinn_bidi_id = Some(sid);
            }
            if let Some(sid) = quinn_bidi_id
                && !quinn_bidi_finished
            {
                let mut send = quinn_conn.send_stream(sid);
                while quinn_bidi_written < expected_bidi_req.len() {
                    match send.write(&expected_bidi_req[quinn_bidi_written..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => quinn_bidi_written += n,
                    }
                }
                if quinn_bidi_written == expected_bidi_req.len() {
                    send.finish().expect("quinn bidi finish");
                    quinn_bidi_finished = true;
                }
            }
            if !quinn_sent_uni && let Some(sid) = quinn_conn.streams().open(Dir::Uni) {
                let mut send = quinn_conn.send_stream(sid);
                send.write(b"uni-from-quinn-client")
                    .expect("quinn uni write");
                send.finish().expect("quinn uni finish");
                quinn_sent_uni = true;
            }
            if !quinn_sent_dgram {
                quinn_conn
                    .datagrams()
                    .send(Bytes::from_static(b"dgram-from-quinn-client"), false)
                    .expect("quinn send dgram");
                quinn_sent_dgram = true;
            }
            if let Some(sid) = quinn_bidi_id
                && !quinn_bidi_done
                && let Ok(mut chunks) = quinn_conn.recv_stream(sid).read(true)
            {
                loop {
                    match chunks.next(4096) {
                        Ok(Some(chunk)) => quinn_bidi_resp.extend_from_slice(&chunk.bytes),
                        Ok(None) => {
                            quinn_bidi_done = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let _ = chunks.finalize();
            }
        }

        // 2. Drive quic-rs server completions + dynamic Initial accept + streams/datagrams.
        srv_completions.clear();
        let _ = server_drv.poll_completions(0, &mut srv_completions);
        for ev in srv_completions.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                if qrs_server.is_none() {
                    let parsed = {
                        let view = server_drv.pool().view(pkt.datagram.buf).expect("view");
                        parse_header_prefix(&view, s_cid.len())
                    };
                    if let Ok(PacketHeader::Long(LongHeader {
                        version,
                        packet_type: LongPacketType::Initial,
                        dcid: odcid,
                        scid: client_scid,
                        ..
                    })) = parsed
                    {
                        let mut s_cfg =
                            ConnectionConfig::new(Role::Server, version, s_cid, client_scid)
                                .with_external_tls();
                        s_cfg
                            .local_transport_params
                            .original_destination_connection_id = Some(odcid);
                        s_cfg.local_transport_params.max_datagram_frame_size = Some(1200);
                        let mut tls = TlsSession::new_server(
                            &server_tls_cfg,
                            version,
                            s_cfg.local_transport_params,
                        )
                        .expect("qrs server tls");
                        let mut conn = QrsConnection::new(s_cfg, odcid, now_ns).expect("qrs srv");
                        let _ = tls.drive(&mut conn);
                        qrs_server = Some((conn, tls));
                    }
                }

                if let Some((conn, tls)) = qrs_server.as_mut() {
                    let _ = conn.on_rx_datagram(server_drv.pool(), pkt.datagram);
                    let _ = tls.drive(conn);
                } else {
                    let _ = server_drv.pool().release(pkt.datagram.buf);
                }
            }
        }

        if let Some((conn, tls)) = qrs_server.as_mut() {
            while conn.poll_event().is_some() {}

            let readable: Vec<StreamId> = conn.readable_streams().collect();
            for sid in readable {
                let mut tmp = [0u8; 512];
                if let Ok((n, fin)) = conn.read_stream(sid, &mut tmp) {
                    if sid.direction() == StreamDirection::Bidirectional {
                        server_bidi_sid = Some(sid);
                        if n > 0 {
                            server_bidi_buf.extend_from_slice(&tmp[..n]);
                        }
                        if fin {
                            server_bidi_replied = true;
                        }
                    } else {
                        if n > 0 {
                            server_uni_data.extend_from_slice(&tmp[..n]);
                        }
                        if fin {
                            server_uni_done = true;
                        }
                    }
                }
            }

            if server_bidi_replied
                && let Some(sid) = server_bidi_sid
                && server_bidi_written < server_bidi_buf.len()
            {
                let rem = &server_bidi_buf[server_bidi_written..];
                let chunk_len = rem.len().min(256);
                let is_last = server_bidi_written + chunk_len == server_bidi_buf.len();
                if let Ok(accepted) = conn.stream_write(sid, &rem[..chunk_len], is_last) {
                    server_bidi_written += accepted;
                }
            }

            let mut dgram_buf = [0u8; 1200];
            while let Some((_, len)) = conn.recv_datagram(&mut dgram_buf) {
                if &dgram_buf[..len] == b"dgram-from-quinn-client" {
                    server_got_dgram = true;
                    conn.send_datagram(Some(PathId::PRIMARY), b"dgram-reply-from-qrs")
                        .expect("qrs dgram reply");
                }
            }

            qrs_pump_tx(&mut server_drv, conn, tls, client_addr, now_ns);
        }

        if quinn_bidi_done && server_uni_done && server_got_dgram && quinn_got_dgram {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(
        quinn_bidi_done,
        "quinn client <-> quic-rs server 4 KiB bidi echo must complete (got {} bytes)",
        quinn_bidi_resp.len()
    );
    assert_eq!(quinn_bidi_resp, expected_bidi_req);
    assert!(
        server_uni_done,
        "quinn client -> quic-rs server uni stream must complete"
    );
    assert_eq!(server_uni_data, b"uni-from-quinn-client");
    assert!(
        server_got_dgram,
        "quic-rs server must receive quinn datagram"
    );
    assert!(
        quinn_got_dgram,
        "quinn client must receive quic-rs datagram"
    );
}

#[test]
fn quinn_client_interops_with_quic_rs_server() {
    run_quinn_client_with_quic_rs_server(CipherSuite::Aes128GcmSha256);
}

#[test]
fn quinn_client_interops_with_quic_rs_server_chacha20() {
    run_quinn_client_with_quic_rs_server(CipherSuite::ChaCha20Poly1305Sha256);
}

#[test]
fn quinn_client_interops_with_quic_rs_server_aes256() {
    run_quinn_client_with_quic_rs_server(CipherSuite::Aes256GcmSha384);
}
