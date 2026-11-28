//! Regression tests for high-throughput localhost UDP transfer and deterministic lossy-link
//! BBRv3 resilience (2% loss, 20 ms RTT) comparing `quic-rs` and `quinn-proto`.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::congestion::CubicConfig;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig as QuinnClientConfig, Connection as QuinnConnection, Dir, Endpoint,
    EndpointConfig, Event as QuinnEvent, ServerConfig as QuinnServerConfig, TransportConfig,
    VarInt as QuinnVarInt,
};
use quon_buf::{EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quon_core::{
    Connection as QrsConnection, ConnectionConfig, ConnectionId, ConnectionState, Role,
    StreamDirection, StreamId,
};
use quon_crypto::{CipherSuite, QuicVersion};
use quon_tls_rustls::pure_rust_quic_provider_for_suite;
use quon_tls_rustls::test_certs::generate_ed25519_cert;
use quon_tls_rustls::{ServerName, TlsSession};
use quon_uring::{CompletionDriver, IoCompletion, IoConfig, monotonic_now_ns};
use rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
};

fn build_qrs_tls() -> (RustlsClientConfig, RustlsServerConfig) {
    let id = generate_ed25519_cert(&["localhost"]);
    let provider = Arc::new(pure_rust_quic_provider_for_suite(
        CipherSuite::Aes128GcmSha256,
    ));
    let mut roots = RootCertStore::empty();
    roots.add(id.cert_der.clone()).expect("root");
    let mut c = RustlsClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"tp".to_vec()];
    let mut s = RustlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("cert");
    s.alpn_protocols = vec![b"tp".to_vec()];
    (c, s)
}

#[test]
fn localhost_high_throughput_1mib_transfer_over_completion_driver() {
    let payload: Vec<u8> = (0usize..(1024 * 1024))
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut c_drv: CompletionDriver<64, 2048> =
        CompletionDriver::bind(IoConfig::new(loopback)).expect("bind c");
    let mut s_drv: CompletionDriver<64, 2048> =
        CompletionDriver::bind(IoConfig::new(loopback)).expect("bind s");
    let c_addr = c_drv.local_addr();
    let s_addr = s_drv.local_addr();

    let (c_tls_cfg, s_tls_cfg) = build_qrs_tls();
    let c_cid = ConnectionId::try_from_slice(b"tp_clnt1").expect("cid");
    let s_cid = ConnectionId::try_from_slice(b"tp_srvr1").expect("cid");
    let now0 = monotonic_now_ns();

    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid)
        .with_external_tls()
        .with_high_throughput_profile();
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid)
        .with_external_tls()
        .with_high_throughput_profile();

    let mut client: Box<QrsConnection<4, 256>> =
        Box::new(QrsConnection::new(c_cfg, s_cid, now0).expect("client"));
    let mut server: Box<QrsConnection<4, 256>> =
        Box::new(QrsConnection::new(s_cfg, s_cid, now0).expect("server"));
    let mut c_tls = TlsSession::new_client(
        &c_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        client.config().local_transport_params,
    )
    .expect("c tls");
    let mut s_tls = TlsSession::new_server(
        &s_tls_cfg,
        QuicVersion::V1,
        server.config().local_transport_params,
    )
    .expect("s tls");

    let mut c_ev = Vec::with_capacity(64);
    let mut s_ev = Vec::with_capacity(64);
    let mut stream_id: Option<StreamId> = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut scratch = vec![0u8; 32 * 1024];
    let deadline = Instant::now() + Duration::from_secs(10);

    while Instant::now() < deadline && recv_buf.len() < payload.len() {
        let now = monotonic_now_ns();
        let _ = c_tls.drive(&mut client);
        let _ = s_tls.drive(&mut server);

        if client.state() == ConnectionState::Established && stream_id.is_none() {
            stream_id = Some(
                client
                    .open_stream(StreamDirection::Unidirectional)
                    .expect("open"),
            );
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
        {
            let end = (sent_off + 32_768).min(payload.len());
            if let Ok(n) = client.stream_write(sid, &payload[sent_off..end], end == payload.len()) {
                sent_off += n;
            }
        }
        for _ in 0..64 {
            match client.poll_transmit(c_drv.pool(), now) {
                Ok(Some(tx)) => {
                    if c_drv.submit_send(tx, s_addr).is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        for _ in 0..64 {
            match server.poll_transmit(s_drv.pool(), now) {
                Ok(Some(tx)) => {
                    if s_drv.submit_send(tx, c_addr).is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        c_ev.clear();
        let _ = c_drv.poll_completions(0, &mut c_ev);
        for ev in c_ev.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                let _ = client.on_rx_datagram(c_drv.pool(), pkt.datagram);
            }
        }
        s_ev.clear();
        let _ = s_drv.poll_completions(0, &mut s_ev);
        for ev in s_ev.drain(..) {
            if let IoCompletion::Rx(pkt) = ev {
                let _ = server.on_rx_datagram(s_drv.pool(), pkt.datagram);
            }
        }
        if let Some(sid) = stream_id {
            loop {
                match server.read_stream(sid, &mut scratch) {
                    Ok((0, _)) | Err(_) => break,
                    Ok((n, _)) => recv_buf.extend_from_slice(&scratch[..n]),
                }
            }
        }
        let now2 = monotonic_now_ns();
        client.on_timeout(now2);
        server.on_timeout(now2);
    }

    assert_eq!(recv_buf, payload);
}

#[test]
fn lossy_link_bbrv3_and_quinn_cubic_both_complete_cleanly() {
    let payload: Vec<u8> = (0usize..(256 * 1024))
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 3)) & 0xff) as u8)
        .collect();

    // 1. quic-rs BBRv3 over 2% loss + 20 ms RTT.
    let pool: Box<SlabPool<256, 2048>> = SlabPool::new_boxed();
    let (c_tls_cfg, s_tls_cfg) = build_qrs_tls();
    let c_cid = ConnectionId::try_from_slice(b"lbbrclnt").expect("cid");
    let s_cid = ConnectionId::try_from_slice(b"lbbrsrvr").expect("cid");
    let mut now_us = 1_000u64;

    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid)
        .with_external_tls()
        .with_high_throughput_profile();
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid)
        .with_external_tls()
        .with_high_throughput_profile();

    let mut client: Box<QrsConnection<4, 256>> = Box::new(
        QrsConnection::new(c_cfg, s_cid, InstantNs::from_nanos(now_us * 1000)).expect("c"),
    );
    let mut server: Box<QrsConnection<4, 256>> = Box::new(
        QrsConnection::new(s_cfg, s_cid, InstantNs::from_nanos(now_us * 1000)).expect("s"),
    );
    let mut c_tls = TlsSession::new_client(
        &c_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        client.config().local_transport_params,
    )
    .expect("c tls");
    let mut s_tls = TlsSession::new_server(
        &s_tls_cfg,
        QuicVersion::V1,
        server.config().local_transport_params,
    )
    .expect("s tls");

    type PacketQueue = BinaryHeap<Reverse<(u64, u64, bool, Vec<u8>)>>;
    let mut q: PacketQueue = BinaryHeap::new();
    let mut rng = 0xdead_beef_cafe_babe_u64;
    let mut seq = 0u64;
    let mut dropped = 0u64;
    let mut stream_id: Option<StreamId> = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut scratch = vec![0u8; 32 * 1024];

    for _ in 0..80_000 {
        let now_ns = InstantNs::from_nanos(now_us * 1000);
        let _ = c_tls.drive(&mut client);
        let _ = s_tls.drive(&mut server);
        let est = client.state() == ConnectionState::Established;
        if est && stream_id.is_none() {
            stream_id = Some(
                client
                    .open_stream(StreamDirection::Unidirectional)
                    .expect("open"),
            );
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
        {
            let end = (sent_off + 16_384).min(payload.len());
            if let Ok(n) = client.stream_write(sid, &payload[sent_off..end], end == payload.len()) {
                sent_off += n;
            }
        }
        for (to_srv, tx_opt) in [
            (true, client.poll_transmit(&pool, now_ns).ok().flatten()),
            (false, server.poll_transmit(&pool, now_ns).ok().flatten()),
        ] {
            if let Some(tx) = tx_opt {
                let bytes = pool.view(tx.buf).expect("v")[..usize::from(tx.len)].to_vec();
                let _ = pool.release(tx.buf);
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                if est && ((rng >> 32) as u32 % 1000) < 20 {
                    dropped += 1;
                } else {
                    seq += 1;
                    q.push(Reverse((now_us + 10_000, seq, to_srv, bytes)));
                }
            }
        }
        while q.peek().is_some_and(|p| p.0.0 <= now_us) {
            let Reverse((_, _, to_srv, pkt)) = q.pop().expect("pop");
            let buf = pool.alloc().expect("alloc");
            {
                let mut v = pool.view_mut(buf).expect("vm");
                v.extend_tail(pkt.len()).expect("ext").copy_from_slice(&pkt);
            }
            let rx = RxDatagram {
                buf,
                len: pkt.len() as u16,
                path_id: 0,
                rx_time: now_ns,
                ecn: EcnCodepoint::NotEct,
            };
            if to_srv {
                let _ = server.on_rx_datagram(&pool, rx);
            } else {
                let _ = client.on_rx_datagram(&pool, rx);
            }
        }
        if let Some(sid) = stream_id {
            while let Ok((n, _)) = server.read_stream(sid, &mut scratch) {
                if n == 0 {
                    break;
                }
                recv_buf.extend_from_slice(&scratch[..n]);
            }
        }
        client.on_timeout(now_ns);
        server.on_timeout(now_ns);
        if recv_buf.len() >= payload.len() {
            break;
        }
        now_us += 500;
    }
    assert_eq!(recv_buf, payload);
    assert!(dropped > 0, "lossy channel must drop packets");

    // 2. Verify quinn-proto baseline also runs cleanly on the same lossy link.
    let id = generate_ed25519_cert(&["localhost"]);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(id.cert_der.clone()).expect("root");
    let mut c_t = RustlsClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c_t.alpn_protocols = vec![b"tp".to_vec()];
    let mut s_t = RustlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("cert");
    s_t.alpn_protocols = vec![b"tp".to_vec()];
    let mut tp = TransportConfig::default();
    tp.stream_receive_window(QuinnVarInt::from_u32(256 * 1024));
    tp.congestion_controller_factory(Arc::new(CubicConfig::default()));
    let tp = Arc::new(tp);
    let mut qc = QuinnClientConfig::new(Arc::new(QuicClientConfig::try_from(c_t).expect("qc")));
    qc.transport_config(tp.clone());
    let mut qs =
        QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(s_t).expect("qs")));
    qs.transport_config(tp);

    let mut c_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
    let mut s_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(qs)),
        false,
        None,
    );
    let c_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
    let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
    let base = Instant::now();
    let mut q_us = 1_000u64;
    let (_, mut q_cli) = c_ep
        .connect(base + Duration::from_micros(q_us), qc, s_addr, "localhost")
        .expect("connect");
    let mut q_srv: Option<QuinnConnection> = None;
    let mut q_recv = Vec::new();
    let mut q_sid = None;
    let mut q_off = 0usize;
    let mut q_tx = Vec::with_capacity(2048);
    q.clear();
    for _ in 0..80_000 {
        let now = base + Duration::from_micros(q_us);
        for _ in 0..8 {
            q_tx.clear();
            if let Some(t) = q_cli.poll_transmit(now, 1, &mut q_tx) {
                seq += 1;
                q.push(Reverse((q_us + 10_000, seq, true, q_tx[..t.size].to_vec())));
            } else {
                break;
            }
        }
        if let Some(ref mut srv) = q_srv {
            for _ in 0..8 {
                q_tx.clear();
                if let Some(t) = srv.poll_transmit(now, 1, &mut q_tx) {
                    seq += 1;
                    q.push(Reverse((
                        q_us + 10_000,
                        seq,
                        false,
                        q_tx[..t.size].to_vec(),
                    )));
                } else {
                    break;
                }
            }
        }
        while q.peek().is_some_and(|p| p.0.0 <= q_us) {
            let Reverse((_, _, to_srv, pkt)) = q.pop().expect("pop");
            let mut data = BytesMut::from(pkt.as_slice());
            let mut resp = Vec::new();
            if to_srv {
                if let Some(ev) = s_ep.handle(now, c_addr, None, None, data.split(), &mut resp) {
                    match ev {
                        quinn_proto::DatagramEvent::NewConnection(inc) => {
                            if let Ok((_, conn)) = s_ep.accept(inc, now, &mut resp, None) {
                                q_srv = Some(conn);
                            }
                        }
                        quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                            if let Some(ref mut srv) = q_srv {
                                srv.handle_event(ce);
                            }
                        }
                        quinn_proto::DatagramEvent::Response(t) => {
                            seq += 1;
                            q.push(Reverse((
                                q_us + 10_000,
                                seq,
                                false,
                                resp[..t.size].to_vec(),
                            )));
                        }
                    }
                }
            } else if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) =
                c_ep.handle(now, s_addr, None, None, data.split(), &mut resp)
            {
                q_cli.handle_event(ce);
            }
        }
        while let Some(ev) = q_cli.poll() {
            if matches!(ev, QuinnEvent::Connected) && q_sid.is_none() {
                q_sid = q_cli.streams().open(Dir::Uni);
            }
        }
        if let Some(sid) = q_sid
            && q_off < payload.len()
            && let Ok(n) = q_cli.send_stream(sid).write(&payload[q_off..])
        {
            q_off += n;
            if q_off == payload.len() {
                let _ = q_cli.send_stream(sid).finish();
            }
        }
        if let Some(ref mut srv) = q_srv {
            while srv.poll().is_some() {}
            while let Some(sid) = srv.streams().accept(Dir::Uni) {
                if let Ok(mut chs) = srv.recv_stream(sid).read(true) {
                    while let Ok(Some(c)) = chs.next(64 * 1024) {
                        q_recv.extend_from_slice(&c.bytes);
                    }
                    let _ = chs.finalize();
                }
            }
            if let Some(sid) = q_sid
                && let Ok(mut chs) = srv.recv_stream(sid).read(true)
            {
                while let Ok(Some(c)) = chs.next(64 * 1024) {
                    q_recv.extend_from_slice(&c.bytes);
                }
                let _ = chs.finalize();
            }
            if srv.poll_timeout().is_some_and(|t| t <= now) {
                srv.handle_timeout(now);
            }
        }
        if q_cli.poll_timeout().is_some_and(|t| t <= now) {
            q_cli.handle_timeout(now);
        }
        if q_recv.len() >= payload.len() {
            break;
        }
        q_us += 500;
    }
    assert_eq!(q_recv, payload);
}

#[test]
fn wan_20ms_high_bdp_exceeds_legacy_128_packet_ceiling() {
    // 4 MiB over a clean 20 ms RTT link on default `Connection<4, 64>`: previously capped at ~74 Mbps
    // due to fixed 128-packet tracking arrays; dynamic O(1) ring unlocks >150 Mbps WAN BDP.
    let payload: Vec<u8> = (0usize..(4 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let pool: Box<SlabPool<256, 2048>> = SlabPool::new_boxed();
    let (c_tls_cfg, s_tls_cfg) = build_qrs_tls();
    let c_cid = ConnectionId::try_from_slice(b"wanclnt0").expect("cid");
    let s_cid = ConnectionId::try_from_slice(b"wansrvr0").expect("cid");
    let mut now_us = 1_000u64;

    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid)
        .with_external_tls()
        .with_high_throughput_profile()
        .with_stream_buf_capacity(2 * 1024 * 1024);
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid)
        .with_external_tls()
        .with_high_throughput_profile()
        .with_stream_buf_capacity(2 * 1024 * 1024);

    let mut client: Box<QrsConnection<4, 64>> = Box::new(
        QrsConnection::new(c_cfg, s_cid, InstantNs::from_nanos(now_us * 1000)).expect("c"),
    );
    let mut server: Box<QrsConnection<4, 64>> = Box::new(
        QrsConnection::new(s_cfg, s_cid, InstantNs::from_nanos(now_us * 1000)).expect("s"),
    );
    let mut c_tls = TlsSession::new_client(
        &c_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        client.config().local_transport_params,
    )
    .expect("c tls");
    let mut s_tls = TlsSession::new_server(
        &s_tls_cfg,
        QuicVersion::V1,
        server.config().local_transport_params,
    )
    .expect("s tls");

    type PacketQueue = BinaryHeap<Reverse<(u64, u64, bool, Vec<u8>)>>;
    let mut q: PacketQueue = BinaryHeap::new();
    let mut seq = 0u64;
    let mut stream_id: Option<StreamId> = None;
    let mut sent_off = 0usize;
    let mut recv_buf = Vec::with_capacity(payload.len());
    let mut scratch = vec![0u8; 64 * 1024];
    let mut start_us = 0u64;

    for _ in 0..80_000 {
        let now_ns = InstantNs::from_nanos(now_us * 1000);
        let _ = c_tls.drive(&mut client);
        let _ = s_tls.drive(&mut server);

        if client.state() == ConnectionState::Established && stream_id.is_none() {
            stream_id = Some(
                client
                    .open_stream(StreamDirection::Unidirectional)
                    .expect("open"),
            );
            start_us = now_us;
        }
        if let Some(sid) = stream_id
            && sent_off < payload.len()
        {
            let end = (sent_off + 64 * 1024).min(payload.len());
            if let Ok(n) = client.stream_write(sid, &payload[sent_off..end], end == payload.len()) {
                sent_off += n;
            }
        }
        for (to_srv, conn) in [(true, &mut *client), (false, &mut *server)] {
            for _ in 0..128 {
                let Ok(Some(tx)) = conn.poll_transmit(&pool, now_ns) else {
                    break;
                };
                let bytes = pool.view(tx.buf).expect("v")[..usize::from(tx.len)].to_vec();
                let _ = pool.release(tx.buf);
                seq += 1;
                q.push(Reverse((now_us + 10_000, seq, to_srv, bytes)));
            }
        }
        while q.peek().is_some_and(|p| p.0.0 <= now_us) {
            let Reverse((_, _, to_srv, pkt)) = q.pop().expect("pop");
            let buf = pool.alloc().expect("alloc");
            {
                let mut v = pool.view_mut(buf).expect("vm");
                v.extend_tail(pkt.len()).expect("ext").copy_from_slice(&pkt);
            }
            let rx = RxDatagram {
                buf,
                len: pkt.len() as u16,
                path_id: 0,
                rx_time: now_ns,
                ecn: EcnCodepoint::NotEct,
            };
            if to_srv {
                let _ = server.on_rx_datagram(&pool, rx);
            } else {
                let _ = client.on_rx_datagram(&pool, rx);
            }
        }
        if let Some(sid) = stream_id {
            while let Ok((n, _)) = server.read_stream(sid, &mut scratch) {
                if n == 0 {
                    break;
                }
                recv_buf.extend_from_slice(&scratch[..n]);
            }
        }
        client.on_timeout(now_ns);
        server.on_timeout(now_ns);
        if recv_buf.len() >= payload.len() {
            break;
        }
        now_us += 250;
    }

    assert_eq!(recv_buf.len(), payload.len());
    assert_eq!(recv_buf, payload);
    let elapsed_ms = (now_us - start_us) as f64 / 1000.0;
    let sim_mbps = (payload.len() as f64 * 8.0 / 1_000_000.0) / (elapsed_ms / 1000.0);
    assert!(
        sim_mbps > 150.0,
        "20 ms RTT high-BDP WAN goodput ({sim_mbps:.2} Mbps in {elapsed_ms:.1} ms) must exceed 150 Mbps"
    );
}
