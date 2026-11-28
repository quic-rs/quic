//! Real localhost multi-connection `Endpoint` runtime integration tests (concurrent clients,
//! stateless Retry address validation, high-throughput streaming, and full-MTU datagrams).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use quic_core::StreamDirection;
use quic_crypto::QuicVersion;
use quic_tls_rustls::ServerName;
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_uring::{Endpoint, EndpointConfig, EndpointEvent};

fn localhost_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[test]
fn endpoint_multi_client_streams_full_mtu_datagrams_and_stateless_retry() {
    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);

    // Enable stateless RFC 9000 Retry on server to exercise full Retry + token verification!
    let server_cfg = EndpointConfig::new(localhost_ephemeral())
        .with_version(QuicVersion::V1)
        .with_retry_secret([0xab; 32]);
    let mut server: Endpoint<64, 2048> =
        Endpoint::bind_server(server_cfg, server_tls).expect("bind server");
    let server_addr = server.local_addr();

    let client_cfg = EndpointConfig::new(localhost_ephemeral()).with_version(QuicVersion::V1);
    let mut client: Endpoint<64, 2048> =
        Endpoint::bind_client(client_cfg, client_tls).expect("bind client");

    // Open two concurrent connections from the same client endpoint to the server!
    let c1 = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .expect("connect c1");
    let c2 = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .expect("connect c2");

    let mut client_connected = 0usize;
    let mut server_accepted = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while (client_connected < 2 || server_accepted.len() < 2) && Instant::now() < deadline {
        server.drive().expect("server drive");
        client.drive().expect("client drive");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Connected { .. }) {
                client_connected += 1;
            }
        }
        while let Some(ev) = server.poll_event() {
            if let EndpointEvent::Accepted { conn, .. } = ev {
                server_accepted.push(conn);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        client_connected, 2,
        "both clients must complete Retry + TLS 1.3"
    );
    assert_eq!(server_accepted.len(), 2, "server must accept both clients");

    // Transfer 64 KiB over stream on c1 + full-MTU 1380B datagram on c2!
    let s1 = client
        .open_stream(c1, StreamDirection::Bidirectional)
        .expect("open stream on c1");
    let payload: Vec<u8> = (0..65_536u32).map(|i| (i % 251) as u8).collect();
    let mut sent = 0usize;
    let big_dgram = vec![0xcd; 1380];
    client
        .send_datagram(c2, &big_dgram)
        .expect("send 1380B datagram on c2");

    let mut received_stream = Vec::new();
    let mut stream_fin = false;
    let mut received_dgram = None;
    let deadline = Instant::now() + Duration::from_secs(5);

    while (!stream_fin || received_dgram.is_none()) && Instant::now() < deadline {
        if sent < payload.len() {
            let n = client
                .stream_write(c1, s1, &payload[sent..], true)
                .expect("write stream");
            sent += n;
        }
        client.drive().expect("client drive");
        server.drive().expect("server drive");

        while let Some(ev) = server.poll_event() {
            match ev {
                EndpointEvent::StreamReadable { conn, stream_id } => {
                    let mut buf = [0u8; 8192];
                    loop {
                        let (n, fin) = server.read_stream(conn, stream_id, &mut buf).expect("read");
                        if n > 0 {
                            received_stream.extend_from_slice(&buf[..n]);
                        }
                        if fin {
                            stream_fin = true;
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                    }
                }
                EndpointEvent::DatagramReceived { data, .. } => {
                    received_dgram = Some(data);
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    assert!(stream_fin, "64 KiB stream must finish cleanly");
    assert_eq!(
        received_stream, payload,
        "64 KiB payload must match byte-for-byte"
    );
    assert_eq!(
        received_dgram.as_deref(),
        Some(big_dgram.as_slice()),
        "1380B full-MTU datagram must arrive intact"
    );
}

#[test]
fn endpoint_rejects_unauthenticated_migration_and_closes_on_tls_failure() {
    use std::net::UdpSocket;

    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);
    let mut server: Endpoint<64, 2048> =
        Endpoint::bind_server(EndpointConfig::new(localhost_ephemeral()), server_tls)
            .expect("bind server");
    let server_addr = server.local_addr();
    let mut client: Endpoint<64, 2048> = Endpoint::bind_client(
        EndpointConfig::new(localhost_ephemeral()),
        client_tls.clone(),
    )
    .expect("bind client");
    let client_addr = client.local_addr();

    let c1 = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .expect("connect");

    let mut server_conn = None;
    let mut client_connected = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while (!client_connected || server_conn.is_none()) && Instant::now() < deadline {
        server.drive().expect("s");
        client.drive().expect("c");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Connected { conn } if conn == c1) {
                client_connected = true;
            }
        }
        while let Some(ev) = server.poll_event() {
            if let EndpointEvent::Accepted { conn, .. } = ev {
                server_conn = Some(conn);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let s_handle = server_conn.expect("server accepted");
    assert_eq!(server.peer_addr(s_handle), Some(client_addr));

    // Issue a known server CID so an off-path attacker can craft a forged short-header packet
    // targeting it from a different UDP source port.
    let known_cid = server.issue_connection_id(s_handle).expect("issue cid");
    let attacker = UdpSocket::bind(localhost_ephemeral()).expect("attacker sock");
    let mut forged = vec![0x43u8]; // Short header with fixed bit set.
    forged.extend_from_slice(known_cid.as_slice());
    forged.extend_from_slice(&[0xde; 40]); // Invalid ciphertext / AEAD tag.
    attacker.send_to(&forged, server_addr).expect("send forged");

    for _ in 0..20 {
        server.drive().expect("s drive");
        while let Some(ev) = server.poll_event() {
            assert!(
                !matches!(ev, EndpointEvent::Migrated { .. }),
                "unauthenticated forged packet must NEVER migrate peer address: {ev:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        server.peer_addr(s_handle),
        Some(client_addr),
        "legitimate peer address must remain intact"
    );

    // TLS handshake failure (wrong SNI) must close the connection cleanly instead of hanging.
    let bad_c = client
        .connect(
            server_addr,
            ServerName::try_from("wrong-host.invalid").expect("bad sni"),
        )
        .expect("connect bad sni");
    let mut saw_closed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !saw_closed && Instant::now() < deadline {
        server.drive().expect("s");
        client.drive().expect("c");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Closed { conn, .. } if conn == bad_c) {
                saw_closed = true;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        saw_closed,
        "client Endpoint must emit Closed on TLS certificate verification failure"
    );
}

#[test]
fn endpoint_o1_stateless_reset_lookup_and_retired_token_cleanup() {
    use std::net::UdpSocket;

    use quic_core::encode_stateless_reset;
    use quic_crypto::derive_stateless_reset_token;

    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);
    let server_secret = [0x42u8; 32];
    let mut server_cfg = EndpointConfig::new(localhost_ephemeral());
    server_cfg.stateless_reset_secret = server_secret;
    let mut server: Endpoint<64, 2048> =
        Endpoint::bind_server(server_cfg, server_tls).expect("bind server");
    let server_addr = server.local_addr();

    let mut client: Endpoint<64, 2048> =
        Endpoint::bind_client(EndpointConfig::new(localhost_ephemeral()), client_tls)
            .expect("bind client");
    let client_addr = client.local_addr();

    let c_handle = client
        .connect(
            server_addr,
            ServerName::try_from("quic-rs.test").expect("sni"),
        )
        .expect("connect");

    let mut s_handle = None;
    let mut client_connected = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while (s_handle.is_none() || !client_connected) && Instant::now() < deadline {
        server.drive().expect("s");
        client.drive().expect("c");
        while let Some(ev) = server.poll_event() {
            if let EndpointEvent::Accepted { conn, .. } = ev {
                s_handle = Some(conn);
            }
        }
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Connected { conn } if conn == c_handle) {
                client_connected = true;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let s_handle = s_handle.expect("accepted");

    // Issue two server CIDs (seq 1 and seq 2) so we can rotate from seq 0 -> seq 1 -> seq 2,
    // verifying retired token cleanup as well as active O(1) Stateless Reset lookup.
    let cid1 = server.issue_connection_id(s_handle).expect("issue cid1");
    let retired_token = derive_stateless_reset_token(&server_secret, cid1.as_slice());
    let cid2 = server.issue_connection_id(s_handle).expect("issue cid2");
    let active_token = derive_stateless_reset_token(&server_secret, cid2.as_slice());

    let mut rotations = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while rotations < 2 && Instant::now() < deadline {
        server.drive().expect("s");
        client.drive().expect("c");
        if client.rotate_peer_cid(c_handle).is_ok() {
            rotations += 1;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(rotations, 2, "client should rotate through seq 1 to seq 2");

    // Send a random/unknown Stateless Reset token and the RETIRED seq-1 token: client must stay open.
    let raw_sock = UdpSocket::bind(localhost_ephemeral()).expect("raw sock");
    let mut reset_pkt = [0u8; 40];
    for (label, tok) in [("unknown", [0x99; 16]), ("retired", retired_token)] {
        let pkt_len =
            encode_stateless_reset(&mut reset_pkt, &[0x12; 16], tok).expect("encode reset");
        raw_sock
            .send_to(&reset_pkt[..pkt_len], client_addr)
            .expect("send reset");
        for _ in 0..10 {
            client.drive().expect("c");
            while let Some(ev) = client.poll_event() {
                assert!(
                    !matches!(ev, EndpointEvent::Closed { conn, .. } if conn == c_handle),
                    "{label} stateless reset token must not close connection"
                );
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Send valid Stateless Reset matching the active seq-2 token: O(1) lookup must close client.
    let valid_len =
        encode_stateless_reset(&mut reset_pkt, &[0x34; 16], active_token).expect("encode valid");
    raw_sock
        .send_to(&reset_pkt[..valid_len], client_addr)
        .expect("send valid reset");

    let mut client_closed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !client_closed && Instant::now() < deadline {
        client.drive().expect("c");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Closed { conn, .. } if conn == c_handle) {
                client_closed = true;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        client_closed,
        "O(1) reset_token_table lookup must trigger Stateless Reset close on active token"
    );
}

#[test]
fn endpoint_waker_interrupts_blocking_drive_wait_immediately() {
    let (_client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);
    let mut ep: Endpoint<32, 2048> =
        Endpoint::bind_server(EndpointConfig::new(localhost_ephemeral()), server_tls)
            .expect("bind server");
    let waker = ep.waker();
    if !waker.is_active() {
        // Fallback backend (`PollUdp` / non-Linux): `drive_wait` returns immediately without blocking.
        ep.drive_wait(Some(Duration::from_millis(10)))
            .expect("fallback drive_wait");
        return;
    }

    let waker_bg = waker.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        waker_bg.wake();
    });

    let start = Instant::now();
    ep.drive_wait(Some(Duration::from_secs(5)))
        .expect("blocking drive_wait");
    let elapsed = start.elapsed();
    t.join().expect("join waker thread");

    assert!(
        elapsed < Duration::from_millis(1000),
        "eventfd wakeup must interrupt 5s drive_wait immediately, took {elapsed:?}"
    );
    assert!(
        ep.take_woken(),
        "UringDriver must record wakeup harvest after eventfd POLL_ADD completion"
    );
}

#[test]
fn endpoint_respects_io_config_prefer_io_uring_false() {
    use quic_uring::IoBackendKind;

    let (_client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);
    let mut cfg = EndpointConfig::new(localhost_ephemeral());
    cfg.io.prefer_io_uring = false;
    let mut ep: Endpoint<32, 2048> =
        Endpoint::bind_server(cfg, server_tls).expect("bind PollUdp endpoint");

    assert_eq!(
        ep.core_worker().capabilities().backend,
        Some(IoBackendKind::PollUdp),
        "EndpointConfig.io.prefer_io_uring = false must select PollUdp backend"
    );
    assert!(
        !ep.waker().is_active(),
        "EndpointConfig.io.prefer_io_uring = false must expose an inactive no-op IoWaker"
    );
    ep.drive_wait(Some(Duration::from_millis(10)))
        .expect("PollUdp drive_wait must return immediately");
}

#[test]
fn endpoint_reset_token_table_resists_cross_conn_hijack_and_handles_retire_prior_to() {
    use std::net::UdpSocket;

    use quic_buf::{EcnCodepoint, RxDatagram, SlabPool};
    use quic_core::{
        Connection, ConnectionConfig, ConnectionId, ConnectionState, Role, encode_stateless_reset,
    };
    use quic_crypto::derive_stateless_reset_token;
    use quic_tls_rustls::TlsSession;
    use quic_uring::monotonic_now_ns;

    let (client_tls, server_tls) = build_test_tls_configs(&[b"h3"], None);

    // Server 1 (legitimate Endpoint).
    let secret1 = [0x11u8; 32];
    let mut s1_cfg = EndpointConfig::new(localhost_ephemeral());
    s1_cfg.stateless_reset_secret = secret1;
    let mut server1: Endpoint<64, 2048> =
        Endpoint::bind_server(s1_cfg, server_tls.clone()).expect("bind server1");
    let s1_addr = server1.local_addr();

    // Server 2 (raw quic-core peer over UdpSocket so we can inject colliding token + retire_prior_to).
    let s2_sock = UdpSocket::bind(localhost_ephemeral()).expect("bind s2 sock");
    s2_sock.set_nonblocking(true).expect("nonblocking");
    let s2_addr = s2_sock.local_addr().expect("s2 addr");
    let s2_pool: Box<SlabPool<64, 2048>> = Box::new(SlabPool::new());
    let s2_cid0 = ConnectionId::try_from_slice(b"srv2cid0").expect("cid");
    let s2_token0 = [0xa0u8; 16];

    // Single client Endpoint connecting to BOTH Server 1 and Server 2.
    let mut client: Endpoint<64, 2048> =
        Endpoint::bind_client(EndpointConfig::new(localhost_ephemeral()), client_tls)
            .expect("bind client");
    let client_addr = client.local_addr();

    let c1 = client
        .connect(s1_addr, ServerName::try_from("quic-rs.test").expect("sni"))
        .expect("connect c1");
    let c2 = client
        .connect(s2_addr, ServerName::try_from("quic-rs.test").expect("sni"))
        .expect("connect c2");

    let mut s1_handle = None;
    let mut c1_connected = false;
    let mut c2_connected = false;
    let mut s2_conn: Option<(Box<Connection<4, 64>>, TlsSession)> = None;
    let mut rx_buf = [0u8; 2048];

    let deadline = Instant::now() + Duration::from_secs(5);
    while (s1_handle.is_none() || !c1_connected || !c2_connected) && Instant::now() < deadline {
        server1.drive().expect("s1 drive");
        client.drive().expect("c drive");

        // Drive raw Server 2.
        while let Ok((n, from)) = s2_sock.recv_from(&mut rx_buf) {
            let now = monotonic_now_ns();
            if s2_conn.is_none()
                && let Ok(quic_core::PacketHeader::Long(lh)) =
                    quic_core::packet::parse_header_prefix(&rx_buf[..n], 8)
            {
                let mut cfg =
                    ConnectionConfig::new(Role::Server, QuicVersion::V1, s2_cid0, lh.scid)
                        .with_external_tls()
                        .with_high_throughput_profile();
                cfg.local_transport_params
                    .original_destination_connection_id = Some(lh.dcid);
                cfg.local_transport_params.stateless_reset_token = Some(s2_token0);
                let conn = Box::new(Connection::new(cfg, lh.dcid, now).expect("s2 conn"));
                let tls = TlsSession::new_server(
                    &server_tls,
                    QuicVersion::V1,
                    conn.config().local_transport_params,
                )
                .expect("s2 tls");
                s2_conn = Some((conn, tls));
            }
            if let Some((conn, tls)) = s2_conn.as_mut() {
                let b = s2_pool.alloc().expect("alloc");
                {
                    let mut v = s2_pool.view_mut(b).expect("view");
                    v.append(&rx_buf[..n]).expect("append");
                }
                let rx_res = conn.on_rx_datagram(
                    &s2_pool,
                    RxDatagram {
                        buf: b,
                        len: n as u16,
                        path_id: 0,
                        rx_time: now,
                        ecn: EcnCodepoint::NotEct,
                    },
                );
                let tls_res = tls.drive(conn);
                if let Err(e) = tls_res {
                    panic!("s2 tls error: {e:?} (rx={rx_res:?})");
                }
                while let Ok(Some(tx)) = conn.poll_transmit(&s2_pool, now) {
                    if let Ok(v) = s2_pool.view(tx.buf) {
                        let _ = s2_sock.send_to(&v[..usize::from(tx.len)], from);
                    }
                    let _ = s2_pool.release(tx.buf);
                }
            }
        }
        if let Some((conn, tls)) = s2_conn.as_mut() {
            let now = monotonic_now_ns();
            conn.on_timeout(now);
            let _ = tls.drive(conn);
            while let Ok(Some(tx)) = conn.poll_transmit(&s2_pool, now) {
                if let Ok(v) = s2_pool.view(tx.buf) {
                    let _ = s2_sock.send_to(&v[..usize::from(tx.len)], client_addr);
                }
                let _ = s2_pool.release(tx.buf);
            }
        }

        while let Some(ev) = server1.poll_event() {
            if let EndpointEvent::Accepted { conn, .. } = ev {
                s1_handle = Some(conn);
            }
        }
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Connected { conn } if conn == c1) {
                c1_connected = true;
            }
            if matches!(ev, EndpointEvent::Connected { conn } if conn == c2) {
                c2_connected = true;
            }
            if let EndpointEvent::Closed { conn, error_code } = ev {
                panic!(
                    "unexpected client close during handshake: conn={conn:?} err={error_code:?}"
                );
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let s1_handle = s1_handle.expect("s1 accepted");
    assert!(
        c1_connected && c2_connected,
        "c1={c1_connected} c2={c2_connected} s2_state={:?}",
        s2_conn.as_ref().map(|(c, _)| c.state())
    );

    // Server 1 issues CID 1 with legitimate token T1.
    let s1_cid1 = server1.issue_connection_id(s1_handle).expect("s1 cid1");
    let token_t1 = derive_stateless_reset_token(&secret1, s1_cid1.as_slice());

    // Pump until client installs T1 for c1.
    for _ in 0..25 {
        server1.drive().expect("s1");
        client.drive().expect("c");
        std::thread::sleep(Duration::from_millis(1));
    }

    // Now untrusted Server 2 attempts to advertise the EXACT SAME token `token_t1` on seq=1,
    // and then forces `retire_prior_to = 2` on seq=2 with a fresh token `token_t2`, retiring both
    // seq=0 (`s2_token0`) and seq=1 (`token_t1`) on c2!
    let token_t2 = [0xb2u8; 16];
    let (s2_c, _) = s2_conn.as_mut().expect("s2 established");
    assert_eq!(s2_c.state(), ConnectionState::Established);
    let s2_cid1 = ConnectionId::try_from_slice(b"srv2cid1").expect("cid1");
    let s2_cid2 = ConnectionId::try_from_slice(b"srv2cid2").expect("cid2");
    s2_c.issue_new_connection_id(s2_cid1, token_t1, 0)
        .expect("s2 issue colliding T1");

    // Pump seq=1 to client first so c2 observes the colliding T1 before retiring it.
    for _ in 0..25 {
        let now = monotonic_now_ns();
        while let Ok(Some(tx)) = s2_c.poll_transmit(&s2_pool, now) {
            if let Ok(v) = s2_pool.view(tx.buf) {
                let _ = s2_sock.send_to(&v[..usize::from(tx.len)], client_addr);
            }
            let _ = s2_pool.release(tx.buf);
        }
        client.drive().expect("c");
        while let Ok((n, _)) = s2_sock.recv_from(&mut rx_buf) {
            let b = s2_pool.alloc().expect("alloc");
            {
                let mut v = s2_pool.view_mut(b).expect("view");
                v.append(&rx_buf[..n]).expect("append");
            }
            let _ = s2_c.on_rx_datagram(
                &s2_pool,
                RxDatagram {
                    buf: b,
                    len: n as u16,
                    path_id: 0,
                    rx_time: now,
                    ecn: EcnCodepoint::NotEct,
                },
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    // Now issue seq=2 with `retire_prior_to = 2` on Server 2, forcing client c2 to retire seq=0
    // and seq=1 (`token_t1`) via NEW_CONNECTION_ID `retire_prior_to`.
    s2_c.issue_new_connection_id(s2_cid2, token_t2, 2)
        .expect("s2 issue retire_prior_to=2");
    for _ in 0..25 {
        let now = monotonic_now_ns();
        while let Ok(Some(tx)) = s2_c.poll_transmit(&s2_pool, now) {
            if let Ok(v) = s2_pool.view(tx.buf) {
                let _ = s2_sock.send_to(&v[..usize::from(tx.len)], client_addr);
            }
            let _ = s2_pool.release(tx.buf);
        }
        client.drive().expect("c");
        while let Ok((n, _)) = s2_sock.recv_from(&mut rx_buf) {
            let b = s2_pool.alloc().expect("alloc");
            {
                let mut v = s2_pool.view_mut(b).expect("view");
                v.append(&rx_buf[..n]).expect("append");
            }
            let _ = s2_c.on_rx_datagram(
                &s2_pool,
                RxDatagram {
                    buf: b,
                    len: n as u16,
                    path_id: 0,
                    rx_time: now,
                    ecn: EcnCodepoint::NotEct,
                },
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    // 1. Sending Server 2's retired seq=0 token must NOT close either connection.
    let raw_sock = UdpSocket::bind(localhost_ephemeral()).expect("raw sock");
    let mut reset_pkt = [0u8; 40];
    let len0 = encode_stateless_reset(&mut reset_pkt, &[0x55; 16], s2_token0).expect("enc");
    raw_sock
        .send_to(&reset_pkt[..len0], client_addr)
        .expect("send retired s2_token0");
    for _ in 0..10 {
        client.drive().expect("c");
        while let Some(ev) = client.poll_event() {
            assert!(
                !matches!(ev, EndpointEvent::Closed { .. }),
                "retire_prior_to retired token must not close any connection: {ev:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    // 2. Sending Server 1's legitimate `token_t1` MUST still close `c1` (Server 2's colliding
    //    advertisement and subsequent retirement must NOT have hijacked or deleted `c1`'s entry!).
    let len1 = encode_stateless_reset(&mut reset_pkt, &[0x66; 16], token_t1).expect("enc");
    raw_sock
        .send_to(&reset_pkt[..len1], client_addr)
        .expect("send T1");
    let mut c1_closed = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !c1_closed && Instant::now() < deadline {
        client.drive().expect("c");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Closed { conn, .. } if conn == c1) {
                c1_closed = true;
            }
            assert!(
                !matches!(ev, EndpointEvent::Closed { conn, .. } if conn == c2),
                "T1 belongs to c1 and must not close c2"
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        c1_closed,
        "c1 must still close on T1 despite c2 advertising and retiring colliding T1"
    );

    // 3. Sending Server 2's active seq=2 `token_t2` must cleanly close `c2`.
    let len2 = encode_stateless_reset(&mut reset_pkt, &[0x77; 16], token_t2).expect("enc");
    raw_sock
        .send_to(&reset_pkt[..len2], client_addr)
        .expect("send T2");
    let mut c2_closed = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !c2_closed && Instant::now() < deadline {
        client.drive().expect("c");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Closed { conn, .. } if conn == c2) {
                c2_closed = true;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(c2_closed, "c2 must close on active seq=2 token_t2");
}

#[test]
fn endpoint_scales_o1_with_1000_idle_connections_and_1_active() {
    use quic_crypto::CipherSuite;
    use quic_uring::ConnectionProfile;

    let (client_tls, server_tls) =
        build_test_tls_configs(&[b"h3"], Some(CipherSuite::Aes128GcmSha256));
    let mut s_cfg = EndpointConfig::new(localhost_ephemeral());
    s_cfg.max_connections = 1024;
    let mut c_cfg = EndpointConfig::new(localhost_ephemeral());
    c_cfg.max_connections = 1024;
    c_cfg.profile = ConnectionProfile::Compact;
    s_cfg.profile = ConnectionProfile::Compact;

    let mut server: Endpoint<256, 2048> =
        Endpoint::bind_server(s_cfg, server_tls).expect("bind server");
    let mut client: Endpoint<256, 2048> =
        Endpoint::bind_client(c_cfg, client_tls).expect("bind client");
    let server_addr = server.local_addr();

    // Establish 1 real active connection, plus park 1,000 idle pending connections on `client`.
    let active = client
        .connect(server_addr, ServerName::try_from("localhost").expect("sni"))
        .expect("connect active");
    let mut established = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !established && Instant::now() < deadline {
        client.drive().expect("c");
        server.drive().expect("s");
        while let Some(ev) = client.poll_event() {
            if matches!(ev, EndpointEvent::Connected { conn } if conn == active) {
                established = true;
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    assert!(established, "active connection must establish");

    let blackhole_sock = std::net::UdpSocket::bind(localhost_ephemeral()).expect("bind blackhole");
    let blackhole = blackhole_sock.local_addr().expect("blackhole addr");
    let sni = ServerName::try_from("localhost").expect("sni");
    for _ in 0..1000 {
        client.connect(blackhole, sni.clone()).expect("park idle");
    }
    assert_eq!(client.active_connections(), 1001);

    // Drain any initial SQ-backpressured TX packets so all 1,000 parked connections are idle.
    for _ in 0..32 {
        client.drive().expect("drain dirty");
        if client.last_drive_polled_conns() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_micros(50));
    }
    client.drive().expect("idle tick");
    assert_eq!(
        client.last_drive_polled_conns(),
        0,
        "idle tick with zero RX/timers/mutations must touch 0 connections"
    );

    // Drive one stream write -> server echo -> client RX on the single active connection.
    let sid = client
        .open_stream(active, StreamDirection::Bidirectional)
        .expect("open_stream");
    client
        .stream_write(active, sid, b"o1-ping", true)
        .expect("stream_write");
    client.drive().expect("tx");
    assert_eq!(
        client.last_drive_polled_conns(),
        1,
        "writing to 1 stream must only drive that 1 dirty connection out of 1,001"
    );

    let mut server_conn = None;
    let mut echoed = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while echoed.is_empty() && Instant::now() < deadline {
        server.drive().expect("s");
        while let Some(ev) = server.poll_event() {
            match ev {
                EndpointEvent::Accepted { conn, .. } => server_conn = Some(conn),
                EndpointEvent::StreamReadable { conn, stream_id } => {
                    let mut buf = [0u8; 64];
                    if let Ok((n, fin)) = server.read_stream(conn, stream_id, &mut buf) {
                        server
                            .stream_write(conn, stream_id, &buf[..n], fin)
                            .expect("echo");
                    }
                }
                _ => {}
            }
        }
        client.drive().expect("c");
        assert!(
            client.last_drive_polled_conns() <= 2,
            "O(1) dirty-list must never scan the 1,000 idle connections (polled={})",
            client.last_drive_polled_conns()
        );
        while let Some(ev) = client.poll_event() {
            if let EndpointEvent::StreamReadable { conn, stream_id } = ev
                && conn == active
            {
                let mut buf = [0u8; 64];
                if let Ok((n, _)) = client.read_stream(conn, stream_id, &mut buf) {
                    echoed.extend_from_slice(&buf[..n]);
                }
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    assert!(server_conn.is_some());
    assert_eq!(echoed, b"o1-ping");
}
