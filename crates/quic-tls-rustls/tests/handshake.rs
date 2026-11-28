//! End-to-end pure-Rust TLS 1.3 + QUIC v1/v2 handshake integration tests.

use quic_buf::{DurationNs, InstantNs};
use quic_core::{
    Connection, ConnectionConfig, ConnectionId, ConnectionState, PathId, Role, StreamDirection,
};
use quic_crypto::{CipherSuite, QuicVersion};
use quic_sim::{LinkProfile, SimHarness};
use quic_tls_rustls::test_certs::build_test_tls_configs;
use quic_tls_rustls::{HandshakeStatus, ServerName, TlsSession};

fn run_tls_handshake(
    version: QuicVersion,
    suite: CipherSuite,
    server_name: &'static str,
    link: LinkProfile,
    seed: u64,
) -> Result<(SimHarness, TlsSession, TlsSession), String> {
    let (client_tls_cfg, server_tls_cfg) = build_test_tls_configs(&[b"h3"], Some(suite));

    let client_cid =
        ConnectionId::try_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
            .expect("client cid");
    let server_cid =
        ConnectionId::try_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02])
            .expect("server cid");

    let client_cfg =
        ConnectionConfig::new(Role::Client, version, client_cid, server_cid).with_external_tls();
    let mut server_cfg =
        ConnectionConfig::new(Role::Server, version, server_cid, client_cid).with_external_tls();
    server_cfg
        .local_transport_params
        .original_destination_connection_id = Some(server_cid);

    let mut client_tls = TlsSession::new_client(
        &client_tls_cfg,
        version,
        ServerName::try_from(server_name).expect("server name"),
        client_cfg.local_transport_params,
    )
    .map_err(|e| e.to_string())?;
    let mut server_tls =
        TlsSession::new_server(&server_tls_cfg, version, server_cfg.local_transport_params)
            .map_err(|e| e.to_string())?;

    let mut client = Connection::new(client_cfg, server_cid, InstantNs::ZERO).expect("client");
    let mut server = Connection::new(server_cfg, server_cid, InstantNs::ZERO).expect("server");

    // Seed initial ClientHello before simulator loop starts.
    client_tls
        .drive(&mut client)
        .map_err(|e| format!("client init: {e}"))?;
    server_tls
        .drive(&mut server)
        .map_err(|e| format!("server init: {e}"))?;

    let mut sim = SimHarness::new(client, server, seed);
    sim.set_link(PathId::PRIMARY, link);

    for _ in 0..160 {
        let c_st = client_tls
            .drive(&mut sim.client)
            .map_err(|e| format!("client drive: {e}"))?;
        let s_st = server_tls
            .drive(&mut sim.server)
            .map_err(|e| format!("server drive: {e}"))?;
        sim.run_until(sim.now() + DurationNs::from_millis(25));

        if c_st == HandshakeStatus::Complete
            && s_st == HandshakeStatus::Complete
            && sim.client.state() == ConnectionState::Established
            && sim.server.state() == ConnectionState::Established
        {
            return Ok((sim, client_tls, server_tls));
        }
    }

    Err(format!(
        "handshake timed out: client={:?} (tls_done={}), server={:?} (tls_done={})",
        sim.client.state(),
        client_tls.is_complete(),
        sim.server.state(),
        server_tls.is_complete(),
    ))
}

#[test]
fn pure_rust_tls13_handshake_v1_aes_and_v2_chacha20_with_alpn_and_key_update() {
    for (version, suite) in [
        (QuicVersion::V1, CipherSuite::Aes128GcmSha256),
        (QuicVersion::V1, CipherSuite::Aes256GcmSha384),
        (QuicVersion::V2, CipherSuite::Aes256GcmSha384),
        (QuicVersion::V2, CipherSuite::ChaCha20Poly1305Sha256),
    ] {
        let (mut sim, client_tls, server_tls) =
            run_tls_handshake(version, suite, "localhost", LinkProfile::default(), 42)
                .expect("pure-rust TLS 1.3 QUIC handshake must succeed");

        assert_eq!(client_tls.alpn_protocol(), Some(b"h3".as_slice()));
        assert_eq!(server_tls.alpn_protocol(), Some(b"h3".as_slice()));
        assert_eq!(client_tls.negotiated_suite(), Some(suite));
        assert_eq!(server_tls.negotiated_suite(), Some(suite));
        assert!(sim.client.peer_transport_params().is_some());
        assert!(sim.server.peer_transport_params().is_some());
        assert_eq!(
            sim.client
                .peer_transport_params()
                .expect("tp")
                .initial_max_path_id,
            Some(3)
        );

        // Exchange stream data + datagram, rotate 1-RTT key phase, then exchange more data!
        let sid = sim
            .client
            .open_stream(StreamDirection::Bidirectional)
            .expect("open bidi");
        assert_eq!(
            sim.client
                .stream_write(sid, b"hello pure-rust tls13 quic!", true)
                .expect("write"),
            27
        );
        sim.client
            .send_datagram(None, b"dgram-before-key-update")
            .expect("dgram");
        sim.run_until(sim.now() + DurationNs::from_millis(80));

        let mut buf = [0u8; 128];
        let (n, fin) = sim.server.read_stream(sid, &mut buf).expect("read stream");
        assert!(fin);
        assert_eq!(&buf[..n], b"hello pure-rust tls13 quic!");
        let (_, dg_len) = sim.server.recv_datagram(&mut buf).expect("recv datagram");
        assert_eq!(&buf[..dg_len], b"dgram-before-key-update");

        // Trigger 1-RTT key phase rotation on real TLS 1.3 derived application traffic secrets!
        sim.client.initiate_key_update().expect("key update");
        sim.client
            .send_datagram(None, b"dgram-after-key-update")
            .expect("dgram 2");
        sim.run_until(sim.now() + DurationNs::from_millis(80));
        let (_, dg2_len) = sim
            .server
            .recv_datagram(&mut buf)
            .expect("recv post-update datagram");
        assert_eq!(&buf[..dg2_len], b"dgram-after-key-update");
        assert!(
            sim.server.key_phase(),
            "server must rotate to matching key phase"
        );
    }
}

#[test]
fn pure_rust_tls13_handshake_recovers_under_crypto_packet_loss() {
    let lossy = LinkProfile {
        one_way_latency: DurationNs::from_millis(15),
        jitter_max: DurationNs::from_millis(3),
        loss_rate_ppm: 180_000, // 18% loss during TLS handshake!
        reorder_rate_ppm: 100_000,
        ecn_ce_rate_ppm: 0,
        blackhole: false,
        bandwidth_bps: Some(10_000_000),
    };
    let (sim, client_tls, server_tls) = run_tls_handshake(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        "quic-rs.test",
        lossy,
        9001,
    )
    .expect("TLS 1.3 handshake must survive 18% loss via CRYPTO retransmission");

    assert_eq!(sim.client.state(), ConnectionState::Established);
    assert_eq!(sim.server.state(), ConnectionState::Established);
    assert_eq!(client_tls.alpn_protocol(), Some(b"h3".as_slice()));
    assert_eq!(server_tls.alpn_protocol(), Some(b"h3".as_slice()));
}

#[test]
fn pure_rust_tls13_rejects_mismatched_certificate_hostname() {
    let err = run_tls_handshake(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        "evil.invalid",
        LinkProfile::default(),
        123,
    )
    .expect_err("wrong SNI must fail WebPKI certificate verification");
    assert!(
        err.contains("client drive"),
        "expected client certificate verification failure, got: {err}"
    );
}

#[test]
fn pure_rust_tls13_session_resumption_and_zero_rtt_early_data() {
    let (mut client_tls_cfg, mut server_tls_cfg) =
        build_test_tls_configs(&[b"h3"], Some(CipherSuite::Aes256GcmSha384));
    client_tls_cfg.enable_early_data = true;
    server_tls_cfg.max_early_data_size = u32::MAX;

    // 1. Initial full handshake to receive a TLS 1.3 NewSessionTicket into client_tls_cfg's cache.
    let c_cid1 = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 1]).expect("c1");
    let s_cid1 = ConnectionId::try_from_slice(&[9, 8, 7, 6, 5, 4, 3, 1]).expect("s1");
    let c_cfg1 = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid1, s_cid1)
        .with_external_tls()
        .with_high_throughput_profile();
    let mut s_cfg1 = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid1, c_cid1)
        .with_external_tls()
        .with_high_throughput_profile();
    s_cfg1
        .local_transport_params
        .original_destination_connection_id = Some(s_cid1);

    let mut c_tls1 = TlsSession::new_client(
        &client_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("quic-rs.test").expect("sni"),
        c_cfg1.local_transport_params,
    )
    .expect("c_tls1");
    let mut s_tls1 = TlsSession::new_server(
        &server_tls_cfg,
        QuicVersion::V1,
        s_cfg1.local_transport_params,
    )
    .expect("s_tls1");
    let mut c1: Connection<4, 64> = Connection::new(c_cfg1, s_cid1, InstantNs::ZERO).expect("c1");
    let mut s1: Connection<4, 64> = Connection::new(s_cfg1, s_cid1, InstantNs::ZERO).expect("s1");
    c_tls1.drive(&mut c1).expect("c1 init");
    s_tls1.drive(&mut s1).expect("s1 init");
    let mut sim1 = SimHarness::new(c1, s1, 100);
    for _ in 0..80 {
        c_tls1.drive(&mut sim1.client).expect("c1");
        s_tls1.drive(&mut sim1.server).expect("s1");
        sim1.run_until(sim1.now() + DurationNs::from_millis(15));
    }
    assert!(c_tls1.is_complete() && s_tls1.is_complete());
    assert_eq!(
        c_tls1.negotiated_suite(),
        Some(CipherSuite::Aes256GcmSha384)
    );

    // 2. Second connection reusing `client_tls_cfg` session ticket cache -> 0-RTT early data!
    let c_cid2 = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 2]).expect("c2");
    let s_cid2 = ConnectionId::try_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]).expect("s2");
    let c_cfg2 = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid2, s_cid2)
        .with_external_tls()
        .with_high_throughput_profile();
    let mut s_cfg2 = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid2, c_cid2)
        .with_external_tls()
        .with_high_throughput_profile();
    s_cfg2
        .local_transport_params
        .original_destination_connection_id = Some(s_cid2);

    let mut c_tls2 = TlsSession::new_client(
        &client_tls_cfg,
        QuicVersion::V1,
        ServerName::try_from("quic-rs.test").expect("sni"),
        c_cfg2.local_transport_params,
    )
    .expect("c_tls2");
    let mut s_tls2 = TlsSession::new_server(
        &server_tls_cfg,
        QuicVersion::V1,
        s_cfg2.local_transport_params,
    )
    .expect("s_tls2");
    let mut c2: Connection<4, 64> = Connection::new(c_cfg2, s_cid2, InstantNs::ZERO).expect("c2");
    let mut s2: Connection<4, 64> = Connection::new(s_cfg2, s_cid2, InstantNs::ZERO).expect("s2");
    // Apply remembered server transport parameters for 0-RTT stream limits.
    c2.apply_peer_transport_params(
        sim1.client
            .peer_transport_params()
            .copied()
            .expect("remembered server tp"),
    )
    .expect("apply remembered tp");
    c_tls2.drive(&mut c2).expect("c2 init");
    s_tls2.drive(&mut s2).expect("s2 init");

    assert!(
        c_tls2.zero_rtt_enabled() && c2.has_zero_rtt_keys(),
        "resumed client must derive and install 0-RTT keys before first server flight"
    );

    // Queue 0-RTT early data BEFORE the handshake completes!
    let early_sid = c2
        .open_stream(StreamDirection::Bidirectional)
        .expect("open 0rtt stream");
    c2.stream_write(early_sid, b"early-data-over-aes256-0rtt", true)
        .expect("write 0rtt");

    let mut sim2 = SimHarness::new(c2, s2, 200);
    for _ in 0..80 {
        c_tls2.drive(&mut sim2.client).expect("c2");
        s_tls2.drive(&mut sim2.server).expect("s2");
        sim2.run_until(sim2.now() + DurationNs::from_millis(15));
    }
    assert!(c_tls2.is_complete() && s_tls2.is_complete());
    assert!(
        c_tls2.is_early_data_accepted(),
        "server must accept 0-RTT early data on resumed ticket"
    );
    assert!(
        sim2.client.metrics().zero_rtt_packets_sent >= 1,
        "client must transmit at least one 0-RTT packet"
    );
    assert!(
        sim2.server.metrics().zero_rtt_packets_received >= 1,
        "server must decrypt at least one 0-RTT packet"
    );

    let mut rx = [0u8; 64];
    let (n, fin) = sim2
        .server
        .read_stream(early_sid, &mut rx)
        .expect("server read 0rtt stream");
    assert!(fin);
    assert_eq!(&rx[..n], b"early-data-over-aes256-0rtt");
}

#[cfg(feature = "hw-crypto")]
#[test]
fn hw_crypto_graviola_tls13_handshake_completes_and_transfers_stream_data() {
    use std::sync::Arc;

    use quic_tls_rustls::test_certs::generate_ed25519_cert;
    use quic_tls_rustls::{
        ClientConfig, RootCertStore, ServerConfig, hardware_accelerated_quic_provider_for_suite,
    };

    let id = generate_ed25519_cert(&["localhost"]);
    let provider = Arc::new(hardware_accelerated_quic_provider_for_suite(
        CipherSuite::Aes128GcmSha256,
    ));

    let mut roots = RootCertStore::empty();
    roots.add(id.cert_der.clone()).expect("add root");

    let mut client_tls_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("client tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let mut server_tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("server tls13")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert_der], id.key_der)
        .expect("server cert");
    server_tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let c_cid = ConnectionId::try_from_slice(b"hwclnt01").expect("c cid");
    let s_cid = ConnectionId::try_from_slice(b"hwsrvr01").expect("s cid");
    let c_cfg =
        ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid).with_external_tls();
    let mut s_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid).with_external_tls();
    s_cfg
        .local_transport_params
        .original_destination_connection_id = Some(s_cid);

    let mut c_tls = TlsSession::new_client(
        &Arc::new(client_tls_cfg),
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("sni"),
        c_cfg.local_transport_params,
    )
    .expect("c tls");
    let mut s_tls = TlsSession::new_server(
        &Arc::new(server_tls_cfg),
        QuicVersion::V1,
        s_cfg.local_transport_params,
    )
    .expect("s tls");

    let mut client: Connection<4, 64> =
        Connection::new(c_cfg, s_cid, InstantNs::ZERO).expect("client");
    let mut server: Connection<4, 64> =
        Connection::new(s_cfg, s_cid, InstantNs::ZERO).expect("server");
    c_tls.drive(&mut client).expect("c drive");
    s_tls.drive(&mut server).expect("s drive");

    let mut sim = SimHarness::new(client, server, 0x55aa);
    sim.set_link(PathId::PRIMARY, LinkProfile::default());
    for step in 1..=60u64 {
        sim.run_until(InstantNs::from_millis(step * 15));
        c_tls.drive(&mut sim.client).expect("c drive");
        s_tls.drive(&mut sim.server).expect("s drive");
        if sim.client.state() == ConnectionState::Established
            && sim.server.state() == ConnectionState::Established
        {
            break;
        }
    }
    assert_eq!(sim.client.state(), ConnectionState::Established);
    assert_eq!(sim.server.state(), ConnectionState::Established);

    let sid = sim
        .client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open stream");
    sim.client
        .stream_write(sid, b"graviola-hw-crypto-stream", true)
        .expect("write");
    let after = sim.now() + DurationNs::from_millis(400);
    sim.run_until(after);

    let mut rx = [0u8; 64];
    let (n, fin) = sim.server.read_stream(sid, &mut rx).expect("read");
    assert!(fin);
    assert_eq!(&rx[..n], b"graviola-hw-crypto-stream");
}
