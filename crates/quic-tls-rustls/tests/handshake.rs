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
