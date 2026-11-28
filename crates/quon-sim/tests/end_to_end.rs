//! End-to-end deterministic integration tests covering all three quic-rs pillars:
//! 1. Completion-first SlabPool + SO_TXTIME pacing + QUIC-LB routing
//! 2. Strict no_std Sans-I/O wire/state/recovery correctness
//! 3. Pure-Rust v1/v2 crypto + first-class Multipath failover + BBRv3

use quon_buf::{DurationNs, InstantNs};
use quon_core::{
    Connection, ConnectionConfig, ConnectionEvent, ConnectionId, ConnectionState, PathId,
    PathState, Role, StreamDirection, StreamId,
};
use quon_crypto::{CipherSuite, QuicVersion, TrafficSecret};
use quon_lb::{
    CidGenerator, CidRouter, ConfigId, LbAlgorithm, LbConfig, LengthMode, RouteDecision, ServerId,
};
use quon_sim::{LinkProfile, SimHarness};

/// Helper that builds a Client + Server pair, runs the encrypted Initial -> Handshake -> 1-RTT
/// transition, and returns the established `SimHarness`.
fn establish_pair(
    version: QuicVersion,
    suite: CipherSuite,
    seed: u64,
    primary_link: LinkProfile,
) -> SimHarness {
    let client_cid =
        ConnectionId::try_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
            .expect("client cid");
    let server_cid =
        ConnectionId::try_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02])
            .expect("server cid");

    let client_cfg = ConnectionConfig::new(Role::Client, version, client_cid, server_cid);
    let server_cfg = ConnectionConfig::new(Role::Server, version, server_cid, client_cid);

    let client = Connection::new(client_cfg, server_cid, InstantNs::ZERO).expect("client");
    let server = Connection::new(server_cfg, server_cid, InstantNs::ZERO).expect("server");

    let mut sim = SimHarness::new(client, server, seed);
    sim.set_link(PathId::PRIMARY, primary_link);

    // Phase 1: Exchange Initial packets (RFC 9001/9369 Initial keys).
    sim.run_until(InstantNs::from_millis(60));

    // Phase 2: Install Handshake keys and exchange encrypted Handshake packets.
    let c_hs_secret = TrafficSecret::new([0x21; 32]);
    let s_hs_secret = TrafficSecret::new([0x22; 32]);
    sim.client
        .install_handshake_keys(
            c_hs_secret.derive_key_set(version, suite).expect("c hs tx"),
            s_hs_secret.derive_key_set(version, suite).expect("c hs rx"),
        )
        .expect("install client hs keys");
    sim.server
        .install_handshake_keys(
            s_hs_secret.derive_key_set(version, suite).expect("s hs tx"),
            c_hs_secret.derive_key_set(version, suite).expect("s hs rx"),
        )
        .expect("install server hs keys");

    sim.run_until(InstantNs::from_millis(120));

    // Phase 3: Install 1-RTT Application secrets; server emits HANDSHAKE_DONE -> Established!
    sim.client
        .install_application_secrets(
            suite,
            TrafficSecret::new([0x31; 32]),
            TrafficSecret::new([0x32; 32]),
        )
        .expect("client app keys");
    sim.server
        .install_application_secrets(
            suite,
            TrafficSecret::new([0x32; 32]),
            TrafficSecret::new([0x31; 32]),
        )
        .expect("server app keys");

    sim.run_until(InstantNs::from_millis(800));
    assert_eq!(sim.client.state(), ConnectionState::Established);
    assert_eq!(sim.server.state(), ConnectionState::Established);
    sim
}

#[test]
fn encrypted_handshake_datagram_and_stream_v1_aes_and_v2_chacha20() {
    for (version, suite) in [
        (QuicVersion::V1, CipherSuite::Aes128GcmSha256),
        (QuicVersion::V2, CipherSuite::ChaCha20Poly1305Sha256),
    ] {
        let mut sim = establish_pair(version, suite, 7, LinkProfile::default());

        let sid = StreamId::new(Role::Client, StreamDirection::Bidirectional, 0).expect("sid");
        sim.client
            .send_stream(sid, 0, true, b"GET /quic-rs HTTP/3")
            .expect("queue stream");
        sim.client
            .send_datagram(Some(PathId::PRIMARY), b"ultra-low-latency-tick")
            .expect("queue datagram");

        sim.run_until(sim.now() + DurationNs::from_millis(100));

        let got_stream = sim.server_events.iter().any(|ev| {
            matches!(
                ev,
                ConnectionEvent::StreamDataReceived {
                    stream_id,
                    offset: 0,
                    fin: true,
                    payload,
                    len,
                } if *stream_id == sid && &payload[..*len] == b"GET /quic-rs HTTP/3"
            )
        });
        let got_datagram = sim.server_events.iter().any(|ev| {
            matches!(
                ev,
                ConnectionEvent::DatagramReceived {
                    path_id: PathId::PRIMARY,
                    payload,
                    len,
                } if &payload[..*len] == b"ultra-low-latency-tick"
            )
        });
        assert!(
            got_stream,
            "server must receive stream data for {version:?}/{suite:?}"
        );
        assert!(
            got_datagram,
            "server must receive datagram for {version:?}/{suite:?}"
        );

        // Zero SlabPool buffer leaks on both endpoints!
        assert_eq!(sim.client_pool.allocated_count(), 0);
        assert_eq!(sim.server_pool.allocated_count(), 0);
    }
}

#[test]
fn lossy_and_reordered_link_recovers_and_updates_bbrv3_and_ecn() {
    let link = LinkProfile {
        one_way_latency: DurationNs::from_millis(15),
        jitter_max: DurationNs::from_millis(4),
        loss_rate_ppm: 120_000,    // 12% packet loss
        reorder_rate_ppm: 200_000, // 20% reordering
        ecn_ce_rate_ppm: 150_000,  // 15% ECN-CE marking
        bandwidth_bps: Some(2_000_000),
        blackhole: false,
    };
    let mut sim = establish_pair(QuicVersion::V1, CipherSuite::Aes128GcmSha256, 42, link);

    for i in 0..16u8 {
        sim.client
            .send_datagram(None, &[i; 64])
            .expect("queue datagram");
        sim.run_until(sim.now() + DurationNs::from_millis(25));
    }
    sim.run_until(sim.now() + DurationNs::from_millis(500));

    let primary = sim
        .client
        .paths()
        .get(PathId::PRIMARY)
        .expect("primary path");
    assert!(
        primary.rtt.has_sample(),
        "RTT estimator must record real samples"
    );
    assert!(
        primary.rtt.smoothed_rtt() >= DurationNs::from_millis(20)
            && primary.rtt.smoothed_rtt() <= DurationNs::from_millis(100),
        "smoothed RTT should track ~30ms link, got {:?}",
        primary.rtt.smoothed_rtt()
    );
    assert!(
        sim.stats.dropped_packets > 0,
        "lossy link must drop packets"
    );
    assert!(sim.stats.ecn_ce_marked > 0, "ECN link must mark packets");
    assert_eq!(
        sim.stats.pacing_monotonic_violations, 0,
        "BBRv3 SO_TXTIME pacing timestamps must be strictly monotonic"
    );
    assert_eq!(sim.client_pool.allocated_count(), 0);
    assert_eq!(sim.server_pool.allocated_count(), 0);
}

#[test]
fn multipath_validation_and_automatic_blackhole_failover() {
    let fast_primary = LinkProfile {
        one_way_latency: DurationNs::from_millis(10),
        ..LinkProfile::default()
    };
    let backup_link = LinkProfile {
        one_way_latency: DurationNs::from_millis(25),
        ..LinkProfile::default()
    };

    let mut sim = establish_pair(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        99,
        fast_primary,
    );
    let backup_path = PathId(1);
    sim.set_link(backup_path, backup_link);

    // Add backup path with PATH_CHALLENGE and mark Standby after validation.
    let now = sim.now();
    sim.client
        .add_path(backup_path, *b"MP-PROBE", now)
        .expect("add backup path");
    sim.run_until(now + DurationNs::from_millis(120));

    assert!(
        sim.client_events
            .contains(&ConnectionEvent::PathValidated(backup_path)),
        "backup path must validate via encrypted PATH_CHALLENGE/PATH_RESPONSE"
    );
    assert_eq!(
        sim.client.paths().get(backup_path).expect("p1").state,
        PathState::Active
    );

    // Demote Path 1 to Standby so primary traffic uses Path 0 until failure.
    sim.client
        .set_path_standby(backup_path)
        .expect("mark backup standby");

    // Inject total blackhole on Path 0!
    sim.set_blackhole(PathId::PRIMARY, true);
    sim.client
        .send_datagram(None, b"before-failover")
        .expect("send on failing primary");

    // Advance clock across PTO backoff threshold so client abandons Path 0 and fails over to Path 1.
    sim.run_until(sim.now() + DurationNs::from_secs(4));

    assert!(
        sim.client
            .paths()
            .get(PathId::PRIMARY)
            .expect("p0")
            .state
            .is_abandoned(),
        "stalled primary path must transition to Abandoned after PTO threshold"
    );
    assert_eq!(
        sim.client.paths().get(backup_path).expect("p1").state,
        PathState::Active,
        "standby backup path must be promoted to Active on failover"
    );

    // Now send new traffic; it must arrive at the server over backup_path (PathId(1))!
    sim.client
        .send_datagram(None, b"after-failover-ok")
        .expect("send post-failover");
    sim.run_until(sim.now() + DurationNs::from_millis(150));

    let delivered_on_backup = sim.server_events.iter().any(|ev| {
        matches!(
            ev,
            ConnectionEvent::DatagramReceived {
                path_id,
                payload,
                len,
            } if *path_id == backup_path && &payload[..*len] == b"after-failover-ok"
        )
    });
    assert!(
        delivered_on_backup,
        "post-failover datagram must be delivered over backup path"
    );
}

#[test]
fn one_rtt_key_phase_rotation_mid_connection() {
    let mut sim = establish_pair(
        QuicVersion::V1,
        CipherSuite::ChaCha20Poly1305Sha256,
        123,
        LinkProfile::default(),
    );

    assert!(!sim.client.key_phase());
    assert!(!sim.server.key_phase());

    // Client rotates 1-RTT keys and transmits under key_phase = true.
    sim.client.initiate_key_update().expect("rotate keys");
    assert!(sim.client.key_phase());
    sim.client
        .send_datagram(None, b"post-key-update-secret")
        .expect("send under new key phase");

    sim.run_until(sim.now() + DurationNs::from_millis(100));

    assert!(
        sim.server.key_phase(),
        "server must transparently rotate RX keys upon seeing new key phase bit"
    );
    let received = sim.server_events.iter().any(|ev| {
        matches!(
            ev,
            ConnectionEvent::DatagramReceived { payload, len, .. }
            if &payload[..*len] == b"post-key-update-secret"
        )
    });
    assert!(
        received,
        "server must decrypt payload under rotated key phase"
    );
}

#[test]
fn quic_lb_cid_integrates_with_quic_core_and_stateless_router() {
    let cfg_id = ConfigId::try_new(4).expect("cfg 4");
    let worker_id = ServerId::from_u32(7);
    let lb_cfg = LbConfig::try_new(
        cfg_id,
        4,
        7,
        LengthMode::SelfDescribing,
        LbAlgorithm::StreamCipher { key: [0x9b; 16] },
    )
    .expect("feistel lb cfg");

    let generator = CidGenerator::try_new(lb_cfg.clone(), worker_id).expect("gen");
    let gen_cid = generator.generate(&[1, 2, 3, 4, 5, 6, 7], 0).expect("cid");
    let core_cid = ConnectionId::try_from_slice(gen_cid.as_slice()).expect("valid core cid");

    let mut router = CidRouter::new();
    router.install_config(lb_cfg);
    assert_eq!(
        router.route(core_cid.as_slice()),
        Ok(RouteDecision::Routed {
            config_id: cfg_id,
            server_id: worker_id
        })
    );
}

#[test]
fn simulation_is_bit_for_bit_deterministic_for_identical_seed() {
    let run_once = || {
        let link = LinkProfile {
            one_way_latency: DurationNs::from_millis(12),
            jitter_max: DurationNs::from_millis(5),
            loss_rate_ppm: 100_000,
            reorder_rate_ppm: 150_000,
            ecn_ce_rate_ppm: 100_000,
            bandwidth_bps: Some(1_500_000),
            blackhole: false,
        };
        let mut sim = establish_pair(QuicVersion::V2, CipherSuite::Aes128GcmSha256, 2026, link);
        for i in 0..10u8 {
            sim.client.send_datagram(None, &[i; 48]).expect("send");
            sim.run_until(sim.now() + DurationNs::from_millis(20));
        }
        sim.run_until(sim.now() + DurationNs::from_millis(300));
        (
            sim.stats.trace_hash,
            sim.stats.client_tx_packets,
            sim.stats.server_tx_packets,
            sim.stats.dropped_packets,
            sim.stats.ecn_ce_marked,
            sim.client
                .paths()
                .get(PathId::PRIMARY)
                .expect("p0")
                .rtt
                .smoothed_rtt(),
        )
    };

    let a = run_once();
    let b = run_once();
    assert_eq!(
        a, b,
        "identical seed must yield bit-for-bit identical simulation results"
    );
}

#[test]
fn graceful_connection_close_enters_draining_and_terminates_cleanly() {
    let mut sim = establish_pair(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        777,
        LinkProfile::default(),
    );

    let now = sim.now();
    sim.client
        .close(quon_core::VarInt::from(0u8), now)
        .expect("initiate close");
    assert!(matches!(
        sim.client.state(),
        ConnectionState::Closing { .. }
    ));

    // Deliver CONNECTION_CLOSE to server -> server enters Draining.
    sim.run_until(now + DurationNs::from_millis(40));
    assert!(
        matches!(
            sim.server.state(),
            ConnectionState::Draining { .. } | ConnectionState::Closed
        ),
        "server must enter Draining or Closed after peer CONNECTION_CLOSE, got {:?}",
        sim.server.state()
    );

    // Advance past 3 * PTO drain deadline -> both reach terminal Closed state.
    sim.run_until(now + DurationNs::from_secs(2));
    assert_eq!(sim.client.state(), ConnectionState::Closed);
    assert_eq!(sim.server.state(), ConnectionState::Closed);
    assert_eq!(sim.client_pool.allocated_count(), 0);
    assert_eq!(sim.server_pool.allocated_count(), 0);
}

#[test]
fn multi_step_key_phase_rotation_and_reordered_old_phase_packet() {
    let mut sim = establish_pair(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        555,
        LinkProfile::default(),
    );

    // 1. Client initiates key update (0 -> 1); initiating a second update before peer responds
    //    must be rejected per RFC 9001 §6.1.
    sim.client.initiate_key_update().expect("update 0 -> 1");
    assert_eq!(
        sim.client.initiate_key_update(),
        Err(quon_core::CoreError::InvalidStateTransition),
        "cannot initiate a second key update before peer acknowledges current phase"
    );
    sim.client
        .send_datagram(None, b"phase-1-from-client")
        .expect("c send phase 1");
    sim.run_until(sim.now() + DurationNs::from_millis(80));

    sim.server
        .send_datagram(None, b"phase-1-from-server")
        .expect("s send phase 1");
    sim.run_until(sim.now() + DurationNs::from_millis(80));

    assert!(sim.client.key_phase());
    assert!(sim.server.key_phase());
    assert!(
        sim.client_events.iter().any(|ev| matches!(
            ev,
            ConnectionEvent::DatagramReceived { payload, len, .. }
            if &payload[..*len] == b"phase-1-from-server"
        )),
        "client must decrypt server's phase-1 reply"
    );

    // 2. Now queue a phase-1 packet on client, capture its wire bytes before rotating to phase 0,
    //    then rotate 1 -> 0, send a phase-0 packet FIRST, and deliver the old phase-1 packet AFTER
    //    (out-of-order across key phase boundary, RFC 9001 §6.4)!
    sim.client
        .send_datagram(None, b"delayed-phase-1")
        .expect("queue delayed phase 1");
    let t_now = sim.now();
    let delayed_tx = sim
        .client
        .poll_transmit(&sim.client_pool, t_now)
        .expect("poll delayed")
        .expect("tx");
    let delayed_wire = sim.client_pool.view(delayed_tx.buf).expect("view").to_vec();
    sim.client_pool
        .release(delayed_tx.buf)
        .expect("release delayed");

    // Rotate 1 -> 0 and deliver a phase-0 packet to server first.
    sim.client.initiate_key_update().expect("update 1 -> 0");
    assert!(!sim.client.key_phase());
    sim.client
        .send_datagram(None, b"phase-0-second-gen")
        .expect("queue phase 0 gen 2");
    sim.run_until(sim.now() + DurationNs::from_millis(80));

    assert!(
        !sim.server.key_phase(),
        "server must rotate 1 -> 0 on second key update"
    );
    assert!(
        sim.server_events.iter().any(|ev| matches!(
            ev,
            ConnectionEvent::DatagramReceived { payload, len, .. }
            if &payload[..*len] == b"phase-0-second-gen"
        )),
        "server must decrypt second-generation phase-0 payload"
    );

    // Now deliver the reordered old phase-1 packet AFTER server already moved to phase 0!
    let b = sim.server_pool.alloc().expect("alloc");
    sim.server_pool
        .view_mut(b)
        .expect("v")
        .append(&delayed_wire)
        .expect("app");
    let rx_now = sim.now();
    sim.server
        .on_rx_datagram(
            &sim.server_pool,
            quon_buf::RxDatagram {
                buf: b,
                len: delayed_wire.len() as u16,
                path_id: 0,
                rx_time: rx_now,
                ecn: quon_buf::EcnCodepoint::Ect0,
            },
        )
        .expect("server must retain previous RX key for out-of-order packets (RFC 9001 §6.4)");
    while let Some(ev) = sim.server.poll_event() {
        sim.server_events.push(ev);
    }
    assert!(
        sim.server_events.iter().any(|ev| matches!(
            ev,
            ConnectionEvent::DatagramReceived { payload, len, .. }
            if &payload[..*len] == b"delayed-phase-1"
        )),
        "out-of-order previous-phase packet must still be delivered"
    );

    // Server sends back under gen 2 phase 0 -> client must decrypt it cleanly!
    sim.server
        .send_datagram(None, b"server-gen2-reply")
        .expect("s send gen2");
    sim.run_until(sim.now() + DurationNs::from_millis(80));
    assert!(
        sim.client_events.iter().any(|ev| matches!(
            ev,
            ConnectionEvent::DatagramReceived { payload, len, .. }
            if &payload[..*len] == b"server-gen2-reply"
        )),
        "client must decrypt server's second-generation phase-0 reply"
    );
    assert_eq!(sim.stats.client_rx_errors, 0);
    assert_eq!(sim.stats.server_rx_errors, 0);
}

#[test]
fn multipath_secondary_to_tertiary_failover_and_zero_inflight_leak() {
    let mut sim = establish_pair(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        888,
        LinkProfile {
            one_way_latency: DurationNs::from_millis(10),
            ..LinkProfile::default()
        },
    );
    let p1 = PathId(1);
    let p2 = PathId(2);
    sim.set_link(
        p1,
        LinkProfile {
            one_way_latency: DurationNs::from_millis(15),
            ..LinkProfile::default()
        },
    );
    sim.set_link(
        p2,
        LinkProfile {
            one_way_latency: DurationNs::from_millis(25),
            ..LinkProfile::default()
        },
    );

    let now = sim.now();
    sim.client.add_path(p1, *b"PROBE-P1", now).expect("add p1");
    sim.client.add_path(p2, *b"PROBE-P2", now).expect("add p2");
    sim.run_until(now + DurationNs::from_millis(150));
    assert_eq!(
        sim.client.paths().get(p1).expect("p1").state,
        PathState::Active
    );
    assert_eq!(
        sim.client.paths().get(p2).expect("p2").state,
        PathState::Active
    );

    sim.client.set_path_standby(p1).expect("p1 standby");
    sim.client.set_path_standby(p2).expect("p2 standby");

    // Blackhole PRIMARY -> fail over to p1.
    sim.set_blackhole(PathId::PRIMARY, true);
    sim.client.send_datagram(None, b"lost-on-p0").expect("send");
    sim.run_until(sim.now() + DurationNs::from_secs(4));
    assert!(
        sim.client
            .paths()
            .get(PathId::PRIMARY)
            .expect("p0")
            .state
            .is_abandoned()
    );
    assert_eq!(
        sim.client.paths().get(p1).expect("p1").state,
        PathState::Active
    );

    // Send healthy packet on p1 to prove p1 works.
    sim.client.send_datagram(None, b"ok-on-p1").expect("send");
    sim.run_until(sim.now() + DurationNs::from_millis(120));
    assert!(sim.server_events.iter().any(|ev| matches!(
        ev,
        ConnectionEvent::DatagramReceived { path_id, payload, len }
        if *path_id == p1 && &payload[..*len] == b"ok-on-p1"
    )));

    // Now blackhole p1 TOO -> must automatically fail over from p1 to p2!
    sim.set_blackhole(p1, true);
    sim.client.send_datagram(None, b"lost-on-p1").expect("send");
    sim.run_until(sim.now() + DurationNs::from_secs(6));
    assert!(
        sim.client.paths().get(p1).expect("p1").state.is_abandoned(),
        "stalled secondary path p1 must also be abandoned after PTO threshold"
    );
    assert_eq!(
        sim.client.paths().get(p2).expect("p2").state,
        PathState::Active,
        "tertiary standby path p2 must be promoted to Active when p1 fails"
    );

    // Traffic now succeeds on p2, and bytes_in_flight drains back to 0!
    sim.client.send_datagram(None, b"ok-on-p2").expect("send");
    sim.run_until(sim.now() + DurationNs::from_millis(200));
    assert!(sim.server_events.iter().any(|ev| matches!(
        ev,
        ConnectionEvent::DatagramReceived { path_id, payload, len }
        if *path_id == p2 && &payload[..*len] == b"ok-on-p2"
    )));
    assert_eq!(
        sim.client.paths().get(p2).expect("p2").bytes_in_flight,
        0,
        "all acknowledged packets on p2 must leave zero bytes_in_flight"
    );
}

#[test]
fn round_robin_multipath_and_small_inflight_table_never_leak_bytes_in_flight() {
    let client_cid = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("c");
    let server_cid = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("s");
    let mut c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, client_cid, server_cid);
    c_cfg.path_scheduler = quon_core::PathScheduler::RoundRobin;
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, server_cid, client_cid);

    // Deliberately tiny MAX_INFLIGHT = 4 to stress SentPacketTracker capacity saturation!
    let client: Connection<4, 4> =
        Connection::new(c_cfg, server_cid, InstantNs::ZERO).expect("client");
    let server: Connection<4, 4> =
        Connection::new(s_cfg, server_cid, InstantNs::ZERO).expect("server");

    let mut sim = SimHarness::new(client, server, 321);
    sim.set_link(
        PathId::PRIMARY,
        LinkProfile {
            one_way_latency: DurationNs::from_millis(10),
            ..LinkProfile::default()
        },
    );
    sim.set_link(
        PathId(1),
        LinkProfile {
            one_way_latency: DurationNs::from_millis(25),
            ..LinkProfile::default()
        },
    );

    sim.run_until(InstantNs::from_millis(60));
    let hs_c = TrafficSecret::new([0x21; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    sim.client
        .install_handshake_keys(
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("c hs");
    sim.server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("s hs");
    sim.run_until(InstantNs::from_millis(120));
    sim.client
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x31; 32]),
            TrafficSecret::new([0x32; 32]),
        )
        .expect("c app");
    sim.server
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x32; 32]),
            TrafficSecret::new([0x31; 32]),
        )
        .expect("s app");
    sim.run_until(InstantNs::from_millis(300));

    let now = sim.now();
    sim.client
        .add_path(PathId(1), *b"RR-PATH1", now)
        .expect("add p1");
    sim.run_until(now + DurationNs::from_millis(150));

    // Burst 8 datagrams (twice MAX_INFLIGHT = 4!) across RoundRobin paths 0 and 1.
    for i in 0..8u8 {
        sim.client.send_datagram(None, &[i; 32]).expect("queue");
    }
    sim.run_until(sim.now() + DurationNs::from_millis(500));

    // Every single path must drain bytes_in_flight back to 0 (no cross-path or capacity leak)!
    for p in sim.client.paths().iter() {
        assert_eq!(
            p.bytes_in_flight, 0,
            "path {:?} leaked bytes_in_flight = {}",
            p.id, p.bytes_in_flight
        );
    }
    assert!(
        sim.client
            .paths()
            .get(PathId::PRIMARY)
            .expect("p0")
            .stats
            .tx_packets
            > 0
            && sim
                .client
                .paths()
                .get(PathId(1))
                .expect("p1")
                .stats
                .tx_packets
                > 1,
        "RoundRobin must utilize both paths"
    );
    let delivered_count = sim
        .server_events
        .iter()
        .filter(|ev| matches!(ev, ConnectionEvent::DatagramReceived { len: 32, .. }))
        .count();
    assert_eq!(
        delivered_count, 8,
        "all 8 queued datagrams must be delivered despite MAX_INFLIGHT = 4 backpressure"
    );
    assert_eq!(sim.stats.client_rx_errors, 0);
    assert_eq!(sim.stats.server_rx_errors, 0);
}

#[test]
fn reliable_stream_retransmission_and_sliding_flow_control_under_loss() {
    let lossy = LinkProfile {
        one_way_latency: DurationNs::from_millis(12),
        jitter_max: DurationNs::from_millis(4),
        loss_rate_ppm: 220_000, // 22% packet loss!
        reorder_rate_ppm: 150_000,
        ecn_ce_rate_ppm: 0,
        blackhole: false,
        bandwidth_bps: Some(10_000_000),
    };
    let mut sim = establish_pair(QuicVersion::V1, CipherSuite::Aes128GcmSha256, 777, lossy);
    let sid = sim
        .client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open bidi stream");

    // Stream 2,400 bytes (> 4x STREAM_BUF_CAP = 512 B) through sliding flow-control windows!
    let expected: Vec<u8> = (0..2400u16)
        .map(|i| ((i.wrapping_mul(37)) & 0xff) as u8)
        .collect();
    let mut written = 0usize;
    let mut received = Vec::new();
    let mut saw_fin = false;

    for step in 0..240 {
        if written < expected.len() {
            let n = sim
                .client
                .stream_write(sid, &expected[written..], true)
                .expect("stream write");
            written += n;
        }
        sim.run_until(sim.now() + DurationNs::from_millis(40));
        for ev in sim.server_events.drain(..) {
            if let ConnectionEvent::StreamDataReceived {
                stream_id,
                offset,
                fin,
                payload,
                len,
            } = ev
            {
                assert_eq!(stream_id, sid);
                assert_eq!(
                    offset as usize,
                    received.len(),
                    "step {step}: must be strictly ordered"
                );
                received.extend_from_slice(&payload[..len]);
                if fin {
                    saw_fin = true;
                }
            }
        }
        if saw_fin && written == expected.len() {
            break;
        }
    }

    assert!(saw_fin, "FIN must arrive after reliable retransmission");
    assert_eq!(
        received, expected,
        "2400-byte stream must survive 22% packet loss + sliding MAX_STREAM_DATA window intact"
    );
}

#[test]
fn per_path_packet_number_spaces_eliminate_cross_path_false_loss() {
    let fast_link = LinkProfile {
        one_way_latency: DurationNs::from_millis(5),
        jitter_max: DurationNs::ZERO,
        loss_rate_ppm: 0,
        reorder_rate_ppm: 0,
        ecn_ce_rate_ppm: 0,
        blackhole: false,
        bandwidth_bps: Some(100_000_000),
    };
    let slow_link = LinkProfile {
        one_way_latency: DurationNs::from_millis(120),
        jitter_max: DurationNs::ZERO,
        loss_rate_ppm: 0,
        reorder_rate_ppm: 0,
        ecn_ce_rate_ppm: 0,
        blackhole: false,
        bandwidth_bps: Some(10_000_000),
    };

    let mut sim = establish_pair(
        QuicVersion::V1,
        CipherSuite::Aes128GcmSha256,
        314,
        fast_link,
    );
    let slow_path = PathId(1);
    sim.set_link(slow_path, slow_link);
    let now = sim.now();
    sim.client
        .add_path(slow_path, *b"SLOWLINK", now)
        .expect("add slow path");
    sim.run_until(sim.now() + DurationNs::from_millis(350));
    assert_eq!(
        sim.client.paths().get(slow_path).expect("slow").state,
        PathState::Active
    );

    // Send 1 packet on slow_path (120ms one-way) while blasting 8 packets on fast_path (5ms one-way).
    // With per-path PN spaces, fast-path ACKs must NEVER cause false packet-threshold loss on slow_path.
    sim.client
        .send_datagram(Some(slow_path), b"slow-path-payload")
        .expect("send slow");
    sim.run_until(sim.now() + DurationNs::from_millis(2));
    for i in 0..8u8 {
        sim.client
            .send_datagram(Some(PathId::PRIMARY), &[i; 24])
            .expect("send fast");
        sim.run_until(sim.now() + DurationNs::from_millis(15));
    }
    sim.run_until(sim.now() + DurationNs::from_millis(350));

    let slow_stats = sim.client.paths().get(slow_path).expect("slow").stats;
    assert_eq!(
        slow_stats.lost_packets, 0,
        "per-path PN spaces must prevent fast-path ACKs from causing false loss on slow path"
    );
    let saw_slow = sim.server_events.iter().any(|ev| {
        matches!(
            ev,
            ConnectionEvent::DatagramReceived {
                path_id,
                payload,
                len,
            } if *path_id == slow_path && &payload[..*len] == b"slow-path-payload"
        )
    });
    assert!(saw_slow, "slow-path datagram must be delivered intact");
}
