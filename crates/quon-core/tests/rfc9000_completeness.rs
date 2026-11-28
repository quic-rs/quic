//! Integration tests for high-throughput profiles, RFC 9000 completeness (CID rotation,
//! Retry/NEW_TOKEN, VersionNegotiation, StatelessReset, 0-RTT), DPLPMTUD, ACK_FREQUENCY,
//! and structured qlog/metrics hooks in `quon-core`.

use quon_buf::{DurationNs, EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quon_core::{
    Connection, ConnectionConfig, ConnectionEvent, ConnectionId, ConnectionState, PathId,
    PmtudState, QlogEvent, QlogSink, RetryTokenCodec, Role, StreamDirection, TransportParameters,
    detect_stateless_reset, encode_retry_packet, encode_stateless_reset,
    encode_version_negotiation, parse_and_verify_retry_packet, parse_version_negotiation,
};
use quon_crypto::{CipherSuite, QuicVersion, TrafficSecret, derive_stateless_reset_token};

fn cid(bytes: &[u8]) -> ConnectionId {
    ConnectionId::try_from_slice(bytes).expect("valid cid")
}

fn pump_pair<const P: usize, const I: usize, const S: usize, const Z: usize>(
    c: &mut Connection<P, I>,
    s: &mut Connection<P, I>,
    pool: &SlabPool<S, Z>,
    now: InstantNs,
) {
    for _ in 0..64 {
        let mut moved = false;
        while let Ok(Some(tx)) = c.poll_transmit(pool, now) {
            moved = true;
            let rx = RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: tx.path_id,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            };
            s.on_rx_datagram(pool, rx).expect("server rx");
        }
        while let Ok(Some(tx)) = s.poll_transmit(pool, now) {
            moved = true;
            let rx = RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: tx.path_id,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            };
            c.on_rx_datagram(pool, rx).expect("client rx");
        }
        if !moved {
            break;
        }
    }
}

#[allow(
    clippy::type_complexity,
    reason = "test helper returns boxed client, server, and pool"
)]
fn establish_pair(
    now: InstantNs,
    high_throughput: bool,
) -> (
    Box<Connection<4, 64>>,
    Box<Connection<4, 64>>,
    Box<SlabPool<32, 1600>>,
) {
    let pool: Box<SlabPool<32, 1600>> = Box::new(SlabPool::new());
    let c_cid = cid(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let s_cid = cid(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);
    let mut c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid);
    let mut s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid);
    if high_throughput {
        c_cfg = c_cfg.with_high_throughput_profile();
        s_cfg = s_cfg.with_high_throughput_profile();
    }
    let mut client = Box::new(Connection::new(c_cfg, s_cid, now).expect("client"));
    let mut server = Box::new(Connection::new(s_cfg, s_cid, now).expect("server"));
    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    client
        .install_handshake_keys(
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("c hs");
    server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("s hs");
    client
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x33; 32]),
            TrafficSecret::new([0x44; 32]),
        )
        .expect("c app");
    server
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x44; 32]),
            TrafficSecret::new([0x33; 32]),
        )
        .expect("s app");
    client.confirm_handshake().expect("c confirm");
    server.confirm_handshake().expect("s confirm");
    pump_pair(&mut client, &mut server, &pool, now);
    assert_eq!(client.state(), ConnectionState::Established);
    assert_eq!(server.state(), ConnectionState::Established);
    (client, server, pool)
}

#[cfg(feature = "alloc")]
#[test]
fn high_throughput_profile_large_window_many_streams_and_full_mtu_datagrams() {
    let now = InstantNs::from_nanos(1_000_000);
    let (mut client, mut server, pool) = establish_pair(now, true);

    assert_eq!(client.stream_buf_capacity(), 262_144);
    assert_eq!(client.max_datagram_payload(), 1450);

    // Open 48 concurrent streams (far above embedded MAX_ACTIVE_STREAMS = 9).
    let mut stream_ids = Vec::new();
    for i in 0..48u8 {
        let sid = client
            .open_stream(StreamDirection::Bidirectional)
            .expect("open concurrent stream");
        let msg = vec![i; 1024];
        let written = client.stream_write(sid, &msg, true).expect("send 1 KiB");
        assert_eq!(written, 1024);
        stream_ids.push((sid, i));
    }
    pump_pair(&mut client, &mut server, &pool, now);

    for (sid, marker) in stream_ids {
        let mut buf = vec![0u8; 2048];
        let (n, fin) = server.read_stream(sid, &mut buf).expect("read stream");
        assert_eq!(n, 1024);
        assert!(fin);
        assert!(buf[..n].iter().all(|&b| b == marker));
    }

    // Full-MTU 1400-byte RFC 9221 DATAGRAM without capsule fallback.
    let big_dgram = vec![0x5a; 1400];
    client
        .send_datagram(None, &big_dgram)
        .expect("queue 1400B datagram");
    pump_pair(&mut client, &mut server, &pool, now);
    let mut rx_buf = vec![0u8; 1500];
    let (_, rx_len) = server
        .recv_datagram(&mut rx_buf)
        .expect("receive full-MTU datagram");
    assert_eq!(rx_len, 1400);
    assert_eq!(&rx_buf[..rx_len], big_dgram.as_slice());
}

#[test]
fn new_connection_id_active_rotation_retirement_and_stateless_reset() {
    let now = InstantNs::from_nanos(1_000_000);
    let (mut client, mut server, pool) = establish_pair(now, false);

    let secret = [0x99u8; 32];
    let cid1 = cid(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x81]);
    let cid2 = cid(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x82]);
    let tok1 = derive_stateless_reset_token(&secret, cid1.as_slice());
    let tok2 = derive_stateless_reset_token(&secret, cid2.as_slice());

    let seq1 = server
        .issue_new_connection_id(cid1, tok1, 0)
        .expect("issue cid 1");
    let seq2 = server
        .issue_new_connection_id(cid2, tok2, 0)
        .expect("issue cid 2");
    assert_eq!(seq1, 1);
    assert_eq!(seq2, 2);
    pump_pair(&mut client, &mut server, &pool, now);

    // Client rotates active remote DCID to cid1, queuing RETIRE_CONNECTION_ID(0).
    let active = client.rotate_peer_cid().expect("rotate to cid1");
    assert_eq!(active, cid1);
    assert_eq!(client.metrics().cid_rotations, 1);
    pump_pair(&mut client, &mut server, &pool, now);

    let mut saw_retired = false;
    while let Some(ev) = server.poll_event() {
        if let ConnectionEvent::LocalCidRetired { sequence: 0, .. } = ev {
            saw_retired = true;
        }
    }
    assert!(saw_retired, "server must observe LocalCidRetired for seq 0");

    // Server sends a Stateless Reset using tok1 -> client transitions to Draining.
    let mut reset_pkt = [0u8; 64];
    let reset_len =
        encode_stateless_reset(&mut reset_pkt, &[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc], tok1)
            .expect("encode stateless reset");
    assert!(detect_stateless_reset(&reset_pkt[..reset_len], &[tok1]));

    let buf_id = pool.alloc().expect("alloc");
    {
        let mut view = pool.view_mut(buf_id).expect("view");
        view.extend_tail(reset_len)
            .expect("extend")
            .copy_from_slice(&reset_pkt[..reset_len]);
    }
    client
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: buf_id,
                len: reset_len as u16,
                path_id: PathId::PRIMARY.as_u32(),
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("stateless reset processed cleanly");
    assert!(matches!(client.state(), ConnectionState::Draining { .. }));
}

#[test]
fn retry_address_validation_new_token_and_version_negotiation() {
    let now = InstantNs::from_nanos(2_000_000);
    let pool: SlabPool<32, 1500> = SlabPool::new();
    let c_cid = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let orig_dcid = cid(&[9, 8, 7, 6, 5, 4, 3, 2]);
    let retry_scid = cid(&[0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]);

    // 1. Version Negotiation v1 -> v2.
    let mut vn_buf = [0u8; 128];
    let vn_len = encode_version_negotiation(
        &mut vn_buf,
        c_cid,
        orig_dcid,
        &[QuicVersion::V2.to_u32(), QuicVersion::V1.to_u32()],
    )
    .expect("encode vn");
    let parsed_vn = parse_version_negotiation(&vn_buf[..vn_len]).expect("parse vn");
    assert_eq!(parsed_vn.select_supported(), Some(QuicVersion::V2));

    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, orig_dcid);
    let mut client: Connection<2, 16> = Connection::new(c_cfg, orig_dcid, now).expect("client");
    let b = pool.alloc().expect("alloc");
    pool.view_mut(b)
        .expect("view")
        .extend_tail(vn_len)
        .expect("ext")
        .copy_from_slice(&vn_buf[..vn_len]);
    client
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: b,
                len: vn_len as u16,
                path_id: 0,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("rx vn");
    assert_eq!(client.config().version, QuicVersion::V2);
    assert_eq!(
        client.poll_event(),
        Some(ConnectionEvent::VersionNegotiated(QuicVersion::V2))
    );

    // 2. Authenticated Retry packet & RetryTokenCodec verification.
    let token_codec = RetryTokenCodec::new([0x33; 32], 60);
    let mut token_buf = [0u8; 64];
    let token_len = token_codec
        .issue(true, 1000, b"127.0.0.1:50000", orig_dcid, &mut token_buf)
        .expect("issue retry token");
    let validated = token_codec
        .verify(&token_buf[..token_len], b"127.0.0.1:50000", 1010)
        .expect("verify retry token");
    assert!(validated.is_retry);
    assert_eq!(validated.original_dcid, orig_dcid);
    assert!(
        token_codec
            .verify(&token_buf[..token_len], b"127.0.0.2:50000", 1010)
            .is_err(),
        "token bound to another IP must fail"
    );

    let mut retry_buf = [0u8; 256];
    let retry_len = encode_retry_packet(
        &mut retry_buf,
        QuicVersion::V2,
        orig_dcid,
        c_cid,
        retry_scid,
        &token_buf[..token_len],
    )
    .expect("encode retry");
    let parsed_retry = parse_and_verify_retry_packet(&retry_buf[..retry_len], orig_dcid)
        .expect("verify retry tag");
    assert_eq!(parsed_retry.scid, retry_scid);

    let rb = pool.alloc().expect("alloc");
    pool.view_mut(rb)
        .expect("view")
        .extend_tail(retry_len)
        .expect("ext")
        .copy_from_slice(&retry_buf[..retry_len]);
    client
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: rb,
                len: retry_len as u16,
                path_id: 0,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("client rx retry");
    assert_eq!(client.retry_source_cid(), Some(retry_scid));
    assert_eq!(client.initial_token(), &token_buf[..token_len]);
    assert_eq!(client.poll_event(), Some(ConnectionEvent::RetryReceived));

    // Reject server transport params missing matching retry_source_connection_id.
    let bad_tp = TransportParameters::default();
    assert!(client.apply_peer_transport_params(bad_tp).is_err());
    let good_tp = TransportParameters {
        retry_source_connection_id: Some(retry_scid),
        ..TransportParameters::default()
    };
    assert!(client.apply_peer_transport_params(good_tp).is_ok());

    // 3. Server NEW_TOKEN -> client receives & stores token.
    let (mut c2, mut s2, pool2) = establish_pair(now, false);
    s2.issue_new_token(b"opaque-addr-token-v1")
        .expect("issue new token");
    pump_pair(&mut c2, &mut s2, &pool2, now);
    assert_eq!(
        c2.last_new_token(),
        Some(b"opaque-addr-token-v1".as_slice())
    );
}

#[test]
fn zero_rtt_early_data_and_rejection_retransmit() {
    let now = InstantNs::from_nanos(5_000_000);
    let pool: SlabPool<32, 1500> = SlabPool::new();
    let c_cid = cid(&[1, 1, 1, 1, 1, 1, 1, 1]);
    let s_cid = cid(&[2, 2, 2, 2, 2, 2, 2, 2]);
    let c_cfg =
        ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid).with_external_tls();
    let s_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid).with_external_tls();

    let mut client: Connection<2, 32> = Connection::new(c_cfg, s_cid, now).expect("client");
    let mut server: Connection<2, 32> = Connection::new(s_cfg, s_cid, now).expect("server");

    // Apply remembered server transport parameters for 0-RTT & install shared 0-RTT keys.
    let tp = TransportParameters::default();
    client.apply_peer_transport_params(tp).expect("apply tp");
    let early_secret = TrafficSecret::new([0x7b; 32]);
    let c_keys = early_secret
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("c 0rtt keys");
    let s_keys = early_secret
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("s 0rtt keys");
    client
        .install_zero_rtt_keys(c_keys)
        .expect("install c 0rtt");
    server
        .install_zero_rtt_keys(s_keys)
        .expect("install s 0rtt");

    let sid = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open 0rtt stream");
    client
        .stream_write(sid, b"GET /0rtt HTTP/3", true)
        .expect("queue 0rtt payload");

    let tx = client
        .poll_transmit(&pool, now)
        .expect("poll")
        .expect("0rtt packet");
    assert_eq!(client.metrics().zero_rtt_packets_sent, 1);

    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: 0,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("server accepts 0rtt");
    assert_eq!(server.metrics().zero_rtt_packets_received, 1);

    let mut out = [0u8; 64];
    let (n, fin) = server.read_stream(sid, &mut out).expect("read 0rtt stream");
    assert!(fin);
    assert_eq!(&out[..n], b"GET /0rtt HTTP/3");
}

#[test]
fn dplpmtud_ack_frequency_and_qlog_metrics() {
    let mut now = InstantNs::from_nanos(10_000_000);
    let (mut client, mut server, pool) = establish_pair(now, false);

    struct CollectSink(Vec<QlogEvent>);
    impl QlogSink for CollectSink {
        fn on_event(&mut self, event: &QlogEvent) {
            self.0.push(*event);
        }
    }

    client.enable_qlog(true);
    client.enable_pmtud(true);
    assert_eq!(client.current_mtu(), 1200);

    // Trigger DPLPMTUD probes across a few seconds; server ACKs each probe -> MTU rises.
    for _ in 0..8 {
        pump_pair(&mut client, &mut server, &pool, now);
        now = now.saturating_add(DurationNs::from_millis(1_100));
    }
    assert!(
        client.current_mtu() >= 1232,
        "DPLPMTUD should have promoted MTU above 1200, got {}",
        client.current_mtu()
    );
    assert!(matches!(
        client.pmtud_state(),
        PmtudState::Searching | PmtudState::SearchComplete
    ));
    assert!(client.metrics().pmtud_probes_sent > 0);

    // ACK_FREQUENCY + IMMEDIATE_ACK negotiation.
    client
        .request_ack_frequency(4, 5_000, 2)
        .expect("queue ack_frequency");
    pump_pair(&mut client, &mut server, &pool, now);
    assert_eq!(server.ack_eliciting_threshold(), 4);
    assert_eq!(server.effective_max_ack_delay_ns(), 5_000_000);

    client.request_immediate_ack().expect("queue immediate_ack");
    pump_pair(&mut client, &mut server, &pool, now);

    // Drain qlog events and validate JSON-SEQ serialization.
    let mut sink = CollectSink(Vec::new());
    client.drain_qlog_events(&mut sink);
    assert!(!sink.0.is_empty(), "qlog must record transport events");
    #[cfg(feature = "alloc")]
    {
        let line = sink.0[0].to_json_seq();
        assert!(line.starts_with('\x1e'));
        assert!(line.ends_with('\n'));
        assert!(line.contains("\"name\":\""));
    }
}

#[test]
fn zero_rtt_rejection_discards_inflight_without_false_loss_and_retransmits_1rtt() {
    let pool: Box<SlabPool<32, 1600>> = Box::new(SlabPool::new());
    let now = InstantNs::from_nanos(1_000_000);
    let c_cid = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let s_cid = cid(&[8, 7, 6, 5, 4, 3, 2, 1]);
    let mut c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid)
        .with_external_tls()
        .with_high_throughput_profile();
    let mut s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid)
        .with_external_tls()
        .with_high_throughput_profile();
    c_cfg.local_transport_params.initial_max_data = 65_536;
    s_cfg.local_transport_params.initial_max_data = 65_536;

    let mut client: Box<Connection<4, 64>> =
        Box::new(Connection::new(c_cfg, s_cid, now).expect("client"));
    let mut server: Box<Connection<4, 64>> =
        Box::new(Connection::new(s_cfg, s_cid, now).expect("server"));

    // Client installs remembered server TP and 0-RTT keys, and sends 0-RTT stream data.
    client
        .apply_peer_transport_params(TransportParameters::default())
        .expect("remembered tp");
    let early_keys = TrafficSecret::new([0x33; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("early keys");
    client.install_zero_rtt_keys(early_keys).expect("0rtt keys");

    let sid = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open 0rtt stream");
    client
        .stream_write(sid, b"rejected-0rtt-payload", true)
        .expect("write 0rtt");
    let tx0 = client
        .poll_transmit(&pool, now)
        .expect("poll")
        .expect("0rtt tx");
    // Server drops/never decrypts the 0-RTT packet (release slot directly).
    pool.release(tx0.buf).expect("release dropped 0rtt");
    assert!(
        client
            .paths()
            .get(PathId::PRIMARY)
            .expect("primary")
            .bytes_in_flight
            > 0
    );

    // Server rejects 0-RTT! Client must discard 0-RTT packets from in-flight tracking without
    // triggering false congestion loss, and reliably resend the data over 1-RTT.
    client.set_zero_rtt_rejected();
    assert_eq!(
        client
            .paths()
            .get(PathId::PRIMARY)
            .expect("primary")
            .bytes_in_flight,
        0,
        "rejected 0-RTT packets must be removed from bytes_in_flight"
    );

    let app_c = TrafficSecret::new([0x44; 32]);
    let app_s = TrafficSecret::new([0x55; 32]);
    client
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            app_c,
            TrafficSecret::new([0x55; 32]),
        )
        .expect("c app");
    server
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            app_s,
            TrafficSecret::new([0x44; 32]),
        )
        .expect("s app");
    server
        .apply_peer_transport_params(TransportParameters::default())
        .expect("s tp");

    pump_pair(&mut client, &mut server, &pool, now);
    assert_eq!(
        client.metrics().packets_lost,
        0,
        "rejected 0-RTT packets must not be counted as congestion loss"
    );
    let mut got = [0u8; 64];
    let (n, fin) = server.read_stream(sid, &mut got).expect("server read 1rtt");
    assert!(fin);
    assert_eq!(&got[..n], b"rejected-0rtt-payload");
}

#[test]
fn dplpmtud_probes_after_peer_tp_and_probe_loss_does_not_trigger_cc_loss() {
    let mut now = InstantNs::from_nanos(10_000_000);
    let (mut client, mut server, pool) = establish_pair(now, false);
    // Apply peer transport params with 1472 max_udp_payload_size on a default 1200-MSS conn.
    let peer_tp = TransportParameters {
        max_udp_payload_size: 1472,
        ..TransportParameters::default()
    };
    client
        .apply_peer_transport_params(peer_tp)
        .expect("apply peer tp");
    client.enable_pmtud(true);

    // First probe (1232) succeeds -> MTU rises above 1200 (would stay stuck at 1200 if clamped!).
    let probe1 = client
        .poll_transmit(&pool, now)
        .expect("poll")
        .expect("1232 probe tx");
    assert_eq!(probe1.len, 1232);
    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: probe1.buf,
                len: probe1.len,
                path_id: probe1.path_id,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("server rx 1232");
    if let Ok(Some(ack_tx)) = server.poll_transmit(&pool, now) {
        client
            .on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: ack_tx.buf,
                    len: ack_tx.len,
                    path_id: ack_tx.path_id,
                    rx_time: now,
                    ecn: EcnCodepoint::NotEct,
                },
            )
            .expect("client rx ack");
    }
    assert_eq!(client.current_mtu(), 1232);

    // Next probe (1280) is dropped by the network (black-hole ceiling at 1232), while normal
    // smaller packets get delivered and trigger loss detection of the 1280 probe!
    let probe_tx = client
        .poll_transmit(&pool, now)
        .expect("poll")
        .expect("1280 probe tx");
    assert_eq!(probe_tx.len, 1280);
    pool.release(probe_tx.buf).expect("drop oversized probe");

    // Send 4 small packets so packet-threshold loss detection marks the dropped probe lost.
    let sid = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open stream");
    for i in 0..4u8 {
        now = now.saturating_add(DurationNs::from_millis(5));
        client.stream_write(sid, &[i; 16], false).expect("write");
        pump_pair(&mut client, &mut server, &pool, now);
    }

    assert_eq!(
        client.metrics().packets_lost,
        0,
        "lost DPLPMTUD probe must NOT count as congestion packet loss"
    );
    let primary = client.paths().get(PathId::PRIMARY).expect("p");
    assert_eq!(
        primary.stats.lost_packets, 0,
        "lost DPLPMTUD probe must NOT increment path lost_packets"
    );
    // Verify the probe was actually resolved as lost (next probe at 1280 becomes eligible again).
    now = now.saturating_add(DurationNs::from_millis(1_100));
    let retry_probe = client
        .poll_transmit(&pool, now)
        .expect("poll")
        .expect("second 1280 probe after first probe loss");
    assert_eq!(retry_probe.len, 1280);
    pool.release(retry_probe.buf).expect("release");
}

#[test]
fn cid_rotation_with_limit_two_and_retired_seq0_stateless_reset_ignored() {
    let now = InstantNs::from_nanos(10_000_000);
    let pool: Box<SlabPool<32, 1600>> = Box::new(SlabPool::new());
    let c_cid = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let s_cid = cid(&[8, 7, 6, 5, 4, 3, 2, 1]);
    let mut c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid);
    c_cfg.local_transport_params.active_connection_id_limit = 2;
    let mut s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid);
    let seq0_token = derive_stateless_reset_token(&[0x77; 32], s_cid.as_slice());
    s_cfg.local_transport_params.stateless_reset_token = Some(seq0_token);

    let mut client: Box<Connection<4, 64>> =
        Box::new(Connection::new(c_cfg, s_cid, now).expect("c"));
    let mut server: Box<Connection<4, 64>> =
        Box::new(Connection::new(s_cfg, s_cid, now).expect("s"));
    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    client
        .install_handshake_keys(
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("c hs");
    server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("s hs");
    client
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x33; 32]),
            TrafficSecret::new([0x44; 32]),
        )
        .expect("c app");
    server
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x44; 32]),
            TrafficSecret::new([0x33; 32]),
        )
        .expect("s app");
    client
        .apply_peer_transport_params(server.config().local_transport_params)
        .expect("c tp");
    pump_pair(&mut client, &mut server, &pool, now);

    // Server issues CID seq 1; client rotates away from seq 0 (retiring seq 0).
    let s_cid1 = cid(&[9, 9, 9, 9, 9, 9, 9, 1]);
    let tok1 = derive_stateless_reset_token(&[0x77; 32], s_cid1.as_slice());
    server
        .issue_new_connection_id(s_cid1, tok1, 0)
        .expect("issue seq 1");
    pump_pair(&mut client, &mut server, &pool, now);
    assert_eq!(client.rotate_peer_cid().expect("rotate to seq 1"), s_cid1);
    pump_pair(&mut client, &mut server, &pool, now);

    // With active_connection_id_limit == 2 and seq 0 retired, server issuing replacement CID seq 2
    // MUST succeed (previously failed with CapacityExceeded).
    let s_cid2 = cid(&[9, 9, 9, 9, 9, 9, 9, 2]);
    let tok2 = derive_stateless_reset_token(&[0x77; 32], s_cid2.as_slice());
    server
        .issue_new_connection_id(s_cid2, tok2, 0)
        .expect("issue seq 2");
    pump_pair(&mut client, &mut server, &pool, now);
    assert_eq!(client.rotate_peer_cid().expect("rotate to seq 2"), s_cid2);

    // RFC 9000 §10.3.1: Stateless Reset using retired seq 0's token MUST be ignored.
    let mut reset_pkt = [0u8; 32];
    let n = encode_stateless_reset(&mut reset_pkt, &[0x55; 16], seq0_token).expect("encode reset");
    assert!(
        !client.handle_possible_stateless_reset(&reset_pkt[..n], now),
        "retired seq 0 stateless reset token must be ignored"
    );

    // draft-ietf-quic-ack-frequency §3: min_ack_delay > max_ack_delay must be rejected.
    let bad_tp = TransportParameters {
        max_ack_delay_ms: 10,
        min_ack_delay_us: Some(10_001),
        ..TransportParameters::default()
    };
    assert!(bad_tp.validate().is_err());
}
