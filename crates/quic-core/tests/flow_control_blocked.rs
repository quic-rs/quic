//! End-to-end tests for RFC 9000 §19.12-§19.14 flow-control blocked frames
//! (`DATA_BLOCKED`, `STREAM_DATA_BLOCKED`, `STREAMS_BLOCKED`) and `NEW_TOKEN`.

use quic_buf::{DurationNs, EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quic_core::frame::Frame;
use quic_core::packet::{
    LongPacketType, open_packet_in_place, seal_long_packet, seal_short_packet,
};
use quic_core::varint::{BufReader, BufWriter};
use quic_core::{
    Connection, ConnectionConfig, ConnectionId, ConnectionState, CoreError, Role, StreamDirection,
    StreamId, VarInt,
};
use quic_crypto::{CipherSuite, KeySet, QuicVersion, TrafficSecret, derive_initial_keys};

fn inspect_frames_in_1rtt(raw: &[u8], cid_len: usize, key: &KeySet) -> Vec<u8> {
    let mut copy = raw.to_vec();
    let Ok(opened) = open_packet_in_place(&mut copy, cid_len, 0, key) else {
        return Vec::new();
    };
    let mut r = BufReader::new(&copy[opened.payload_start..opened.payload_end]);
    let mut seen = Vec::new();
    while !r.is_empty() {
        if let Ok(frame) = Frame::decode(&mut r) {
            match frame {
                Frame::DataBlocked(_) => seen.push(0x14),
                Frame::StreamDataBlocked { .. } => seen.push(0x15),
                Frame::StreamsBlocked {
                    bidirectional: true,
                    ..
                } => seen.push(0x16),
                Frame::StreamsBlocked {
                    bidirectional: false,
                    ..
                } => seen.push(0x17),
                _ => {}
            }
        } else {
            break;
        }
    }
    seen
}

#[test]
fn blocked_frames_emitted_on_wire_and_unblocked_end_to_end() {
    let pool: SlabPool<32, 1500> = SlabPool::new();
    let c_cid = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("c cid");
    let s_cid = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("s cid");

    let mut c_cfg =
        ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid).with_external_tls();
    let mut s_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid).with_external_tls();

    // Constrain server's peer limits tightly so client hits STREAMS_BLOCKED, STREAM_DATA_BLOCKED,
    // and DATA_BLOCKED cleanly.
    s_cfg.local_transport_params.initial_max_streams_bidi = 2;
    s_cfg
        .local_transport_params
        .initial_max_stream_data_bidi_remote = 32;
    s_cfg.local_transport_params.initial_max_data = 48;
    c_cfg.local_transport_params.initial_max_streams_bidi = 4;

    let mut now = InstantNs::ZERO;
    let mut client = Connection::<2, 32>::new(c_cfg, s_cid, now).expect("c");
    let mut server = Connection::<2, 32>::new(s_cfg, s_cid, now).expect("s");

    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    let inspect_c_tx_key = TrafficSecret::new([0x33; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("inspect key");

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

    client
        .apply_peer_transport_params(s_cfg.local_transport_params)
        .expect("c peer tp");
    server
        .apply_peer_transport_params(c_cfg.local_transport_params)
        .expect("s peer tp");

    assert_eq!(client.state(), ConnectionState::Established);
    assert_eq!(server.state(), ConnectionState::Established);

    // Drain initial handshake/confirmation packets.
    for _ in 0..4 {
        now += DurationNs::from_millis(5);
        while let Some(tx) = client.poll_transmit(&pool, now).expect("c tx") {
            let _ = server.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: tx.ecn,
                },
            );
        }
        while let Some(tx) = server.poll_transmit(&pool, now).expect("s tx") {
            let _ = client.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: tx.ecn,
                },
            );
        }
    }

    // 1. Open s0 and s1 (hits bidi limit=2); opening s2 triggers STREAMS_BLOCKED(bidi).
    let s0 = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open s0");
    let s1 = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open s1");
    assert_eq!(
        client.open_stream(StreamDirection::Bidirectional),
        Err(CoreError::StreamLimitError)
    );

    // 2. Write 64 bytes to s0 (> 32 B stream limit) and 32 bytes to s1 (together > 48 B conn limit).
    let p0 = [0xAAu8; 64];
    let p1 = [0xBBu8; 32];
    assert_eq!(client.stream_write(s0, &p0, true).expect("w0"), 64);
    assert_eq!(client.stream_write(s1, &p1, true).expect("w1"), 32);

    let mut saw_data_blocked = false;
    let mut saw_stream_data_blocked = false;
    let mut saw_streams_blocked = false;

    let mut recv0 = Vec::new();
    let mut recv1 = Vec::new();
    let mut tmp = [0u8; 64];

    for round in 0..20 {
        now += DurationNs::from_millis(5);
        while let Some(tx) = client.poll_transmit(&pool, now).expect("c tx") {
            let wire = pool.view(tx.buf).expect("view").to_vec();
            for ty in inspect_frames_in_1rtt(&wire, s_cid.len(), &inspect_c_tx_key) {
                match ty {
                    0x14 => saw_data_blocked = true,
                    0x15 => saw_stream_data_blocked = true,
                    0x16 => saw_streams_blocked = true,
                    _ => {}
                }
            }
            let _ = server.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: tx.ecn,
                },
            );
        }
        // Start draining server streams after round 3 so blocked signals fire first.
        if round >= 3 {
            if let Ok((n, _)) = server.read_stream(s0, &mut tmp)
                && n > 0
            {
                recv0.extend_from_slice(&tmp[..n]);
            }
            if let Ok((n, _)) = server.read_stream(s1, &mut tmp)
                && n > 0
            {
                recv1.extend_from_slice(&tmp[..n]);
            }
        }
        while let Some(tx) = server.poll_transmit(&pool, now).expect("s tx") {
            let _ = client.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: tx.ecn,
                },
            );
        }
        while client.poll_event().is_some() {}
        while server.poll_event().is_some() {}
    }

    assert!(saw_streams_blocked, "must emit STREAMS_BLOCKED on the wire");
    assert!(
        saw_stream_data_blocked,
        "must emit STREAM_DATA_BLOCKED on the wire"
    );
    assert!(saw_data_blocked, "must emit DATA_BLOCKED on the wire");
    assert_eq!(recv0.as_slice(), &p0, "all 64 bytes of s0 must arrive");
    assert_eq!(recv1.as_slice(), &p1, "all 32 bytes of s1 must arrive");
}

#[test]
fn rfc9000_frame_space_restrictions_and_stream_data_blocked_validation() {
    let pool: SlabPool<32, 1500> = SlabPool::new();
    let c_cid = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("c cid");
    let s_cid = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("s cid");

    let mut s_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid).with_external_tls();
    s_cfg.local_transport_params.initial_max_streams_bidi = 1;
    s_cfg.local_transport_params.initial_max_streams_uni = 1;

    let mut server = Connection::<2, 32>::new(s_cfg, s_cid, InstantNs::ZERO).expect("server");
    let init_keys = derive_initial_keys(QuicVersion::V1, s_cid.as_slice()).expect("init keys");
    let hs_c = TrafficSecret::new([0x11; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs_c");
    let hs_s = TrafficSecret::new([0x22; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs_s");
    server.install_handshake_keys(hs_s, hs_c).expect("hs");

    // 1. RFC 9000 §12.4 Table 3: blocked frames, NEW_TOKEN, and app CONNECTION_CLOSE (0x1d)
    //    MUST be rejected in Initial and Handshake packets.
    let illegal_frames: [Frame<'_>; 5] = [
        Frame::DataBlocked(VarInt::from(64u8)),
        Frame::StreamDataBlocked {
            stream_id: StreamId::new(Role::Client, StreamDirection::Bidirectional, 0).expect("sid"),
            max_stream_data: VarInt::from(32u8),
        },
        Frame::StreamsBlocked {
            bidirectional: true,
            max_streams: VarInt::from(1u8),
        },
        Frame::NewToken(b"bad-in-initial"),
        Frame::ConnectionClose {
            error_code: VarInt::ZERO,
            frame_type: None,
            reason: b"app-close-forbidden-in-init",
        },
    ];
    for (idx, frame) in illegal_frames.iter().enumerate() {
        let mut pt = [0u8; 64];
        let mut w = BufWriter::new(&mut pt);
        frame.encode(&mut w).expect("encode");
        let pt_len = w.written();

        let buf = pool.alloc().expect("alloc");
        let wire_len = {
            let mut v = pool.view_mut(buf).expect("v");
            let raw = v.extend_tail(200).expect("ext");
            let n = seal_long_packet(
                raw,
                QuicVersion::V1,
                LongPacketType::Initial,
                s_cid,
                c_cid,
                b"",
                idx as u64,
                1,
                &pt[..pt_len],
                0,
                &init_keys.client,
            )
            .expect("seal init");
            v.truncate(n);
            n
        };
        assert_eq!(
            server.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf,
                    len: wire_len as u16,
                    path_id: 0,
                    rx_time: InstantNs::from_millis((idx + 1) as u64),
                    ecn: EcnCodepoint::NotEct,
                }
            ),
            Err(CoreError::InvalidFrame),
            "frame {idx} must be rejected in Initial packet"
        );
    }

    // Install 1-RTT keys to test 1-RTT validation rules.
    let app_c_key = TrafficSecret::new([0x33; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("app_c");
    server
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x44; 32]),
            TrafficSecret::new([0x33; 32]),
        )
        .expect("app");
    server.confirm_handshake().expect("confirm");

    let send_1rtt =
        |conn: &mut Connection<2, 32>, pn: u64, frame: Frame<'_>| -> Result<(), CoreError> {
            let mut pt = [0u8; 64];
            let mut w = BufWriter::new(&mut pt);
            frame.encode(&mut w).expect("encode");
            let pt_len = w.written();
            let buf = pool.alloc().expect("alloc");
            let wire_len = {
                let mut v = pool.view_mut(buf).expect("v");
                let raw = v.extend_tail(128).expect("ext");
                let n =
                    seal_short_packet(raw, s_cid, false, false, pn, 1, &pt[..pt_len], &app_c_key)
                        .expect("seal");
                v.truncate(n);
                n
            };
            conn.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf,
                    len: wire_len as u16,
                    path_id: 0,
                    rx_time: InstantNs::from_millis(100 + pn),
                    ecn: EcnCodepoint::NotEct,
                },
            )
        };

    // 2. RFC 9000 §19.7: server MUST reject NEW_TOKEN even in 1-RTT.
    assert_eq!(
        send_1rtt(&mut server, 0, Frame::NewToken(b"client-sent-token")),
        Err(CoreError::InvalidFrame)
    );

    // 3. RFC 9000 §19.13: STREAM_DATA_BLOCKED on send-only server uni stream -> InvalidStreamId.
    let srv_uni = StreamId::new(Role::Server, StreamDirection::Unidirectional, 0).expect("su");
    assert_eq!(
        send_1rtt(
            &mut server,
            1,
            Frame::StreamDataBlocked {
                stream_id: srv_uni,
                max_stream_data: VarInt::ZERO,
            }
        ),
        Err(CoreError::InvalidStreamId)
    );

    // 4. RFC 9000 §19.13: STREAM_DATA_BLOCKED on unopened local server bidi stream -> InvalidStreamId.
    let srv_bidi = StreamId::new(Role::Server, StreamDirection::Bidirectional, 0).expect("sb");
    assert_eq!(
        send_1rtt(
            &mut server,
            2,
            Frame::StreamDataBlocked {
                stream_id: srv_bidi,
                max_stream_data: VarInt::ZERO,
            }
        ),
        Err(CoreError::InvalidStreamId)
    );

    // 5. RFC 9000 §19.13 / §4.6: STREAM_DATA_BLOCKED on peer stream exceeding local_max_streams -> StreamLimitError.
    let cli_bidi_over =
        StreamId::new(Role::Client, StreamDirection::Bidirectional, 1).expect("cb1");
    assert_eq!(
        send_1rtt(
            &mut server,
            3,
            Frame::StreamDataBlocked {
                stream_id: cli_bidi_over,
                max_stream_data: VarInt::ZERO,
            }
        ),
        Err(CoreError::StreamLimitError)
    );

    // 6. Valid unopened peer stream (seq=0 < local_max_streams_bidi=1) implicitly opens cleanly.
    let cli_bidi_ok = StreamId::new(Role::Client, StreamDirection::Bidirectional, 0).expect("cb0");
    send_1rtt(
        &mut server,
        4,
        Frame::StreamDataBlocked {
            stream_id: cli_bidi_ok,
            max_stream_data: VarInt::ZERO,
        },
    )
    .expect("valid peer STREAM_DATA_BLOCKED must succeed");
}

#[test]
fn lost_blocked_frames_are_retransmitted_after_packet_loss() {
    let pool: SlabPool<32, 1500> = SlabPool::new();
    let c_cid = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("c cid");
    let s_cid = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("s cid");

    let c_cfg =
        ConnectionConfig::new(Role::Client, QuicVersion::V1, c_cid, s_cid).with_external_tls();
    let mut s_cfg =
        ConnectionConfig::new(Role::Server, QuicVersion::V1, s_cid, c_cid).with_external_tls();
    s_cfg.local_transport_params.initial_max_streams_bidi = 1;
    s_cfg
        .local_transport_params
        .initial_max_stream_data_bidi_remote = 16;
    s_cfg.local_transport_params.initial_max_data = 16;

    let mut now = InstantNs::ZERO;
    let mut client = Connection::<2, 32>::new(c_cfg, s_cid, now).expect("c");
    let mut server = Connection::<2, 32>::new(s_cfg, s_cid, now).expect("s");
    let inspect_c_tx_key = TrafficSecret::new([0x33; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("key");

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
    client
        .apply_peer_transport_params(s_cfg.local_transport_params)
        .expect("c tp");
    server
        .apply_peer_transport_params(c_cfg.local_transport_params)
        .expect("s tp");

    // Trigger STREAMS_BLOCKED(bidi) and STREAM_DATA_BLOCKED simultaneously.
    let s0 = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open s0");
    assert_eq!(
        client.open_stream(StreamDirection::Bidirectional),
        Err(CoreError::StreamLimitError)
    );
    client.stream_write(s0, &[0xCC; 32], true).expect("write");

    let mut streams_blocked_count = 0usize;
    let mut stream_data_blocked_count = 0usize;
    let mut dropped_first_blocked = false;

    for _ in 0..16 {
        now += DurationNs::from_millis(20);
        // Send a few datagrams so packet-threshold loss (3 packets ahead) detects any dropped packet.
        let _ = client.send_datagram(None, b"probe");
        while let Some(tx) = client.poll_transmit(&pool, now).expect("c tx") {
            let wire = pool.view(tx.buf).expect("view").to_vec();
            let frames = inspect_frames_in_1rtt(&wire, s_cid.len(), &inspect_c_tx_key);
            let has_blocked = frames.contains(&0x16) || frames.contains(&0x15);
            if frames.contains(&0x16) {
                streams_blocked_count += 1;
            }
            if frames.contains(&0x15) {
                stream_data_blocked_count += 1;
            }
            if has_blocked && !dropped_first_blocked {
                // Simulate network drop of the first packet carrying blocked frames!
                dropped_first_blocked = true;
                pool.release(tx.buf).expect("drop");
                continue;
            }
            let _ = server.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: tx.ecn,
                },
            );
        }
        while let Some(tx) = server.poll_transmit(&pool, now).expect("s tx") {
            let _ = client.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: tx.ecn,
                },
            );
        }
    }

    assert!(
        dropped_first_blocked,
        "test must have dropped a blocked packet"
    );
    assert!(
        streams_blocked_count >= 2,
        "lost STREAMS_BLOCKED must be retransmitted, saw {streams_blocked_count}"
    );
    assert!(
        stream_data_blocked_count >= 1,
        "STREAM_DATA_BLOCKED must be emitted, saw {stream_data_blocked_count}"
    );
}
