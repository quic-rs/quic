//! Adversarial, boundary, and negative tests for `quon-core` wire codecs and connection safety.

use quon_buf::{DurationNs, EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quon_core::cc::{BbrV3, CongestionController, Cubic};
use quon_core::frame::Frame;
use quon_core::packet::{
    LongPacketType, open_packet_in_place, parse_header_prefix, seal_long_packet, seal_short_packet,
};
use quon_core::stream::{RecvStreamBuf, SendStreamBuf};
use quon_core::varint::{BufReader, BufWriter, VARINT_MAX};
use quon_core::{
    Connection, ConnectionConfig, ConnectionEvent, ConnectionId, ConnectionState, CoreError,
    PathId, Role, StreamDelivery, StreamDirection, StreamId, TlsMode, VarInt,
};
use quon_crypto::{CipherSuite, QuicVersion, TrafficSecret, derive_initial_keys};

#[test]
fn malformed_and_truncated_headers_never_panic() {
    assert_eq!(parse_header_prefix(&[], 8), Err(CoreError::UnexpectedEof));
    // Fixed bit (0x40) unset must be rejected.
    assert_eq!(
        parse_header_prefix(&[0x00, 1, 2, 3, 4, 5, 6, 7, 8], 8),
        Err(CoreError::InvalidHeader)
    );
    // Unknown QUIC version.
    assert_eq!(
        parse_header_prefix(&[0xc0, 0xde, 0xad, 0xbe, 0xef, 0, 0], 8),
        Err(CoreError::UnsupportedVersion(0xdead_beef))
    );
    // Truncated short header (fewer bytes than local_cid_len).
    assert_eq!(
        parse_header_prefix(&[0x40, 1, 2, 3], 8),
        Err(CoreError::UnexpectedEof)
    );
    // Oversized DCID length (> 20).
    let mut bad_dcid = [0u8; 32];
    bad_dcid[0] = 0xc0;
    bad_dcid[1..5].copy_from_slice(&1u32.to_be_bytes());
    bad_dcid[5] = 21;
    assert_eq!(
        parse_header_prefix(&bad_dcid, 8),
        Err(CoreError::InvalidCidLength)
    );
}

#[test]
fn malformed_frames_are_rejected_without_panicking() {
    // Unknown frame type 0x2f.
    let mut r = BufReader::new(&[0x2f]);
    assert_eq!(Frame::decode(&mut r), Err(CoreError::InvalidFrame));

    // ACK with first_ack_range > largest_acked (largest=5, delay=0, range_cnt=0, first_range=10).
    let mut r = BufReader::new(&[0x02, 5, 0, 0, 10]);
    assert_eq!(Frame::decode(&mut r), Err(CoreError::InvalidFrame));

    // ACK claiming 1 billion extra ranges in a tiny buffer must immediately EOF without hanging.
    let mut r = BufReader::new(&[0x02, 10, 0, 0xbf, 0xff, 0xff, 0xff, 0]);
    assert_eq!(Frame::decode(&mut r), Err(CoreError::UnexpectedEof));

    // NEW_CONNECTION_ID with retire_prior_to > sequence.
    let mut r = BufReader::new(&[0x18, 1, 2, 4, 1, 2, 3, 4]);
    assert_eq!(Frame::decode(&mut r), Err(CoreError::InvalidFrame));
}

#[test]
fn seal_long_packet_honors_exact_min_total_len_across_varint_boundaries() {
    let dcid = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("dcid");
    let scid = ConnectionId::try_from_slice(&[9, 10, 11, 12]).expect("scid");
    let keys = derive_initial_keys(QuicVersion::V1, dcid.as_slice()).expect("keys");

    for &(plaintext_len, min_total_len) in
        &[(0usize, 1200usize), (1, 1200), (60, 1200), (100, 1200)]
    {
        let pt = vec![0x01u8; plaintext_len];
        let mut buf = [0u8; 1500];
        let written = seal_long_packet(
            &mut buf,
            QuicVersion::V1,
            LongPacketType::Initial,
            dcid,
            scid,
            b"",
            0,
            1,
            &pt,
            min_total_len,
            &keys.client,
        )
        .expect("seal");
        assert_eq!(
            written, min_total_len,
            "min_total_len must be exact for plaintext_len={plaintext_len}"
        );

        let opened = open_packet_in_place(&mut buf[..written], dcid.len(), 0, &keys.client)
            .expect("open sealed packet");
        assert_eq!(opened.packet_number, 0);
        assert_eq!(
            &buf[opened.payload_start..opened.payload_start + plaintext_len],
            pt.as_slice()
        );
    }
}

#[test]
fn corrupted_1rtt_packet_does_not_corrupt_rx_key_state() {
    let cid_c = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid_c");
    let cid_s = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("cid_s");
    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, cid_c, cid_s);
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, cid_s, cid_c);

    let mut client: Connection<2, 16> =
        Connection::new(c_cfg, cid_s, InstantNs::ZERO).expect("client");
    let mut server: Connection<2, 16> =
        Connection::new(s_cfg, cid_s, InstantNs::ZERO).expect("server");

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

    let pool: SlabPool<16, 1500> = SlabPool::new();
    // Drain initial/handshake packets first so client transmits 1-RTT next.
    while let Some(tx) = client.poll_transmit(&pool, InstantNs::ZERO).expect("poll") {
        pool.release(tx.buf).expect("release");
    }

    // Transmit a valid 1-RTT datagram, tamper a copy and feed it to server, then feed the original!
    client
        .send_datagram(Some(PathId::PRIMARY), b"authentic-frame")
        .expect("queue");
    let tx = client
        .poll_transmit(&pool, InstantNs::from_millis(10))
        .expect("poll 1rtt")
        .expect("packet");
    let good_bytes = pool.view(tx.buf).expect("view").to_vec();
    pool.release(tx.buf).expect("release");

    // 1. Feed tampered packet: server must reject it AND release its buffer AND keep app_rx intact.
    let bad_buf = pool.alloc().expect("alloc bad");
    {
        let mut tampered = good_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        pool.view_mut(bad_buf)
            .expect("view")
            .append(&tampered)
            .expect("append");
    }
    let bad_rx = RxDatagram {
        buf: bad_buf,
        len: good_bytes.len() as u16,
        path_id: 0,
        rx_time: InstantNs::from_millis(15),
        ecn: EcnCodepoint::NotEct,
    };
    assert!(
        server.on_rx_datagram(&pool, bad_rx).is_err(),
        "tampered 1-RTT packet must be rejected"
    );
    assert_eq!(
        pool.allocated_count(),
        0,
        "rejected packet buffer must still be released"
    );

    // 2. Feed authentic packet right after: server must still decrypt it cleanly!
    let good_buf = pool.alloc().expect("alloc good");
    pool.view_mut(good_buf)
        .expect("view")
        .append(&good_bytes)
        .expect("append");
    let good_rx = RxDatagram {
        buf: good_buf,
        len: good_bytes.len() as u16,
        path_id: 0,
        rx_time: InstantNs::from_millis(20),
        ecn: EcnCodepoint::NotEct,
    };
    server
        .on_rx_datagram(&pool, good_rx)
        .expect("authentic 1-RTT packet after spoofed packet must still decrypt");
    assert_eq!(pool.allocated_count(), 0);

    let mut saw_authentic = false;
    while let Some(ev) = server.poll_event() {
        if let ConnectionEvent::DatagramReceived { payload, len, .. } = ev
            && &payload[..len] == b"authentic-frame"
        {
            saw_authentic = true;
        }
    }
    assert!(saw_authentic, "authentic payload must be delivered intact");
}

#[test]
fn embedded_connection_footprint_is_bounded() {
    // Default bare-metal sized connection `<2, 32>` should remain well under 32 KiB for MCU SRAM.
    let size = size_of::<Connection<2, 32>>();
    assert!(
        size < 32 * 1024,
        "Connection<2, 32> size ({size} bytes) exceeded 32 KiB embedded budget"
    );
}

#[test]
fn cubic_connection_footprint_and_no_std_transfer() {
    let size = size_of::<Connection<2, 32, Cubic>>();
    assert!(
        size < 32 * 1024,
        "Connection<2, 32, Cubic> size ({size} bytes) exceeded 32 KiB embedded budget"
    );

    let pool: SlabPool<32, 2048> = SlabPool::new();
    let dcid = ConnectionId::try_from_slice(&[10, 20, 30, 40, 50, 60, 70, 80]).expect("dcid");
    let scid = ConnectionId::try_from_slice(&[8, 7, 6, 5]).expect("scid");
    let now0 = InstantNs::from_millis(1);

    let mut c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, scid, dcid);
    c_cfg.stream_delivery = StreamDelivery::PullBuffer;
    let mut s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, dcid, scid);
    s_cfg.stream_delivery = StreamDelivery::PullBuffer;

    let mut client: Connection<2, 32, Cubic> = Connection::new(c_cfg, dcid, now0).expect("client");
    let mut server: Connection<2, 32, Cubic> = Connection::new(s_cfg, dcid, now0).expect("server");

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

    let mut stream_id: Option<StreamId> = None;
    let payload = b"cubic-no-std-reliable-stream-payload-0123456789";
    let mut sent = false;
    let mut received = [0u8; 64];
    let mut received_len = 0usize;

    for step in 0..80u64 {
        let now = InstantNs::from_millis(1 + step * 5);
        while let Ok(Some(tx)) = client.poll_transmit(&pool, now) {
            let rx = RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: 0,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            };
            let _ = server.on_rx_datagram(&pool, rx);
        }
        while let Ok(Some(tx)) = server.poll_transmit(&pool, now) {
            let rx = RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: 0,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            };
            let _ = client.on_rx_datagram(&pool, rx);
        }
        if client.state() == ConnectionState::Established && stream_id.is_none() {
            stream_id = Some(
                client
                    .open_stream(StreamDirection::Bidirectional)
                    .expect("open"),
            );
        }
        if let Some(sid) = stream_id {
            if !sent {
                let n = client.stream_write(sid, payload, true).expect("write");
                assert_eq!(n, payload.len());
                sent = true;
            }
            if let Ok((n, _)) = server.read_stream(sid, &mut received[received_len..]) {
                received_len += n;
            }
        }
        if received_len == payload.len() {
            break;
        }
    }
    assert_eq!(&received[..received_len], payload);
}

#[test]
fn seal_long_packet_never_underpads_at_varint_discontinuity() {
    let dcid = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("dcid");
    let scid = ConnectionId::try_from_slice(&[9, 10, 11, 12]).expect("scid");
    let keys = derive_initial_keys(QuicVersion::V1, dcid.as_slice()).expect("keys");

    // pre_len_size = 1 + 4 + 1 + 8 + 1 + 4 + 1 (token len 0) = 20.
    // At min_total_len = 85, length_field_val crosses 63 -> 64 (1-byte to 2-byte VarInt).
    for min_total_len in 60..=100 {
        let mut buf = [0u8; 256];
        let written = seal_long_packet(
            &mut buf,
            QuicVersion::V1,
            LongPacketType::Initial,
            dcid,
            scid,
            b"",
            0,
            1,
            b"\x01",
            min_total_len,
            &keys.client,
        )
        .expect("seal");
        assert!(
            written >= min_total_len,
            "seal_long_packet under-padded: written={written} < min_total_len={min_total_len}"
        );
    }
}

#[test]
fn frame_decode_rejects_rfc9000_offset_and_max_streams_overflow() {
    // STREAM frame with offset = VARINT_MAX and 4 bytes of data -> offset + len > VARINT_MAX.
    let mut buf = [0u8; 64];
    let mut w = BufWriter::new(&mut buf);
    w.write_u8(0x0e).expect("type with OFF|LEN");
    w.write_varint(VarInt::ZERO).expect("stream id");
    w.write_varint(VarInt::MAX).expect("offset = 2^62 - 1");
    w.write_varint(VarInt::from(4u8)).expect("len = 4");
    w.write_bytes(b"abcd").expect("data");
    let len = w.written();
    let mut r = BufReader::new(&buf[..len]);
    assert_eq!(Frame::decode(&mut r), Err(CoreError::InvalidFrame));

    // MAX_STREAMS (bidi) > 2^60 must be rejected per RFC 9000 §19.11.
    let mut buf2 = [0u8; 16];
    let mut w2 = BufWriter::new(&mut buf2);
    w2.write_u8(0x12).expect("max_streams bidi");
    w2.write_varint(VarInt::try_from_u64((1u64 << 60) + 1).expect("varint"))
        .expect("val");
    let len2 = w2.written();
    let mut r2 = BufReader::new(&buf2[..len2]);
    assert_eq!(Frame::decode(&mut r2), Err(CoreError::InvalidFrame));
    let _ = VARINT_MAX;
}

#[test]
fn coalesced_initial_and_handshake_datagram_processes_both_packets() {
    let cid_c = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid_c");
    let cid_s = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("cid_s");
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, cid_s, cid_c);
    let mut server: Connection<2, 16> =
        Connection::new(s_cfg, cid_s, InstantNs::ZERO).expect("server");

    let init_keys = derive_initial_keys(QuicVersion::V1, cid_s.as_slice()).expect("init");
    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("s hs tx"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("s hs rx"),
        )
        .expect("install hs");

    let hs_c_keys = hs_c
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("c hs tx");

    let pool: SlabPool<8, 1500> = SlabPool::new();
    let buf_id = pool.alloc().expect("alloc");
    let total_len = {
        let mut view = pool.view_mut(buf_id).expect("view");
        let raw = view.extend_tail(1400).expect("extend");
        let n1 = seal_long_packet(
            raw,
            QuicVersion::V1,
            LongPacketType::Initial,
            cid_s,
            cid_c,
            b"",
            0,
            1,
            b"\x01", // PING
            100,
            &init_keys.client,
        )
        .expect("seal initial");
        let n2 = seal_long_packet(
            &mut raw[n1..],
            QuicVersion::V1,
            LongPacketType::Handshake,
            cid_s,
            cid_c,
            b"",
            0,
            1,
            b"\x01", // PING in Handshake space
            0,
            &hs_c_keys,
        )
        .expect("seal handshake");
        view.truncate(n1 + n2);
        n1 + n2
    };

    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: buf_id,
                len: total_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(5),
                ecn: EcnCodepoint::Ect0,
            },
        )
        .expect("coalesced datagram must succeed");

    // Server must emit an Initial ACK AND a Handshake ACK (proving BOTH packets were processed).
    let tx1 = server
        .poll_transmit(&pool, InstantNs::from_millis(6))
        .expect("poll 1")
        .expect("initial ack");
    pool.release(tx1.buf).expect("rel 1");

    // Drain any server handshake crypto first, then check that Handshake ACK is needed / sent.
    let mut saw_hs_ack = false;
    while let Some(tx) = server
        .poll_transmit(&pool, InstantNs::from_millis(6))
        .expect("poll next")
    {
        let mut bytes = pool.view(tx.buf).expect("view").to_vec();
        pool.release(tx.buf).expect("rel");
        if let Ok(quon_core::PacketHeader::Long(lh)) = parse_header_prefix(&bytes, cid_c.len())
            && lh.packet_type == LongPacketType::Handshake
        {
            let s_hs_keys = hs_s
                .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("s hs");
            let opened = open_packet_in_place(&mut bytes, cid_c.len(), 0, &s_hs_keys)
                .expect("open server hs");
            let mut r = BufReader::new(&bytes[opened.payload_start..opened.payload_end]);
            while !r.is_empty() {
                if matches!(Frame::decode(&mut r).expect("frame"), Frame::Ack(_)) {
                    saw_hs_ack = true;
                }
            }
        }
    }
    assert!(
        saw_hs_ack,
        "server must process and ACK the coalesced Handshake packet"
    );
}

#[test]
fn duplicate_packet_replay_is_ignored_and_unauthenticated_paths_do_not_exhaust_table() {
    let cid_c = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid_c");
    let cid_s = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("cid_s");
    let c_cfg = ConnectionConfig::new(Role::Client, QuicVersion::V1, cid_c, cid_s);
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, cid_s, cid_c);

    let mut client: Connection<2, 16> =
        Connection::new(c_cfg, cid_s, InstantNs::ZERO).expect("client");
    let mut server: Connection<2, 16> =
        Connection::new(s_cfg, cid_s, InstantNs::ZERO).expect("server");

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

    let pool: SlabPool<16, 1500> = SlabPool::new();
    while let Some(tx) = client.poll_transmit(&pool, InstantNs::ZERO).expect("poll") {
        pool.release(tx.buf).expect("rel");
    }

    // Flood spoofed packets on bogus path_ids 77 and 88: must NOT consume server's PathTable!
    for bogus_path in [77u32, 88u32] {
        let b = pool.alloc().expect("alloc");
        pool.view_mut(b)
            .expect("v")
            .append(&[0x40; 40])
            .expect("app");
        let _ = server.on_rx_datagram(
            &pool,
            RxDatagram {
                buf: b,
                len: 40,
                path_id: bogus_path,
                rx_time: InstantNs::from_millis(1),
                ecn: EcnCodepoint::NotEct,
            },
        );
    }
    assert!(
        server.paths().get(PathId(77)).is_none(),
        "unauthenticated spoofed packet must not allocate a PathTable entry"
    );

    // Send one authentic datagram and deliver it TWICE (network duplicate / replay).
    client
        .send_datagram(Some(PathId::PRIMARY), b"once-only")
        .expect("queue");
    let tx = client
        .poll_transmit(&pool, InstantNs::from_millis(5))
        .expect("poll")
        .expect("pkt");
    let wire = pool.view(tx.buf).expect("view").to_vec();
    pool.release(tx.buf).expect("rel");

    for t in [10u64, 12u64] {
        let b = pool.alloc().expect("alloc");
        pool.view_mut(b).expect("v").append(&wire).expect("app");
        server
            .on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: b,
                    len: wire.len() as u16,
                    path_id: 0,
                    rx_time: InstantNs::from_millis(t),
                    ecn: EcnCodepoint::Ect0,
                },
            )
            .expect("deliver");
    }

    let mut count = 0usize;
    while let Some(ev) = server.poll_event() {
        if let ConnectionEvent::DatagramReceived { payload, len, .. } = ev
            && &payload[..len] == b"once-only"
        {
            count += 1;
        }
    }
    assert_eq!(
        count, 1,
        "replayed/duplicate packet must not deliver application payload twice"
    );
}

#[test]
fn bbrv3_recovers_cwnd_after_early_low_inflight_loss() {
    let mut bbr = BbrV3::new(1200, InstantNs::ZERO);
    let rtt = DurationNs::from_millis(20);
    // Early single-packet loss while bytes_in_flight is tiny (1200 bytes).
    bbr.on_loss(InstantNs::from_millis(10), 1200, 1200);

    // Now run 20 clean high-bandwidth rounds (200 KB per 20ms = 10 MB/s -> BDP = 200 KB).
    let mut now = InstantNs::from_millis(20);
    for _ in 0..20 {
        let deliv_send = bbr.delivered_bytes();
        let deliv_time = bbr.delivered_time();
        now += rtt;
        bbr.on_ack(now, 200_000, bbr.cwnd(), rtt, deliv_send, deliv_time);
    }

    assert!(
        bbr.cwnd() > 4 * 1200 * 4,
        "BBRv3 cwnd must recover after clean ProbeBw rounds instead of staying permanently pinned at min_cwnd, got {}",
        bbr.cwnd()
    );
}

#[test]
fn large_stream_frame_is_chunked_without_silent_truncation() {
    let cid_c = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid_c");
    let cid_s = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("cid_s");
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, cid_s, cid_c);
    let mut server: Connection<2, 16> =
        Connection::new(s_cfg, cid_s, InstantNs::ZERO).expect("server");

    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("s hs");
    let app_c = TrafficSecret::new([0x33; 32]);
    let app_s = TrafficSecret::new([0x44; 32]);
    let app_c_keys = app_c
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("k");
    server
        .install_application_secrets(CipherSuite::Aes128GcmSha256, app_s, app_c)
        .expect("s app");

    // Craft a single 1-RTT packet containing a 400-byte STREAM frame with fin=true.
    let sid = StreamId::new(Role::Client, StreamDirection::Bidirectional, 0).expect("sid");
    let original: Vec<u8> = (0..400u16).map(|i| (i & 0xff) as u8).collect();
    let mut pt = [0u8; 512];
    let mut w = BufWriter::new(&mut pt);
    Frame::Stream {
        stream_id: sid,
        offset: 0,
        fin: true,
        data: &original,
    }
    .encode(&mut w)
    .expect("encode stream");
    let pt_len = w.written();

    let pool: SlabPool<8, 1500> = SlabPool::new();
    let buf_id = pool.alloc().expect("alloc");
    let wire_len = {
        let mut view = pool.view_mut(buf_id).expect("v");
        let raw = view.extend_tail(600).expect("ext");
        let n = seal_short_packet(raw, cid_s, false, false, 0, 1, &pt[..pt_len], &app_c_keys)
            .expect("seal");
        view.truncate(n);
        n
    };

    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: buf_id,
                len: wire_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(5),
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("rx");

    let mut reassembled = Vec::new();
    let mut saw_fin = false;
    while let Some(ev) = server.poll_event() {
        if let ConnectionEvent::StreamDataReceived {
            stream_id,
            offset,
            fin,
            payload,
            len,
        } = ev
        {
            assert_eq!(stream_id, sid);
            assert_eq!(offset as usize, reassembled.len());
            assert!(!saw_fin, "FIN must only be set on final chunk");
            reassembled.extend_from_slice(&payload[..len]);
            if fin {
                saw_fin = true;
            }
        }
    }
    assert!(saw_fin);
    assert_eq!(
        reassembled, original,
        "400-byte STREAM frame must be delivered intact without truncation"
    );

    // Oversized DATAGRAM (> MAX_INLINE_PAYLOAD) must be explicitly rejected rather than truncated.
    let mut dg_pt = [0u8; 512];
    let mut dw = BufWriter::new(&mut dg_pt);
    Frame::Datagram { data: &original }
        .encode(&mut dw)
        .expect("encode oversized datagram");
    let dg_pt_len = dw.written();
    let dg_buf = pool.alloc().expect("alloc dg");
    let dg_wire_len = {
        let mut view = pool.view_mut(dg_buf).expect("v");
        let raw = view.extend_tail(600).expect("ext");
        let n = seal_short_packet(
            raw,
            cid_s,
            false,
            false,
            1,
            1,
            &dg_pt[..dg_pt_len],
            &app_c_keys,
        )
        .expect("seal dg");
        view.truncate(n);
        n
    };
    assert_eq!(
        server.on_rx_datagram(
            &pool,
            RxDatagram {
                buf: dg_buf,
                len: dg_wire_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(6),
                ecn: EcnCodepoint::NotEct,
            },
        ),
        Err(CoreError::BufferTooShort),
        "oversized DATAGRAM must fail explicitly instead of silently truncating"
    );
}

#[test]
fn path_abandon_with_high_64bit_id_does_not_truncate_to_primary() {
    let cid_c = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid_c");
    let cid_s = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("cid_s");
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, cid_s, cid_c);
    let mut server: Connection<2, 16> =
        Connection::new(s_cfg, cid_s, InstantNs::ZERO).expect("server");

    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("k"),
        )
        .expect("s hs");
    let app_c = TrafficSecret::new([0x33; 32]);
    let app_s = TrafficSecret::new([0x44; 32]);
    let app_c_keys = app_c
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("k");
    server
        .install_application_secrets(CipherSuite::Aes128GcmSha256, app_s, app_c)
        .expect("s app");

    let mut pt = [0u8; 64];
    let mut w = BufWriter::new(&mut pt);
    Frame::PathAbandon {
        path_id: VarInt::try_from_u64(1u64 << 32).expect("varint"),
        error_code: VarInt::ZERO,
    }
    .encode(&mut w)
    .expect("encode");
    let pt_len = w.written();

    let pool: SlabPool<4, 256> = SlabPool::new();
    let buf_id = pool.alloc().expect("alloc");
    let wire_len = {
        let mut view = pool.view_mut(buf_id).expect("v");
        let raw = view.extend_tail(200).expect("ext");
        let n = seal_short_packet(raw, cid_s, false, false, 0, 1, &pt[..pt_len], &app_c_keys)
            .expect("seal");
        view.truncate(n);
        n
    };
    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: buf_id,
                len: wire_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(5),
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("rx");
    assert!(
        !server
            .paths()
            .get(PathId::PRIMARY)
            .expect("primary")
            .state
            .is_abandoned(),
        "PATH_ABANDON(1 << 32) must not truncate to PathId(0) and abandon PRIMARY"
    );
}

#[test]
fn flow_control_stream_limit_and_event_queue_backpressure_are_enforced() {
    let cid_c = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("cid_c");
    let cid_s = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("cid_s");
    let s_cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, cid_s, cid_c);
    let mut server: Connection<2, 16> =
        Connection::new(s_cfg, cid_s, InstantNs::ZERO).expect("server");

    let hs_c = TrafficSecret::new([0x11; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs_c");
    let hs_s = TrafficSecret::new([0x22; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs_s");
    server.install_handshake_keys(hs_s, hs_c).expect("s hs");
    let app_c = TrafficSecret::new([0x33; 32]);
    let app_s = TrafficSecret::new([0x44; 32]);
    let app_c_keys = app_c
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("app_c");
    server
        .install_application_secrets(CipherSuite::Aes128GcmSha256, app_s, app_c)
        .expect("s app");
    assert_eq!(server.poll_event(), Some(ConnectionEvent::Established));

    let pool: SlabPool<16, 1500> = SlabPool::new();
    let send_1rtt =
        |srv: &mut Connection<2, 16>, pn: u64, frame: Frame<'_>| -> Result<(), CoreError> {
            let mut pt = [0u8; 256];
            let mut w = BufWriter::new(&mut pt);
            frame.encode(&mut w).expect("encode");
            let pt_len = w.written();
            let buf_id = pool.alloc().expect("alloc");
            let wire_len = {
                let mut view = pool.view_mut(buf_id).expect("v");
                let raw = view.extend_tail(320).expect("ext");
                let n =
                    seal_short_packet(raw, cid_s, false, false, pn, 1, &pt[..pt_len], &app_c_keys)
                        .expect("seal");
                view.truncate(n);
                n
            };
            srv.on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: buf_id,
                    len: wire_len as u16,
                    path_id: 0,
                    rx_time: InstantNs::from_millis(pn + 1),
                    ecn: EcnCodepoint::NotEct,
                },
            )
        };

    // 1. Exceeding initial_max_stream_data (512 B) must fail with FlowControlError.
    let sid0 = StreamId::new(Role::Client, StreamDirection::Bidirectional, 0).expect("sid0");
    assert_eq!(
        send_1rtt(
            &mut server,
            0,
            Frame::Stream {
                stream_id: sid0,
                offset: 510,
                fin: false,
                data: b"012345",
            },
        ),
        Err(CoreError::FlowControlError)
    );

    // 2. Exceeding initial_max_streams_bidi must fail with StreamLimitError.
    let sid_too_high =
        StreamId::new(Role::Client, StreamDirection::Bidirectional, 99).expect("sid99");
    assert_eq!(
        send_1rtt(
            &mut server,
            1,
            Frame::Stream {
                stream_id: sid_too_high,
                offset: 0,
                fin: false,
                data: b"nope",
            },
        ),
        Err(CoreError::StreamLimitError)
    );

    // 3. Flooding discrete DATAGRAM events without draining poll_event() must return
    //    EventQueueFull rather than silently dropping events.
    let cap = server.event_queue_remaining();
    for i in 0..cap {
        send_1rtt(&mut server, 10 + i as u64, Frame::Datagram { data: b"dg" })
            .expect("within capacity");
    }
    assert_eq!(
        send_1rtt(
            &mut server,
            10 + cap as u64,
            Frame::Datagram { data: b"overflow" },
        ),
        Err(CoreError::EventQueueFull),
        "discrete event queue must apply explicit backpressure instead of silently dropping"
    );

    // Draining poll_event() restores capacity cleanly.
    let mut drained = 0usize;
    while server.poll_event().is_some() {
        drained += 1;
    }
    assert_eq!(drained, cap);
    send_1rtt(&mut server, 100, Frame::Datagram { data: b"ok-again" })
        .expect("accepts after drain");
}

#[test]
fn stream_control_and_data_loss_never_overwrites_primary_tag_or_deadlocks() {
    let dcid = ConnectionId::try_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        .expect("dcid");
    let scid = ConnectionId::try_from_slice(&[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        .expect("scid");
    let now = InstantNs::from_millis(10);

    let mut client = Connection::<2, 32>::new(
        ConnectionConfig::new(Role::Client, QuicVersion::V1, scid, dcid),
        dcid,
        now,
    )
    .expect("client");
    let mut server = Connection::<2, 32>::new(
        ConnectionConfig::new(Role::Server, QuicVersion::V1, dcid, scid),
        dcid,
        now,
    )
    .expect("server");

    let hs_c = TrafficSecret::new([0x11; 32]);
    let hs_s = TrafficSecret::new([0x22; 32]);
    client
        .install_handshake_keys(
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("c hs tx"),
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("c hs rx"),
        )
        .expect("c hs");
    server
        .install_handshake_keys(
            hs_s.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("s hs tx"),
            hs_c.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
                .expect("s hs rx"),
        )
        .expect("s hs");
    let app_c = TrafficSecret::new([0x33; 32]);
    let app_s = TrafficSecret::new([0x44; 32]);
    client
        .install_application_secrets(CipherSuite::Aes128GcmSha256, app_c, app_s)
        .expect("c app");
    client.confirm_handshake().expect("c confirm");
    server
        .install_application_secrets(
            CipherSuite::Aes128GcmSha256,
            TrafficSecret::new([0x44; 32]),
            TrafficSecret::new([0x33; 32]),
        )
        .expect("s app");

    let pool = SlabPool::<32, 1500>::new();
    let mut t = now;
    assert_eq!(client.state(), ConnectionState::Established);
    assert_eq!(server.state(), ConnectionState::Established);

    // Client opens stream 0 and sends 320 bytes (> 50% of 416 B STREAM_BUF_CAP).
    let sid = client
        .open_stream(StreamDirection::Bidirectional)
        .expect("open sid");
    let first_payload = [0xAAu8; 320];
    assert_eq!(
        client
            .stream_write(sid, &first_payload, false)
            .expect("write 1"),
        320
    );

    // Deliver client -> server so server receives all 320 bytes.
    while let Some(tx) = client.poll_transmit(&pool, t).expect("c tx1") {
        let rx = RxDatagram {
            buf: tx.buf,
            len: tx.len,
            path_id: 0,
            rx_time: t,
            ecn: EcnCodepoint::NotEct,
        };
        server.on_rx_datagram(&pool, rx).expect("s rx1");
    }

    // Server reads all 320 bytes -> triggers pending MAX_STREAM_DATA(sid), AND server simultaneously
    // queues STREAM response data on the same stream so both MAX_STREAM_DATA and STREAM are pending.
    let mut rx_buf = [0u8; 512];
    let (n, fin) = server.read_stream(sid, &mut rx_buf).expect("s read");
    assert_eq!(n, 320);
    assert!(!fin);
    assert_eq!(
        server
            .stream_write(sid, b"server-reply-concurrent", true)
            .expect("s write"),
        23
    );

    // Drop the VERY FIRST server packet (carrying MAX_STREAM_DATA) to simulate network loss!
    let dropped = server
        .poll_transmit(&pool, t)
        .expect("s tx drop")
        .expect("must emit packet");
    pool.release(dropped.buf).expect("release dropped");

    // Deliver subsequent server packets and drive PTO/loss recovery until client can push
    // another 300 bytes (total 620 > initial 416 B window, which REQUIRES MAX_STREAM_DATA!).
    let second_payload = [0xBBu8; 300];
    let mut sent_second = 0usize;
    let mut server_total = 320usize;
    let mut client_reply = Vec::new();
    for _ in 0..80 {
        t += DurationNs::from_millis(25);
        client.on_timeout(t);
        server.on_timeout(t);

        if sent_second < second_payload.len() {
            let w = client
                .stream_write(sid, &second_payload[sent_second..], true)
                .expect("write 2");
            sent_second += w;
        }
        while let Some(tx) = client.poll_transmit(&pool, t).expect("c tx loop") {
            let rx = RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: 0,
                rx_time: t,
                ecn: EcnCodepoint::NotEct,
            };
            let _ = server.on_rx_datagram(&pool, rx);
        }
        while let Some(tx) = server.poll_transmit(&pool, t).expect("s tx loop") {
            let rx = RxDatagram {
                buf: tx.buf,
                len: tx.len,
                path_id: 0,
                rx_time: t,
                ecn: EcnCodepoint::NotEct,
            };
            let _ = client.on_rx_datagram(&pool, rx);
        }
        if let Ok((rn, _)) = server.read_stream(sid, &mut rx_buf) {
            server_total += rn;
        }
        if let Ok((rn, _)) = client.read_stream(sid, &mut rx_buf) {
            client_reply.extend_from_slice(&rx_buf[..rn]);
        }
        if server_total == 620 && client_reply == b"server-reply-concurrent" {
            break;
        }
    }

    assert_eq!(
        server_total, 620,
        "lost MAX_STREAM_DATA must be retransmitted without being overwritten by STREAM"
    );
    assert_eq!(client_reply, b"server-reply-concurrent");
}

#[test]
fn stream_buffers_never_silently_drop_ranges_under_excess_fragmentation() {
    // 1. RecvStreamBuf with MAX_RANGES = 4 reserves 1 slot for contiguous front [read_offset..).
    let mut rx = RecvStreamBuf::<256, 4>::new();
    assert_eq!(rx.on_frame(20, &[1; 10], false, 256), Ok(30));
    assert_eq!(rx.on_frame(40, &[2; 10], false, 256), Ok(20));
    assert_eq!(rx.on_frame(60, &[3; 10], false, 256), Ok(20));
    // 4th disjoint future gap MUST return CapacityExceeded (not silently drop after ACK!).
    assert_eq!(
        rx.on_frame(80, &[4; 10], false, 256),
        Err(CoreError::CapacityExceeded)
    );
    assert_eq!(rx.highest_offset(), 70);
    // Contiguous front [0..10) MUST STILL SUCCEED using the reserved front slot!
    assert_eq!(rx.on_frame(0, &[9; 10], false, 256), Ok(0));
    let mut out = [0u8; 32];
    assert_eq!(rx.read(&mut out), (10, false));
    assert_eq!(&out[..10], &[9; 10]);

    // 2. SendStreamBuf::on_loss with 6 disjoint lost ranges coalesces without forgetting ANY byte.
    let mut tx = SendStreamBuf::<256, 4>::new();
    let src: Vec<u8> = (0u8..120).collect();
    assert_eq!(tx.write(&src, true).expect("write"), 120);
    let mut scratch = [0u8; 128];
    let (off, len, fin) = tx.next_chunk(120, 256, &mut scratch).expect("initial send");
    assert_eq!((off, len, fin), (0, 120, true));

    // Report 6 disjoint 10-byte losses (exceeds MAX_RANGES = 4).
    for i in 0..6u64 {
        tx.on_loss(i * 20, 10, i == 5);
    }
    let mut covered = [false; 120];
    while let Some((o, l, _)) = tx.next_chunk(128, 256, &mut scratch) {
        for idx in 0..l {
            assert_eq!(scratch[idx], (o as usize + idx) as u8);
            covered[o as usize + idx] = true;
        }
    }
    for i in 0..6usize {
        for j in 0..10usize {
            assert!(
                covered[i * 20 + j],
                "lost byte {} was dropped from retransmission",
                i * 20 + j
            );
        }
    }
}

#[test]
fn reset_stream_invariants_and_closed_stream_non_resurrection() {
    let dcid = ConnectionId::try_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        .expect("dcid");
    let scid = ConnectionId::try_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18])
        .expect("scid");
    let now = InstantNs::from_millis(1);

    let mut cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, dcid, scid);
    cfg.tls_mode = TlsMode::ExternalTls;
    let mut server = Connection::<2, 32>::new(cfg, dcid, now).expect("server");

    let hs_tx = TrafficSecret::new([0x10; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs tx");
    let hs_rx = TrafficSecret::new([0x11; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs rx");
    server.install_handshake_keys(hs_tx, hs_rx).expect("hs");

    let tx_secret = TrafficSecret::new([0x21; 32]);
    let rx_secret = TrafficSecret::new([0x32; 32]);
    let peer_tx_keys = rx_secret
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("peer tx");
    server
        .install_application_secrets(CipherSuite::Aes128GcmSha256, tx_secret, rx_secret)
        .expect("install app");
    server.confirm_handshake().expect("confirm");

    let pool = SlabPool::<16, 1500>::new();
    let send_frame = |srv: &mut Connection<2, 32>, pn: u64, frame: Frame<'_>| {
        let mut pt = [0u8; 256];
        let mut w = BufWriter::new(&mut pt);
        frame.encode(&mut w).expect("encode");
        let pt_len = w.written();

        let buf = pool.alloc().expect("alloc");
        let pkt_len = {
            let mut view = pool.view_mut(buf).expect("view");
            let out = view.extend_tail(512).expect("extend");
            let n = seal_short_packet(out, dcid, false, false, pn, 2, &pt[..pt_len], &peer_tx_keys)
                .expect("seal");
            view.truncate(n);
            n
        };
        srv.on_rx_datagram(
            &pool,
            RxDatagram {
                buf,
                len: pkt_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(2 + pn),
                ecn: EcnCodepoint::NotEct,
            },
        )
    };

    // 1. Peer RESET_STREAM on a server-initiated unidirectional stream (send-only) MUST fail.
    let server_uni = StreamId::new(Role::Server, StreamDirection::Unidirectional, 0).expect("suni");
    assert_eq!(
        send_frame(
            &mut server,
            0,
            Frame::ResetStream {
                stream_id: server_uni,
                error_code: VarInt::from(1u8),
                final_size: VarInt::ZERO,
            },
        ),
        Err(CoreError::InvalidStreamId)
    );

    // 2. Peer STREAM on an unopened server-initiated bidirectional stream MUST fail.
    let server_bidi =
        StreamId::new(Role::Server, StreamDirection::Bidirectional, 0).expect("sbidi");
    assert_eq!(
        send_frame(
            &mut server,
            1,
            Frame::Stream {
                stream_id: server_bidi,
                offset: 0,
                fin: false,
                data: b"illegal-open",
            },
        ),
        Err(CoreError::InvalidStreamId)
    );

    // 3. Peer opens uni stream 2, sends FIN, server reads & reclaims it.
    let client_uni = StreamId::new(Role::Client, StreamDirection::Unidirectional, 0).expect("cuni");
    send_frame(
        &mut server,
        2,
        Frame::Stream {
            stream_id: client_uni,
            offset: 0,
            fin: true,
            data: b"once",
        },
    )
    .expect("deliver uni");
    let mut dst = [0u8; 16];
    assert_eq!(server.read_stream(client_uni, &mut dst), Ok((4, true)));
    // Stream is now closed and reclaimed.
    assert_eq!(
        server.read_stream(client_uni, &mut dst),
        Err(CoreError::InvalidStreamId)
    );

    // 4. Late retransmitted STREAM frame for reclaimed client_uni MUST be ignored (NOT resurrected!).
    send_frame(
        &mut server,
        3,
        Frame::Stream {
            stream_id: client_uni,
            offset: 0,
            fin: true,
            data: b"once",
        },
    )
    .expect("late frame ignored");
    assert_eq!(
        server.read_stream(client_uni, &mut dst),
        Err(CoreError::InvalidStreamId),
        "closed stream must never be resurrected by late STREAM frames"
    );

    // 5. Duplicate RESET_STREAM on a peer uni stream is idempotent.
    let client_uni_2 =
        StreamId::new(Role::Client, StreamDirection::Unidirectional, 1).expect("cuni2");
    send_frame(
        &mut server,
        4,
        Frame::ResetStream {
            stream_id: client_uni_2,
            error_code: VarInt::from(7u8),
            final_size: VarInt::from(12u8),
        },
    )
    .expect("first reset");
    send_frame(
        &mut server,
        5,
        Frame::ResetStream {
            stream_id: client_uni_2,
            error_code: VarInt::from(7u8),
            final_size: VarInt::from(12u8),
        },
    )
    .expect("duplicate reset ignored");
}

#[test]
fn unbounded_closed_streams_never_resurrect_and_reordered_streams_open_cleanly() {
    let dcid = ConnectionId::try_from_slice(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38])
        .expect("dcid");
    let scid = ConnectionId::try_from_slice(&[0x87, 0x76, 0x65, 0x54, 0x43, 0x32, 0x21, 0x10])
        .expect("scid");
    let now = InstantNs::from_millis(1);

    let mut cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, dcid, scid);
    cfg.tls_mode = TlsMode::ExternalTls;
    cfg.stream_delivery = StreamDelivery::PullBuffer;
    let mut server = Connection::<2, 32>::new(cfg, dcid, now).expect("server");

    let hs_tx = TrafficSecret::new([0x10; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs tx");
    let hs_rx = TrafficSecret::new([0x11; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs rx");
    server.install_handshake_keys(hs_tx, hs_rx).expect("hs");

    let tx_secret = TrafficSecret::new([0x21; 32]);
    let rx_secret = TrafficSecret::new([0x32; 32]);
    let peer_tx_keys = rx_secret
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("peer tx");
    server
        .install_application_secrets(CipherSuite::Aes128GcmSha256, tx_secret, rx_secret)
        .expect("install app");
    server.confirm_handshake().expect("confirm");

    let pool = SlabPool::<32, 1500>::new();
    let mut next_pn = 0u64;
    let mut send_frame = |srv: &mut Connection<2, 32>, frame: Frame<'_>| -> Result<(), CoreError> {
        let pn = next_pn;
        next_pn += 1;
        let mut pt = [0u8; 256];
        let mut w = BufWriter::new(&mut pt);
        frame.encode(&mut w).expect("encode");
        let pt_len = w.written();

        let buf = pool.alloc().expect("alloc");
        let pkt_len = {
            let mut view = pool.view_mut(buf).expect("view");
            let out = view.extend_tail(512).expect("extend");
            let n = seal_short_packet(out, dcid, false, false, pn, 2, &pt[..pt_len], &peer_tx_keys)
                .expect("seal");
            view.truncate(n);
            n
        };
        let res = srv.on_rx_datagram(
            &pool,
            RxDatagram {
                buf,
                len: pkt_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(3 + pn),
                ecn: EcnCodepoint::NotEct,
            },
        );
        // Drain any discrete events so queue backpressure never masks stream behavior.
        while srv.poll_event().is_some() {}
        res
    };

    // 1. Keep stream seq=0 open (simulating long-lived H3 control stream) while opening, reading,
    //    and reclaiming 24 subsequent peer unidirectional streams (seq=1..=24).
    let long_lived = StreamId::new(Role::Client, StreamDirection::Unidirectional, 0).expect("s0");
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: long_lived,
            offset: 0,
            fin: false,
            data: b"ctrl",
        },
    )
    .expect("open long-lived stream 0");

    let mut dst = [0u8; 32];
    for seq in 1u64..=24 {
        let sid = StreamId::new(Role::Client, StreamDirection::Unidirectional, seq).expect("sid");
        send_frame(
            &mut server,
            Frame::Stream {
                stream_id: sid,
                offset: 0,
                fin: true,
                data: b"msg",
            },
        )
        .expect("deliver stream");
        assert_eq!(server.read_stream(sid, &mut dst), Ok((3, true)));
        assert_eq!(
            server.read_stream(sid, &mut dst),
            Err(CoreError::InvalidStreamId),
            "stream seq={seq} should be reclaimed immediately after FIN read"
        );
    }

    // 2. Late/retransmitted STREAM and RESET_STREAM frames for ALL 24 closed streams (far beyond
    //    the old MAX_CLOSED_STREAMS=12 limit) must be silently ignored and never resurrected.
    for seq in 1u64..=24 {
        let sid = StreamId::new(Role::Client, StreamDirection::Unidirectional, seq).expect("sid");
        send_frame(
            &mut server,
            Frame::Stream {
                stream_id: sid,
                offset: 0,
                fin: true,
                data: b"stale",
            },
        )
        .expect("late STREAM ignored");
        send_frame(
            &mut server,
            Frame::ResetStream {
                stream_id: sid,
                error_code: VarInt::from(9u8),
                final_size: VarInt::from(5u8),
            },
        )
        .expect("late RESET_STREAM ignored");
        assert_eq!(
            server.read_stream(sid, &mut dst),
            Err(CoreError::InvalidStreamId),
            "closed stream seq={seq} must never be resurrected"
        );
    }

    // Long-lived stream 0 must remain fully operational throughout.
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: long_lived,
            offset: 4,
            fin: false,
            data: b"!",
        },
    )
    .expect("stream 0 still open");
    assert_eq!(server.read_stream(long_lived, &mut dst), Ok((5, false)));
    assert_eq!(&dst[..5], b"ctrl!");

    // 3. Out-of-order peer stream arrival (seq=26 before seq=25) implicitly opens seq=25 per
    //    RFC 9000 §2.1 so delayed seq=25 delivers cleanly rather than being dropped as closed.
    let s25 = StreamId::new(Role::Client, StreamDirection::Unidirectional, 25).expect("s25");
    let s26 = StreamId::new(Role::Client, StreamDirection::Unidirectional, 26).expect("s26");
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: s26,
            offset: 0,
            fin: true,
            data: b"second",
        },
    )
    .expect("out-of-order s26");
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: s25,
            offset: 0,
            fin: true,
            data: b"first",
        },
    )
    .expect("delayed s25 must open and deliver");
    assert_eq!(server.read_stream(s26, &mut dst), Ok((6, true)));
    assert_eq!(&dst[..6], b"second");
    assert_eq!(server.read_stream(s25, &mut dst), Ok((5, true)));
    assert_eq!(&dst[..5], b"first");
    // Once both are closed & reclaimed, neither can be resurrected.
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: s25,
            offset: 0,
            fin: true,
            data: b"dup",
        },
    )
    .expect("stale s25 ignored");
    assert_eq!(
        server.read_stream(s25, &mut dst),
        Err(CoreError::InvalidStreamId)
    );
}

#[test]
fn stream_ownership_capacity_atomicity_and_closed_local_bidi_non_resurrection() {
    let dcid = ConnectionId::try_from_slice(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48])
        .expect("dcid");
    let scid = ConnectionId::try_from_slice(&[0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58])
        .expect("scid");
    let now = InstantNs::from_millis(1);

    let mut cfg = ConnectionConfig::new(Role::Server, QuicVersion::V1, dcid, scid);
    cfg.tls_mode = TlsMode::ExternalTls;
    cfg.stream_delivery = StreamDelivery::PullBuffer;
    cfg.local_transport_params.initial_max_streams_uni = 32;
    cfg.local_transport_params.initial_max_streams_bidi = 32;
    let mut server = Connection::<2, 32>::new(cfg, dcid, now).expect("server");

    let hs_tx = TrafficSecret::new([0x12; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs tx");
    let hs_rx = TrafficSecret::new([0x13; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("hs rx");
    server.install_handshake_keys(hs_tx, hs_rx).expect("hs");

    let tx_secret = TrafficSecret::new([0x24; 32]);
    let rx_secret = TrafficSecret::new([0x35; 32]);
    let peer_tx_keys = rx_secret
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("peer tx");
    let peer_rx_keys = tx_secret
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("peer rx");
    server
        .install_application_secrets(CipherSuite::Aes128GcmSha256, tx_secret, rx_secret)
        .expect("install app");
    server.confirm_handshake().expect("confirm");

    let tp = quon_core::TransportParameters {
        initial_max_streams_bidi: 2,
        initial_max_streams_uni: 2,
        ..Default::default()
    };
    server.apply_peer_transport_params(tp).expect("apply tp");

    let pool = SlabPool::<32, 1500>::new();
    let mut next_pn = 0u64;
    let mut send_frame = |srv: &mut Connection<2, 32>, frame: Frame<'_>| -> Result<(), CoreError> {
        let pn = next_pn;
        next_pn += 1;
        let mut pt = [0u8; 256];
        let mut w = BufWriter::new(&mut pt);
        frame.encode(&mut w).expect("encode");
        let pt_len = w.written();

        let buf = pool.alloc().expect("alloc");
        let pkt_len = {
            let mut view = pool.view_mut(buf).expect("view");
            let out = view.extend_tail(512).expect("extend");
            let n = seal_short_packet(out, dcid, false, false, pn, 2, &pt[..pt_len], &peer_tx_keys)
                .expect("seal");
            view.truncate(n);
            n
        };
        let res = srv.on_rx_datagram(
            &pool,
            RxDatagram {
                buf,
                len: pkt_len as u16,
                path_id: 0,
                rx_time: InstantNs::from_millis(2 + pn),
                ecn: EcnCodepoint::NotEct,
            },
        );
        while srv.poll_event().is_some() {}
        res
    };

    // 1. Server must NOT fabricate unopened peer-initiated bidi or uni streams via write APIs.
    let unopened_peer_bidi =
        StreamId::new(Role::Client, StreamDirection::Bidirectional, 0).expect("peer bidi 0");
    let unopened_peer_uni =
        StreamId::new(Role::Client, StreamDirection::Unidirectional, 0).expect("peer uni 0");
    assert_eq!(
        server.stream_write(unopened_peer_bidi, b"nope", false),
        Err(CoreError::InvalidStreamId)
    );
    assert_eq!(
        server.send_stream(unopened_peer_bidi, 0, false, b"nope"),
        Err(CoreError::InvalidStreamId)
    );
    assert_eq!(
        server.send_stream(unopened_peer_uni, 0, false, b"nope"),
        Err(CoreError::InvalidStreamId)
    );

    // 2. Direct `stream_write`/`send_stream` on locally-initiated stream above `peer_max_streams`
    //    must enforce RFC 9000 §4.6 StreamLimitError.
    let over_limit_local =
        StreamId::new(Role::Server, StreamDirection::Bidirectional, 5).expect("local bidi 5");
    assert_eq!(
        server.stream_write(over_limit_local, b"over", false),
        Err(CoreError::StreamLimitError)
    );
    assert_eq!(
        server.send_stream(over_limit_local, 0, false, b"over"),
        Err(CoreError::StreamLimitError)
    );

    // 3. Peer jumping stream sequence past remaining active stream table slots (MAX_ACTIVE_STREAMS=10)
    //    must fail atomically with CapacityExceeded without advancing `next_peer_uni_seq` or leaking slots.
    let s0 = StreamId::new(Role::Client, StreamDirection::Unidirectional, 0).expect("u0");
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: s0,
            offset: 0,
            fin: false,
            data: b"open",
        },
    )
    .expect("open u0");
    let huge_jump = StreamId::new(Role::Client, StreamDirection::Unidirectional, 15).expect("u15");
    assert_eq!(
        send_frame(
            &mut server,
            Frame::Stream {
                stream_id: huge_jump,
                offset: 0,
                fin: true,
                data: b"jump",
            },
        ),
        Err(CoreError::CapacityExceeded)
    );
    // Subsequent valid stream `seq = 1` must still open cleanly (proving `next_peer_uni_seq` was not mutated).
    let s1 = StreamId::new(Role::Client, StreamDirection::Unidirectional, 1).expect("u1");
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: s1,
            offset: 0,
            fin: true,
            data: b"seq1",
        },
    )
    .expect("u1 opens cleanly after failed jump");
    let mut dst = [0u8; 32];
    assert_eq!(server.read_stream(s1, &mut dst), Ok((4, true)));
    assert_eq!(&dst[..4], b"seq1");

    // 4. STOP_SENDING / MAX_STREAM_DATA on receive-only (peer uni) or unopened local stream must error.
    assert_eq!(
        send_frame(
            &mut server,
            Frame::StopSending {
                stream_id: s0,
                error_code: VarInt::from_u32(7),
            },
        ),
        Err(CoreError::InvalidStreamId)
    );
    assert_eq!(
        send_frame(
            &mut server,
            Frame::MaxStreamData {
                stream_id: s0,
                max_data: VarInt::from_u32(1024),
            },
        ),
        Err(CoreError::InvalidStreamId)
    );
    let unopened_local =
        StreamId::new(Role::Server, StreamDirection::Bidirectional, 1).expect("local bidi 1");
    assert_eq!(
        send_frame(
            &mut server,
            Frame::StopSending {
                stream_id: unopened_local,
                error_code: VarInt::from_u32(7),
            },
        ),
        Err(CoreError::InvalidStreamId)
    );

    // 5. Locally-initiated bidirectional stream closed & reclaimed cannot be resurrected by late
    //    peer STREAM, RESET_STREAM, STOP_SENDING, or MAX_STREAM_DATA.
    let local_bidi = server
        .open_stream(StreamDirection::Bidirectional)
        .expect("open local bidi");
    server
        .stream_write(local_bidi, b"srv-fin", true)
        .expect("write local bidi");
    // Emit the server STREAM(fin) packet and have the peer ACK it so send_state -> DataRecvd.
    let tx = server
        .poll_transmit(&pool, InstantNs::from_millis(50))
        .expect("poll")
        .expect("tx");
    let mut wire = pool.view(tx.buf).expect("view").to_vec();
    pool.release(tx.buf).expect("release");
    let opened = open_packet_in_place(&mut wire, scid.len(), 0, &peer_rx_keys).expect("open srv");
    let srv_pn = opened.packet_number;
    send_frame(
        &mut server,
        Frame::Ack(quon_core::AckFrame::single_range(srv_pn, srv_pn, 0, None)),
    )
    .expect("ack srv stream");
    // Peer sends FIN on `local_bidi`, server reads it -> both sides terminal -> reclaimed!
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: local_bidi,
            offset: 0,
            fin: true,
            data: b"cli-fin",
        },
    )
    .expect("peer fin on local bidi");
    assert_eq!(server.read_stream(local_bidi, &mut dst), Ok((7, true)));
    assert_eq!(&dst[..7], b"cli-fin");
    // Stream is now closed & reclaimed; late STREAM / RESET_STREAM / STOP_SENDING / MAX_STREAM_DATA
    // must all be silently ignored without resurrecting the stream or emitting spurious events.
    send_frame(
        &mut server,
        Frame::Stream {
            stream_id: local_bidi,
            offset: 0,
            fin: true,
            data: b"late",
        },
    )
    .expect("late STREAM ignored");
    send_frame(
        &mut server,
        Frame::ResetStream {
            stream_id: local_bidi,
            error_code: VarInt::from_u32(1),
            final_size: VarInt::from_u32(7),
        },
    )
    .expect("late RESET_STREAM ignored");
    send_frame(
        &mut server,
        Frame::StopSending {
            stream_id: local_bidi,
            error_code: VarInt::from_u32(2),
        },
    )
    .expect("late STOP_SENDING ignored");
    send_frame(
        &mut server,
        Frame::MaxStreamData {
            stream_id: local_bidi,
            max_data: VarInt::from_u32(4096),
        },
    )
    .expect("late MAX_STREAM_DATA ignored");
    assert_eq!(
        server.read_stream(local_bidi, &mut dst),
        Err(CoreError::InvalidStreamId)
    );
    assert!(server.poll_event().is_none());
}
