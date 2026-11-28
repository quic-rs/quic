//! Tests for high-throughput profile `ACK_FREQUENCY` auto-negotiation and multi-stream
//! `STREAM` frame coalescing with exact `SentPacketFrames` ACK/loss tracking.

use quic_buf::{DurationNs, EcnCodepoint, InstantNs, RxDatagram, SlabPool};
use quic_core::{
    Connection, ConnectionConfig, ConnectionId, ConnectionState, Role, StreamDirection,
    TransportParameters,
};
use quic_crypto::{CipherSuite, QuicVersion, TrafficSecret};

fn cid(bytes: &[u8]) -> ConnectionId {
    ConnectionId::try_from_slice(bytes).expect("valid cid")
}

fn deliver_one(
    src: &mut Connection<4, 64>,
    dst: &mut Connection<4, 64>,
    pool: &SlabPool<32, 1600>,
    now: InstantNs,
) -> Option<u16> {
    let tx = src.poll_transmit(pool, now).expect("poll")?;
    let len = tx.len;
    dst.on_rx_datagram(
        pool,
        RxDatagram {
            buf: tx.buf,
            len: tx.len,
            path_id: tx.path_id,
            rx_time: now,
            ecn: EcnCodepoint::NotEct,
        },
    )
    .expect("rx");
    Some(len)
}

fn pump_pair(
    a: &mut Connection<4, 64>,
    b: &mut Connection<4, 64>,
    pool: &SlabPool<32, 1600>,
    now: InstantNs,
) {
    for _ in 0..32 {
        let mut progress = false;
        while deliver_one(a, b, pool, now).is_some() {
            progress = true;
        }
        while deliver_one(b, a, pool, now).is_some() {
            progress = true;
        }
        if !progress {
            break;
        }
    }
}

fn establish_pair(
    now: InstantNs,
    high_throughput: bool,
    exchange_tp: bool,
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
    let c_tp = c_cfg.local_transport_params;
    let s_tp = s_cfg.local_transport_params;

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

    if exchange_tp {
        client.apply_peer_transport_params(s_tp).expect("c peer tp");
        server.apply_peer_transport_params(c_tp).expect("s peer tp");
    }

    client.confirm_handshake().expect("c confirm");
    server.confirm_handshake().expect("s confirm");
    pump_pair(&mut client, &mut server, &pool, now);
    assert_eq!(client.state(), ConnectionState::Established);
    assert_eq!(server.state(), ConnectionState::Established);
    (client, server, pool)
}

#[test]
fn high_throughput_profile_auto_negotiates_ack_frequency_only_when_supported() {
    let now = InstantNs::from_nanos(10_000_000);
    let (client, server, _pool) = establish_pair(now, true, true);
    assert!(client.config().enable_ack_frequency);
    assert_eq!(
        client.config().local_transport_params.min_ack_delay_us,
        Some(1_000)
    );
    assert_eq!(client.ack_eliciting_threshold(), 4);
    assert_eq!(server.ack_eliciting_threshold(), 4);
    assert_eq!(client.effective_max_ack_delay_ns(), 2_000_000);
    assert_eq!(server.effective_max_ack_delay_ns(), 2_000_000);

    // Compact/default profile does not auto-request ACK_FREQUENCY.
    let (c_def, s_def, _pool2) = establish_pair(now, false, true);
    assert!(!c_def.config().enable_ack_frequency);
    assert_eq!(c_def.ack_eliciting_threshold(), 1);
    assert_eq!(s_def.ack_eliciting_threshold(), 1);

    // High-throughput endpoint talking to a peer that omits `min_ack_delay` must not send ACK_FREQUENCY.
    let (mut c_ht, _s_ht, pool3) = establish_pair(now, true, false);
    let peer_without_ack_freq = TransportParameters {
        min_ack_delay_us: None,
        ..TransportParameters::default()
    };
    c_ht.apply_peer_transport_params(peer_without_ack_freq)
        .expect("apply tp without min_ack_delay");
    assert!(
        c_ht.poll_transmit(&pool3, now).expect("poll").is_none(),
        "must not emit ACK_FREQUENCY when peer does not advertise min_ack_delay"
    );
}

#[test]
fn coalesced_small_stream_frames_pack_into_single_packet_and_retransmit_on_loss() {
    let mut now = InstantNs::from_nanos(10_000_000);
    let (mut client, mut server, pool) = establish_pair(now, true, true);

    // 1. Coalesce 4 distinct small streams into ONE 1-RTT packet!
    let mut sids = Vec::new();
    for i in 0u8..4 {
        let sid = client
            .open_stream(StreamDirection::Unidirectional)
            .expect("open uni");
        let payload = [0x40 + i; 48];
        let written = client
            .stream_write(sid, &payload, true)
            .expect("write small stream");
        assert_eq!(written, 48);
        sids.push((sid, payload));
    }

    // A single `poll_transmit` must coalesce all 4 small STREAM frames into one packet.
    let pkt1 = client
        .poll_transmit(&pool, now)
        .expect("poll")
        .expect("coalesced packet");
    assert!(
        client.poll_transmit(&pool, now).expect("poll 2").is_none(),
        "all 4 small STREAM frames must fit in one coalesced 1-RTT packet"
    );

    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: pkt1.buf,
                len: pkt1.len,
                path_id: pkt1.path_id,
                rx_time: now,
                ecn: EcnCodepoint::NotEct,
            },
        )
        .expect("server rx coalesced");

    for (sid, expected) in &sids {
        let mut buf = [0u8; 64];
        let (n, fin) = server.read_stream(*sid, &mut buf).expect("read coalesced");
        assert!(fin);
        assert_eq!(&buf[..n], expected);
    }

    // Advance past ACK delay so server ACKs pkt1.
    now = now.saturating_add(DurationNs::from_millis(5));
    server.on_timeout(now);
    pump_pair(&mut client, &mut server, &pool, now);

    // 2. Now coalesce 4 MORE small streams into a single packet and DROP it to verify exact
    //    `SentPacketFrames` loss-retransmission tracking across all coalesced streams!
    let mut lost_sids = Vec::new();
    for i in 0u8..4 {
        let sid = client
            .open_stream(StreamDirection::Unidirectional)
            .expect("open uni lost");
        let payload = [0x80 + i; 40];
        let written = client
            .stream_write(sid, &payload, true)
            .expect("write lost stream");
        assert_eq!(written, 40);
        lost_sids.push((sid, payload));
    }

    let dropped_pkt = client
        .poll_transmit(&pool, now)
        .expect("poll dropped")
        .expect("coalesced packet to drop");
    pool.release(dropped_pkt.buf)
        .expect("simulate network drop");

    // Send 4 subsequent ack-eliciting packets so packet-threshold loss detection declares
    // `dropped_pkt` lost and requeues all 4 coalesced STREAM frames!
    let probe_sid = client
        .open_stream(StreamDirection::Unidirectional)
        .expect("probe sid");
    for step in 0u8..4 {
        client
            .stream_write(probe_sid, &[step; 8], step == 3)
            .expect("probe write");
        deliver_one(&mut client, &mut server, &pool, now).expect("deliver probe");
    }

    // Pump ACKs and retransmissions; advance time slightly if delayed ACK is armed.
    now = now.saturating_add(DurationNs::from_millis(5));
    server.on_timeout(now);
    client.on_timeout(now);
    pump_pair(&mut client, &mut server, &pool, now);

    for (sid, expected) in &lost_sids {
        let mut buf = [0u8; 64];
        let (n, fin) = server
            .read_stream(*sid, &mut buf)
            .expect("retransmitted coalesced stream");
        assert!(fin, "retransmitted stream {sid:?} must deliver FIN");
        assert_eq!(&buf[..n], expected);
    }
}

#[test]
fn piggybacked_multirange_ack_never_aborts_coalesced_stream_packet() {
    use quic_crypto::KeySet;

    let mut now = InstantNs::from_nanos(10_000_000);
    let (mut client, mut server, pool) = establish_pair(now, true, true);

    // Build 8 disjoint ACK ranges on `server` with large gaps (20_000 PN apart) + ECN so the
    // encoded ACK_ECN frame exceeds the optimistic 32-byte check (~46 bytes).
    let app_c_keys: KeySet = TrafficSecret::new([0x33; 32])
        .derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("app keys");
    let s_cid = cid(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);
    let mut largest_acked = 0u64;
    for i in 0u64..8 {
        let pn = 100 + i * 20_000;
        let buf_id = pool.alloc().expect("alloc");
        let len = {
            let mut view = pool.view_mut(buf_id).expect("view");
            let out = view.extend_tail(64).expect("ext");
            let n = quic_core::packet::seal_short_packet_for_path(
                out,
                s_cid,
                false,
                false,
                0,
                pn,
                4,
                &[0x01], // PING (ack-eliciting)
                &app_c_keys,
            )
            .expect("seal");
            view.truncate(n);
            n
        };
        server
            .on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: buf_id,
                    len: len as u16,
                    path_id: 0,
                    rx_time: now,
                    ecn: EcnCodepoint::Ect0,
                },
            )
            .expect("rx ping");
        largest_acked = pn;
    }
    assert!(largest_acked > 100_000);
    // Do NOT trigger pure_ack_ready yet (clear immediate ACK by advancing or ensuring stream TX
    // hits the piggyback branch at the end of `poll_app_tx`).
    // Send one more in-order packet after clearing? Actually `on_rx_datagram` set
    // `immediate_ack_due = true` due to gaps, so first let server send its pure ACK, then send
    // 1 single in-order ack-eliciting packet so `ack_needed == true` while `pure_ack_ready == false`,
    // keeping all 8 disjoint ranges in `rx_acks`!
    let ack_pkt = server
        .poll_transmit(&pool, now)
        .expect("pure ack")
        .expect("ack pkt");
    pool.release(ack_pkt.buf).expect("drop ack");

    // One in-order packet (largest_acked + 1): extends range[0], keeps all 8 disjoint ranges,
    // sets `ack_needed = true` and `ack_deadline = Some(...)` (NOT `immediate_ack_due` since
    // threshold == 4 and in-order!).
    let next_pn = largest_acked + 1;
    let buf_id = pool.alloc().expect("alloc");
    let len = {
        let mut view = pool.view_mut(buf_id).expect("view");
        let out = view.extend_tail(64).expect("ext");
        let n = quic_core::packet::seal_short_packet_for_path(
            out,
            s_cid,
            false,
            false,
            0,
            next_pn,
            4,
            &[0x01],
            &app_c_keys,
        )
        .expect("seal");
        view.truncate(n);
        n
    };
    server
        .on_rx_datagram(
            &pool,
            RxDatagram {
                buf: buf_id,
                len: len as u16,
                path_id: 0,
                rx_time: now,
                ecn: EcnCodepoint::Ect0,
            },
        )
        .expect("rx in-order ping");

    // Now queue small STREAM frames on `server` totaling just enough bytes to leave ~36 bytes
    // remaining in `max_payload` (1472 - (1 + 8 + 4 + 16) = 1443 bytes):
    // 3 streams * ~468 bytes each (header ~5 B + data 464 B = 469 B * 3 = 1407 B -> 36 B left!).
    let mut expected_streams = Vec::new();
    for i in 0u8..3 {
        let sid = server
            .open_stream(StreamDirection::Unidirectional)
            .expect("open srv uni");
        // Keep payload within no_std STREAM_BUF_CAP when alloc is disabled, or 464B with alloc.
        let chunk_len = if cfg!(feature = "alloc") { 464 } else { 360 };
        let data = vec![0x30 + i; chunk_len];
        let n = server.stream_write(sid, &data, true).expect("write");
        assert_eq!(n, chunk_len);
        expected_streams.push((sid, data));
    }
    if !cfg!(feature = "alloc") {
        // Add a 4th stream to bring remaining space into the ~36-byte danger zone in no_std too.
        let sid = server
            .open_stream(StreamDirection::Unidirectional)
            .expect("open 4th");
        let data = vec![0x33u8; 307];
        let n = server.stream_write(sid, &data, true).expect("write 4th");
        assert_eq!(n, 307);
        expected_streams.push((sid, data));
    }

    // Must NOT fail with BufferTooShort and must deliver every byte cleanly!
    now = now.saturating_add(DurationNs::from_micros(100));
    let mut emitted = 0usize;
    while let Some(tx) = server
        .poll_transmit(&pool, now)
        .expect("poll_transmit must not fail with BufferTooShort when piggybacking multi-range ACK")
    {
        emitted += 1;
        client
            .on_rx_datagram(
                &pool,
                RxDatagram {
                    buf: tx.buf,
                    len: tx.len,
                    path_id: tx.path_id,
                    rx_time: now,
                    ecn: EcnCodepoint::NotEct,
                },
            )
            .expect("client rx");
    }
    assert!(emitted >= 1);

    for (sid, expected) in &expected_streams {
        let mut got = vec![0u8; expected.len() + 16];
        let (n, fin) = client.read_stream(*sid, &mut got).expect("client read");
        assert!(fin);
        assert_eq!(&got[..n], expected.as_slice());
    }
}

#[cfg(feature = "alloc")]
#[test]
fn multipath_failover_rescues_more_than_64_coalesced_stream_frames() {
    use quic_core::PathId;

    let mut now = InstantNs::from_nanos(10_000_000);
    let (mut client, mut server, pool) = establish_pair(now, true, true);

    // Add and validate standby backup path 1.
    let backup = PathId(1);
    client
        .add_path(backup, [0x55; 8], now)
        .expect("add backup path");
    pump_pair(&mut client, &mut server, &pool, now);
    client.set_path_standby(backup).expect("mark standby");

    // Emit 10 coalesced packets on Path 0, each packing 8 distinct small streams (80 STREAM frames
    // in flight > 64!), and DROP all 10 packets on Path 0.
    let mut all_streams = Vec::new();
    for batch in 0u8..10 {
        for j in 0u8..8 {
            let sid = client
                .open_stream(StreamDirection::Unidirectional)
                .expect("open uni");
            let payload = [batch.wrapping_mul(17) ^ j; 24];
            assert_eq!(client.stream_write(sid, &payload, true).expect("write"), 24);
            all_streams.push((sid, payload));
        }
        let pkt = client
            .poll_transmit(&pool, now)
            .expect("poll")
            .expect("coalesced packet");
        assert_eq!(pkt.path_id, 0);
        pool.release(pkt.buf).expect("drop on failed path 0");
    }
    assert!(client.poll_transmit(&pool, now).expect("drained").is_none());

    // Trigger 3 consecutive PTOs on Path 0 so automatic multipath failover abandons Path 0 and
    // rescues ALL 80 in-flight STREAM frame tags onto Path 1!
    for _ in 0..4 {
        let dl = client.next_timeout().expect("pto timer");
        now = dl.saturating_add(DurationNs::from_millis(1));
        client.on_timeout(now);
        // Drain Path 0 probes (dropped) until failover promotes Path 1.
        while let Some(tx) = client.poll_transmit(&pool, now).expect("poll") {
            if tx.path_id == 0 {
                pool.release(tx.buf).expect("drop path 0");
            } else {
                server
                    .on_rx_datagram(
                        &pool,
                        RxDatagram {
                            buf: tx.buf,
                            len: tx.len,
                            path_id: tx.path_id,
                            rx_time: now,
                            ecn: EcnCodepoint::NotEct,
                        },
                    )
                    .expect("deliver on backup path 1");
            }
        }
    }

    // Pump remaining retransmissions over Path 1.
    for _ in 0..8 {
        now = now.saturating_add(DurationNs::from_millis(5));
        client.on_timeout(now);
        server.on_timeout(now);
        pump_pair(&mut client, &mut server, &pool, now);
    }

    for (sid, expected) in &all_streams {
        let mut buf = [0u8; 32];
        let (n, fin) = server
            .read_stream(*sid, &mut buf)
            .unwrap_or_else(|e| panic!("stream {sid:?} missing after failover: {e:?}"));
        assert!(fin, "stream {sid:?} must deliver FIN after failover");
        assert_eq!(&buf[..n], expected);
    }
}

#[test]
fn no_std_sidecar_exhaustion_gracefully_falls_back_without_dropping_tags() {
    let mut now = InstantNs::from_nanos(10_000_000);
    let (mut client, mut server, pool) = establish_pair(now, true, true);

    // Burst 1: 4 small streams occupy all 3 no_std sidecar slots in packet 1 (held in flight!).
    let mut all = Vec::new();
    for i in 0u8..4 {
        let sid = client
            .open_stream(StreamDirection::Unidirectional)
            .expect("open 1");
        let payload = [0x10 + i; 32];
        assert_eq!(client.stream_write(sid, &payload, true).expect("w1"), 32);
        all.push((sid, payload));
    }
    let pkt1 = client
        .poll_transmit(&pool, now)
        .expect("poll1")
        .expect("pkt1");

    // Burst 2 while pkt1 is STILL unacked/in-flight: in zero-alloc no_std, 0 sidecar slots remain,
    // so streams must still transmit (1 per packet) and retransmit cleanly if dropped!
    for i in 0u8..4 {
        let sid = client
            .open_stream(StreamDirection::Unidirectional)
            .expect("open 2");
        let payload = [0x60 + i; 32];
        assert_eq!(client.stream_write(sid, &payload, true).expect("w2"), 32);
        all.push((sid, payload));
    }

    // Drop pkt1 AND all packets from burst 2 to force full loss recovery of every stream.
    pool.release(pkt1.buf).expect("drop pkt1");
    let mut burst2_pkts = 0usize;
    while let Some(tx) = client.poll_transmit(&pool, now).expect("poll burst2") {
        burst2_pkts += 1;
        pool.release(tx.buf).expect("drop burst2");
    }
    assert!(burst2_pkts >= 1);

    // Trigger PTO + retransmission and pump until all 8 streams arrive intact.
    for _ in 0..8 {
        if let Some(dl) = client.next_timeout() {
            now = now.max(dl.saturating_add(DurationNs::from_millis(1)));
        } else {
            now = now.saturating_add(DurationNs::from_millis(10));
        }
        client.on_timeout(now);
        server.on_timeout(now);
        pump_pair(&mut client, &mut server, &pool, now);
    }

    for (sid, expected) in &all {
        let mut buf = [0u8; 64];
        let (n, fin) = server.read_stream(*sid, &mut buf).expect("read");
        assert!(fin);
        assert_eq!(&buf[..n], expected);
    }
}
