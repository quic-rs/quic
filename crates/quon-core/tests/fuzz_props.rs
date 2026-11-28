//! Deterministic property-based and structured mutation fuzz tests for `quon-core`
//! packet headers, special packets, varints, frames, and transport parameters.

use quon_core::packet::{decode_packet_number, parse_header_prefix};
use quon_core::{
    AckFrame, BufReader, BufWriter, ConnectionId, Frame, StreamId, TransportParameters, VarInt,
    detect_stateless_reset, encode_retry_packet, encode_stateless_reset,
    encode_version_negotiation, parse_and_verify_retry_packet, parse_version_negotiation,
};
use quon_crypto::QuicVersion;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
}

#[test]
fn fuzz_packet_and_special_packet_parsers_never_panic() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    let odcid = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("odcid");
    let scid = ConnectionId::try_from_slice(&[8, 7, 6, 5]).expect("scid");
    let tokens = [[0xaa; 16], [0x55; 16]];

    // Build valid seed packets to mutate.
    let mut retry_seed = [0u8; 128];
    let retry_len = encode_retry_packet(
        &mut retry_seed,
        QuicVersion::V1,
        odcid,
        scid,
        odcid,
        b"tok123",
    )
    .expect("retry seed");
    let mut vn_seed = [0u8; 128];
    let vn_len = encode_version_negotiation(
        &mut vn_seed,
        scid,
        odcid,
        &[QuicVersion::V1.to_u32(), QuicVersion::V2.to_u32()],
    )
    .expect("vn seed");
    let mut sr_seed = [0u8; 64];
    let sr_len =
        encode_stateless_reset(&mut sr_seed, &[1, 2, 3, 4, 5, 6, 7], tokens[0]).expect("sr seed");

    let mut scratch = [0u8; 256];
    for iter in 0..5_000usize {
        let len = (rng.next_u64() as usize) % scratch.len();
        let buf = &mut scratch[..len];
        match iter % 4 {
            0 => rng.fill_bytes(buf),
            1 => {
                let n = len.min(retry_len);
                buf[..n].copy_from_slice(&retry_seed[..n]);
                if n > 0 {
                    let flip = (rng.next_u64() as usize) % n;
                    buf[flip] ^= 1u8 << ((rng.next_u64() & 7) as u8);
                }
            }
            2 => {
                let n = len.min(vn_len);
                buf[..n].copy_from_slice(&vn_seed[..n]);
                if n > 0 {
                    let flip = (rng.next_u64() as usize) % n;
                    buf[flip] ^= 0xff;
                }
            }
            _ => {
                let n = len.min(sr_len);
                buf[..n].copy_from_slice(&sr_seed[..n]);
                if n > 0 {
                    let flip = (rng.next_u64() as usize) % n;
                    buf[flip] ^= 1u8;
                }
            }
        }
        let cid_len = (rng.next_u64() as usize) % 21;
        let _ = parse_header_prefix(buf, cid_len);
        let _ = parse_version_negotiation(buf);
        let _ = parse_and_verify_retry_packet(buf, odcid);
        let _ = detect_stateless_reset(buf, &tokens);
        let largest = rng.next_u64() & ((1u64 << 62) - 1);
        let trunc = rng.next_u64() & 0xffff_ffff;
        let nbits = (((rng.next_u64() & 3) + 1) * 8) as u32;
        let _ = decode_packet_number(largest, trunc, nbits);
    }
}

#[test]
fn fuzz_frame_and_transport_param_decoders_and_roundtrips() {
    let mut rng = Rng(0xfedc_ba98_7654_3210);
    let cid = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("cid");

    // 1. Round-trip property check across all core + extension frames.
    let sample_frames = [
        Frame::Ping,
        Frame::Padding(7),
        Frame::Ack(AckFrame::single_range(0, 10, 5, None)),
        Frame::Crypto {
            offset: 42,
            data: b"tls-flight",
        },
        Frame::NewToken(b"addr-token"),
        Frame::Stream {
            stream_id: StreamId::from_varint(VarInt::from(4u8)),
            offset: 100,
            fin: true,
            data: b"payload",
        },
        Frame::MaxData(VarInt::from(4096u16)),
        Frame::NewConnectionId {
            sequence: VarInt::from(1u8),
            retire_prior_to: VarInt::ZERO,
            cid,
            reset_token: [0x77; 16],
        },
        Frame::RetireConnectionId(VarInt::ZERO),
        Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
        Frame::PathResponse([8, 7, 6, 5, 4, 3, 2, 1]),
        Frame::HandshakeDone,
        Frame::ImmediateAck,
        Frame::AckFrequency {
            sequence_number: VarInt::from(1u8),
            ack_eliciting_threshold: VarInt::from(4u8),
            request_max_ack_delay_us: VarInt::from(5_000u16),
            reordering_threshold: VarInt::from(2u8),
        },
        Frame::Datagram { data: b"dgram" },
    ];
    let mut seed_wire = [0u8; 512];
    let seed_len = {
        let mut w = BufWriter::new(&mut seed_wire);
        for f in &sample_frames {
            f.encode(&mut w).expect("encode sample frame");
        }
        w.written()
    };
    {
        let mut r = BufReader::new(&seed_wire[..seed_len]);
        let mut count = 0usize;
        while !r.is_empty() {
            let decoded = Frame::decode(&mut r).expect("decode sample frame");
            assert_eq!(decoded, sample_frames[count]);
            count += 1;
        }
        assert_eq!(count, sample_frames.len());
    }

    // 2. 5,000 random & mutated frame + transport parameter fuzz iterations.
    let tp_default = TransportParameters {
        stateless_reset_token: Some([0x33; 16]),
        retry_source_connection_id: Some(cid),
        min_ack_delay_us: Some(500),
        ..TransportParameters::default()
    };
    let mut tp_seed = [0u8; 256];
    let tp_len = tp_default.encode(&mut tp_seed).expect("encode tp");
    assert_eq!(
        TransportParameters::decode(&tp_seed[..tp_len]).expect("decode tp"),
        tp_default
    );

    let mut scratch = [0u8; 256];
    for iter in 0..5_000usize {
        let len = (rng.next_u64() as usize) % scratch.len();
        let buf = &mut scratch[..len];
        if iter % 2 == 0 {
            rng.fill_bytes(buf);
        } else {
            let n = len.min(seed_len);
            buf[..n].copy_from_slice(&seed_wire[..n]);
            if n > 0 {
                let idx = (rng.next_u64() as usize) % n;
                buf[idx] ^= (rng.next_u64() as u8).max(1);
            }
        }
        let mut r = BufReader::new(buf);
        let mut steps = 0usize;
        while !r.is_empty() && steps < 64 {
            steps += 1;
            if Frame::decode(&mut r).is_err() {
                break;
            }
        }
        let _ = TransportParameters::decode(buf);
    }
}
