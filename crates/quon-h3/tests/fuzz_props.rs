//! Deterministic property-based and structured mutation fuzz tests for `quon-h3`
//! QPACK dynamic table / Huffman codecs, HTTP/3 frames, Priority, Capsules, and state machine.

use quon_h3::qpack::huffman;
use quon_h3::{
    Capsule, H3Frame, Header, Priority, QpackDecodeOutcome, QpackDecoder, QpackEncoder,
    decode_h3_datagram,
};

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
fn fuzz_qpack_huffman_dynamic_table_and_stream_decoders() {
    let mut rng = Rng(0x2468_ace0_1357_9bdf);

    // 1. Property test: arbitrary dynamic header batches always round-trip cleanly.
    let mut enc = QpackEncoder::new(2048);
    let mut dec = QpackDecoder::new(2048);
    if let Some(cap) = enc.configure_peer(2048, 32) {
        dec.decode_encoder_stream(&cap).expect("cap");
    }
    for stream in 0..64u64 {
        let mut headers = Vec::new();
        let n_hdrs = ((rng.next_u64() % 6) + 1) as usize;
        for j in 0..n_hdrs {
            let name = format!("x-fuzz-{}", (rng.next_u64() % 12) + j as u64);
            let val = format!("val-{}", rng.next_u64() % 20);
            headers.push(Header::new(name.as_bytes(), val.as_bytes()));
        }
        let (field_sec, enc_insts) = enc.encode_field_section_dynamic(stream * 4, &headers);
        if !enc_insts.is_empty() {
            let consumed = dec.decode_encoder_stream(&enc_insts).expect("enc stream");
            assert_eq!(consumed, enc_insts.len());
        }
        match dec
            .try_decode_field_section(&field_sec)
            .expect("decode dynamic")
        {
            QpackDecodeOutcome::Decoded {
                headers: got,
                required_insert_count,
            } => {
                assert_eq!(got, headers);
                if required_insert_count > 0 {
                    let ack = QpackDecoder::encode_section_ack(stream * 4);
                    let c = enc.decode_decoder_stream(&ack).expect("dec ack");
                    assert_eq!(c, ack.len());
                }
            }
            QpackDecodeOutcome::Blocked { .. } => {
                panic!("decoder must not stay blocked after encoder stream applied")
            }
        }
    }

    // 2. Mutation fuzzing: 3,000 arbitrary byte inputs must never panic.
    let mut buf = [0u8; 192];
    for _ in 0..3_000 {
        let len = (rng.next_u64() as usize) % buf.len();
        let slice = &mut buf[..len];
        rng.fill_bytes(slice);
        let _ = huffman::decode(slice);
        let mut d = QpackDecoder::new(1024);
        let _ = d.decode_encoder_stream(slice);
        let _ = d.try_decode_field_section(slice);
        let mut e = QpackEncoder::new(1024);
        let _ = e.decode_decoder_stream(slice);
    }
}

#[test]
fn fuzz_h3_frames_priority_datagrams_and_capsules_never_panic() {
    let mut rng = Rng(0xdead_beef_cafe_babe);
    let mut seed = Vec::new();
    H3Frame::Data(b"hello".to_vec())
        .encode(&mut seed)
        .expect("data");
    H3Frame::PriorityUpdate {
        prioritized_element_id: 4,
        priority_field_value: b"u=2, i".to_vec(),
        is_push: false,
    }
    .encode(&mut seed)
    .expect("prio");
    H3Frame::GoAway(12).encode(&mut seed).expect("goaway");

    let mut scratch = [0u8; 256];
    for iter in 0..3_000usize {
        let len = (rng.next_u64() as usize) % scratch.len();
        let slice = &mut scratch[..len];
        if iter % 2 == 0 {
            rng.fill_bytes(slice);
        } else {
            let n = len.min(seed.len());
            slice[..n].copy_from_slice(&seed[..n]);
            if n > 0 {
                let idx = (rng.next_u64() as usize) % n;
                slice[idx] ^= (rng.next_u64() as u8).max(1);
            }
        }
        let mut pos = 0usize;
        let mut steps = 0usize;
        while pos < slice.len() && steps < 32 {
            steps += 1;
            match H3Frame::decode(&slice[pos..]) {
                Ok((_, consumed)) if consumed > 0 => pos += consumed,
                _ => break,
            }
        }
        let _ = Capsule::decode(slice);
        let _ = decode_h3_datagram(slice);
        let _ = Priority::parse(slice);
    }
}

#[test]
fn qpack_u64_max_prefixed_ints_never_overflow_and_asymmetric_ric_wraps_cleanly() {
    use quon_h3::qpack::encode_prefixed_int;

    // 1. Craft wire inputs containing u64::MAX prefixed integers for every dynamic index &
    // capacity path — must return Err cleanly without debug arithmetic overflow panics.
    let mut enc_overflow_cases = Vec::new();
    // Insert With Name Reference (dynamic, T=0, idx = u64::MAX).
    let mut b1 = Vec::new();
    encode_prefixed_int(u64::MAX, 6, 0x80, &mut b1);
    b1.push(0x00); // empty value
    enc_overflow_cases.push(b1);
    // Duplicate (idx = u64::MAX).
    let mut b2 = Vec::new();
    encode_prefixed_int(u64::MAX, 5, 0x00, &mut b2);
    enc_overflow_cases.push(b2);
    // Set Dynamic Table Capacity (cap = u64::MAX).
    let mut b3 = Vec::new();
    encode_prefixed_int(u64::MAX, 5, 0x20, &mut b3);
    enc_overflow_cases.push(b3);

    for wire in enc_overflow_cases {
        let mut d = QpackDecoder::new(4096);
        assert!(d.decode_encoder_stream(&wire).is_err());
    }

    // Field sections with S=1 delta_base=u64::MAX and dynamic indexed/name-ref idx=u64::MAX.
    let mut d = QpackDecoder::new(4096);
    let cap_wire = QpackEncoder::encode_set_capacity(4096);
    d.decode_encoder_stream(&cap_wire).expect("set cap");
    let ins_wire = QpackEncoder::encode_insert_literal(b"x-a", b"1", false);
    d.decode_encoder_stream(&ins_wire).expect("insert");

    let mut fs1 = vec![0x02]; // enc_ric = 2 -> ric = 1
    encode_prefixed_int(u64::MAX, 7, 0x80, &mut fs1); // S=1, delta_base = u64::MAX
    assert!(d.try_decode_field_section(&fs1).is_err());

    let mut fs2 = vec![0x02, 0x00]; // ric=1, base=1
    encode_prefixed_int(u64::MAX, 6, 0x80, &mut fs2); // Dynamic Indexed idx=u64::MAX
    assert!(d.try_decode_field_section(&fs2).is_err());

    let mut fs3 = vec![0x02, 0x00];
    encode_prefixed_int(u64::MAX, 4, 0x40, &mut fs3); // Dynamic NameRef idx=u64::MAX
    fs3.push(0x00);
    assert!(d.try_decode_field_section(&fs3).is_err());

    // 2. Asymmetric SETTINGS_QPACK_MAX_TABLE_CAPACITY: encoder max = 4096, decoder max = 1024
    // (decoder MaxEntries = 32, full_range = 64). Wrapping past 80 insertions must round-trip!
    let mut enc = QpackEncoder::new(4096);
    let mut dec = QpackDecoder::new(1024);
    let cap = enc.configure_peer(1024, 16).expect("cap instruction");
    dec.decode_encoder_stream(&cap).expect("apply cap");

    for i in 0..85u64 {
        let name = format!("x-asym-{i}");
        let val = format!("v-{i}");
        let headers = vec![Header::new(name.as_bytes(), val.as_bytes())];
        let sid = i * 4;
        let (field_sec, enc_insts) = enc.encode_field_section_dynamic(sid, &headers);
        if !enc_insts.is_empty() {
            dec.decode_encoder_stream(&enc_insts)
                .expect("decode encoder insts");
        }
        match dec
            .try_decode_field_section(&field_sec)
            .expect("decode asymmetric wrapped ric")
        {
            QpackDecodeOutcome::Decoded {
                headers: got,
                required_insert_count,
            } => {
                assert_eq!(got, headers);
                if required_insert_count > 0 {
                    let ack = QpackDecoder::encode_section_ack(sid);
                    enc.decode_decoder_stream(&ack).expect("section ack");
                }
            }
            QpackDecodeOutcome::Blocked { .. } => panic!("unexpected blocked"),
        }
    }

    // 3. RFC 9204 §4.4.1: duplicate/spurious Section Acknowledgment must fail with decoder error.
    let bogus_ack = QpackDecoder::encode_section_ack(9999);
    assert!(enc.decode_decoder_stream(&bogus_ack).is_err());
}
