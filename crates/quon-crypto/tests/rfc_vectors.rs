//! Official RFC 9001 Appendix A and RFC 9369 Appendix A test vectors.

use quon_crypto::{
    CipherSuite, HeaderProtectionKey, PacketKey, QuicVersion, TrafficSecret, apply_hp,
    compute_retry_integrity_tag, derive_initial_keys, remove_hp, verify_retry_integrity_tag,
};

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(clean.len().is_multiple_of(2), "hex must have even length");
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

/// RFC 9001 Appendix A.2: Client Initial packet protection and header protection.
#[test]
fn rfc9001_appendix_a2_client_initial_roundtrip_and_exact_wire_bytes() {
    let dcid = decode_hex("8394c8f03e515708");
    let keys = derive_initial_keys(QuicVersion::V1, &dcid).expect("derive v1 initial keys");

    // Exact unprotected Client Initial header from RFC 9001 Appendix A.2
    // (DCID = 8394c8f03e515708, PN = 2 encoded in 4 bytes: 00000002).
    let header_plain = decode_hex("c300000001088394c8f03e5157080000449e00000002");
    let pn_offset = header_plain.len() - 4;

    // RFC 9001 A.2 payload: CRYPTO frame (ClientHello) + PADDING to 1162 bytes.
    let crypto_frame = decode_hex(
        "060040f1010000ed0303ebf8fa56f129\
         39b9584a3896472ec40bb863cfd3e868\
         04fe3a47f06a2b69484c000004130113\
         02010000c000000010000e00000b6578\
         616d706c652e636f6dff01000100000a\
         00080006001d00170018001000070005\
         04616c706e0005000501000000000033\
         00260024001d00209370b2c9caa47fba\
         baf4559fedba753de171fa7f6c1fe1c9\
         75eb93b37a0b6c46002b000302030400\
         0d0010000e0403050306030203080408\
         050806002d00020101001c0002400100\
         3900320408ffffffffffffffff050480\
         00ffff07048000ffff08011001048000\
         75300901100f088394c8f03e51570806\
         048000ffff",
    );
    let mut payload = vec![0u8; 1162];
    payload[..crypto_frame.len()].copy_from_slice(&crypto_frame);

    let tag = keys
        .client
        .packet
        .encrypt_in_place(2, &header_plain, &mut payload)
        .expect("encrypt client initial");

    let mut wire = Vec::with_capacity(header_plain.len() + payload.len() + tag.len());
    wire.extend_from_slice(&header_plain);
    wire.extend_from_slice(&payload);
    wire.extend_from_slice(&tag);
    assert_eq!(
        wire.len(),
        1200,
        "RFC 9001 A.2 packet is exactly 1200 bytes"
    );

    apply_hp(&keys.client.header, &mut wire, pn_offset).expect("apply hp");

    // Verify exact protected header + first ciphertext bytes match RFC 9001 Appendix A.2!
    let expected_prefix = decode_hex(
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11\
         d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
    );
    assert_eq!(
        &wire[..expected_prefix.len()],
        expected_prefix.as_slice(),
        "protected RFC 9001 A.2 Client Initial prefix must match byte-for-byte"
    );

    // Now simulate server-side opening: remove HP + decrypt + verify plaintext matches.
    let pn_len = remove_hp(&keys.client.header, &mut wire, pn_offset).expect("remove hp");
    assert_eq!(pn_len, 4);
    assert_eq!(&wire[..header_plain.len()], header_plain.as_slice());

    let (hdr, ct_and_tag) = wire.split_at_mut(header_plain.len());
    let (ct, tag_slice) = ct_and_tag.split_at_mut(ct_and_tag.len() - 16);
    let rx_tag: [u8; 16] = tag_slice.try_into().expect("16-byte tag");
    keys.client
        .packet
        .decrypt_in_place(2, hdr, ct, &rx_tag)
        .expect("decrypt client initial");
    assert_eq!(&ct[..crypto_frame.len()], crypto_frame.as_slice());
    assert!(ct[crypto_frame.len()..].iter().all(|&b| b == 0));
}

/// RFC 9001 Appendix A.4: Retry Integrity Tag verification.
#[test]
fn rfc9001_appendix_a4_retry_integrity_tag() {
    let odcid = decode_hex("8394c8f03e515708");
    let retry_without_tag = decode_hex(
        "ff000000010008f067a5502a4262b574\
         6f6b656e",
    );
    let expected_tag: [u8; 16] = decode_hex("04a265ba2eff4d829058fb3f0f2496ba")
        .try_into()
        .expect("16-byte tag");

    let tag = compute_retry_integrity_tag(QuicVersion::V1, &odcid, &retry_without_tag)
        .expect("compute retry tag");
    assert_eq!(
        tag, expected_tag,
        "RFC 9001 A.4 Retry integrity tag mismatch"
    );

    verify_retry_integrity_tag(QuicVersion::V1, &odcid, &retry_without_tag, &expected_tag)
        .expect("verify valid retry tag");

    let mut tampered = expected_tag;
    tampered[0] ^= 0x01;
    assert!(
        verify_retry_integrity_tag(QuicVersion::V1, &odcid, &retry_without_tag, &tampered).is_err()
    );
}

/// RFC 9001 Appendix A.5: ChaCha20-Poly1305 1-RTT packet protection & ChaCha20 header protection.
#[test]
fn rfc9001_appendix_a5_chacha20_short_header() {
    let secret_bytes: [u8; 32] = decode_hex(
        "9ac312a7f877468ebe69422748ad00a1\
         5443f18203a07d6060f688f30f21632b",
    )
    .try_into()
    .expect("32-byte secret");

    let secret = TrafficSecret::new(secret_bytes);
    let keys = secret
        .derive_key_set(QuicVersion::V1, CipherSuite::ChaCha20Poly1305Sha256)
        .expect("derive chacha20 keyset");

    // RFC 9001 A.5: 1-RTT short header with empty DCID, PN = 654360564 (0x270067f4),
    // encoded as 3 bytes (0x0067f4 -> Wait: 654360564 = 0x270067f4? Actually 654360564 = 0x270067f4;
    // RFC 9001 A.5 encodes lowest 3 bytes 0x0067f4 with first byte 0x42 and payload 0x01 = PING).
    let pn: u64 = 654_360_564;
    let header_plain = decode_hex("4200bff4");
    let mut payload = decode_hex("01");

    let tag = keys
        .packet
        .encrypt_in_place(pn, &header_plain, &mut payload)
        .expect("encrypt chacha20 short packet");

    let mut wire = Vec::new();
    wire.extend_from_slice(&header_plain);
    wire.extend_from_slice(&payload);
    wire.extend_from_slice(&tag);

    apply_hp(&keys.header, &mut wire, 1).expect("apply chacha20 hp");

    let expected_wire = decode_hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    assert_eq!(
        wire, expected_wire,
        "RFC 9001 A.5 ChaCha20-Poly1305 protected packet must match byte-for-byte"
    );

    // Reverse: remove HP + decrypt.
    let pn_len = remove_hp(&keys.header, &mut wire, 1).expect("remove chacha20 hp");
    assert_eq!(pn_len, 3);
    assert_eq!(&wire[..4], header_plain.as_slice());

    let (hdr, ct_and_tag) = wire.split_at_mut(4);
    let (ct, tag_slice) = ct_and_tag.split_at_mut(ct_and_tag.len() - 16);
    let rx_tag: [u8; 16] = tag_slice.try_into().expect("tag");
    keys.packet
        .decrypt_in_place(pn, hdr, ct, &rx_tag)
        .expect("decrypt chacha20 short packet");
    assert_eq!(ct, &[0x01]);
}

/// RFC 9369 Appendix A: QUIC v2 Retry Integrity Tag and Initial encryption round-trip.
#[test]
fn rfc9369_v2_initial_and_retry_tag() {
    let odcid = decode_hex("8394c8f03e515708");
    let v2_keys = derive_initial_keys(QuicVersion::V2, &odcid).expect("derive v2 initial keys");
    let v1_keys = derive_initial_keys(QuicVersion::V1, &odcid).expect("derive v1 initial keys");

    // Encrypt identical plaintext with v1 and v2; ciphertexts must differ (domain separation).
    let aad = b"v2-header";
    let mut ct_v1 = *b"hello quic world";
    let mut ct_v2 = *b"hello quic world";
    let tag_v1 = v1_keys
        .client
        .packet
        .encrypt_in_place(1, aad, &mut ct_v1)
        .expect("v1 encrypt");
    let tag_v2 = v2_keys
        .client
        .packet
        .encrypt_in_place(1, aad, &mut ct_v2)
        .expect("v2 encrypt");
    assert_ne!(ct_v1, ct_v2);
    assert_ne!(tag_v1, tag_v2);

    v2_keys
        .client
        .packet
        .decrypt_in_place(1, aad, &mut ct_v2, &tag_v2)
        .expect("v2 decrypt");
    assert_eq!(&ct_v2, b"hello quic world");

    // RFC 9369 Appendix A.4 QUIC v2 Retry Integrity Tag vector.
    let retry_v2_without_tag = decode_hex(
        "cf6b3343cf0008f067a5502a4262b574\
         6f6b656e",
    );
    let expected_v2_tag: [u8; 16] = decode_hex("c8646ce8bfe33952d955543665dcc7b6")
        .try_into()
        .expect("16-byte tag");
    let computed = compute_retry_integrity_tag(QuicVersion::V2, &odcid, &retry_v2_without_tag)
        .expect("compute v2 retry tag");
    assert_eq!(
        computed, expected_v2_tag,
        "RFC 9369 A.4 QUIC v2 Retry integrity tag mismatch"
    );
}

#[test]
fn key_phase_update_produces_distinct_keys_and_debug_redacts_secrets() {
    let base = TrafficSecret::new([0x42; 32]);
    let next = base.next_secret(QuicVersion::V1).expect("key update");

    let k0 = base
        .derive_packet_key(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("k0");
    let k1 = next
        .derive_packet_key(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
        .expect("k1");

    let mut msg = *b"secret payload";
    let tag = k0
        .encrypt_in_place(7, b"hdr", &mut msg)
        .expect("encrypt k0");
    assert!(
        k1.decrypt_in_place(7, b"hdr", &mut msg, &tag).is_err(),
        "new key phase must reject old key phase ciphertext"
    );
    k0.decrypt_in_place(7, b"hdr", &mut msg, &tag)
        .expect("old key decrypts");
    assert_eq!(&msg, b"secret payload");

    let dbg_secret = format!("{base:?}");
    let dbg_key = format!("{k0:?}");
    let hp = HeaderProtectionKey::new_aes_128([0x11; 16]);
    let dbg_hp = format!("{hp:?}");
    assert!(dbg_secret.contains("redacted"));
    assert!(dbg_key.contains("redacted"));
    assert!(dbg_hp.contains("redacted"));
    assert!(!dbg_key.contains("66"));

    // Verify ChaCha20 HP handles maximum 32-bit block counter (0xffff_ffff) without panicking.
    let chacha_hp = HeaderProtectionKey::new_chacha20([0x44; 32]);
    let max_counter_sample = [
        0xff, 0xff, 0xff, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c,
    ];
    let mask = chacha_hp.new_mask(&max_counter_sample);
    assert_ne!(mask, [0u8; 5]);

    // Verify key limits are RFC 9001 §6.6 compliant.
    let chacha = PacketKey::new_chacha20_poly1305([0x22; 32], [0x33; 12]);
    assert_eq!(k0.confidentiality_limit(), 1 << 23);
    assert_eq!(chacha.confidentiality_limit(), 1 << 62);
}

#[test]
fn aes_256_gcm_sha384_derivation_protection_hp_and_key_update() {
    let secret_bytes = [0x9a; 48];
    let s0 = TrafficSecret::from_slice(&secret_bytes).expect("48-byte SHA-384 secret");
    assert_eq!(s0.len(), 48);
    assert!(!s0.is_empty());

    // Mismatched suite length must fail cleanly.
    assert!(
        s0.derive_key_set(QuicVersion::V1, CipherSuite::Aes128GcmSha256)
            .is_err()
    );
    let s32 = TrafficSecret::new([0x11; 32]);
    assert!(
        s32.derive_key_set(QuicVersion::V1, CipherSuite::Aes256GcmSha384)
            .is_err()
    );
    assert!(TrafficSecret::from_slice(&[0u8; 24]).is_err());

    for version in [QuicVersion::V1, QuicVersion::V2] {
        let ks0 = s0
            .derive_key_set(version, CipherSuite::Aes256GcmSha384)
            .expect("derive AES-256-GCM key set");
        let s1 = s0.next_secret(version).expect("SHA-384 key update");
        assert_eq!(s1.len(), 48);
        let pk1 = s1
            .derive_packet_key(version, CipherSuite::Aes256GcmSha384)
            .expect("derive updated AES-256-GCM key");

        let mut payload = *b"aes-256-gcm-sha384-quic-payload!";
        let aad = b"\x43\x01\x02\x03\x04\x00\x00\x00\x05";
        let tag = ks0
            .packet
            .encrypt_in_place_for_path(2, 42, aad, &mut payload)
            .expect("encrypt AES-256-GCM");
        assert!(
            pk1.decrypt_in_place_for_path(2, 42, aad, &mut payload, &tag)
                .is_err(),
            "key update must reject old ciphertext"
        );
        ks0.packet
            .decrypt_in_place_for_path(2, 42, aad, &mut payload, &tag)
            .expect("decrypt AES-256-GCM");
        assert_eq!(&payload, b"aes-256-gcm-sha384-quic-payload!");

        // Header protection round-trip with AES-256-ECB.
        let mut pkt = [0u8; 64];
        pkt[0] = 0x43; // short header, 4-byte PN
        pkt[1..5].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        pkt[5..9].copy_from_slice(&42u32.to_be_bytes());
        pkt[9..25].copy_from_slice(&[0x55; 16]);
        let orig = pkt;
        apply_hp(&ks0.header, &mut pkt, 5).expect("apply AES-256 HP");
        assert_ne!(pkt[0..9], orig[0..9]);
        let pn_len = remove_hp(&ks0.header, &mut pkt, 5).expect("remove AES-256 HP");
        assert_eq!(pn_len, 4);
        assert_eq!(pkt, orig);
    }

    // Stateless reset token & token MAC determinism.
    let secret = [0x77; 32];
    let t1 = quon_crypto::derive_stateless_reset_token(&secret, b"cid-1");
    let t2 = quon_crypto::derive_stateless_reset_token(&secret, b"cid-2");
    assert_ne!(t1, t2);
    assert_eq!(
        t1,
        quon_crypto::derive_stateless_reset_token(&secret, b"cid-1")
    );
    let m1 = quon_crypto::compute_token_mac(&secret, b"retry", b"127.0.0.1:4433");
    let m2 = quon_crypto::compute_token_mac(&secret, b"retry", b"127.0.0.2:4433");
    assert_ne!(m1, m2);
}

#[cfg(feature = "hw-crypto")]
#[test]
fn hw_crypto_aead_interoperates_bit_identically_with_pure_rust_across_all_suites() {
    let iv = [0x91u8; 12];
    let aad = b"quic-short-header-aad";

    let pairs = [
        (
            PacketKey::new_aes_128_gcm_pure_rust([0x11; 16], iv),
            PacketKey::new_aes_128_gcm([0x11; 16], iv),
        ),
        (
            PacketKey::new_aes_256_gcm_pure_rust([0x22; 32], iv),
            PacketKey::new_aes_256_gcm([0x22; 32], iv),
        ),
        (
            PacketKey::new_chacha20_poly1305_pure_rust([0x33; 32], iv),
            PacketKey::new_chacha20_poly1305([0x33; 32], iv),
        ),
    ];

    for (pure, hw) in pairs {
        assert!(!pure.is_hardware_accelerated());
        let mut msg_pure = *b"pure-rust and graviola bit-identical interoperability payload!";
        let mut msg_hw = msg_pure;

        let tag_pure = pure
            .encrypt_in_place_for_path(3, 99, aad, &mut msg_pure)
            .expect("pure encrypt");
        let tag_hw = hw
            .encrypt_in_place_for_path(3, 99, aad, &mut msg_hw)
            .expect("hw encrypt");
        assert_eq!(msg_pure, msg_hw, "ciphertext must be bit-identical");
        assert_eq!(tag_pure, tag_hw, "AEAD tag must be bit-identical");

        // Tampered tag must fail WITHOUT corrupting ciphertext so caller can retry.
        let mut bad_tag = tag_hw;
        bad_tag[0] ^= 0x01;
        let ct_snapshot = msg_hw;
        assert!(
            hw.decrypt_in_place_for_path(3, 99, aad, &mut msg_hw, &bad_tag)
                .is_err()
        );
        assert_eq!(
            msg_hw, ct_snapshot,
            "failed hw decrypt must preserve ciphertext for RFC 9001 §6.3 key-phase retries"
        );

        // Cross-decrypt both ways, including hot-path `open_in_place_for_path`.
        hw.open_in_place_for_path(3, 99, aad, &mut msg_pure, &tag_pure)
            .expect("hw opens pure");
        pure.open_in_place_for_path(3, 99, aad, &mut msg_hw, &tag_hw)
            .expect("pure opens hw");
        assert_eq!(&msg_pure, &msg_hw);

        // Jumbo payload (>2048 B) must also preserve ciphertext on failed `decrypt_in_place`
        // and round-trip cleanly through `open_in_place`.
        let mut jumbo = vec![0xa5u8; 4096];
        let jumbo_tag = hw
            .encrypt_in_place_for_path(1, 100, aad, &mut jumbo)
            .expect("hw encrypt jumbo");
        let jumbo_ct = jumbo.clone();
        let mut bad_jumbo_tag = jumbo_tag;
        bad_jumbo_tag[15] ^= 0x80;
        assert!(
            hw.decrypt_in_place_for_path(1, 100, aad, &mut jumbo, &bad_jumbo_tag)
                .is_err()
        );
        assert_eq!(jumbo, jumbo_ct, "jumbo failed decrypt must keep ciphertext");
        hw.open_in_place_for_path(1, 100, aad, &mut jumbo, &jumbo_tag)
            .expect("hw open jumbo");
        assert!(jumbo.iter().all(|&b| b == 0xa5));
    }
}
