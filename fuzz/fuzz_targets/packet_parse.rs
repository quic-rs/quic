#![no_main]

use libfuzzer_sys::fuzz_target;
use quic_core::packet::{decode_packet_number, parse_header_prefix};
use quic_core::{
    ConnectionId, detect_stateless_reset, parse_and_verify_retry_packet, parse_version_negotiation,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let cid_len = usize::from(data[0]) % 21;
    let body = &data[1..];
    let _ = parse_header_prefix(body, cid_len);
    let _ = parse_version_negotiation(body);
    if let Ok(odcid) = ConnectionId::try_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]) {
        let _ = parse_and_verify_retry_packet(body, odcid);
    }
    let _ = detect_stateless_reset(body, &[[0xaa; 16], [0x55; 16]]);
    if body.len() >= 12 {
        let largest = u64::from_be_bytes(body[0..8].try_into().unwrap_or([0; 8]));
        let trunc = u64::from(u32::from_be_bytes(body[8..12].try_into().unwrap_or([0; 4])));
        let nbits = (u32::from(data[0] & 0x03) + 1) * 8;
        let _ = decode_packet_number(largest, trunc, nbits);
    }
});
