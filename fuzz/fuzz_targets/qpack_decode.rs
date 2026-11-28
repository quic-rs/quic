#![no_main]

use libfuzzer_sys::fuzz_target;
use quic_h3::qpack::huffman;
use quic_h3::{QpackDecoder, QpackEncoder};

fuzz_target!(|data: &[u8]| {
    let _ = huffman::decode(data);
    let mut dec = QpackDecoder::new(4096);
    let _ = dec.decode_encoder_stream(data);
    let _ = dec.try_decode_field_section(data);
    if data.len() > 2 {
        let split = usize::from(data[0]) % data.len();
        let mut dec2 = QpackDecoder::new(4096);
        let _ = dec2.decode_encoder_stream(&data[..split]);
        let _ = dec2.try_decode_field_section(&data[split..]);
    }
    let mut enc = QpackEncoder::new(4096);
    let _ = enc.decode_decoder_stream(data);
});
