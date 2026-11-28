#![no_main]

use libfuzzer_sys::fuzz_target;
use quon_h3::{Capsule, H3Frame, Priority, decode_h3_datagram};

fuzz_target!(|data: &[u8]| {
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos < data.len() && steps < 32 {
        steps += 1;
        match H3Frame::decode(&data[pos..]) {
            Ok((_, consumed)) if consumed > 0 => pos += consumed,
            _ => break,
        }
    }
    let _ = Capsule::decode(data);
    let _ = decode_h3_datagram(data);
    let _ = Priority::parse(data);
});
