#![no_main]

use libfuzzer_sys::fuzz_target;
use quon_core::{BufReader, Frame, TransportParameters};

fuzz_target!(|data: &[u8]| {
    let mut r = BufReader::new(data);
    let mut steps = 0usize;
    while !r.is_empty() && steps < 64 {
        steps += 1;
        if Frame::decode(&mut r).is_err() {
            break;
        }
    }
    let _ = TransportParameters::decode(data);
});
