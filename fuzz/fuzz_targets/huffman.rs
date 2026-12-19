//! ハフマン符号。任意のバイト列を解き、任意のバイト列を往復させる。
#![no_main]

use apus::infrastructure::codecs::huffman_codes::{decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut decoded = Vec::new();
    let _ = decode(data, &mut decoded);

    let mut encoded = Vec::new();
    encode(data, &mut encoded);
    let mut round_trip = Vec::new();
    decode(&encoded, &mut round_trip).expect("what we encode decodes");
    assert_eq!(round_trip, data);
});
