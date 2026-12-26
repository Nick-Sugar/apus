//! カプセルの列。読めたカプセルは符号化し直して、同じ値に戻ることも見る。
#![no_main]

use apus::infrastructure::codecs::Reader;
use apus::infrastructure::codecs::Writer;
use apus::infrastructure::codecs::capsules::{decode_capsule, encode_capsule};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = Reader::new(data);
    while let Ok(capsule) = decode_capsule(&mut reader) {
        let mut buffer = vec![0u8; data.len() + 32];
        let mut writer = Writer::new(&mut buffer);
        if encode_capsule(&capsule, &mut writer).is_ok() {
            let written = writer.to_position();
            let again = decode_capsule(&mut Reader::new(&buffer[..written]));
            assert_eq!(again, Ok(capsule));
        }
    }
});
