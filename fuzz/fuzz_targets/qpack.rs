//! QPACK のフィールドセクション。要求側の行の読み取りと、応答側の `:status` 探しの両方。
#![no_main]

use apus::infrastructure::codecs::Reader;
use apus::infrastructure::codecs::qpack::{decode_field_line, decode_section_prefix, find_status};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = find_status(data);
    let mut reader = Reader::new(data);
    if decode_section_prefix(&mut reader).is_err() {
        return;
    }
    while !reader.is_empty() {
        let before = reader.to_position();
        if decode_field_line(&mut reader).is_err() {
            break;
        }
        // 進まない読み取りは呼び出し側の繰り返しを止めない。
        assert!(reader.to_position() > before);
    }
});
