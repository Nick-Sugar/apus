//! QPACK のフィールドセクション (要求側の行の読み取りと、応答側の `:status` 探し) と、
//! 相手のエンコーダ／デコーダストリームの判定。
#![no_main]

use apus::infrastructure::codecs::Reader;
use apus::infrastructure::codecs::qpack::{
    DecoderInstructionInspector, decode_field_line, decode_section_prefix, find_status,
    inspect_encoder_instructions,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = find_status(data);
    let _ = inspect_encoder_instructions(data);
    let _ = DecoderInstructionInspector::default().inspect(data);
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
