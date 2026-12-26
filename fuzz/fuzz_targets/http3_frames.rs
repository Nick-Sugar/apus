//! HTTP/3 フレームの列。読めたフレームは符号化し直して、同じ値に戻ることも見る。
#![no_main]

use apus::infrastructure::codecs::Reader;
use apus::infrastructure::codecs::Writer;
use apus::infrastructure::codecs::http3_frames::{decode_http3_frame, encode_http3_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = Reader::new(data);
    while let Ok(frame) = decode_http3_frame(&mut reader) {
        let mut buffer = vec![0u8; data.len() + 32];
        let mut writer = Writer::new(&mut buffer);
        if encode_http3_frame(&frame, &mut writer).is_ok() {
            let written = writer.to_position();
            let again = decode_http3_frame(&mut Reader::new(&buffer[..written]));
            assert_eq!(again, Ok(frame));
        }
    }
});
