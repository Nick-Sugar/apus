//! `wt-available-protocols` / `wt-protocol` の Structured Field。読めた値は
//! 直列化し直して、同じ値に戻ることも見る。
#![no_main]

use apus::infrastructure::codecs::structured_fields::{
    parse_string_item, parse_string_list, serialize_string_item, serialize_string_list,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(values) = parse_string_list(data) {
        let borrowed: Vec<&str> = values.iter().map(String::as_str).collect();
        let serialized = serialize_string_list(&borrowed).expect("parsed values serialize");
        assert_eq!(parse_string_list(serialized.as_bytes()), Some(values));
    }
    if let Some(value) = parse_string_item(data) {
        let serialized = serialize_string_item(&value).expect("a parsed value serializes");
        assert_eq!(parse_string_item(serialized.as_bytes()), Some(value));
    }
});
