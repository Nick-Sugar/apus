//! WebTransport の応用定義の終了符号と、HTTP/3 の符号空間との対応
//! (draft-ietf-webtrans-http3-16 §4.4)。
//!
//! 同節: "WebTransport implementations MUST remap those error codes into the
//! error range reserved for WT_APPLICATION_ERROR, where 0x00000000 corresponds to
//! 0x52e4a40fa8db, and 0xffffffff corresponds to 0x52e5ac983162."
//!
//! 素のまま QUIC へ渡すと、応用の `0x10c` は相手に `H3_REQUEST_CANCELLED` として
//! 届く。範囲の中でも `0x1f * N + 0x21` の形は RFC 9114 §8.1 の予約 (GREASE) なので
//! 飛ばす。式は同節 Figure 4 のもの。

/// セッションが終わったので配下のストリームを閉じる、という符号
/// (draft-ietf-webtrans-http3-16 §6、§9.5 "Value: 0x170d7b68")。
///
/// 同 §6: "WT_SESSION_GONE is a protocol-level error code rather than an application
/// error code" — 応用の範囲へは写さず、このまま載せる。
pub const SESSION_GONE_CODE: u64 = 0x170d_7b68;

/// 応用の符号 0 に対応する HTTP/3 の符号。
pub const FIRST_APPLICATION_CODE: u64 = 0x52e4_a40f_a8db;

/// 応用の符号 `u32::MAX` に対応する HTTP/3 の符号。
pub const LAST_APPLICATION_CODE: u64 = 0x52e5_ac98_3162;

/// 応用の符号を HTTP/3 の符号へ写す。
///
/// `first + n + floor(n / 0x1e)` — 0x1e 個ごとに予約符号点を 1 つ飛ばす。
pub const fn encode_application_code(code: u32) -> u64 {
    let code = code as u64;
    FIRST_APPLICATION_CODE + code + code / 0x1e
}

/// HTTP/3 の符号を応用の符号へ戻す。範囲外か予約符号点なら [`None`]。
///
/// 範囲外の符号でリセットされたストリームも「リセットされた」ことに変わりはない。
/// 同節は、それを符号なしのリセットとして応用へ渡すよう求める (SHOULD)。
pub const fn decode_application_code(code: u64) -> Option<u32> {
    if code < FIRST_APPLICATION_CODE || code > LAST_APPLICATION_CODE {
        return None;
    }
    // 予約符号点 (GREASE) は応用の符号に対応しない。
    if (code - 0x21).is_multiple_of(0x1f) {
        return None;
    }
    let shifted = code - FIRST_APPLICATION_CODE;
    let decoded = shifted - shifted / 0x1f;
    if decoded > u32::MAX as u64 {
        return None;
    }
    Some(decoded as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_the_ends_of_the_range_as_the_draft_states() {
        assert_eq!(encode_application_code(0), 0x52e4_a40f_a8db);
        assert_eq!(encode_application_code(u32::MAX), 0x52e5_ac98_3162);
    }

    #[test]
    fn round_trips_codes_around_every_skipped_codepoint() {
        let samples = (0..200u32)
            .chain([0x1d, 0x1e, 0x1f, 0x3c, 0x3d, 0xffff, 0x10c])
            .chain((u32::MAX - 100)..=u32::MAX);
        for code in samples {
            let mapped = encode_application_code(code);
            assert!(!(mapped - 0x21).is_multiple_of(0x1f), "{code:#x} landed on a reserved codepoint");
            assert_eq!(decode_application_code(mapped), Some(code), "{code:#x}");
        }
    }

    #[test]
    fn never_maps_two_codes_to_the_same_value() {
        let mut previous = encode_application_code(0);
        for code in 1..2000u32 {
            let mapped = encode_application_code(code);
            assert!(mapped > previous);
            previous = mapped;
        }
    }

    #[test]
    fn refuses_codes_outside_the_range_and_reserved_codepoints() {
        assert_eq!(decode_application_code(FIRST_APPLICATION_CODE - 1), None);
        assert_eq!(decode_application_code(LAST_APPLICATION_CODE + 1), None);
        // H3_REQUEST_CANCELLED と WT_SESSION_GONE は応用の符号ではない。
        assert_eq!(decode_application_code(0x010c), None);
        assert_eq!(decode_application_code(0x170d_7b68), None);
        // 範囲内の予約符号点。
        let reserved = (FIRST_APPLICATION_CODE..)
            .find(|code| (code - 0x21).is_multiple_of(0x1f))
            .expect("the range contains a reserved codepoint");
        assert_eq!(decode_application_code(reserved), None);
    }
}
