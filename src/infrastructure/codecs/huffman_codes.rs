//! HPACK / QPACK のハフマン符号 (RFC 7541 Appendix B)。
//!
//! QPACK は HPACK と同じ符号表を使う (RFC 9204 §5)。ブラウザは `:authority` や
//! `:path` をこれで符号化して送るため、復号できないとリクエストが読めない。
//!
//! # 表の出どころと検証
//!
//! 値は RFC 7541 Appendix B が規定する。手で写すと必ず間違うので、[`CODES`] は
//! 符号長と符号の両方を持たせ、**長さだけから正典的ハフマンの手順で符号を導出し、
//! 表の符号と全 257 件一致すること**をテストで固定してある
//! (`tests::derives_every_code_from_its_length_alone`)。
//!
//! この照合は「どの記号がどの長さか」の入れ替わりも検出する。Kraft 等式だけでは
//! 入れ替わりが通ってしまうため、それだけでは足りない。
//!
//! # 定数時間性
//!
//! 復号はビット列に依存して分岐する。ヘッダは秘密ではないので問題にならない。

use crate::domain::errors::CodecError;

/// 記号数。0〜255 に EOS を加えた 257。
pub const SYMBOL_COUNT: usize = 257;

/// EOS (End Of String) の記号番号。
pub const END_OF_STREAM: usize = 256;

/// 最短の符号長。
const MIN_CODE_LEN: u32 = 5;

/// 最長の符号長。
const MAX_CODE_LEN: u32 = 30;

/// パディングとして許される最大ビット数 (RFC 7541 §5.2)。
const MAX_PADDING_BITS: u32 = 7;

/// `(符号長, 符号)` を記号順に並べた表。
#[rustfmt::skip]
pub const CODES: [(u8, u32); SYMBOL_COUNT] = [
    // 0
    (13, 0x1ff8), (23, 0x7fffd8), (28, 0xfffffe2), (28, 0xfffffe3),
    (28, 0xfffffe4), (28, 0xfffffe5), (28, 0xfffffe6), (28, 0xfffffe7),
    (28, 0xfffffe8), (24, 0xffffea), (30, 0x3ffffffc), (28, 0xfffffe9),
    (28, 0xfffffea), (30, 0x3ffffffd), (28, 0xfffffeb), (28, 0xfffffec),
    // 16
    (28, 0xfffffed), (28, 0xfffffee), (28, 0xfffffef), (28, 0xffffff0),
    (28, 0xffffff1), (28, 0xffffff2), (30, 0x3ffffffe), (28, 0xffffff3),
    (28, 0xffffff4), (28, 0xffffff5), (28, 0xffffff6), (28, 0xffffff7),
    (28, 0xffffff8), (28, 0xffffff9), (28, 0xffffffa), (28, 0xffffffb),
    // 32 (space)
    (6, 0x14), (10, 0x3f8), (10, 0x3f9), (12, 0xffa),
    (13, 0x1ff9), (6, 0x15), (8, 0xf8), (11, 0x7fa),
    (10, 0x3fa), (10, 0x3fb), (8, 0xf9), (11, 0x7fb),
    (8, 0xfa), (6, 0x16), (6, 0x17), (6, 0x18),
    // 48 ('0')
    (5, 0x00), (5, 0x01), (5, 0x02), (6, 0x19),
    (6, 0x1a), (6, 0x1b), (6, 0x1c), (6, 0x1d),
    (6, 0x1e), (6, 0x1f), (7, 0x5c), (8, 0xfb),
    (15, 0x7ffc), (6, 0x20), (12, 0xffb), (10, 0x3fc),
    // 64 ('@')
    (13, 0x1ffa), (6, 0x21), (7, 0x5d), (7, 0x5e),
    (7, 0x5f), (7, 0x60), (7, 0x61), (7, 0x62),
    (7, 0x63), (7, 0x64), (7, 0x65), (7, 0x66),
    (7, 0x67), (7, 0x68), (7, 0x69), (7, 0x6a),
    // 80 ('P')
    (7, 0x6b), (7, 0x6c), (7, 0x6d), (7, 0x6e),
    (7, 0x6f), (7, 0x70), (7, 0x71), (7, 0x72),
    (8, 0xfc), (7, 0x73), (8, 0xfd), (13, 0x1ffb),
    (19, 0x7fff0), (13, 0x1ffc), (14, 0x3ffc), (6, 0x22),
    // 96 ('`')
    (15, 0x7ffd), (5, 0x03), (6, 0x23), (5, 0x04),
    (6, 0x24), (5, 0x05), (6, 0x25), (6, 0x26),
    (6, 0x27), (5, 0x06), (7, 0x74), (7, 0x75),
    (6, 0x28), (6, 0x29), (6, 0x2a), (5, 0x07),
    // 112 ('p')
    (6, 0x2b), (7, 0x76), (6, 0x2c), (5, 0x08),
    (5, 0x09), (6, 0x2d), (7, 0x77), (7, 0x78),
    (7, 0x79), (7, 0x7a), (7, 0x7b), (15, 0x7ffe),
    (11, 0x7fc), (14, 0x3ffd), (13, 0x1ffd), (28, 0xffffffc),
    // 128
    (20, 0xfffe6), (22, 0x3fffd2), (20, 0xfffe7), (20, 0xfffe8),
    (22, 0x3fffd3), (22, 0x3fffd4), (22, 0x3fffd5), (23, 0x7fffd9),
    (22, 0x3fffd6), (23, 0x7fffda), (23, 0x7fffdb), (23, 0x7fffdc),
    (23, 0x7fffdd), (23, 0x7fffde), (24, 0xffffeb), (23, 0x7fffdf),
    // 144
    (24, 0xffffec), (24, 0xffffed), (22, 0x3fffd7), (23, 0x7fffe0),
    (24, 0xffffee), (23, 0x7fffe1), (23, 0x7fffe2), (23, 0x7fffe3),
    (23, 0x7fffe4), (21, 0x1fffdc), (22, 0x3fffd8), (23, 0x7fffe5),
    (22, 0x3fffd9), (23, 0x7fffe6), (23, 0x7fffe7), (24, 0xffffef),
    // 160
    (22, 0x3fffda), (21, 0x1fffdd), (20, 0xfffe9), (22, 0x3fffdb),
    (22, 0x3fffdc), (23, 0x7fffe8), (23, 0x7fffe9), (21, 0x1fffde),
    (23, 0x7fffea), (22, 0x3fffdd), (22, 0x3fffde), (24, 0xfffff0),
    (21, 0x1fffdf), (22, 0x3fffdf), (23, 0x7fffeb), (23, 0x7fffec),
    // 176
    (21, 0x1fffe0), (21, 0x1fffe1), (22, 0x3fffe0), (21, 0x1fffe2),
    (23, 0x7fffed), (22, 0x3fffe1), (23, 0x7fffee), (23, 0x7fffef),
    (20, 0xfffea), (22, 0x3fffe2), (22, 0x3fffe3), (22, 0x3fffe4),
    (23, 0x7ffff0), (22, 0x3fffe5), (22, 0x3fffe6), (23, 0x7ffff1),
    // 192
    (26, 0x3ffffe0), (26, 0x3ffffe1), (20, 0xfffeb), (19, 0x7fff1),
    (22, 0x3fffe7), (23, 0x7ffff2), (22, 0x3fffe8), (25, 0x1ffffec),
    (26, 0x3ffffe2), (26, 0x3ffffe3), (26, 0x3ffffe4), (27, 0x7ffffde),
    (27, 0x7ffffdf), (26, 0x3ffffe5), (24, 0xfffff1), (25, 0x1ffffed),
    // 208
    (19, 0x7fff2), (21, 0x1fffe3), (26, 0x3ffffe6), (27, 0x7ffffe0),
    (27, 0x7ffffe1), (26, 0x3ffffe7), (27, 0x7ffffe2), (24, 0xfffff2),
    (21, 0x1fffe4), (21, 0x1fffe5), (26, 0x3ffffe8), (26, 0x3ffffe9),
    (28, 0xffffffd), (27, 0x7ffffe3), (27, 0x7ffffe4), (27, 0x7ffffe5),
    // 224
    (20, 0xfffec), (24, 0xfffff3), (20, 0xfffed), (21, 0x1fffe6),
    (22, 0x3fffe9), (21, 0x1fffe7), (21, 0x1fffe8), (23, 0x7ffff3),
    (22, 0x3fffea), (22, 0x3fffeb), (25, 0x1ffffee), (25, 0x1ffffef),
    (24, 0xfffff4), (24, 0xfffff5), (26, 0x3ffffea), (23, 0x7ffff4),
    // 240
    (26, 0x3ffffeb), (27, 0x7ffffe6), (26, 0x3ffffec), (26, 0x3ffffed),
    (27, 0x7ffffe7), (27, 0x7ffffe8), (27, 0x7ffffe9), (27, 0x7ffffea),
    (27, 0x7ffffeb), (28, 0xffffffe), (27, 0x7ffffec), (27, 0x7ffffed),
    (27, 0x7ffffee), (27, 0x7ffffef), (27, 0x7fffff0), (26, 0x3ffffee),
    // 256 (EOS)
    (30, 0x3fffffff),
];

/// 符号長ごとの記号数。
const COUNTS: [u16; MAX_CODE_LEN as usize + 1] = build_counts();

/// 符号長ごとの最初の符号。
const FIRST_CODES: [u32; MAX_CODE_LEN as usize + 1] = build_first_codes();

/// 符号長ごとの、[`SORTED_SYMBOLS`] における開始位置。
const FIRST_INDEXES: [u16; MAX_CODE_LEN as usize + 1] = build_first_indexes();

/// `(符号長, 記号)` の昇順に並べた記号列。
const SORTED_SYMBOLS: [u16; SYMBOL_COUNT] = build_sorted_symbols();

/// 符号長ごとの記号数を数える。
const fn build_counts() -> [u16; MAX_CODE_LEN as usize + 1] {
    let mut counts = [0u16; MAX_CODE_LEN as usize + 1];
    let mut symbol = 0;
    while symbol < SYMBOL_COUNT {
        counts[CODES[symbol].0 as usize] += 1;
        symbol += 1;
    }
    counts
}

/// 正典的ハフマンの手順で、符号長ごとの最初の符号を求める。
const fn build_first_codes() -> [u32; MAX_CODE_LEN as usize + 1] {
    let mut first = [0u32; MAX_CODE_LEN as usize + 1];
    let mut code = 0u32;
    let mut len = 1;
    while len <= MAX_CODE_LEN as usize {
        first[len] = code;
        code = (code + COUNTS[len] as u32) << 1;
        len += 1;
    }
    first
}

/// 符号長ごとの開始位置を求める。
const fn build_first_indexes() -> [u16; MAX_CODE_LEN as usize + 1] {
    let mut first = [0u16; MAX_CODE_LEN as usize + 1];
    let mut index = 0u16;
    let mut len = 1;
    while len <= MAX_CODE_LEN as usize {
        first[len] = index;
        index += COUNTS[len];
        len += 1;
    }
    first
}

/// `(符号長, 記号)` の昇順に記号を並べる。
const fn build_sorted_symbols() -> [u16; SYMBOL_COUNT] {
    let mut sorted = [0u16; SYMBOL_COUNT];
    let mut index = 0;
    let mut len = MIN_CODE_LEN;
    while len <= MAX_CODE_LEN {
        let mut symbol = 0;
        while symbol < SYMBOL_COUNT {
            if CODES[symbol].0 as u32 == len {
                sorted[index] = symbol as u16;
                index += 1;
            }
            symbol += 1;
        }
        len += 1;
    }
    sorted
}

/// ハフマン符号化された文字列を復号する。
///
/// RFC 7541 §5.2 が要求する 3 つの拒否条件をすべて実装する。どれも「余った
/// ビットに意味を持たせない」ためのもので、緩めると同じ文字列に複数の符号化が
/// でき、検査をすり抜ける経路になる。
///
/// - パディングが 8 ビット以上
/// - パディングが EOS 符号の先頭ビット列 (すべて 1) でない
/// - EOS 記号そのものが現れる
pub fn decode(source: &[u8], destination: &mut Vec<u8>) -> Result<(), CodecError> {
    let mut code = 0u32;
    let mut len = 0u32;

    for byte in source {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            if let Some(symbol) = find_symbol(code, len) {
                if symbol == END_OF_STREAM {
                    return Err(CodecError::MalformedField);
                }
                destination.push(symbol as u8);
                code = 0;
                len = 0;
            } else if len > MAX_CODE_LEN {
                return Err(CodecError::MalformedField);
            }
        }
    }
    verify_padding(code, len)
}

/// 現在のビット列がちょうど 1 記号に一致するかを調べる。
fn find_symbol(code: u32, len: u32) -> Option<usize> {
    if !(MIN_CODE_LEN..=MAX_CODE_LEN).contains(&len) {
        return None;
    }
    let slot = len as usize;
    let count = u32::from(COUNTS[slot]);
    if count == 0 {
        return None;
    }
    let first = FIRST_CODES[slot];
    let offset = code.checked_sub(first)?;
    if offset >= count {
        return None;
    }
    Some(SORTED_SYMBOLS[FIRST_INDEXES[slot] as usize + offset as usize] as usize)
}

/// 末尾に残ったビットがパディングとして妥当かを確かめる。
fn verify_padding(code: u32, len: u32) -> Result<(), CodecError> {
    if len == 0 {
        return Ok(());
    }
    if len > MAX_PADDING_BITS {
        // ここまで来て記号にならないのは、1 記号ぶん以上のビットが余っている状態。
        return Err(CodecError::MalformedField);
    }
    // EOS は全ビット 1。その先頭を切り取ったものだけがパディングとして正しい。
    let all_ones = (1u32 << len) - 1;
    if code != all_ones {
        return Err(CodecError::MalformedField);
    }
    Ok(())
}

/// 文字列をハフマン符号化して書き出す。書き込んだバイト数を返す。
///
/// 末尾は EOS 符号の先頭ビット (すべて 1) で埋める。
pub fn encode(source: &[u8], destination: &mut Vec<u8>) -> usize {
    let start = destination.len();
    let mut accumulator = 0u64;
    let mut filled = 0u32;

    for byte in source {
        let (len, code) = CODES[*byte as usize];
        accumulator = (accumulator << u32::from(len)) | u64::from(code);
        filled += u32::from(len);
        while filled >= 8 {
            filled -= 8;
            destination.push((accumulator >> filled) as u8);
        }
    }
    if filled > 0 {
        let padding = 8 - filled;
        let padded = (accumulator << padding) | ((1u64 << padding) - 1);
        destination.push(padded as u8);
    }
    destination.len() - start
}

/// 符号化に必要なバイト数を求める。ハフマンにする価値があるかの判断に使う。
pub fn measure_encoded_len(source: &[u8]) -> usize {
    let bits: usize = source.iter().map(|byte| CODES[*byte as usize].0 as usize).sum();
    bits.div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn derives_every_code_from_its_length_alone() {
        // 表の整合性を固定する中心のテスト。正典的ハフマンでは符号長が決まれば
        // 符号も一意に決まる。長さから導出した符号が表の符号と全件一致しなければ、
        // どこかの長さが違うか、記号の割り当てが入れ替わっている。
        let mut code = 0u32;
        for len in 1..=MAX_CODE_LEN {
            for (symbol, (symbol_len, symbol_code)) in CODES.iter().enumerate() {
                if u32::from(*symbol_len) != len {
                    continue;
                }
                assert_eq!(
                    *symbol_code, code,
                    "symbol {symbol} has length {len} so its code must be {code:#x}"
                );
                code += 1;
            }
            code <<= 1;
        }
    }

    #[test]
    fn satisfies_kraft_equality() {
        // 完全な前置符号なら Σ 2^-len がちょうど 1 になる。分数を避けるため
        // 2^30 を掛けた整数で確かめる。
        let total: u64 = CODES
            .iter()
            .map(|(len, _)| 1u64 << (MAX_CODE_LEN - u32::from(*len)))
            .sum();
        assert_eq!(total, 1u64 << MAX_CODE_LEN);
    }

    #[test]
    fn keeps_every_code_within_its_declared_length() {
        for (symbol, (len, code)) in CODES.iter().enumerate() {
            assert!(
                *code < (1u32 << u32::from(*len)),
                "symbol {symbol} code {code:#x} does not fit in {len} bits"
            );
            assert!((MIN_CODE_LEN..=MAX_CODE_LEN).contains(&u32::from(*len)), "symbol {symbol}");
        }
    }

    #[test]
    fn gives_the_end_of_string_symbol_the_all_ones_code() {
        // パディング検証が EOS の先頭ビットに依存するので、ここを固定する。
        let (len, code) = CODES[END_OF_STREAM];
        assert_eq!(len, 30);
        assert_eq!(code, (1u32 << 30) - 1);
    }

    #[test]
    fn matches_the_rfc_7541_authority_vector() {
        // RFC 7541 Appendix C.4.1
        let encoded = decode_hex("f1e3c2e5f23a6ba0ab90f4ff");
        let mut decoded = Vec::new();
        decode(&encoded, &mut decoded).expect("valid encoding");
        assert_eq!(decoded, b"www.example.com");
    }

    #[test]
    fn matches_the_rfc_7541_cache_control_vector() {
        // RFC 7541 Appendix C.4.2
        let encoded = decode_hex("a8eb10649cbf");
        let mut decoded = Vec::new();
        decode(&encoded, &mut decoded).expect("valid encoding");
        assert_eq!(decoded, b"no-cache");
    }

    #[test]
    fn matches_the_rfc_7541_custom_header_vectors() {
        // RFC 7541 Appendix C.4.3
        let cases = [("25a849e95ba97d7f", "custom-key"), ("25a849e95bb8e8b4bf", "custom-value")];
        for (hex, expected) in cases {
            let mut decoded = Vec::new();
            decode(&decode_hex(hex), &mut decoded).expect("valid encoding");
            assert_eq!(decoded, expected.as_bytes(), "hex={hex}");
        }
    }

    #[test]
    fn encodes_the_rfc_7541_vectors_byte_for_byte() {
        let cases = [
            ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
            ("no-cache", "a8eb10649cbf"),
            ("custom-key", "25a849e95ba97d7f"),
            ("custom-value", "25a849e95bb8e8b4bf"),
        ];
        for (plain, expected) in cases {
            let mut encoded = Vec::new();
            encode(plain.as_bytes(), &mut encoded);
            assert_eq!(encode_hex(&encoded), expected, "plain={plain}");
            assert_eq!(measure_encoded_len(plain.as_bytes()), encoded.len());
        }
    }

    #[test]
    fn round_trips_every_single_byte() {
        for byte in 0..=255u8 {
            let mut encoded = Vec::new();
            encode(&[byte], &mut encoded);
            let mut decoded = Vec::new();
            decode(&encoded, &mut decoded).expect("valid encoding");
            assert_eq!(decoded, vec![byte], "byte={byte}");
        }
    }

    #[test]
    fn round_trips_a_long_mixed_string() {
        let source: Vec<u8> = (0..=255u8).chain(0..=255u8).collect();
        let mut encoded = Vec::new();
        encode(&source, &mut encoded);
        let mut decoded = Vec::new();
        decode(&encoded, &mut decoded).expect("valid encoding");
        assert_eq!(decoded, source);
    }

    #[test]
    fn decodes_an_empty_string() {
        let mut decoded = Vec::new();
        decode(&[], &mut decoded).expect("valid encoding");
        assert!(decoded.is_empty());
    }

    #[test]
    fn rejects_padding_longer_than_seven_bits() {
        // '0' は 5 ビット (0b00000)。1 バイトに 1 文字だけ入れ、残り 3 ビットを
        // 1 で埋めたものは正しい。そこへ全 1 のバイトを足すと、記号にならない
        // ビットが 8 ビット以上余る。
        let mut encoded = Vec::new();
        encode(b"0", &mut encoded);
        encoded.push(0xff);
        let mut decoded = Vec::new();
        assert_eq!(decode(&encoded, &mut decoded), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_padding_that_is_not_all_ones() {
        // 末尾のパディングを 0 にすると EOS の先頭ビット列にならない。
        let mut encoded = Vec::new();
        encode(b"0", &mut encoded);
        let last = encoded.len() - 1;
        encoded[last] &= 0xf8; // 下位 3 ビット (パディング) を 0 にする
        let mut decoded = Vec::new();
        assert_eq!(decode(&encoded, &mut decoded), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_an_encoded_end_of_string_symbol() {
        // EOS は 30 ビットの全 1。4 バイト分の全 1 を与えると EOS が現れる。
        let mut decoded = Vec::new();
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xff], &mut decoded),
            Err(CodecError::MalformedField)
        );
    }

    #[test]
    fn gives_the_shortest_codes_to_the_commonest_characters() {
        // 5 ビットは 10 文字だけ。ここが崩れていれば表がずれている。
        let shortest: Vec<u8> = (0..=255u8).filter(|byte| CODES[*byte as usize].0 == 5).collect();
        assert_eq!(shortest, b"012aceiost");
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    proptest::proptest! {
        #[test]
        fn round_trips_any_bytes(source in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let mut encoded = Vec::new();
            let len = encode(&source, &mut encoded);
            proptest::prop_assert_eq!(len, encoded.len());
            proptest::prop_assert_eq!(len, measure_encoded_len(&source));
            let mut decoded = Vec::new();
            decode(&encoded, &mut decoded).expect("decodes");
            proptest::prop_assert_eq!(decoded, source);
        }

        #[test]
        fn decodes_any_bytes_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let mut decoded = Vec::new();
            let _ = decode(&bytes, &mut decoded);
        }
    }
}
