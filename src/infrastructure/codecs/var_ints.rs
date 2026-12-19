//! 可変長整数の符号化・復号 (RFC 9000 §16)。
//!
//! 先頭バイトの上位 2 ビットが長さを示す。長さは 1, 2, 4, 8 バイトのいずれか。

use crate::domain::errors::CodecError;
use crate::domain::values::var_ints::VarInt;

/// 長さを示す 2 ビットのマスク。
const LENGTH_MASK: u8 = 0xc0;

/// 値部分のマスク (先頭バイト)。
const VALUE_MASK: u8 = 0x3f;

/// 先頭バイトから符号化長を求める。
pub const fn measure_encoded_len_of(first_byte: u8) -> usize {
    1 << ((first_byte & LENGTH_MASK) >> 6)
}

/// 可変長整数を 1 つ復号し、値と消費バイト数を返す。
pub fn decode_var_int(source: &[u8]) -> Result<(VarInt, usize), CodecError> {
    let first_byte = *source.first().ok_or(CodecError::UnexpectedEnd)?;
    let len = measure_encoded_len_of(first_byte);
    let encoded = source.get(..len).ok_or(CodecError::UnexpectedEnd)?;

    let mut value = u64::from(first_byte & VALUE_MASK);
    for byte in &encoded[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((VarInt::try_from_u64(value)?, len))
}

/// 可変長整数を 1 つ符号化し、書き込んだバイト数を返す。
///
/// 常に値を表現できる最短の形式を選ぶ。
pub fn encode_var_int(value: VarInt, destination: &mut [u8]) -> Result<usize, CodecError> {
    encode_var_int_with_len(value, value.measure_encoded_len(), destination)
}

/// 可変長整数を指定した長さちょうどで符号化する。
///
/// 仕様は最短形を要求しない (RFC 9000 §16。唯一の例外はフレーム型フィールド)。
/// パケットヘッダの Length フィールドのように、値が確定する前に幅を決めておきたい
/// 場面で使う。
pub fn encode_var_int_with_len(
    value: VarInt,
    len: usize,
    destination: &mut [u8],
) -> Result<usize, CodecError> {
    if !matches!(len, 1 | 2 | 4 | 8) || len < value.measure_encoded_len() {
        return Err(CodecError::MalformedField);
    }
    let slot = destination.get_mut(..len).ok_or(CodecError::BufferTooSmall)?;
    let raw = value.to_u64();
    for (offset, byte) in slot.iter_mut().enumerate() {
        *byte = (raw >> (8 * (len - 1 - offset))) as u8;
    }
    // 上位 2 ビットに長さの符号を載せる。
    slot[0] |= (len.trailing_zeros() as u8) << 6;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_rfc_9000_examples() {
        // RFC 9000 §A.1 の 4 例。
        let cases: [(&[u8], u64); 4] = [
            (&[0x25], 37),
            (&[0x7b, 0xbd], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151_288_809_941_952_652),
        ];
        for (encoded, expected) in cases {
            let (value, consumed) = decode_var_int(encoded).expect("valid encoding");
            assert_eq!(value.to_u64(), expected);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[test]
    fn encodes_the_rfc_9000_examples() {
        let cases: [(&[u8], u64); 4] = [
            (&[0x25], 37),
            (&[0x7b, 0xbd], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151_288_809_941_952_652),
        ];
        for (expected, raw) in cases {
            let mut buffer = [0u8; 8];
            let value = VarInt::try_from_u64(raw).expect("in range");
            let written = encode_var_int(value, &mut buffer).expect("buffer is large enough");
            assert_eq!(&buffer[..written], expected, "raw={raw}");
        }
    }

    #[test]
    fn round_trips_every_length_boundary() {
        let boundaries = [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, VarInt::MAX_VALUE];
        for raw in boundaries {
            let value = VarInt::try_from_u64(raw).expect("in range");
            let mut buffer = [0u8; 8];
            let written = encode_var_int(value, &mut buffer).expect("buffer is large enough");
            let (decoded, consumed) = decode_var_int(&buffer).expect("valid encoding");
            assert_eq!(decoded, value, "raw={raw}");
            assert_eq!(consumed, written, "raw={raw}");
        }
    }

    #[test]
    fn accepts_a_non_minimal_encoding_on_decode() {
        // 仕様は最短形を要求しないため、冗長な符号化も値としては受け入れる。
        let (value, consumed) = decode_var_int(&[0x40, 0x25]).expect("valid encoding");
        assert_eq!(value.to_u64(), 37);
        assert_eq!(consumed, 2);
    }

    #[test]
    fn reports_a_truncated_encoding() {
        assert_eq!(decode_var_int(&[]), Err(CodecError::UnexpectedEnd));
        assert_eq!(decode_var_int(&[0x7b]), Err(CodecError::UnexpectedEnd));
        assert_eq!(decode_var_int(&[0xc2, 0x19]), Err(CodecError::UnexpectedEnd));
    }

    #[test]
    fn encodes_a_small_value_at_a_forced_width() {
        let value = VarInt::try_from_u64(37).expect("in range");
        let mut buffer = [0u8; 8];
        let written = encode_var_int_with_len(value, 4, &mut buffer).expect("room");
        assert_eq!(written, 4);
        assert_eq!(&buffer[..4], &[0x80, 0x00, 0x00, 0x25]);

        let (decoded, consumed) = decode_var_int(&buffer).expect("valid encoding");
        assert_eq!(decoded, value);
        assert_eq!(consumed, 4);
    }

    #[test]
    fn refuses_a_forced_width_that_cannot_hold_the_value() {
        let value = VarInt::try_from_u64(15_293).expect("in range");
        let mut buffer = [0u8; 8];
        assert_eq!(
            encode_var_int_with_len(value, 1, &mut buffer),
            Err(CodecError::MalformedField)
        );
        assert_eq!(
            encode_var_int_with_len(value, 3, &mut buffer),
            Err(CodecError::MalformedField)
        );
    }

    #[test]
    fn reports_a_destination_that_is_too_small() {
        let value = VarInt::try_from_u64(15_293).expect("in range");
        let mut buffer = [0u8; 1];
        assert_eq!(encode_var_int(value, &mut buffer), Err(CodecError::BufferTooSmall));
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    proptest::proptest! {
        #[test]
        fn round_trips_every_var_int(value in 0u64..(1 << 62)) {
            let value = VarInt::try_from_u64(value).expect("in range");
            let mut buffer = [0u8; 8];
            let written = encode_var_int(value, &mut buffer).expect("fits");
            let (decoded, read) = decode_var_int(&buffer[..written]).expect("decodes");
            proptest::prop_assert_eq!(decoded, value);
            proptest::prop_assert_eq!(read, written);
        }

        #[test]
        fn decodes_any_bytes_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..16)) {
            if let Ok((_, read)) = decode_var_int(&bytes) {
                proptest::prop_assert!(read <= bytes.len());
                proptest::prop_assert_eq!(read, measure_encoded_len_of(bytes[0]));
            }
        }
    }
}
