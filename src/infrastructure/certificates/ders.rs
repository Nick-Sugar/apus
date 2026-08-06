//! ASN.1 DER の解析 (ITU-T X.690)。
//!
//! DER は `タグ (1) || 長さ || 内容` の入れ子。内容は入力バッファを借用するため、
//! 証明書を解析してもアロケーションは起きない。
//!
//! BER と違い DER は長さの符号化が一意に定まる。冗長な長形式や不定長は仕様違反として
//! 拒否する。証明書の署名は DER のバイト列そのものに掛かるため、ここを緩めると
//! 同じ証明書に複数の表現が生まれ、署名検証の前提が崩れる。

use crate::domain::errors::CodecError;

/// タグ: INTEGER。
pub const TAG_INTEGER: u8 = 0x02;
/// タグ: BIT STRING。
pub const TAG_BIT_STRING: u8 = 0x03;
/// タグ: OCTET STRING。
pub const TAG_OCTET_STRING: u8 = 0x04;
/// タグ: NULL。
pub const TAG_NULL: u8 = 0x05;
/// タグ: OBJECT IDENTIFIER。
pub const TAG_OID: u8 = 0x06;
/// タグ: UTF8String。
pub const TAG_UTF8_STRING: u8 = 0x0c;
/// タグ: PrintableString。
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
/// タグ: IA5String。
pub const TAG_IA5_STRING: u8 = 0x16;
/// タグ: UTCTime。
pub const TAG_UTC_TIME: u8 = 0x17;
/// タグ: GeneralizedTime。
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
/// タグ: SEQUENCE (構造型)。
pub const TAG_SEQUENCE: u8 = 0x30;
/// タグ: SET (構造型)。
pub const TAG_SET: u8 = 0x31;
/// タグ: BOOLEAN。
pub const TAG_BOOLEAN: u8 = 0x01;

/// 文脈依存タグを組み立てる。
///
/// `constructed` が真なら構造型ビットを立てる。X.509 の `[0] EXPLICIT` は構造型、
/// `[2] IA5String` のような IMPLICIT は基本型になる。
pub const fn make_context_tag(number: u8, constructed: bool) -> u8 {
    0x80 | if constructed { 0x20 } else { 0 } | number
}

/// 解析したひとつの TLV。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DerValue<'a> {
    /// タグバイト。
    pub tag: u8,
    /// 内容 (タグと長さを除く)。
    pub contents: &'a [u8],
}

impl<'a> DerValue<'a> {
    /// 内容をさらに TLV 列として読む。
    pub const fn to_reader(&self) -> DerReader<'a> {
        DerReader::new(self.contents)
    }
}

/// TLV を順に読むカーソル。
#[derive(Clone, Copy, Debug)]
pub struct DerReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> DerReader<'a> {
    /// バイト列の先頭から読み始める。
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// すべて読み終えたかを判定する。
    pub const fn is_empty(&self) -> bool {
        self.position >= self.bytes.len()
    }

    /// 次のタグを覗く。カーソルは動かさない。
    pub fn peek_tag(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    /// 未読部分をそのまま借用する。
    pub fn peek_remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    /// TLV をひとつ読む。
    pub fn read_value(&mut self) -> Result<DerValue<'a>, CodecError> {
        let tag = *self.bytes.get(self.position).ok_or(CodecError::UnexpectedEnd)?;
        let (length, header_len) = self.decode_length()?;
        let start = self.position + header_len;
        let end = start.checked_add(length).ok_or(CodecError::UnexpectedEnd)?;
        let contents = self.bytes.get(start..end).ok_or(CodecError::UnexpectedEnd)?;
        self.position = end;
        Ok(DerValue { tag, contents })
    }

    /// タグと長さを含む完全な TLV を借用する。署名対象の切り出しに使う。
    pub fn read_element(&mut self) -> Result<&'a [u8], CodecError> {
        let start = self.position;
        self.read_value()?;
        Ok(&self.bytes[start..self.position])
    }

    /// 期待したタグの TLV をひとつ読み、内容を返す。
    pub fn read_tagged(&mut self, expected: u8) -> Result<&'a [u8], CodecError> {
        let value = self.read_value()?;
        if value.tag != expected {
            return Err(CodecError::MalformedField);
        }
        Ok(value.contents)
    }

    /// 次が期待したタグなら読み、そうでなければ [`None`] を返す。
    ///
    /// `OPTIONAL` なフィールドの読み取りに使う。
    pub fn read_optional(&mut self, expected: u8) -> Result<Option<&'a [u8]>, CodecError> {
        if self.peek_tag() != Some(expected) {
            return Ok(None);
        }
        self.read_tagged(expected).map(Some)
    }

    /// 長さフィールドを復号し、`(長さ, ヘッダ長)` を返す。
    fn decode_length(&self) -> Result<(usize, usize), CodecError> {
        let first = *self.bytes.get(self.position + 1).ok_or(CodecError::UnexpectedEnd)?;
        if first < 0x80 {
            return Ok((usize::from(first), 2));
        }
        if first == 0x80 {
            // 不定長は BER のみ。DER では禁止。
            return Err(CodecError::MalformedField);
        }
        let count = usize::from(first & 0x7f);
        if count > core::mem::size_of::<usize>() {
            return Err(CodecError::MalformedField);
        }
        let digits = self
            .bytes
            .get(self.position + 2..self.position + 2 + count)
            .ok_or(CodecError::UnexpectedEnd)?;
        if digits[0] == 0 {
            // 先行ゼロのある長形式は非最短。DER では禁止。
            return Err(CodecError::MalformedField);
        }
        let length = digits.iter().fold(0usize, |value, byte| (value << 8) | usize::from(*byte));
        if length < 0x80 {
            // 短形式で書けるものを長形式にするのも非最短。
            return Err(CodecError::MalformedField);
        }
        Ok((length, 2 + count))
    }
}

/// BIT STRING の内容から未使用ビット数を取り除く。
///
/// 証明書中の BIT STRING (公開鍵、署名) は常に未使用ビット 0。
pub fn read_bit_string(contents: &[u8]) -> Result<&[u8], CodecError> {
    let unused = *contents.first().ok_or(CodecError::UnexpectedEnd)?;
    if unused != 0 {
        return Err(CodecError::MalformedField);
    }
    Ok(&contents[1..])
}

/// INTEGER の内容を符号なしの大きさとして読む。
///
/// DER の INTEGER は 2 の補数表現なので、最上位ビットが立つ正の数には先頭に
/// `0x00` が付く。それを取り除く。
pub fn read_unsigned_integer(contents: &[u8]) -> Result<&[u8], CodecError> {
    match contents {
        [] => Err(CodecError::MalformedField),
        [0x00] => Ok(contents),
        [0x00, rest @ ..] if rest[0] & 0x80 != 0 => Ok(rest),
        [first, ..] if *first & 0x80 != 0 => Err(CodecError::MalformedField),
        _ => Ok(contents),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_short_form_value() {
        let encoded = [TAG_INTEGER, 0x03, 0x01, 0x02, 0x03];
        let mut reader = DerReader::new(&encoded);
        let value = reader.read_value().expect("valid");
        assert_eq!(value.tag, TAG_INTEGER);
        assert_eq!(value.contents, &[0x01, 0x02, 0x03]);
        assert!(reader.is_empty());
    }

    #[test]
    fn reads_a_long_form_length() {
        let mut encoded = vec![TAG_OCTET_STRING, 0x82, 0x01, 0x00];
        encoded.extend(core::iter::repeat_n(0xaa, 256));
        let mut reader = DerReader::new(&encoded);
        let value = reader.read_value().expect("valid");
        assert_eq!(value.contents.len(), 256);
    }

    #[test]
    fn walks_a_nested_sequence() {
        // SEQUENCE { INTEGER 1, INTEGER 2 }
        let encoded = [TAG_SEQUENCE, 0x06, TAG_INTEGER, 0x01, 0x01, TAG_INTEGER, 0x01, 0x02];
        let mut outer = DerReader::new(&encoded);
        let sequence = outer.read_value().expect("valid");
        let mut inner = sequence.to_reader();
        assert_eq!(inner.read_tagged(TAG_INTEGER).expect("valid"), &[0x01]);
        assert_eq!(inner.read_tagged(TAG_INTEGER).expect("valid"), &[0x02]);
        assert!(inner.is_empty());
    }

    #[test]
    fn borrows_the_complete_element_for_signature_input() {
        let encoded = [TAG_SEQUENCE, 0x03, TAG_INTEGER, 0x01, 0x07, 0xff];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_element().expect("valid"), &encoded[..5]);
    }

    #[test]
    fn reports_a_tag_that_does_not_match() {
        let encoded = [TAG_INTEGER, 0x01, 0x05];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_tagged(TAG_SEQUENCE), Err(CodecError::MalformedField));
    }

    #[test]
    fn skips_an_absent_optional_field() {
        let encoded = [TAG_INTEGER, 0x01, 0x05];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_optional(make_context_tag(0, true)).expect("valid"), None);
        assert_eq!(reader.read_tagged(TAG_INTEGER).expect("valid"), &[0x05]);
    }

    #[test]
    fn rejects_the_indefinite_length_form() {
        // 不定長は BER のみで、DER では許されない。
        let encoded = [TAG_SEQUENCE, 0x80, 0x00, 0x00];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_value(), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_length_that_is_not_minimally_encoded() {
        // 長形式で 5 を表すのは非最短。
        let encoded = [TAG_INTEGER, 0x81, 0x05, 1, 2, 3, 4, 5];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_value(), Err(CodecError::MalformedField));

        // 先行ゼロ付きの長形式も非最短。
        let encoded = [TAG_INTEGER, 0x82, 0x00, 0x80];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_value(), Err(CodecError::MalformedField));
    }

    #[test]
    fn reports_a_length_that_runs_past_the_input() {
        let encoded = [TAG_INTEGER, 0x05, 0x01];
        let mut reader = DerReader::new(&encoded);
        assert_eq!(reader.read_value(), Err(CodecError::UnexpectedEnd));
    }

    #[test]
    fn strips_the_unused_bit_count_from_a_bit_string() {
        assert_eq!(read_bit_string(&[0x00, 0xde, 0xad]).expect("valid"), &[0xde, 0xad]);
        assert_eq!(read_bit_string(&[0x03, 0xde]), Err(CodecError::MalformedField));
        assert_eq!(read_bit_string(&[]), Err(CodecError::UnexpectedEnd));
    }

    #[test]
    fn strips_the_sign_padding_from_an_unsigned_integer() {
        // 0x00 は正の数であることを示すパディング。
        assert_eq!(read_unsigned_integer(&[0x00, 0xff, 0x01]).expect("valid"), &[0xff, 0x01]);
        // 最上位ビットが立っていなければパディングは付かない。
        assert_eq!(read_unsigned_integer(&[0x7f, 0x01]).expect("valid"), &[0x7f, 0x01]);
        // 値そのものが 0。
        assert_eq!(read_unsigned_integer(&[0x00]).expect("valid"), &[0x00]);
    }

    #[test]
    fn rejects_a_negative_integer_where_unsigned_is_required() {
        assert_eq!(read_unsigned_integer(&[0x80, 0x01]), Err(CodecError::MalformedField));
        assert_eq!(read_unsigned_integer(&[]), Err(CodecError::MalformedField));
    }

    #[test]
    fn builds_context_tags_for_both_forms() {
        // [0] EXPLICIT は構造型、[2] IMPLICIT IA5String は基本型。
        assert_eq!(make_context_tag(0, true), 0xa0);
        assert_eq!(make_context_tag(3, true), 0xa3);
        assert_eq!(make_context_tag(2, false), 0x82);
    }
}
