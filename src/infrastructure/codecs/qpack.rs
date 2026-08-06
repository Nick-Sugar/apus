//! QPACK (RFC 9204) のうち、動的テーブルを使わない範囲。
//!
//! WebTransport の拡張 CONNECT に必要なのは静的テーブル参照とリテラルだけなので、
//! 動的テーブル (エンコーダ／デコーダストリーム) は実装しない。挿入数 0 の
//! フィールドセクションだけを扱うため、ヘッダブロックがブロックされることもない。
//!
//! # 制限
//!
//! ハフマン符号化された文字列は復号できず [`CodecError::UnsupportedHuffman`] を返す。
//! 送信側は常に非ハフマンで符号化する (RFC 7541 §5.2 でどちらも許されている)。
//! 応答の `:status` は静的テーブル参照で送られるのが一般的なため、実用上の
//! 支障は少ないが、任意のヘッダを読む用途には足りない。

use crate::domain::errors::CodecError;
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// 本実装が参照する静的テーブルの範囲 (RFC 9204 Appendix A の先頭 31 件)。
const STATIC_TABLE: [(&str, &str); 31] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
];

/// 静的テーブルの索引。
pub mod static_indexes {
    /// `:authority` (値は空)。
    pub const AUTHORITY: u64 = 0;
    /// `:path: /`。
    pub const PATH_ROOT: u64 = 1;
    /// `:method: CONNECT`。
    pub const METHOD_CONNECT: u64 = 15;
    /// `:scheme: http`。
    pub const SCHEME_HTTP: u64 = 22;
    /// `:scheme: https`。
    pub const SCHEME_HTTPS: u64 = 23;
    /// `:status: 200`。
    pub const STATUS_200: u64 = 25;
}

/// 復号したフィールド行。名前と値は入力または静的テーブルを借用する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FieldLine<'a> {
    /// フィールド名 (小文字)。
    pub name: &'a [u8],
    /// フィールド値。
    pub value: &'a [u8],
}

/// 静的テーブルの索引から `(名前, 値)` を引く。
pub fn find_static_entry(index: u64) -> Option<(&'static str, &'static str)> {
    STATIC_TABLE.get(usize::try_from(index).ok()?).copied()
}

/// 名前と値の組に完全一致する静的テーブル索引を探す。
pub fn find_static_index(name: &str, value: &str) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .position(|(entry_name, entry_value)| *entry_name == name && *entry_value == value)
        .map(|position| position as u64)
}

/// 名前だけが一致する静的テーブル索引を探す。
pub fn find_static_name_index(name: &str) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .position(|(entry_name, _)| *entry_name == name)
        .map(|position| position as u64)
}

/// フィールドセクションの前置部を書く。
///
/// 動的テーブルを使わないため、必須挿入数もデルタベースも 0 になる。
pub fn encode_section_prefix(writer: &mut Writer<'_>) -> Result<(), CodecError> {
    writer.write_u8(0)?;
    writer.write_u8(0)
}

/// フィールドセクションの前置部を読み飛ばす。
///
/// 必須挿入数が 0 でないブロックは動的テーブルを要求するため受け付けない。
pub fn decode_section_prefix(reader: &mut Reader<'_>) -> Result<(), CodecError> {
    let (required_insert_count, _) = decode_prefixed_integer(reader, 8)?;
    if required_insert_count != 0 {
        return Err(CodecError::MalformedField);
    }
    decode_prefixed_integer(reader, 7)?;
    Ok(())
}

/// 静的テーブルを索引で参照するフィールド行を書く。
pub fn encode_indexed_field(index: u64, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    // パターン `1` + T=1 (静的) + 6 ビット前置整数。
    encode_prefixed_integer(writer, 0b1100_0000, 6, index)
}

/// 静的テーブルの名前を参照し、値をリテラルで書く。
pub fn encode_named_field(
    name_index: u64,
    value: &str,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    // パターン `01` + N=0 + T=1 (静的) + 4 ビット前置整数。
    encode_prefixed_integer(writer, 0b0101_0000, 4, name_index)?;
    encode_string(value, writer)
}

/// 名前も値もリテラルで書く。
pub fn encode_literal_field(
    name: &str,
    value: &str,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    // パターン `001` + N=0 + H=0 + 3 ビット前置整数 (名前長)。
    encode_prefixed_integer(writer, 0b0010_0000, 3, name.len() as u64)?;
    writer.write_bytes(name.as_bytes())?;
    encode_string(value, writer)
}

/// 文字列リテラルを書く。ハフマン符号化は行わない。
fn encode_string(value: &str, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    encode_prefixed_integer(writer, 0, 7, value.len() as u64)?;
    writer.write_bytes(value.as_bytes())
}

/// N ビット前置整数を書く (RFC 7541 §5.1)。
///
/// `flags` は前置バイトの上位ビットに載せるパターン。
fn encode_prefixed_integer(
    writer: &mut Writer<'_>,
    flags: u8,
    prefix_bits: u32,
    value: u64,
) -> Result<(), CodecError> {
    let ceiling = (1u64 << prefix_bits) - 1;
    if value < ceiling {
        return writer.write_u8(flags | value as u8);
    }
    writer.write_u8(flags | ceiling as u8)?;
    let mut remainder = value - ceiling;
    while remainder >= 128 {
        writer.write_u8((remainder % 128) as u8 | 0x80)?;
        remainder /= 128;
    }
    writer.write_u8(remainder as u8)
}

/// N ビット前置整数を読み、値と前置バイトを返す。
fn decode_prefixed_integer(
    reader: &mut Reader<'_>,
    prefix_bits: u32,
) -> Result<(u64, u8), CodecError> {
    let first_byte = reader.read_u8()?;
    let ceiling = (1u64 << prefix_bits) - 1;
    let prefix = u64::from(first_byte) & ceiling;
    if prefix < ceiling {
        return Ok((prefix, first_byte));
    }
    let mut value = ceiling;
    let mut shift = 0u32;
    loop {
        let byte = reader.read_u8()?;
        value = value
            .checked_add(u64::from(byte & 0x7f) << shift)
            .ok_or(CodecError::VarIntOverflow)?;
        if byte & 0x80 == 0 {
            return Ok((value, first_byte));
        }
        shift += 7;
        if shift > 56 {
            return Err(CodecError::VarIntOverflow);
        }
    }
}

/// 文字列リテラルを読む。ハフマン符号化されていれば拒否する。
fn decode_string<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], CodecError> {
    let (len, first_byte) = decode_prefixed_integer(reader, 7)?;
    if first_byte & 0x80 != 0 {
        return Err(CodecError::UnsupportedHuffman);
    }
    let len = usize::try_from(len).map_err(|_| CodecError::UnexpectedEnd)?;
    reader.read_bytes(len)
}

/// フィールド行を 1 つ復号する。
pub fn decode_field_line<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let pattern = reader.peek_u8()?;
    if pattern & 0b1000_0000 != 0 {
        return decode_indexed_field(reader);
    }
    if pattern & 0b1100_0000 == 0b0100_0000 {
        return decode_named_field(reader);
    }
    if pattern & 0b1110_0000 == 0b0010_0000 {
        return decode_literal_field(reader);
    }
    // `0001xxxx` は後置ベース索引付きの表現で、動的テーブルを前提とする。
    Err(CodecError::MalformedField)
}

/// 索引参照のフィールド行を読む。
fn decode_indexed_field<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let (index, first_byte) = decode_prefixed_integer(reader, 6)?;
    if first_byte & 0b0100_0000 == 0 {
        // T=0 は動的テーブル参照。
        return Err(CodecError::MalformedField);
    }
    let (name, value) = find_static_entry(index).ok_or(CodecError::MalformedField)?;
    Ok(FieldLine { name: name.as_bytes(), value: value.as_bytes() })
}

/// 名前参照 + 値リテラルのフィールド行を読む。
fn decode_named_field<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let (index, first_byte) = decode_prefixed_integer(reader, 4)?;
    if first_byte & 0b0001_0000 == 0 {
        return Err(CodecError::MalformedField);
    }
    let (name, _) = find_static_entry(index).ok_or(CodecError::MalformedField)?;
    Ok(FieldLine { name: name.as_bytes(), value: decode_string(reader)? })
}

/// 名前も値もリテラルのフィールド行を読む。
fn decode_literal_field<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let (name_len, first_byte) = decode_prefixed_integer(reader, 3)?;
    if first_byte & 0b0000_1000 != 0 {
        return Err(CodecError::UnsupportedHuffman);
    }
    let name_len = usize::try_from(name_len).map_err(|_| CodecError::UnexpectedEnd)?;
    let name = reader.read_bytes(name_len)?;
    Ok(FieldLine { name, value: decode_string(reader)? })
}

/// フィールドセクション全体を順に取り出す走査子。
#[derive(Clone, Debug)]
pub struct FieldIterator<'a> {
    reader: Reader<'a>,
}

impl<'a> FieldIterator<'a> {
    /// 前置部を読み飛ばしてから走査を始める。
    pub fn new(block: &'a [u8]) -> Result<Self, CodecError> {
        let mut reader = Reader::new(block);
        decode_section_prefix(&mut reader)?;
        Ok(Self { reader })
    }
}

impl<'a> Iterator for FieldIterator<'a> {
    type Item = Result<FieldLine<'a>, CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        Some(decode_field_line(&mut self.reader))
    }
}

/// フィールドセクションから `:status` を取り出す。
pub fn find_status(block: &[u8]) -> Result<u16, CodecError> {
    for line in FieldIterator::new(block)? {
        let line = line?;
        if line.name != b":status" {
            continue;
        }
        let text = core::str::from_utf8(line.value).map_err(|_| CodecError::MalformedField)?;
        return text.parse().map_err(|_| CodecError::MalformedField);
    }
    Err(CodecError::MalformedField)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_an_indexed_field() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_indexed_field(static_indexes::METHOD_CONNECT, &mut writer).expect("room");
        let written = writer.to_position();

        let lines: Vec<FieldLine<'_>> = FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| line.expect("valid line"))
            .collect();
        assert_eq!(lines, vec![FieldLine { name: b":method", value: b"CONNECT" }]);
    }

    #[test]
    fn round_trips_a_name_referenced_field() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_named_field(static_indexes::AUTHORITY, "example.com:4433", &mut writer)
            .expect("room");
        let written = writer.to_position();

        let lines: Vec<FieldLine<'_>> = FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| line.expect("valid line"))
            .collect();
        assert_eq!(lines, vec![FieldLine { name: b":authority", value: b"example.com:4433" }]);
    }

    #[test]
    fn round_trips_a_fully_literal_field() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_literal_field(":protocol", "webtransport", &mut writer).expect("room");
        let written = writer.to_position();

        let lines: Vec<FieldLine<'_>> = FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| line.expect("valid line"))
            .collect();
        assert_eq!(lines, vec![FieldLine { name: b":protocol", value: b"webtransport" }]);
    }

    #[test]
    fn round_trips_a_full_extended_connect_request() {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_indexed_field(static_indexes::METHOD_CONNECT, &mut writer).expect("room");
        encode_indexed_field(static_indexes::SCHEME_HTTPS, &mut writer).expect("room");
        encode_named_field(static_indexes::AUTHORITY, "example.com:4433", &mut writer)
            .expect("room");
        encode_named_field(static_indexes::PATH_ROOT, "/counter", &mut writer).expect("room");
        encode_literal_field(":protocol", "webtransport", &mut writer).expect("room");
        encode_literal_field("origin", "https://example.com", &mut writer).expect("room");
        let written = writer.to_position();

        let lines: Vec<(String, String)> = FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| {
                let line = line.expect("valid line");
                (
                    String::from_utf8(line.name.to_vec()).expect("utf8"),
                    String::from_utf8(line.value.to_vec()).expect("utf8"),
                )
            })
            .collect();
        assert_eq!(
            lines,
            vec![
                (":method".into(), "CONNECT".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "example.com:4433".into()),
                (":path".into(), "/counter".into()),
                (":protocol".into(), "webtransport".into()),
                ("origin".into(), "https://example.com".into()),
            ]
        );
    }

    #[test]
    fn reads_a_status_sent_as_a_static_reference() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_indexed_field(static_indexes::STATUS_200, &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(find_status(&buffer[..written]).expect("has status"), 200);
    }

    #[test]
    fn reads_a_status_sent_as_a_literal_value() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_named_field(static_indexes::STATUS_200, "404", &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(find_status(&buffer[..written]).expect("has status"), 404);
    }

    #[test]
    fn reports_a_field_section_without_a_status() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_literal_field("server", "rustport", &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(find_status(&buffer[..written]), Err(CodecError::MalformedField));
    }

    #[test]
    fn round_trips_prefixed_integers_across_the_continuation_boundary() {
        for prefix_bits in [3u32, 4, 6, 7, 8] {
            for value in [0u64, 1, 6, 7, 14, 15, 30, 31, 62, 63, 126, 127, 1337, 100_000] {
                let mut buffer = [0u8; 16];
                let mut writer = Writer::new(&mut buffer);
                encode_prefixed_integer(&mut writer, 0, prefix_bits, value).expect("room");
                let written = writer.to_position();

                let mut reader = Reader::new(&buffer[..written]);
                let (decoded, _) =
                    decode_prefixed_integer(&mut reader, prefix_bits).expect("valid");
                assert_eq!(decoded, value, "prefix_bits={prefix_bits} value={value}");
                assert!(reader.is_empty(), "prefix_bits={prefix_bits} value={value}");
            }
        }
    }

    #[test]
    fn reports_a_huffman_coded_value_as_unsupported() {
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        // 名前参照 + ハフマンフラグ付きの値。
        writer.write_u8(0b0101_0000).expect("room");
        writer.write_u8(0x83).expect("room");
        writer.write_bytes(&[0x00, 0x00, 0x00]).expect("room");
        let written = writer.to_position();

        let mut lines = FieldIterator::new(&buffer[..written]).expect("valid prefix");
        assert_eq!(lines.next(), Some(Err(CodecError::UnsupportedHuffman)));
    }

    #[test]
    fn rejects_a_block_that_requires_the_dynamic_table() {
        // 必須挿入数が 0 でないブロックは受け付けない。
        let block = [0x01u8, 0x00];
        let mut reader = Reader::new(&block);
        assert_eq!(decode_section_prefix(&mut reader), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_dynamic_table_reference() {
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        // `1` + T=0 → 動的テーブル参照。
        writer.write_u8(0b1000_0001).expect("room");
        let written = writer.to_position();

        let mut lines = FieldIterator::new(&buffer[..written]).expect("valid prefix");
        assert_eq!(lines.next(), Some(Err(CodecError::MalformedField)));
    }

    #[test]
    fn finds_static_indexes_by_name_and_value() {
        assert_eq!(find_static_index(":method", "CONNECT"), Some(15));
        assert_eq!(find_static_index(":scheme", "https"), Some(23));
        assert_eq!(find_static_name_index(":authority"), Some(0));
        assert_eq!(find_static_index(":method", "TRACE"), None);
    }
}
