//! QPACK (RFC 9204) のうち、静的テーブルだけで準拠する範囲。
//!
//! 動的テーブルは送る側も受ける側も持たない。`QPACK_MAX_TABLE_CAPACITY` と
//! `QPACK_BLOCKED_STREAMS` をどちらも 0 で通知する (`open_sessions`) ので、相手も
//! 動的テーブルを使えず (§3.2.3)、ヘッダブロックが挿入待ちでブロックすることもない。
//! 理由は CLAUDE.md の「QPACK は静的テーブルだけで準拠する」。
//!
//! 受け手として要るものは揃えてある。静的テーブル全 99 件、フィールド行の全表現
//! (動的テーブルを指すものは誤りとして見分ける)、前置整数、文字列リテラル、
//! 相手のエンコーダ／デコーダストリームの判定。誤りは RFC の定める単位で
//! [`CodecError::QpackInvalidReference`] (接続) と [`CodecError::QpackDecompression`]
//! (ストリーム) に分けて返す。
//!
//! ハフマン符号は [`huffman_codes`] で扱う。送信は短くなるときだけハフマンにし、
//! 受信はどちらも読める。

use crate::domain::errors::CodecError;
use crate::infrastructure::codecs::buffers::{Reader, Writer};
use crate::infrastructure::codecs::huffman_codes;
use std::borrow::Cow;

/// 静的テーブル (RFC 9204 Appendix A)。全 99 件、索引は 0〜98。
///
/// **受け手は全件を読めなければならない。** 符号化に使うのは一部でも、相手は
/// どの索引で送ってもよく、静的テーブルは SETTINGS で絞れない。以前は 41 件
/// だけ持ち、知らない索引を名前のない項目として読み飛ばしていた。
///
/// 表は RFC の XML 版から機械的に起こし、テキスト版と空白を除いて突き合わせた。
/// **手で写さない** — 大きな表は要約や写しで壊れる (CLAUDE.md)。索引を明記した
/// 組で持ち、位置と索引の一致を下の `const` で確かめる。行が抜けても重なっても
/// ずれて落ちる。
const STATIC_TABLE: [(u64, &str, &str); 99] = [
    (0, ":authority", ""),
    (1, ":path", "/"),
    (2, "age", "0"),
    (3, "content-disposition", ""),
    (4, "content-length", "0"),
    (5, "cookie", ""),
    (6, "date", ""),
    (7, "etag", ""),
    (8, "if-modified-since", ""),
    (9, "if-none-match", ""),
    (10, "last-modified", ""),
    (11, "link", ""),
    (12, "location", ""),
    (13, "referer", ""),
    (14, "set-cookie", ""),
    (15, ":method", "CONNECT"),
    (16, ":method", "DELETE"),
    (17, ":method", "GET"),
    (18, ":method", "HEAD"),
    (19, ":method", "OPTIONS"),
    (20, ":method", "POST"),
    (21, ":method", "PUT"),
    (22, ":scheme", "http"),
    (23, ":scheme", "https"),
    (24, ":status", "103"),
    (25, ":status", "200"),
    (26, ":status", "304"),
    (27, ":status", "404"),
    (28, ":status", "503"),
    (29, "accept", "*/*"),
    (30, "accept", "application/dns-message"),
    (31, "accept-encoding", "gzip, deflate, br"),
    (32, "accept-ranges", "bytes"),
    (33, "access-control-allow-headers", "cache-control"),
    (34, "access-control-allow-headers", "content-type"),
    (35, "access-control-allow-origin", "*"),
    (36, "cache-control", "max-age=0"),
    (37, "cache-control", "max-age=2592000"),
    (38, "cache-control", "max-age=604800"),
    (39, "cache-control", "no-cache"),
    (40, "cache-control", "no-store"),
    (41, "cache-control", "public, max-age=31536000"),
    (42, "content-encoding", "br"),
    (43, "content-encoding", "gzip"),
    (44, "content-type", "application/dns-message"),
    (45, "content-type", "application/javascript"),
    (46, "content-type", "application/json"),
    (47, "content-type", "application/x-www-form-urlencoded"),
    (48, "content-type", "image/gif"),
    (49, "content-type", "image/jpeg"),
    (50, "content-type", "image/png"),
    (51, "content-type", "text/css"),
    (52, "content-type", "text/html; charset=utf-8"),
    (53, "content-type", "text/plain"),
    (54, "content-type", "text/plain;charset=utf-8"),
    (55, "range", "bytes=0-"),
    (56, "strict-transport-security", "max-age=31536000"),
    (57, "strict-transport-security", "max-age=31536000; includesubdomains"),
    (58, "strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    (59, "vary", "accept-encoding"),
    (60, "vary", "origin"),
    (61, "x-content-type-options", "nosniff"),
    (62, "x-xss-protection", "1; mode=block"),
    (63, ":status", "100"),
    (64, ":status", "204"),
    (65, ":status", "206"),
    (66, ":status", "302"),
    (67, ":status", "400"),
    (68, ":status", "403"),
    (69, ":status", "421"),
    (70, ":status", "425"),
    (71, ":status", "500"),
    (72, "accept-language", ""),
    (73, "access-control-allow-credentials", "FALSE"),
    (74, "access-control-allow-credentials", "TRUE"),
    (75, "access-control-allow-headers", "*"),
    (76, "access-control-allow-methods", "get"),
    (77, "access-control-allow-methods", "get, post, options"),
    (78, "access-control-allow-methods", "options"),
    (79, "access-control-expose-headers", "content-length"),
    (80, "access-control-request-headers", "content-type"),
    (81, "access-control-request-method", "get"),
    (82, "access-control-request-method", "post"),
    (83, "alt-svc", "clear"),
    (84, "authorization", ""),
    (85, "content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    (86, "early-data", "1"),
    (87, "expect-ct", ""),
    (88, "forwarded", ""),
    (89, "if-range", ""),
    (90, "origin", ""),
    (91, "purpose", "prefetch"),
    (92, "server", ""),
    (93, "timing-allow-origin", "*"),
    (94, "upgrade-insecure-requests", "1"),
    (95, "user-agent", ""),
    (96, "x-forwarded-for", ""),
    (97, "x-frame-options", "deny"),
    (98, "x-frame-options", "sameorigin"),
];

// 索引が位置と一致すること。行の脱落・重複・入れ替わりはここで落ちる。
const _: () = {
    let mut position = 0;
    while position < STATIC_TABLE.len() {
        assert!(STATIC_TABLE[position].0 == position as u64, "索引は 0 から連番");
        position += 1;
    }
};

// 疑似ヘッダの件数が RFC 9204 Appendix A と一致すること (0、1、15〜28、63〜71)。
const _: () = {
    let mut index = 0;
    let mut found = 0;
    while index < STATIC_TABLE.len() {
        if STATIC_TABLE[index].1.as_bytes()[0] == b':' {
            found += 1;
        }
        index += 1;
    }
    assert!(found == 25, "0, 1, 15..=28, 63..=71 で 25 件");
};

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

/// 復号したフィールド行。
///
/// 名前と値は [`Cow`]。非ハフマンなら入力か静的テーブルを借用し、ハフマンだった
/// ものだけ復号後のバイト列を所有する。ブラウザは値をハフマンで送ってくるため、
/// 借用だけで済ませることはできない。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FieldLine<'a> {
    /// フィールド名 (小文字)。
    pub name: Cow<'a, [u8]>,
    /// フィールド値。
    pub value: Cow<'a, [u8]>,
}

/// 静的テーブルの索引から `(名前, 値)` を引く。範囲外 (99 以上) なら [`None`]。
pub fn find_static_entry(index: u64) -> Option<(&'static str, &'static str)> {
    let position = usize::try_from(index).ok()?;
    STATIC_TABLE.get(position).map(|(_, name, value)| (*name, *value))
}

/// 名前と値の組に完全一致する静的テーブル索引を探す。
pub fn find_static_index(name: &str, value: &str) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .find(|(_, entry_name, entry_value)| *entry_name == name && *entry_value == value)
        .map(|(index, _, _)| *index)
}

/// 名前だけが一致する静的テーブル索引を探す。
pub fn find_static_name_index(name: &str) -> Option<u64> {
    STATIC_TABLE
        .iter()
        .find(|(_, entry_name, _)| *entry_name == name)
        .map(|(index, _, _)| *index)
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
/// - **Required Insert Count は 0 だけ。** 容量 0 では MaxEntries が 0 なので、
///   0 以外はどの値も「適合した符号化器が作れない値」(RFC 9204 §4.5.1.1)。
///   [`CodecError::QpackInvalidReference`] (接続エラー)。
/// - **Sign が 1 なら不正。** §4.5.1.2 は「Required Insert Count が Delta Base 以下で
///   Sign が 1」を不正とする。Required Insert Count が 0 なら必ず当てはまる。
///   接続エラーとは定められていないので [`CodecError::QpackDecompression`]。
pub fn decode_section_prefix(reader: &mut Reader<'_>) -> Result<(), CodecError> {
    let (required_insert_count, _) = decode_prefixed_integer(reader, 8)?;
    if required_insert_count != 0 {
        return Err(CodecError::QpackInvalidReference);
    }
    let (_, first_byte) = decode_prefixed_integer(reader, 7)?;
    if first_byte & 0b1000_0000 != 0 {
        return Err(CodecError::QpackDecompression);
    }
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
///
/// 名前は [`accepts_field_name`] を通す。読む側で弾いている形を書く側で作れる
/// ままにしない。
pub fn encode_literal_field(
    name: &str,
    value: &str,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    if !accepts_field_name(name.as_bytes()) {
        return Err(CodecError::MalformedField);
    }
    // パターン `001` + N=0 + H + 3 ビット前置整数 (名前長)。
    write_literal(name.as_bytes(), 0b0010_0000, 0b0010_1000, 3, writer)?;
    encode_string(value, writer)
}

/// 文字列リテラルを書く。
///
/// **書く前に値を確かめる。** ここを通るのは `:authority`・`:path`・`origin` で、
/// どれも応用が渡した値。相手から受けたものを転記する使い方もありうるので、
/// 制御文字の載った値をこちらから送り出せる形にはしない。読む側
/// ([`decode_field_line`]) と同じ規則を当てる。
fn encode_string(value: &str, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    if !accepts_field_value(value.as_bytes()) {
        return Err(CodecError::MalformedField);
    }
    write_literal(value.as_bytes(), 0, 0x80, 7, writer)
}

/// バイト列をリテラルとして書く。短くなるときだけハフマンにする。
///
/// `plain_flags` と `huffman_flags` は前置バイトの上位ビットに載せるパターンで、
/// 後者は H ビットを立てたもの。
fn write_literal(
    plain: &[u8],
    plain_flags: u8,
    huffman_flags: u8,
    prefix_bits: u32,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    let huffman_len = huffman_codes::measure_encoded_len(plain);
    if huffman_len >= plain.len() {
        encode_prefixed_integer(writer, plain_flags, prefix_bits, plain.len() as u64)?;
        return writer.write_bytes(plain);
    }
    // 符号化してからでないと長さが書けない。ヘッダはセッション確立時に 1 度しか
    // 組み立てないので、ここでの確保は割に合う。
    let mut encoded = Vec::with_capacity(huffman_len);
    huffman_codes::encode(plain, &mut encoded);
    encode_prefixed_integer(writer, huffman_flags, prefix_bits, encoded.len() as u64)?;
    writer.write_bytes(&encoded)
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

/// 文字列リテラルを読む。ハフマン符号化されていれば復号する。
fn decode_string<'a>(reader: &mut Reader<'a>) -> Result<Cow<'a, [u8]>, CodecError> {
    let (len, first_byte) = decode_prefixed_integer(reader, 7)?;
    read_literal(reader, len, first_byte & 0x80 != 0)
}

/// 長さぶんを読み、必要ならハフマン復号する。
fn read_literal<'a>(
    reader: &mut Reader<'a>,
    len: u64,
    is_huffman: bool,
) -> Result<Cow<'a, [u8]>, CodecError> {
    let len = usize::try_from(len).map_err(|_| CodecError::UnexpectedEnd)?;
    let raw = reader.read_bytes(len)?;
    if !is_huffman {
        return Ok(Cow::Borrowed(raw));
    }
    // ハフマンは最短 5 ビット/文字なので、復号後は最大で入力の 8/5 倍強になる。
    //
    // **見積もりは飽和で計算する。** ここまで来た `len` は実際に読めたバイト数
    // なので入力の大きさに縛られるが、[`FieldIterator`] は公開 API で、渡される
    // ブロックの大きさは呼び出し側が決める。32 ビット標的で 512 MiB を超える
    // ブロックを渡されると `len * 8` が溢れ、debug ビルドではそこで panic する。
    // 見積もりを外しても伸ばせばよいだけなので、飽和させて先へ進む。
    let mut decoded = Vec::with_capacity(len.saturating_mul(8) / 5 + 1);
    // 壊れたハフマン符号 (EOS を含む、詰め物が 7 ビットを超える、1 で埋まって
    // いない。RFC 7541 §5.2) はフィールドセクションを解けないということ。
    huffman_codes::decode(raw, &mut decoded).map_err(|_| CodecError::QpackDecompression)?;
    Ok(Cow::Owned(decoded))
}

/// フィールド行を 1 つ復号する。
///
/// **値も名前と同じ場所で確かめる。** 名前だけをここで閉じて値を呼び出し側に
/// 任せると、値を見ない読み手が 1 つできた時点で漏れる。実際に応答側
/// ([`find_status`]) がそうで、`:status` 以外の値は誰も確かめないまま通っていた。
/// [`FieldLine`] は公開 API なので、これで中継を書く利用者にも同じ穴が渡る。
pub fn decode_field_line<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let line = read_field_line(reader).map_err(classify_decoding_error)?;
    if !accepts_field_value(line.value.as_ref()) {
        return Err(CodecError::MalformedField);
    }
    Ok(line)
}

/// 表現の種類を見分けて 1 行読む。値の検査は [`decode_field_line`] が行う。
fn read_field_line<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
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
    // 残る `0001xxxx` (後置ベース索引) と `0000xxxx` (後置ベース名前参照) は
    // 動的テーブルの参照。Required Insert Count が 0 なので、どの絶対索引も
    // それ以上になる (RFC 9204 §2.2.3)。
    Err(CodecError::QpackInvalidReference)
}

/// 静的テーブルの項目を引く。範囲外は誤り。
///
/// RFC 9204 §3.1: 不正な静的テーブル索引は `QPACK_DECOMPRESSION_FAILED` の
/// 接続エラーとして扱わなければならない (MUST)。
fn read_static_entry(index: u64) -> Result<(&'static str, &'static str), CodecError> {
    find_static_entry(index).ok_or(CodecError::QpackInvalidReference)
}

/// 索引参照のフィールド行を読む。
fn decode_indexed_field<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let (index, first_byte) = decode_prefixed_integer(reader, 6)?;
    if first_byte & 0b0100_0000 == 0 {
        // T=0 は動的テーブル参照。Required Insert Count 0 では必ず範囲外 (§2.2.3)。
        return Err(CodecError::QpackInvalidReference);
    }
    let (name, value) = read_static_entry(index)?;
    Ok(FieldLine {
        name: Cow::Borrowed(name.as_bytes()),
        value: Cow::Borrowed(value.as_bytes()),
    })
}

/// 名前参照 + 値リテラルのフィールド行を読む。
fn decode_named_field<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let (index, first_byte) = decode_prefixed_integer(reader, 4)?;
    if first_byte & 0b0001_0000 == 0 {
        // T=0 は動的テーブルの名前参照 (§2.2.3)。
        return Err(CodecError::QpackInvalidReference);
    }
    // N ビット (`0b0010_0000`) は中継が再符号化するときの指示 (§4.5.4)。
    // 本クレートは再符号化しないので見ない。
    let (name, _) = read_static_entry(index)?;
    let value = decode_string(reader)?;
    Ok(FieldLine { name: Cow::Borrowed(name.as_bytes()), value })
}

/// 名前も値もリテラルのフィールド行を読む。
fn decode_literal_field<'a>(reader: &mut Reader<'a>) -> Result<FieldLine<'a>, CodecError> {
    let (name_len, first_byte) = decode_prefixed_integer(reader, 3)?;
    let name = read_literal(reader, name_len, first_byte & 0b0000_1000 != 0)?;
    if !accepts_field_name(name.as_ref()) {
        return Err(CodecError::MalformedField);
    }
    Ok(FieldLine { name, value: decode_string(reader)? })
}

/// フィールド名として通してよいバイトだけかを確かめる。
///
/// RFC 9110 §5.6.2 の `tchar` に限る。大文字は RFC 9114 §4.2.2 が不正な
/// メッセージとして扱うことを求めるので除く。空の名前も通さない。
///
/// 「制御文字でなければよい」では緩い。空白や `(),/;<=>?@[\]{}"`、非 ASCII が
/// 通ってしまう。CR/LF が無いのでログ注入や応答分割にはならないが、
/// [`FieldLine`] は公開 API なので、これで中継を書く利用者には smuggling の
/// 余地が残る。ここで閉じておく。
///
/// 先頭の `:` だけは別扱い。疑似ヘッダの印で、`tchar` ではない。
pub fn accepts_field_name(name: &[u8]) -> bool {
    let body = name.strip_prefix(b":").unwrap_or(name);
    !body.is_empty() && body.iter().all(|byte| is_tchar(*byte))
}

/// フィールド値として通してよい中身かを確かめる。
///
/// 2 つ見る。
///
/// **制御文字を含まないこと。** RFC 9114 §4.1.2 は「フィールド名や値に不正な
/// 文字を含む」ものを不正なメッセージに数える。改行や NUL を通すと、受け取った
/// `:path` や `origin` をそのまま記録した応用でログ注入が成立する。値の**途中**の
/// 水平タブは許す。
///
/// **前後に空白を持たないこと。** RFC 9110 §5.5 の ABNF は
/// `field-content = field-vchar [ 1*( SP / HTAB / field-vchar ) field-vchar ]` で、
/// 前後が空白の値はそもそも field-value として成り立たない。同節は
/// 「フィールド値は前後の空白を含まない。ある版の HTTP がそれを許す場合、
/// 解析側は評価の前に取り除かなければならない」と述べる。
///
/// **ここでは取り除かずに弾く。** RFC 9114 §4.1.2 は空白を明示的に挙げて
/// いないので、これは要求より厳しい。理由は、取り除く実装と取り除かない実装で
/// 同じバイト列の意味が変わるため。`origin` を照合する側と中継する側で判断が
/// 割れる余地を残さない。黙って書き換えて渡すより、受け取らないほうがよい。
///
/// 空の値は通す。RFC 9110 §5.5 は空の field-value を認めていて、静的テーブルの
/// `:authority` や `origin` の値がそれ。UTF-8 かどうかは見ない。obs-text
/// (0x80 以上) は field-vchar に含まれるので、文字列として要る呼び出し側が
/// 別に確かめる。
pub fn accepts_field_value(value: &[u8]) -> bool {
    if matches!(value.first(), Some(b' ' | b'\t')) || matches!(value.last(), Some(b' ' | b'\t')) {
        return false;
    }
    !value.iter().any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
}

/// RFC 9110 §5.6.2 の `tchar` かを判定する。大文字は除く。
const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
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
        decode_section_prefix(&mut reader).map_err(classify_decoding_error)?;
        Ok(Self { reader })
    }
}

/// 下の層の失敗を、QPACK の言葉に直す。
///
/// フィールドセクションの途中で尽きた、整数が溢れた、はどれも「解けなかった」
/// (RFC 9204 §6、§7.4)。参照の誤り ([`CodecError::QpackInvalidReference`]) と
/// 名前・値の形の誤り ([`CodecError::MalformedField`]、HTTP のメッセージの誤り)
/// はそのまま通す。
fn classify_decoding_error(error: CodecError) -> CodecError {
    match error {
        CodecError::UnexpectedEnd | CodecError::VarIntOverflow => CodecError::QpackDecompression,
        other => other,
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

/// 相手のエンコーダストリームに届いたバイト列を確かめる (RFC 9204 §4.3)。
///
/// 容量 0 を通知しているので、正当なのは「容量を 0 にする」(Set Dynamic Table
/// Capacity、`001` + 5 ビット前置整数で値 0) だけ。値 0 は 1 バイト `0x20` にしか
/// 表せない (前置部が 31 未満なら続きは無い) ので、バイトごとに見れば足り、
/// 読み取りの切れ目をまたぐ状態も要らない。
///
/// - `001xxxxx` で 0 以外: 通知した上限を超える容量 (§4.3.1 の MUST)。
/// - `1xxxxxxx` 名前参照つき挿入、`01xxxxxx` 名前リテラルつき挿入: 容量 0 の表には
///   どの項目も収まらない (項目の大きさは最低 32、§3.2.1)。
/// - `000xxxxx` 複製: 複製する項目が 1 つも無い (§2.2.3、§4.3.4)。
///
/// どれも `QPACK_ENCODER_STREAM_ERROR` の接続エラー。**`0x20` を弾かない** 理由は
/// CLAUDE.md の「ブラウザ相互運用」— 実測した Chromium は容量 0 の相手にも送る。
pub fn inspect_encoder_instructions(bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.iter().all(|byte| *byte == SET_ZERO_CAPACITY) {
        return Ok(());
    }
    Err(CodecError::MalformedField)
}

/// 動的テーブルの容量を 0 にする命令 (RFC 9204 §4.3.1)。
const SET_ZERO_CAPACITY: u8 = 0b0010_0000;

/// 相手のデコーダストリームを確かめる (RFC 9204 §4.4)。読み取りの切れ目を
/// またいで命令を組み立てるので、ストリームごとに 1 つ持つ。
///
/// こちらは動的テーブルに何も入れず、どのフィールドセクションも Required Insert
/// Count 0 で送る。正当なのは Stream Cancellation だけ。
///
/// - `1xxxxxxx` Section Acknowledgment: 0 でない Required Insert Count のセクションを
///   1 つも送っていないので、§4.4.1 の MUST で `QPACK_DECODER_STREAM_ERROR`。
/// - `00xxxxxx` Insert Count Increment: 何も挿入していないので、増分 0 でも 1 以上でも
///   §4.4.3 の MUST で同じ。
/// - `01xxxxxx` Stream Cancellation: 相手がストリームを捨てれば正当に届く (§4.4.2)。
///   ストリーム ID は 6 ビット前置整数で、続きのバイトをまたぎうる。
#[derive(Debug, Default)]
pub struct DecoderInstructionInspector {
    /// Stream Cancellation の前置整数の続きを読んだバイト数。命令の外なら [`None`]。
    continuation: Option<u32>,
}

/// 前置整数の続きとして受け付けるバイト数。62 ビットは 9 バイトに収まる。
/// これを超える長さは §7.4 の「解ける上限を超えた値」。
const MAX_INTEGER_CONTINUATION: u32 = 9;

impl DecoderInstructionInspector {
    /// 届いたバイト列を確かめる。違反があれば [`CodecError::MalformedField`]。
    pub fn inspect(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        for byte in bytes {
            self.continuation = match self.continuation {
                Some(read) if read >= MAX_INTEGER_CONTINUATION => {
                    return Err(CodecError::VarIntOverflow);
                }
                Some(read) => (byte & 0x80 != 0).then_some(read + 1),
                None if byte & 0b1100_0000 != 0b0100_0000 => {
                    return Err(CodecError::MalformedField);
                }
                None => (byte & 0b0011_1111 == 0b0011_1111).then_some(0),
            };
        }
        Ok(())
    }
}

/// フィールドセクションから `:status` を取り出す。
///
/// **検証は要求側と揃える。** 応答だけ緩いと、厳密に解く中継とこちらで同じ
/// バイト列の意味が変わる。要求側の判定は
/// [`crate::infrastructure::http3::connect_requests`] にあり、違反はいずれも
/// `H3_MESSAGE_ERROR` (RFC 9114 §4.1.2)。
///
/// - **`:status` は 1 つだけ** (§4.3.1)。最初だけ見て残りを読み飛ばすと、
///   `:status: 200` の後ろに `:status: 403` を載せた応答で、こちらだけが
///   セッションを確立したと考える。
/// - **疑似ヘッダは通常フィールドより前** (§4.3.4)。
/// - **応答で定義されている疑似ヘッダは `:status` だけ** (§4.3.3)。要求側で
///   `:status` を弾いているのと対で、応答側でも要求用の疑似ヘッダを通さない。
///
/// 名前が引けない静的索引は空の名前になるので、通常フィールドとして数える。
/// 要求側 (`parse_connect_request`) と同じ扱い。名前と値の中身は
/// [`decode_field_line`] が通り道で確かめている。
pub fn find_status(block: &[u8]) -> Result<u16, CodecError> {
    let mut status = None;
    let mut seen_regular = false;
    for line in FieldIterator::new(block)? {
        let line = line?;
        let name = line.name.as_ref();
        if !name.starts_with(b":") {
            seen_regular = true;
            continue;
        }
        if seen_regular || name != b":status" || status.is_some() {
            return Err(CodecError::MalformedField);
        }
        status = Some(read_status_value(line.value.as_ref())?);
    }
    status.ok_or(CodecError::MalformedField)
}

/// `:status` の値を読む。
///
/// RFC 9114 §4.1.2 は 3 桁の数字を要求する。`str::parse` に任せると符号や
/// 空白の付いた値を通してしまい、厳密に解く中継と解釈が割れる。
///
/// 3 桁でも 100〜599 の外は不正 (RFC 9110 §15)。`000` や `999` を通さない。
fn read_status_value(value: &[u8]) -> Result<u16, CodecError> {
    let digits: [u8; 3] = value.try_into().map_err(|_| CodecError::MalformedField)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(CodecError::MalformedField);
    }
    let status = digits.iter().fold(0u16, |status, digit| status * 10 + u16::from(digit - b'0'));
    if !(100..=599).contains(&status) {
        return Err(CodecError::MalformedField);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// フィールドセクションを `(名前, 値)` の並びへ展開する。
    fn read_pairs(block: &[u8]) -> Vec<(String, String)> {
        FieldIterator::new(block)
            .expect("valid prefix")
            .map(|line| {
                let line = line.expect("valid line");
                (
                    String::from_utf8(line.name.to_vec()).expect("utf8"),
                    String::from_utf8(line.value.to_vec()).expect("utf8"),
                )
            })
            .collect()
    }

    #[test]
    fn round_trips_an_indexed_field() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_indexed_field(static_indexes::METHOD_CONNECT, &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(
            read_pairs(&buffer[..written]),
            vec![(":method".to_string(), "CONNECT".to_string())]
        );
    }

    #[test]
    fn round_trips_a_name_referenced_field() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_named_field(static_indexes::AUTHORITY, "example.com:4433", &mut writer)
            .expect("room");
        let written = writer.to_position();

        assert_eq!(
            read_pairs(&buffer[..written]),
            vec![(":authority".to_string(), "example.com:4433".to_string())]
        );
    }

    #[test]
    fn round_trips_a_fully_literal_field() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_literal_field(":protocol", "webtransport", &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(
            read_pairs(&buffer[..written]),
            vec![(":protocol".to_string(), "webtransport".to_string())]
        );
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
    fn rejects_a_response_that_carries_two_statuses() {
        // RFC 9114 §4.3.1。最初だけ見て残りを読み飛ばすと、`:status: 200` の
        // 後ろに拒否を載せた応答で、こちらだけが確立したと考える。
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_indexed_field(static_indexes::STATUS_200, &mut writer).expect("room");
        encode_named_field(static_indexes::STATUS_200, "403", &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(find_status(&buffer[..written]), Err(CodecError::MalformedField));
    }

    /// 前置部 + 生のフィールド行を並べたセクションを組み立てる。
    ///
    /// **敵の入力を符号化器で作らない。** 符号化器が書けないものを相手は書ける。
    /// 通してしまう形を符号化器で組むと、符号化器を厳しくした時点でその組み合わせを
    /// 表現するテストが黙って消える。
    fn build_raw_section(lines: &[(&str, &str)]) -> Vec<u8> {
        let mut block = vec![0x00, 0x00];
        for (name, value) in lines {
            // `001` + N=0 + H=0 + 3 ビット前置整数 (名前長)。
            push_prefixed_integer(&mut block, 0b0010_0000, 3, name.len());
            block.extend_from_slice(name.as_bytes());
            // H=0 + 7 ビット前置整数 (値長)。
            push_prefixed_integer(&mut block, 0, 7, value.len());
            block.extend_from_slice(value.as_bytes());
        }
        block
    }

    /// N ビット前置整数を書く (RFC 7541 §5.1)。
    fn push_prefixed_integer(block: &mut Vec<u8>, flags: u8, prefix_bits: u32, value: usize) {
        let ceiling = (1usize << prefix_bits) - 1;
        if value < ceiling {
            block.push(flags | value as u8);
            return;
        }
        block.push(flags | ceiling as u8);
        let mut remainder = value - ceiling;
        while remainder >= 128 {
            block.push((remainder % 128) as u8 | 0x80);
            remainder /= 128;
        }
        block.push(remainder as u8);
    }

    #[test]
    fn reads_a_status_out_of_a_hand_built_section() {
        // 生の組み立てが正しいことを先に固定する。これが崩れていると、下の
        // 「弾く」試験が理由の違うところで通ってしまう。
        let block = build_raw_section(&[(":status", "200"), ("server", "example")]);
        assert_eq!(find_status(&block).expect("has status"), 200);
    }

    #[test]
    fn rejects_a_response_pseudo_header_after_a_regular_field() {
        // RFC 9114 §4.3.4。要求側だけで見ていた並び順を応答側にも当てる。
        let block = build_raw_section(&[("server", "example"), (":status", "200")]);
        assert_eq!(find_status(&block), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_response_carrying_a_request_pseudo_header() {
        // RFC 9114 §4.3.3。応答で定義されている疑似ヘッダは `:status` だけ。
        for smuggled in [":method", ":path", ":authority", ":made-up"] {
            let block = build_raw_section(&[(":status", "200"), (smuggled, "x")]);
            assert_eq!(
                find_status(&block),
                Err(CodecError::MalformedField),
                "{smuggled} must not ride along in a response"
            );
        }
    }

    #[test]
    fn rejects_a_response_field_value_carrying_control_characters() {
        // RFC 9114 §4.1.2。応答側は `:status` しか使わないので、値を見ていな
        // かった。`FieldLine` は公開 API なので、中継を書く利用者にそのまま渡る。
        for hostile in ["a\nb", "a\r\nb", "a\0b", "a\x7fb", " a", "a\t"] {
            let block = build_raw_section(&[(":status", "200"), ("x-note", hostile)]);
            assert_eq!(
                find_status(&block),
                Err(CodecError::MalformedField),
                "{hostile:?} must not decode"
            );
        }
    }

    #[test]
    fn keeps_accepting_the_whitespace_a_value_may_contain() {
        // 値の途中の空白は field-content に含まれる (RFC 9110 §5.5)。弾きすぎない。
        assert!(accepts_field_value(b"a\tb"));
        assert!(accepts_field_value(b"a b"));
        assert!(accepts_field_value(b""));
        // obs-text は field-vchar。UTF-8 の判定は文字列が要る側でやる。
        assert!(accepts_field_value(&[0xc3, 0xa9]));
        assert!(!accepts_field_value(b" a"));
        assert!(!accepts_field_value(b"a "));
        assert!(!accepts_field_value(b" "));
    }

    #[test]
    fn refuses_to_encode_a_value_it_would_refuse_to_decode() {
        // 読む側で弾いている形を書く側で作れるままにしない。応用が渡す
        // `:path` や `origin` は、相手から受けた値の転記でありうる。
        let mut buffer = [0u8; 64];
        for hostile in ["/echo\nInjected: yes", "/echo\0", " /echo", "/echo\t"] {
            let mut writer = Writer::new(&mut buffer);
            assert_eq!(
                encode_named_field(static_indexes::PATH_ROOT, hostile, &mut writer),
                Err(CodecError::MalformedField),
                "{hostile:?} must not be written"
            );
            let mut writer = Writer::new(&mut buffer);
            assert_eq!(
                encode_literal_field("origin", hostile, &mut writer),
                Err(CodecError::MalformedField),
                "{hostile:?} must not be written"
            );
        }
    }

    #[test]
    fn refuses_to_encode_a_field_name_it_would_refuse_to_decode() {
        // 大文字は RFC 9114 §4.2.2。空白入りは RFC 9110 §5.6.2 の `tchar` 外。
        let mut buffer = [0u8; 64];
        for hostile in ["Origin", "ori gin", "origin:", ""] {
            let mut writer = Writer::new(&mut buffer);
            assert_eq!(
                encode_literal_field(hostile, "value", &mut writer),
                Err(CodecError::MalformedField),
                "{hostile:?} must not be written"
            );
        }
    }

    #[test]
    fn reports_a_field_section_without_a_status() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_literal_field("server", "apus", &mut writer).expect("room");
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
    fn chooses_huffman_when_it_is_shorter_and_reads_it_back() {
        // "www.example.com" はハフマンで 12 バイト、そのままだと 15 バイト。
        // ブラウザが送ってくる形と同じで、H ビットが立つ。
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_named_field(static_indexes::AUTHORITY, "www.example.com", &mut writer)
            .expect("room");
        let written = writer.to_position();

        // 前置部 2 バイトの後が名前参照、その次が値リテラルの先頭バイト。
        assert_eq!(buffer[2], 0b0101_0000, "name reference to static index 0");
        assert_eq!(buffer[3], 0x80 | 12, "huffman flag set with length 12");

        assert_eq!(
            read_pairs(&buffer[..written]),
            vec![(":authority".to_string(), "www.example.com".to_string())]
        );
    }

    #[test]
    fn leaves_a_value_plain_when_huffman_would_not_help() {
        // 3 桁の状態コードはハフマンでも縮まないので、そのまま書く。
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_named_field(static_indexes::STATUS_200, "404", &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(buffer[3] & 0x80, 0, "huffman flag must stay clear");
        assert_eq!(find_status(&buffer[..written]).expect("has status"), 404);
    }

    #[test]
    fn reads_a_huffman_coded_field_name() {
        // 名前もハフマンで来ることがある。":protocol" は 9 バイトが 7 バイトになる。
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_literal_field(":protocol", "webtransport", &mut writer).expect("room");
        let written = writer.to_position();

        assert_eq!(buffer[2] & 0b0000_1000, 0b0000_1000, "name carries the huffman flag");
        assert_eq!(
            read_pairs(&buffer[..written]),
            vec![(":protocol".to_string(), "webtransport".to_string())]
        );
    }

    #[test]
    fn rejects_a_value_whose_huffman_bits_are_malformed() {
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        // 名前参照 + H=1、中身は 0 埋め。0 の並びはどの記号にもならず、
        // パディングとしても全 1 でないため拒否される。
        writer.write_u8(0b0101_0000).expect("room");
        writer.write_u8(0x83).expect("room");
        writer.write_bytes(&[0x00, 0x00, 0x00]).expect("room");
        let written = writer.to_position();

        let mut lines = FieldIterator::new(&buffer[..written]).expect("valid prefix");
        assert_eq!(lines.next(), Some(Err(CodecError::QpackDecompression)));
    }

    #[test]
    fn rejects_a_block_that_requires_the_dynamic_table() {
        // 必須挿入数が 0 でないブロックは受け付けない。
        let block = [0x01u8, 0x00];
        let mut reader = Reader::new(&block);
        assert_eq!(decode_section_prefix(&mut reader), Err(CodecError::QpackInvalidReference));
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
        assert_eq!(lines.next(), Some(Err(CodecError::QpackInvalidReference)));
    }

    #[test]
    fn finds_static_indexes_by_name_and_value() {
        assert_eq!(find_static_index(":method", "CONNECT"), Some(15));
        assert_eq!(find_static_index(":scheme", "https"), Some(23));
        assert_eq!(find_static_name_index(":authority"), Some(0));
        assert_eq!(find_static_index(":method", "TRACE"), None);
    }

    #[test]
    fn requires_three_digits_for_a_status() {
        // RFC 9114 §4.1.2 は 3 桁の数字を要求する。`str::parse` に任せると
        // 符号付きや空白入りが通り、厳密に解く中継と解釈が割れる。
        assert_eq!(read_status_value(b"200"), Ok(200));
        assert_eq!(read_status_value(b"503"), Ok(503));
        assert_eq!(read_status_value(b"100"), Ok(100));

        assert_eq!(read_status_value(b"+20"), Err(CodecError::MalformedField));
        assert_eq!(read_status_value(b" 20"), Err(CodecError::MalformedField));
        assert_eq!(read_status_value(b"20"), Err(CodecError::MalformedField));
        assert_eq!(read_status_value(b"2000"), Err(CodecError::MalformedField));
        assert_eq!(read_status_value(b""), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_status_outside_the_range_http_defines() {
        // RFC 9110 §15。3 桁の数字でも 100〜599 の外は状態コードではない。
        assert_eq!(read_status_value(b"599"), Ok(599));
        for invalid in [&b"000"[..], b"099", b"600", b"999"] {
            assert_eq!(
                read_status_value(invalid),
                Err(CodecError::MalformedField),
                "{:?} must not be a status",
                String::from_utf8_lossy(invalid)
            );
        }
    }

    #[test]
    fn rejects_a_prefixed_integer_that_overflows() {
        // 前置部 2 バイトの後、6 ビット前置が全 1 で継続バイトが尽きない。
        let mut block = vec![0x00u8, 0x00, 0xff];
        block.extend_from_slice(&[0xff; 10]);
        let mut lines = FieldIterator::new(&block).expect("valid prefix");
        assert_eq!(lines.next(), Some(Err(CodecError::QpackDecompression)));
    }

    #[test]
    fn accepts_the_last_static_index_and_rejects_the_one_past_it() {
        // RFC 9204 §3.1。表は 0〜98 の 99 件で、99 以上は
        // QPACK_DECOMPRESSION_FAILED の接続エラー。98 は `x-frame-options: sameorigin`。
        // 索引参照: `1` + T=1 + 6 ビット前置整数 (63 + 35 = 98、63 + 36 = 99)。
        let indexed = |continuation: u8| vec![0x00, 0x00, 0b1111_1111, continuation];
        let valid = indexed(35);
        let line = FieldIterator::new(&valid)
            .expect("valid prefix")
            .next()
            .expect("one line")
            .expect("index 98 is valid");
        assert_eq!(line.name.as_ref(), b"x-frame-options");
        assert_eq!(line.value.as_ref(), b"sameorigin");
        assert_eq!(
            FieldIterator::new(&indexed(36)).expect("valid prefix").next(),
            Some(Err(CodecError::QpackInvalidReference))
        );

        // 名前参照: `01` + N=0 + T=1 + 4 ビット前置整数 (15 + 83 = 98)、値は "x"。
        let named = |continuation: u8| vec![0x00, 0x00, 0b0101_1111, continuation, 0x01, b'x'];
        let valid = named(83);
        let line = FieldIterator::new(&valid)
            .expect("valid prefix")
            .next()
            .expect("one line")
            .expect("index 98 is valid");
        assert_eq!(line.name.as_ref(), b"x-frame-options");
        assert_eq!(line.value.as_ref(), b"x");
        assert_eq!(
            FieldIterator::new(&named(84)).expect("valid prefix").next(),
            Some(Err(CodecError::QpackInvalidReference))
        );
    }

    #[test]
    fn names_every_pseudo_header_the_static_table_carries() {
        // 名前が引けない疑似ヘッダは通常フィールドとして数えられ、要求に
        // `:status` が載っていても定義済みかどうかの判定を素通りする。
        for index in [0, 1, 15, 21, 22, 23, 24, 28, 63, 67, 71] {
            let (name, _) = find_static_entry(index).expect("a pseudo-header entry");
            assert!(name.starts_with(':'), "index {index} must resolve to a pseudo-header");
        }
        assert_eq!(find_static_entry(63), Some((":status", "100")));
        assert_eq!(find_static_entry(71), Some((":status", "500")));
    }

    #[test]
    fn limits_field_names_to_tchar() {
        // RFC 9110 §5.6.2。「制御文字でなければよい」だと空白や区切り記号が通り、
        // `FieldLine` で中継を書く利用者に smuggling の余地が残る。
        assert!(accepts_field_name(b"content-length"));
        assert!(accepts_field_name(b"x-custom.name_1"));
        assert!(accepts_field_name(b":method"), "the pseudo-header colon is allowed");

        assert!(!accepts_field_name(b""), "an empty name is not a name");
        assert!(!accepts_field_name(b":"), "a bare colon has no name after it");
        assert!(!accepts_field_name(b"has space"));
        assert!(!accepts_field_name(b"has;semicolon"));
        assert!(!accepts_field_name(b"has(paren)"));
        assert!(!accepts_field_name(b"has/slash"));
        assert!(!accepts_field_name(b"Uppercase"), "RFC 9114 4.2.2");
        assert!(!accepts_field_name(&[0xc3, 0xa9]), "non-ascii");
    }

    #[test]
    fn rejects_a_literal_field_whose_name_is_not_tchar() {
        // 符号化器は同じ規則で名前を弾くので、組み立てには使えない。相手も
        // 使わない。
        let block = build_raw_section(&[("bad name", "value")]);
        let mut lines = FieldIterator::new(&block).expect("valid prefix");
        assert_eq!(lines.next(), Some(Err(CodecError::MalformedField)));
    }

    #[test]
    fn knows_the_static_index_browsers_use_for_origin() {
        // ブラウザは `origin` をリテラルではなく索引 90 で送る。実測で確かめた
        // 唯一の 31 番以降の項目。無いと拡張 CONNECT がまるごと読めない。
        assert_eq!(find_static_name_index("origin"), Some(90));
        assert_eq!(find_static_entry(90), Some(("origin", "")));
    }

    #[test]
    fn reads_every_static_index_by_name() {
        // 受け手は全 99 件を読めなければならない。符号化に使わない項目
        // (95 は `user-agent`) も名前つきで返す。
        for index in 0..99u64 {
            let mut buffer = [0u8; 16];
            let mut writer = Writer::new(&mut buffer);
            encode_section_prefix(&mut writer).expect("room");
            encode_indexed_field(index, &mut writer).expect("room");
            let written = writer.to_position();
            let line = FieldIterator::new(&buffer[..written])
                .expect("valid prefix")
                .next()
                .expect("one line")
                .expect("readable");
            let (name, value) = find_static_entry(index).expect("in the table");
            assert_eq!(line.name.as_ref(), name.as_bytes(), "index {index}");
            assert_eq!(line.value.as_ref(), value.as_bytes(), "index {index}");
        }
        assert_eq!(find_static_entry(95), Some(("user-agent", "")));
        assert_eq!(find_static_entry(99), None);
    }

    /// RFC 9204 Appendix A を起こした表の FNV-1a (索引・名前・値、行末に 0xff)。
    const PINNED_STATIC_TABLE_DIGEST: u64 = 0xdf89_fa5b_4cb8_4e45;

    #[test]
    fn pins_the_static_table_against_rfc_9204() {
        // 起こした表の指紋。行を手で書き換えたら落ちる。直すなら RFC の XML から
        // 起こし直すこと (`STATIC_TABLE` の説明)。
        let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
        for (index, name, value) in STATIC_TABLE {
            for byte in index.to_be_bytes().iter().chain(name.as_bytes()).chain(value.as_bytes()) {
                digest = (digest ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            digest = (digest ^ 0xff).wrapping_mul(0x0000_0100_0000_01b3);
        }
        assert_eq!(digest, PINNED_STATIC_TABLE_DIGEST);
    }

    #[test]
    fn reads_a_named_reference_and_keeps_the_next_line_aligned() {
        // 名前参照は値を読み切ってから次へ進む。読み残すと次の項目の頭がずれる。
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        encode_named_field(95, "Mozilla/5.0", &mut writer).expect("room");
        encode_indexed_field(static_indexes::SCHEME_HTTPS, &mut writer).expect("room");
        let written = writer.to_position();

        let lines: Vec<FieldLine<'_>> = FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| line.expect("readable"))
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].name.as_ref(), b"user-agent");
        assert_eq!(lines[0].value.as_ref(), b"Mozilla/5.0");
        assert_eq!(lines[1].value.as_ref(), b"https");
    }

    // 異常系。RFC 9204 が誤りの単位を分けているので、種類ごとに符号まで固定する。
    // 参照の誤りは接続ごと (QpackInvalidReference)、解けないだけならそのストリーム
    // だけ (QpackDecompression)。

    #[test]
    fn decodes_prefixed_integers_up_to_62_bits() {
        // §4.1.1: 実装は 62 ビットまでの整数を解けなければならない (MUST)。
        for prefix_bits in [3u32, 4, 5, 6, 7, 8] {
            let value = (1u64 << 62) - 1;
            let mut buffer = [0u8; 16];
            let mut writer = Writer::new(&mut buffer);
            encode_prefixed_integer(&mut writer, 0, prefix_bits, value).expect("room");
            let written = writer.to_position();
            let mut reader = Reader::new(&buffer[..written]);
            assert_eq!(decode_prefixed_integer(&mut reader, prefix_bits).map(|(v, _)| v), Ok(value));
        }
    }

    #[test]
    fn rejects_a_static_index_far_beyond_the_table() {
        // 前置整数としては読めても、表には無い (§3.1)。usize に収まらない値も同じ扱い。
        for index in [99u64, 1 << 32, (1 << 62) - 1] {
            let mut buffer = [0u8; 16];
            let mut writer = Writer::new(&mut buffer);
            encode_section_prefix(&mut writer).expect("room");
            encode_indexed_field(index, &mut writer).expect("room");
            let written = writer.to_position();
            assert_eq!(
                FieldIterator::new(&buffer[..written]).expect("valid prefix").next(),
                Some(Err(CodecError::QpackInvalidReference)),
                "index {index}"
            );
        }
    }

    #[test]
    fn rejects_every_representation_that_refers_to_the_dynamic_table() {
        // §2.2.3: Required Insert Count 0 では、どの動的テーブル参照も範囲外。
        let representations: [(&str, &[u8]); 4] = [
            ("indexed, T=0", &[0b1000_0000]),
            ("name reference, T=0", &[0b0100_0000, 0x01, b'x']),
            ("post-base indexed", &[0b0001_0000]),
            ("post-base name reference", &[0b0000_0000, 0x01, b'x']),
        ];
        for (label, representation) in representations {
            let block = [&[0x00u8, 0x00][..], representation].concat();
            assert_eq!(
                FieldIterator::new(&block).expect("valid prefix").next(),
                Some(Err(CodecError::QpackInvalidReference)),
                "{label}"
            );
        }
    }

    #[test]
    fn rejects_a_section_prefix_with_a_negative_base_but_accepts_a_positive_one() {
        // §4.5.1.2: Sign=1 で Required Insert Count が Delta Base 以下なら不正。
        // Required Insert Count 0 なら必ず当てはまる。Sign=0 の Delta Base は
        // 静的テーブルだけなら意味を持たないので通す。
        let mut reader = Reader::new(&[0x00, 0x80]);
        assert_eq!(decode_section_prefix(&mut reader), Err(CodecError::QpackDecompression));
        let mut reader = Reader::new(&[0x00, 0x05]);
        assert_eq!(decode_section_prefix(&mut reader), Ok(()));
    }

    #[test]
    fn reports_every_truncation_as_a_decompression_failure() {
        // §7.4: 途中で尽きたフィールドセクションは、そのストリームだけの誤り。
        // 行の境目で切れたものは、短いが正しいセクションとして読める。
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        let mut boundaries = vec![writer.to_position()];
        encode_indexed_field(static_indexes::METHOD_CONNECT, &mut writer).expect("room");
        boundaries.push(writer.to_position());
        encode_named_field(static_indexes::AUTHORITY, "example.com", &mut writer).expect("room");
        boundaries.push(writer.to_position());
        encode_literal_field("sec-webtransport-http3-draft02", "1", &mut writer).expect("room");
        boundaries.push(writer.to_position());
        // 前置整数の続きを伴う索引 (98)。
        encode_indexed_field(98, &mut writer).expect("room");
        boundaries.push(writer.to_position());
        let written = writer.to_position();

        for cut in 0..written {
            let block = &buffer[..cut];
            let outcome: Result<Vec<FieldLine<'_>>, CodecError> =
                FieldIterator::new(block).and_then(|lines| lines.collect());
            if boundaries.contains(&cut) {
                assert!(outcome.is_ok(), "cut at {cut} is a line boundary");
            } else {
                assert_eq!(outcome.err(), Some(CodecError::QpackDecompression), "cut at {cut}");
            }
        }
    }

    #[test]
    fn classifies_every_broken_huffman_string_as_a_decompression_failure() {
        // RFC 7541 §5.2 の 3 つ。詰め物が 7 ビットを超える (1 で埋めた 1 バイト)、
        // EOS を含む (1 が 30 ビット以上続く)、詰め物が 1 で埋まっていない。
        let broken: [(&str, &[u8]); 3] =
            [("padding over 7 bits", &[0xff]), ("EOS", &[0xff, 0xff, 0xff, 0xff]), ("zero padding", &[0x00])];
        for (label, bits) in broken {
            let mut block = vec![0x00, 0x00, 0b0101_0000, 0x80 | bits.len() as u8];
            block.extend_from_slice(bits);
            assert_eq!(
                FieldIterator::new(&block).expect("valid prefix").next(),
                Some(Err(CodecError::QpackDecompression)),
                "{label}"
            );
        }
    }

    #[test]
    fn keeps_a_malformed_field_name_a_message_error_not_a_decompression_failure() {
        // 名前の形の誤りは HTTP のメッセージの誤り (RFC 9114 §4.1.2、H3_MESSAGE_ERROR)。
        // QPACK としては解けているので、復号の失敗と混ぜない。
        let mut block = vec![0x00, 0x00, 0b0010_0000 | 3];
        block.extend_from_slice(b"Bad");
        block.extend_from_slice(&[0x01, b'x']);
        assert_eq!(
            FieldIterator::new(&block).expect("valid prefix").next(),
            Some(Err(CodecError::MalformedField))
        );
    }

    #[test]
    fn accepts_only_zero_capacity_on_the_encoder_stream() {
        // 容量 0 を通知した相手が送ってよいのは「容量を 0 にする」(0x20) だけ。
        // Chromium は実際に送ってくるので、空や繰り返しも通す。
        for accepted in [&[][..], &[0x20], &[0x20, 0x20]] {
            assert_eq!(inspect_encoder_instructions(accepted), Ok(()), "{accepted:02x?}");
        }
        let refused: [(&str, &[u8]); 7] = [
            // §4.3.1: 通知した上限 (0) を超える容量。
            ("capacity 1", &[0x21]),
            ("capacity 4096 (continuation)", &[0x3f, 0xe1, 0x1f]),
            // §4.3.2: 静的の名前を参照した挿入。容量 0 の表には収まらない。
            ("insert with static name reference", &[0b1100_0000 | 15, 0x01, b'x']),
            ("insert with dynamic name reference", &[0b1000_0000, 0x01, b'x']),
            // §4.3.3: 名前もリテラルの挿入。
            ("insert with literal name", &[0b0100_0001, b'a', 0x01, b'b']),
            // §4.3.4: 複製する項目が無い。
            ("duplicate", &[0x00]),
            ("zero capacity followed by an insert", &[0x20, 0b1100_0000]),
        ];
        for (label, bytes) in refused {
            assert_eq!(inspect_encoder_instructions(bytes), Err(CodecError::MalformedField), "{label}");
        }
    }

    #[test]
    fn accepts_stream_cancellations_split_across_reads() {
        // §4.4.2。6 ビット前置で続きを伴う ID (63 + 0x80 → 2 バイト) を、
        // 1 バイトずつ届けても組み立てられること。
        let mut inspector = DecoderInstructionInspector::default();
        for chunk in [&[0b0100_0101][..], &[0b0111_1111], &[0x80], &[0x01], &[0b0100_0000]] {
            assert_eq!(inspector.inspect(chunk), Ok(()), "{chunk:02x?}");
        }
    }

    #[test]
    fn refuses_decoder_instructions_that_only_a_dynamic_table_explains() {
        // §4.4.1 Section Acknowledgment、§4.4.3 Insert Count Increment (増分 0 も)。
        for (label, bytes) in
            [("section acknowledgment", &[0b1000_0100][..]), ("insert count increment", &[0x01]), ("increment 0", &[0x00])]
        {
            let mut inspector = DecoderInstructionInspector::default();
            assert_eq!(inspector.inspect(bytes), Err(CodecError::MalformedField), "{label}");
        }
        // 取り消しの後ろに続いても同じ。
        let mut inspector = DecoderInstructionInspector::default();
        assert_eq!(inspector.inspect(&[0b0100_0001, 0b1000_0000]), Err(CodecError::MalformedField));
    }

    #[test]
    fn refuses_a_stream_cancellation_whose_integer_never_ends() {
        // §7.4: 解ける上限を超えた整数。続きのバイトは 62 ビットぶん (9 バイト) まで。
        let mut inspector = DecoderInstructionInspector::default();
        assert_eq!(inspector.inspect(&[0b0111_1111]), Ok(()));
        assert_eq!(inspector.inspect(&[0xff; 9]), Ok(()));
        assert_eq!(inspector.inspect(&[0xff]), Err(CodecError::VarIntOverflow));
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    proptest::proptest! {
        #[test]
        fn decodes_any_field_lines_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let mut reader = Reader::new(&bytes);
            while !reader.is_empty() {
                let before = reader.to_position();
                if decode_field_line(&mut reader).is_err() {
                    break;
                }
                proptest::prop_assert!(reader.to_position() > before);
            }
        }

        #[test]
        fn finds_a_status_in_any_block_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let _ = find_status(&bytes);
        }

        #[test]
        fn judges_decoder_instructions_the_same_however_they_are_split(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
            split in 0usize..64,
        ) {
            // 読み取りの切れ目は相手もネットワークも選べる。切れ目で判定が変わると、
            // 同じバイト列が通ったり落ちたりする。
            let whole = DecoderInstructionInspector::default().inspect(&bytes).is_ok();
            let split = split.min(bytes.len());
            let mut inspector = DecoderInstructionInspector::default();
            let parted = inspector.inspect(&bytes[..split]).is_ok()
                && inspector.inspect(&bytes[split..]).is_ok();
            proptest::prop_assert_eq!(whole, parted);
        }
    }
}
