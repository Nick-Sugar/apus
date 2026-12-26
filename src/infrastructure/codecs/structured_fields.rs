//! Structured Field Values (RFC 9651) のうち、WebTransport のプロトコル交渉
//! (draft-ietf-webtrans-http3-16 §3.3) に要るぶんだけ。
//!
//! `WT-Available-Protocols` は List、`WT-Protocol` は Item で、どちらも「値として
//! 正しいのは String だけ」と定められている。同節:
//!
//! > Any value type other than String MUST be treated as an error that causes
//! > the entire field to be ignored as recommended in \[FIELDS\] ... parameters
//! > MUST be ignored.
//!
//! したがって読む側の答えは 2 通りしかない。全メンバーが String の値か、
//! 「フィールドごと無視」か。String 以外のメンバーは型を解くまでもなく無視が
//! 決まるので、Inner List もメンバーとしての他の型も解かない。
//!
//! **パラメータだけは全型を解く。** 中身は捨てるが、値は任意の bare item でよく
//! (RFC 9651 §3.1.2)、構文として壊れていればフィールドごと無視しなければならない
//! (同 §4.2)。読み飛ばしで済ませると、壊れた値を通してしまう。
//!
//! 文字列の中身の規則 (`accepts_string_byte`) は読む側と書く側で共有する。
//! 2 つ書くと必ずずれる。

use crate::domain::errors::CodecError;

/// String の中に素で置ける文字か (RFC 9651 §3.3.3)。
///
/// `unescaped = %x20-21 / %x23-24 / %x26-5B / %x5D-7E` に `"%"` を足したもの。
/// `"` と `\` はエスケープして置く。それ以外 (制御文字、0x7F 以上) は置けない。
/// 書く側 (`serialize_string`) と読む側 (`Cursor::parse_string`) の両方がここを通る。
const fn accepts_string_byte(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e)
}

/// 文字列の並びを List として書く (RFC 9651 §4.1.1、§4.1.6)。
///
/// 区切りは `", "`。置けない文字を含むメンバーがあれば失敗する。空の並びは空の
/// 値になるが、RFC 9651 §3.1 は空の List を送らずフィールドごと省くよう求めるので、
/// 呼び出し側で省くこと。
pub fn serialize_string_list(values: &[&str]) -> Result<String, CodecError> {
    let mut output = String::new();
    for (position, value) in values.iter().enumerate() {
        if position > 0 {
            output.push_str(", ");
        }
        serialize_string(value, &mut output)?;
    }
    Ok(output)
}

/// 文字列 1 つを Item として書く (RFC 9651 §4.1.3、§4.1.6)。
pub fn serialize_string_item(value: &str) -> Result<String, CodecError> {
    let mut output = String::new();
    serialize_string(value, &mut output)?;
    Ok(output)
}

/// String を 1 つ書き足す (RFC 9651 §4.1.6)。
fn serialize_string(value: &str, output: &mut String) -> Result<(), CodecError> {
    if !value.bytes().all(accepts_string_byte) {
        return Err(CodecError::MalformedField);
    }
    output.push('"');
    for character in value.chars() {
        if matches!(character, '"' | '\\') {
            output.push('\\');
        }
        output.push(character);
    }
    output.push('"');
    Ok(())
}

/// String だけからなる List を読む (RFC 9651 §4.2、§4.2.1)。
///
/// 構文が壊れているか、String 以外のメンバーがあれば [`None`] — フィールドごと
/// 無視する。空の値は空の List。パラメータは確かめてから捨てる。
pub fn parse_string_list(input: &[u8]) -> Option<Vec<String>> {
    let mut cursor = Cursor { input, position: 0 };
    cursor.skip_spaces();
    let mut members = Vec::new();
    while !cursor.is_empty() {
        members.push(cursor.parse_string_item()?);
        cursor.skip_optional_whitespace();
        if cursor.is_empty() {
            return Some(members);
        }
        cursor.expect(b',')?;
        cursor.skip_optional_whitespace();
        // 末尾のカンマは不正 (同 §4.2.1 step 2.6)。
        if cursor.is_empty() {
            return None;
        }
    }
    Some(members)
}

/// String の Item を読む (RFC 9651 §4.2、§4.2.3)。
///
/// 構文が壊れているか String でなければ [`None`]。パラメータは確かめてから捨てる。
pub fn parse_string_item(input: &[u8]) -> Option<String> {
    let mut cursor = Cursor { input, position: 0 };
    cursor.skip_spaces();
    let item = cursor.parse_string_item()?;
    cursor.skip_spaces();
    cursor.is_empty().then_some(item)
}

/// 入力を前から読み進める位置。
struct Cursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl Cursor<'_> {
    fn is_empty(&self) -> bool {
        self.position >= self.input.len()
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    /// 1 文字読み進める。入力が尽きていれば [`None`]。
    fn take(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    /// 次の文字が `expected` なら読み進める。違えば [`None`]。
    fn expect(&mut self, expected: u8) -> Option<()> {
        (self.take()? == expected).then_some(())
    }

    /// 条件を満たす間読み進め、読んだ数を返す。
    fn skip_while(&mut self, predicate: impl Fn(u8) -> bool) -> usize {
        let start = self.position;
        while self.peek().is_some_and(&predicate) {
            self.position += 1;
        }
        self.position - start
    }

    /// SP を読み飛ばす (RFC 9651 §4.2 step 2、step 6)。
    fn skip_spaces(&mut self) {
        self.skip_while(|byte| byte == b' ');
    }

    /// OWS (SP と HTAB) を読み飛ばす (RFC 9110 §5.6.3)。
    fn skip_optional_whitespace(&mut self) {
        self.skip_while(|byte| matches!(byte, b' ' | b'\t'));
    }

    /// String の Item を読む。String でなければ [`None`] — 型を解くまでもなく
    /// フィールドごと無視が決まる。
    fn parse_string_item(&mut self) -> Option<String> {
        let value = self.parse_string()?;
        self.skip_parameters()?;
        Some(value)
    }

    /// String を読む (RFC 9651 §4.2.5)。
    fn parse_string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut output = String::new();
        loop {
            match self.take()? {
                b'\\' => {
                    let escaped = self.take()?;
                    if !matches!(escaped, b'"' | b'\\') {
                        return None;
                    }
                    output.push(char::from(escaped));
                }
                b'"' => return Some(output),
                byte if accepts_string_byte(byte) => output.push(char::from(byte)),
                _ => return None,
            }
        }
    }

    /// パラメータを確かめて捨てる (RFC 9651 §4.2.3.2)。
    fn skip_parameters(&mut self) -> Option<()> {
        while self.peek() == Some(b';') {
            self.position += 1;
            self.skip_spaces();
            self.skip_key()?;
            if self.peek() == Some(b'=') {
                self.position += 1;
                self.skip_bare_item()?;
            }
        }
        Some(())
    }

    /// キーを読み飛ばす (RFC 9651 §4.2.3.3)。
    fn skip_key(&mut self) -> Option<()> {
        if !self.peek().is_some_and(|byte| byte.is_ascii_lowercase() || byte == b'*') {
            return None;
        }
        self.skip_while(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'-' | b'.' | b'*')
        });
        Some(())
    }

    /// 任意の型の bare item を確かめて捨てる (RFC 9651 §4.2.3.1)。
    fn skip_bare_item(&mut self) -> Option<()> {
        match self.peek()? {
            b'-' | b'0'..=b'9' => self.skip_number().map(drop),
            b'"' => self.parse_string().map(drop),
            byte if byte.is_ascii_alphabetic() || byte == b'*' => {
                self.position += 1;
                self.skip_while(|byte| is_tchar(byte) || matches!(byte, b':' | b'/'));
                Some(())
            }
            b':' => self.skip_byte_sequence(),
            b'?' => {
                self.position += 1;
                matches!(self.take()?, b'0' | b'1').then_some(())
            }
            b'@' => {
                self.position += 1;
                // 日付は整数に限る (同 §4.2.9 step 4)。
                (!self.skip_number()?).then_some(())
            }
            b'%' => self.skip_display_string(),
            _ => None,
        }
    }

    /// Integer か Decimal を読み飛ばす (RFC 9651 §4.2.4)。Decimal なら [`true`]。
    fn skip_number(&mut self) -> Option<bool> {
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        let integer_digits = self.skip_while(|byte| byte.is_ascii_digit());
        if integer_digits == 0 {
            return None;
        }
        if self.peek() != Some(b'.') {
            return (integer_digits <= 15).then_some(false);
        }
        self.position += 1;
        let fraction_digits = self.skip_while(|byte| byte.is_ascii_digit());
        (integer_digits <= 12 && (1..=3).contains(&fraction_digits)).then_some(true)
    }

    /// Byte Sequence を読み飛ばす (RFC 9651 §4.2.7)。
    ///
    /// 埋め草の `=` が無いこと、埋め草のビットが 0 でないことは許す (同節は
    /// 失敗させないよう求める SHOULD NOT)。base64 として復号できない形は弾く。
    fn skip_byte_sequence(&mut self) -> Option<()> {
        self.expect(b':')?;
        let start = self.position;
        let length = self.skip_while(|byte| byte != b':');
        self.expect(b':')?;
        let content = &self.input[start..start + length];
        let data_len = content.iter().position(|byte| *byte == b'=').unwrap_or(content.len());
        let (data, padding) = content.split_at(data_len);
        let is_base64 = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/');
        if !data.iter().all(is_base64) || !padding.iter().all(|byte| *byte == b'=') {
            return None;
        }
        // 1 文字余る形は 6 ビットしか運ばず、どう埋めても 1 バイトにならない。
        let remainder = data.len() % 4;
        let pads_correctly = padding.is_empty() || (remainder >= 2 && remainder + padding.len() <= 4);
        (remainder != 1 && pads_correctly).then_some(())
    }

    /// Display String を読み飛ばす (RFC 9651 §4.2.10)。
    fn skip_display_string(&mut self) -> Option<()> {
        self.expect(b'%')?;
        self.expect(b'"')?;
        let mut bytes = Vec::new();
        loop {
            match self.take()? {
                b'"' => return core::str::from_utf8(&bytes).is_ok().then_some(()),
                b'%' => {
                    let high = decode_lowercase_hex(self.take()?)?;
                    let low = decode_lowercase_hex(self.take()?)?;
                    bytes.push((high << 4) | low);
                }
                byte if accepts_string_byte(byte) => bytes.push(byte),
                _ => return None,
            }
        }
    }
}

/// 小文字の 16 進数字を 1 つ読む (RFC 9651 §4.2.10 step 4.3.2)。
const fn decode_lowercase_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// RFC 9110 §5.6.2 の `tchar` か。Token は大文字を含んでよい。
const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_list(input: &str) -> Option<Vec<String>> {
        parse_string_list(input.as_bytes())
    }

    #[test]
    fn reads_a_list_of_strings_in_order() {
        assert_eq!(parse_list(r#""a", "b","c""#), Some(vec!["a".into(), "b".into(), "c".into()]));
    }

    #[test]
    fn reads_an_empty_value_as_an_empty_list() {
        assert_eq!(parse_list(""), Some(Vec::new()));
        assert_eq!(parse_list("   "), Some(Vec::new()));
    }

    #[test]
    fn unescapes_quotes_and_backslashes() {
        assert_eq!(parse_list(r#""a\"b\\c""#), Some(vec![r#"a"b\c"#.into()]));
    }

    #[test]
    fn rejects_escapes_other_than_quote_and_backslash() {
        assert_eq!(parse_list(r#""a\nb""#), None);
        assert_eq!(parse_list(r#""a\"#), None);
    }

    #[test]
    fn rejects_characters_a_string_cannot_hold() {
        assert_eq!(parse_string_list(b"\"a\tb\""), None);
        assert_eq!(parse_string_list(b"\"a\x7fb\""), None);
        assert_eq!(parse_string_list("\"caf\u{e9}\"".as_bytes()), None);
    }

    #[test]
    fn keeps_percent_inside_a_string() {
        // `%` は ABNF で unescaped とは別に足されている (RFC 9651 §3.3.3)。
        assert_eq!(parse_list(r#""100%""#), Some(vec!["100%".into()]));
    }

    #[test]
    fn allows_tabs_and_spaces_around_commas() {
        assert_eq!(parse_list("\"a\" \t,\t \"b\""), Some(vec!["a".into(), "b".into()]));
    }

    #[test]
    fn allows_leading_and_trailing_spaces_but_not_tabs() {
        assert_eq!(parse_list(" \"a\" "), Some(vec!["a".into()]));
        // 先頭で捨てるのは SP だけ (RFC 9651 §4.2 step 2)。
        assert_eq!(parse_list("\t\"a\""), None);
    }

    #[test]
    fn rejects_a_trailing_comma() {
        assert_eq!(parse_list(r#""a","#), None);
        assert_eq!(parse_list(r#""a", "#), None);
    }

    #[test]
    fn rejects_an_empty_member() {
        assert_eq!(parse_list(r#""a",,"b""#), None);
        assert_eq!(parse_list(r#","a""#), None);
    }

    #[test]
    fn rejects_members_without_a_separator() {
        assert_eq!(parse_list(r#""a" "b""#), None);
    }

    #[test]
    fn ignores_the_whole_field_when_any_member_is_not_a_string() {
        // draft-ietf-webtrans-http3-16 §3.3: String 以外が 1 つでもあればフィールドごと無視。
        for hostile in [r#""a", b"#, r#""a", 1"#, r#""a", ("b")"#, r#""a", ?1"#, r#""a", :YQ==:"#] {
            assert_eq!(parse_list(hostile), None, "{hostile:?} must be ignored");
        }
    }

    #[test]
    fn skips_parameters_of_every_type() {
        let input = r#""a";p;q=1;r=-1.5;s="x";t=tok/x:y;u=:YQ==:;v=?0;w=@1;x=%"caf%c3%a9", "b"; *k"#;
        assert_eq!(parse_list(input), Some(vec!["a".into(), "b".into()]));
    }

    #[test]
    fn ignores_the_whole_field_when_a_parameter_is_malformed() {
        for hostile in [
            r#""a";"#,
            r#""a";P=1"#,
            r#""a";1=1"#,
            r#""a";p="#,
            r#""a";p=1.2345"#,
            r#""a";p=1."#,
            r#""a";p=1234567890123456"#,
            r#""a";p=1234567890123.1"#,
            r#""a";p=:Y:"#,
            r#""a";p=:YQ=Q:"#,
            r#""a";p=:YWJj=:"#,
            r#""a";p=:YQ"#,
            r#""a";p=?2"#,
            r#""a";p=@1.5"#,
            r#""a";p=%"%C3%A9""#,
            r#""a";p=%"%ff""#,
            r#""a";p=%"x"#,
            r#""a";p=$"#,
        ] {
            assert_eq!(parse_list(hostile), None, "{hostile:?} must be ignored");
        }
    }

    #[test]
    fn accepts_the_integer_and_decimal_limits() {
        assert!(parse_list(r#""a";p=123456789012345"#).is_some());
        assert!(parse_list(r#""a";p=123456789012.123"#).is_some());
    }

    #[test]
    fn accepts_base64_without_padding() {
        // RFC 9651 §4.2.7: 埋め草が無くても失敗させない (SHOULD NOT)。
        assert!(parse_list(r#""a";p=:YQ:"#).is_some());
        assert!(parse_list(r#""a";p=:YWI:"#).is_some());
        assert!(parse_list(r#""a";p=::"#).is_some());
    }

    #[test]
    fn reads_a_single_string_item() {
        assert_eq!(parse_string_item(br#""echo";v=1"#), Some("echo".into()));
        assert_eq!(parse_string_item(br#" "echo" "#), Some("echo".into()));
    }

    #[test]
    fn rejects_an_item_that_is_a_list_or_not_a_string() {
        assert_eq!(parse_string_item(br#""a", "b""#), None);
        assert_eq!(parse_string_item(b"echo"), None);
        assert_eq!(parse_string_item(b""), None);
    }

    #[test]
    fn serializes_a_list_that_reads_back_the_same() {
        let values = ["echo", r#"q"uote"#, r"back\slash", ""];
        let serialized = serialize_string_list(&values).expect("serializable");
        assert_eq!(serialized, r#""echo", "q\"uote", "back\\slash", """#);
        let parsed = parse_string_list(serialized.as_bytes()).expect("parsable");
        assert_eq!(parsed, values);
    }

    #[test]
    fn serializes_an_item() {
        assert_eq!(serialize_string_item("echo").expect("serializable"), r#""echo""#);
    }

    #[test]
    fn refuses_to_serialize_what_a_string_cannot_hold() {
        for hostile in ["a\nb", "a\tb", "caf\u{e9}", "\x7f"] {
            assert!(serialize_string_list(&[hostile]).is_err(), "{hostile:?}");
            assert!(serialize_string_item(hostile).is_err(), "{hostile:?}");
        }
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    proptest::proptest! {
        #[test]
        fn parses_any_bytes_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..128)) {
            let _ = parse_string_list(&bytes);
            let _ = parse_string_item(&bytes);
        }

        #[test]
        fn round_trips_a_string_list(values in proptest::collection::vec("[ -~]{0,16}", 0..6)) {
            // sf-string に入るのは印字可能な ASCII だけ (RFC 9651 §3.3.3)。
            let borrowed: Vec<&str> = values.iter().map(String::as_str).collect();
            let serialized = serialize_string_list(&borrowed).expect("printable ASCII");
            proptest::prop_assert_eq!(parse_string_list(serialized.as_bytes()), Some(values));
        }
    }
}
