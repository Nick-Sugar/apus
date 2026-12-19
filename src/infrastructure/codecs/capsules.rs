//! Capsule Protocol (RFC 9297 §3.2) と WebTransport のカプセル。
//!
//! カプセルは `型 (i) || 長さ (i) || 値` の並び。CONNECT ストリームの本体は、
//! HTTP Datagram 対応をネゴシエートした時点からカプセル列として解釈される。

use crate::domain::errors::CodecError;
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// カプセル型 (RFC 9297 と draft-ietf-webtrans-http3-16 §5.6、§6、§9.6)。
pub mod capsule_types {
    /// HTTP Datagram をストリーム上で運ぶ (RFC 9297 §3.5)。
    pub const DATAGRAM: u64 = 0x00;
    /// WebTransport セッションの終了通知。
    ///
    /// draft-ietf-webtrans-http3-16 §6 での名前は `WT_CLOSE_SESSION`。値は同じ。
    /// ここの名前は前の版のもので、改名だけのために公開名を変えていない。
    pub const CLOSE_WEBTRANSPORT_SESSION: u64 = 0x2843;
    /// WebTransport セッションの終了予告。
    ///
    /// draft-ietf-webtrans-http3-16 §6 での名前は `WT_DRAIN_SESSION`。値は同じ。
    pub const DRAIN_WEBTRANSPORT_SESSION: u64 = 0x78ae;
    /// セッション全体のデータ量の上限 (draft-ietf-webtrans-http3-16 §5.6.4)。
    pub const WT_MAX_DATA: u64 = 0x190b_4d3d;
    /// 双方向ストリーム数の上限 (同 §5.6.2)。
    pub const WT_MAX_STREAMS_BIDI: u64 = 0x190b_4d3f;
    /// 単方向ストリーム数の上限 (同 §5.6.2)。
    pub const WT_MAX_STREAMS_UNI: u64 = 0x190b_4d40;
    /// データ量の上限で送れなかった (同 §5.6.5)。
    pub const WT_DATA_BLOCKED: u64 = 0x190b_4d41;
    /// 双方向ストリーム数の上限で開けなかった (同 §5.6.3)。
    pub const WT_STREAMS_BLOCKED_BIDI: u64 = 0x190b_4d43;
    /// 単方向ストリーム数の上限で開けなかった (同 §5.6.3)。
    pub const WT_STREAMS_BLOCKED_UNI: u64 = 0x190b_4d44;
    /// ストリーム単位の上限。HTTP/2 版 (draft-ietf-webtrans-http2 §6.6) のもので、
    /// HTTP/3 では**禁止** — 受け取ったらセッションエラー (draft-ietf-webtrans-http3-16
    /// §5.4 の MUST)。ストリーム単位の窓は QUIC が持つ。
    pub const WT_MAX_STREAM_DATA: u64 = 0x190b_4d3e;
    /// ストリーム単位で送れなかった。同じく HTTP/2 版 (同 §6.9) のもので、禁止。
    pub const WT_STREAM_DATA_BLOCKED: u64 = 0x190b_4d42;
}

/// フロー制御のカプセル (draft-ietf-webtrans-http3-16 §5.6 の "flow control capsules")。
///
/// どれも値は可変長整数 1 つ。フロー制御が無効なら受け手は無視する (同 §5.1)。
pub const FLOW_CONTROL_CAPSULE_TYPES: [u64; 6] = [
    capsule_types::WT_MAX_DATA,
    capsule_types::WT_MAX_STREAMS_BIDI,
    capsule_types::WT_MAX_STREAMS_UNI,
    capsule_types::WT_DATA_BLOCKED,
    capsule_types::WT_STREAMS_BLOCKED_BIDI,
    capsule_types::WT_STREAMS_BLOCKED_UNI,
];

/// HTTP/3 で禁止されたカプセル (draft-ietf-webtrans-http3-16 §5.4)。
pub const PROHIBITED_CAPSULE_TYPES: [u64; 2] =
    [capsule_types::WT_MAX_STREAM_DATA, capsule_types::WT_STREAM_DATA_BLOCKED];

/// 終了理由の最大長 (draft-ietf-webtrans-http3-16 §6)。
///
/// 同節は「1024 バイトを超えるか UTF-8 として不正なら、受け手は
/// `H3_MESSAGE_ERROR` でストリームをリセットしなければならない」と述べる。
pub const MAX_CLOSE_REASON_LEN: usize = 1024;

/// セッション終了カプセルの中身。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CloseSession<'a> {
    /// アプリケーション定義の終了コード。
    pub error_code: u32,
    /// UTF-8 の終了理由。
    pub reason: &'a str,
}

/// カプセル。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Capsule<'a> {
    /// DATAGRAM カプセル。
    Datagram {
        /// HTTP Datagram のペイロード (コンテキスト ID を含む)。
        payload: &'a [u8],
    },
    /// CLOSE_WEBTRANSPORT_SESSION。
    CloseSession(CloseSession<'a>),
    /// DRAIN_WEBTRANSPORT_SESSION。値は空。
    DrainSession,
    /// フロー制御のカプセル ([`FLOW_CONTROL_CAPSULE_TYPES`] のどれか)。
    FlowControl {
        /// カプセル型。
        capsule_type: u64,
        /// `Maximum Data` か `Maximum Streams`。
        maximum: u64,
    },
    /// 本実装が解釈しないカプセル。読み飛ばしてよい (RFC 9297 §3.2)。
    Unknown {
        /// カプセル型。
        capsule_type: u64,
        /// 値。
        value: &'a [u8],
    },
}

/// カプセルを 1 つ復号する。
pub fn decode_capsule<'a>(reader: &mut Reader<'a>) -> Result<Capsule<'a>, CodecError> {
    let capsule_type = reader.read_var_int()?.to_u64();
    let value = reader.read_length_prefixed()?;
    match capsule_type {
        capsule_types::DATAGRAM => Ok(Capsule::Datagram { payload: value }),
        capsule_types::CLOSE_WEBTRANSPORT_SESSION => {
            Ok(Capsule::CloseSession(decode_close_session(value)?))
        }
        capsule_types::DRAIN_WEBTRANSPORT_SESSION => {
            if !value.is_empty() {
                return Err(CodecError::MalformedField);
            }
            Ok(Capsule::DrainSession)
        }
        _ if FLOW_CONTROL_CAPSULE_TYPES.contains(&capsule_type) => {
            Ok(Capsule::FlowControl { capsule_type, maximum: decode_flow_control_value(value)? })
        }
        _ => Ok(Capsule::Unknown { capsule_type, value }),
    }
}

/// フロー制御のカプセルの値を読む。可変長整数 1 つで、ちょうど値を埋めること。
///
/// 余りがあるものを通すと、後ろに何を載せても読み手ごとに解釈が割れる。
pub fn decode_flow_control_value(value: &[u8]) -> Result<u64, CodecError> {
    let mut reader = Reader::new(value);
    let maximum = reader.read_var_int()?.to_u64();
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(maximum)
}

/// CLOSE_WEBTRANSPORT_SESSION の値部分を読む。
pub fn decode_close_session(value: &[u8]) -> Result<CloseSession<'_>, CodecError> {
    let mut reader = Reader::new(value);
    let error_code = reader.read_u32()?;
    let reason_bytes = reader.peek_remaining();
    if reason_bytes.len() > MAX_CLOSE_REASON_LEN {
        return Err(CodecError::MalformedField);
    }
    let reason = core::str::from_utf8(reason_bytes).map_err(|_| CodecError::MalformedField)?;
    Ok(CloseSession { error_code, reason })
}

/// カプセルを 1 つ符号化する。
pub fn encode_capsule(capsule: &Capsule<'_>, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    match capsule {
        Capsule::Datagram { payload } => {
            writer.write_var_int_from(capsule_types::DATAGRAM)?;
            writer.write_length_prefixed(payload)
        }
        Capsule::CloseSession(close) => encode_close_session(close, writer),
        Capsule::DrainSession => {
            writer.write_var_int_from(capsule_types::DRAIN_WEBTRANSPORT_SESSION)?;
            writer.write_var_int_from(0)
        }
        Capsule::FlowControl { capsule_type, maximum } => {
            encode_flow_control(*capsule_type, *maximum, writer)
        }
        Capsule::Unknown { capsule_type, value } => {
            writer.write_var_int_from(*capsule_type)?;
            writer.write_length_prefixed(value)
        }
    }
}

/// フロー制御のカプセルを書き出す。
///
/// **型は [`FLOW_CONTROL_CAPSULE_TYPES`] に限る。** 禁止された型
/// ([`PROHIBITED_CAPSULE_TYPES`]) や別の型を同じ形で書けると、受け手に
/// セッションを落とされるものをこちらから送り出せる。
fn encode_flow_control(
    capsule_type: u64,
    maximum: u64,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    if !FLOW_CONTROL_CAPSULE_TYPES.contains(&capsule_type) {
        return Err(CodecError::MalformedField);
    }
    let mut value = [0u8; 8];
    let mut value_writer = Writer::new(&mut value);
    value_writer.write_var_int_from(maximum)?;
    let value_len = value_writer.to_position();
    writer.write_var_int_from(capsule_type)?;
    writer.write_length_prefixed(&value[..value_len])
}

/// CLOSE_WEBTRANSPORT_SESSION を書き出す。
fn encode_close_session(
    close: &CloseSession<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    let reason = close.reason.as_bytes();
    if reason.len() > MAX_CLOSE_REASON_LEN {
        return Err(CodecError::MalformedField);
    }
    writer.write_var_int_from(capsule_types::CLOSE_WEBTRANSPORT_SESSION)?;
    writer.write_var_int_from((4 + reason.len()) as u64)?;
    writer.write_u32(close.error_code)?;
    writer.write_bytes(reason)
}

/// ストリーム上のカプセル列を順に取り出す走査子。
#[derive(Clone, Debug)]
pub struct CapsuleIterator<'a> {
    reader: Reader<'a>,
}

impl<'a> CapsuleIterator<'a> {
    /// カプセル列全体を渡して走査を始める。
    pub const fn new(stream: &'a [u8]) -> Self {
        Self { reader: Reader::new(stream) }
    }

    /// まだ読んでいない部分を返す。カプセルが途中で切れている場合に使う。
    pub fn peek_remaining(&self) -> &'a [u8] {
        self.reader.peek_remaining()
    }
}

impl<'a> Iterator for CapsuleIterator<'a> {
    type Item = Result<Capsule<'a>, CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        Some(decode_capsule(&mut self.reader))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1 つのカプセルを符号化してから復号し直す。
    fn round_trip(capsule: Capsule<'_>) {
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(&capsule, &mut writer).expect("buffer is large enough");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(decode_capsule(&mut reader).expect("valid encoding"), capsule);
        assert!(reader.is_empty());
    }

    #[test]
    fn round_trips_a_datagram_capsule() {
        round_trip(Capsule::Datagram { payload: &[0x04, 0xde, 0xad] });
    }

    #[test]
    fn round_trips_a_close_capsule_with_a_reason() {
        round_trip(Capsule::CloseSession(CloseSession {
            error_code: 42,
            reason: "セッションを終了します",
        }));
    }

    #[test]
    fn round_trips_a_close_capsule_without_a_reason() {
        round_trip(Capsule::CloseSession(CloseSession { error_code: 0, reason: "" }));
    }

    #[test]
    fn round_trips_a_drain_capsule() {
        round_trip(Capsule::DrainSession);
    }

    #[test]
    fn preserves_an_unknown_capsule_for_the_caller_to_skip() {
        round_trip(Capsule::Unknown { capsule_type: 0x1234, value: b"opaque" });
    }

    #[test]
    fn round_trips_every_flow_control_capsule() {
        for capsule_type in FLOW_CONTROL_CAPSULE_TYPES {
            round_trip(Capsule::FlowControl { capsule_type, maximum: 1 << 40 });
        }
    }

    #[test]
    fn pins_the_flow_control_capsule_types_to_the_draft() {
        // draft-ietf-webtrans-http3-16 §9.6 と draft-ietf-webtrans-http2-13 §6.6、§6.9。
        // 連番で 1 つずれやすいので、型ごとに固定する。
        assert_eq!(capsule_types::WT_MAX_DATA, 0x190B_4D3D);
        assert_eq!(capsule_types::WT_MAX_STREAM_DATA, 0x190B_4D3E);
        assert_eq!(capsule_types::WT_MAX_STREAMS_BIDI, 0x190B_4D3F);
        assert_eq!(capsule_types::WT_MAX_STREAMS_UNI, 0x190B_4D40);
        assert_eq!(capsule_types::WT_DATA_BLOCKED, 0x190B_4D41);
        assert_eq!(capsule_types::WT_STREAM_DATA_BLOCKED, 0x190B_4D42);
        assert_eq!(capsule_types::WT_STREAMS_BLOCKED_BIDI, 0x190B_4D43);
        assert_eq!(capsule_types::WT_STREAMS_BLOCKED_UNI, 0x190B_4D44);
    }

    #[test]
    fn rejects_a_flow_control_value_with_trailing_bytes() {
        assert_eq!(decode_flow_control_value(&[0x05, 0x00]), Err(CodecError::MalformedField));
        assert_eq!(decode_flow_control_value(&[]), Err(CodecError::UnexpectedEnd));
        assert_eq!(decode_flow_control_value(&[0x05]), Ok(5));
    }

    #[test]
    fn refuses_to_write_a_prohibited_capsule_in_the_flow_control_shape() {
        let mut buffer = [0u8; 32];
        for capsule_type in PROHIBITED_CAPSULE_TYPES {
            let mut writer = Writer::new(&mut buffer);
            assert_eq!(
                encode_capsule(&Capsule::FlowControl { capsule_type, maximum: 1 }, &mut writer),
                Err(CodecError::MalformedField)
            );
        }
    }

    #[test]
    fn rejects_a_drain_capsule_that_carries_a_value() {
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(capsule_types::DRAIN_WEBTRANSPORT_SESSION).expect("room");
        writer.write_length_prefixed(&[0xff]).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(decode_capsule(&mut reader), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_close_reason_that_is_not_utf8() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(capsule_types::CLOSE_WEBTRANSPORT_SESSION).expect("room");
        writer.write_var_int_from(5).expect("room");
        writer.write_u32(0).expect("room");
        writer.write_u8(0xff).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(decode_capsule(&mut reader), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_close_capsule_shorter_than_its_error_code() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(capsule_types::CLOSE_WEBTRANSPORT_SESSION).expect("room");
        writer.write_length_prefixed(&[0x00, 0x01]).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(decode_capsule(&mut reader), Err(CodecError::UnexpectedEnd));
    }

    #[test]
    fn walks_every_capsule_on_a_stream() {
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(&Capsule::DrainSession, &mut writer).expect("room");
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: 7, reason: "bye" }),
            &mut writer,
        )
        .expect("room");
        let written = writer.to_position();

        let capsules: Vec<Capsule<'_>> = CapsuleIterator::new(&buffer[..written])
            .map(|result| result.expect("valid encoding"))
            .collect();
        assert_eq!(capsules.len(), 2);
        assert_eq!(capsules[0], Capsule::DrainSession);
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    proptest::proptest! {
        #[test]
        fn decodes_any_bytes_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let mut reader = Reader::new(&bytes);
            while !reader.is_empty() && decode_capsule(&mut reader).is_ok() {}
        }

        #[test]
        fn round_trips_a_close_capsule(code in proptest::num::u32::ANY, reason in "\\PC{0,200}") {
            // 1024 バイトを超える理由は書けない (同節)。超えない範囲で往復させる。
            proptest::prop_assume!(reason.len() <= MAX_CLOSE_REASON_LEN);
            let capsule = Capsule::CloseSession(CloseSession { error_code: code, reason: &reason });
            let mut buffer = vec![0u8; reason.len() + 32];
            let mut writer = Writer::new(&mut buffer);
            encode_capsule(&capsule, &mut writer).expect("encodes");
            let written = writer.to_position();
            let mut reader = Reader::new(&buffer[..written]);
            proptest::prop_assert_eq!(decode_capsule(&mut reader).expect("decodes"), capsule);
        }

        #[test]
        fn round_trips_any_datagram_capsule(payload in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let capsule = Capsule::Datagram { payload: &payload };
            let mut buffer = vec![0u8; payload.len() + 16];
            let mut writer = Writer::new(&mut buffer);
            encode_capsule(&capsule, &mut writer).expect("encodes");
            let written = writer.to_position();
            let mut reader = Reader::new(&buffer[..written]);
            proptest::prop_assert_eq!(decode_capsule(&mut reader).expect("decodes"), capsule);
        }
    }
}
