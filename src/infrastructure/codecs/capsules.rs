//! Capsule Protocol (RFC 9297 §3.2) と WebTransport のカプセル。
//!
//! カプセルは `型 (i) || 長さ (i) || 値` の並び。CONNECT ストリームの本体は、
//! HTTP Datagram 対応をネゴシエートした時点からカプセル列として解釈される。

use crate::domain::errors::CodecError;
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// カプセル型 (RFC 9297 と draft-ietf-webtrans-http3-16 §6)。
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
}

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
        _ => Ok(Capsule::Unknown { capsule_type, value }),
    }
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
        Capsule::Unknown { capsule_type, value } => {
            writer.write_var_int_from(*capsule_type)?;
            writer.write_length_prefixed(value)
        }
    }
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
}
