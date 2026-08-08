//! HTTP/3 のフレームとストリーム型 (RFC 9114 §6, §7)。
//!
//! WebTransport が使う拡張 (RFC 9220 の拡張 CONNECT、RFC 9297 の HTTP Datagram、
//! draft-ietf-webtrans-http3 のストリーム多重化) の識別子もここに集約する。

use crate::domain::errors::CodecError;
use crate::domain::values::session_ids::SessionId;
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// HTTP/3 フレーム型 (RFC 9114 §11.2.1)。
pub mod frame_types {
    /// リクエスト・レスポンス本体。
    pub const DATA: u64 = 0x00;
    /// ヘッダフィールドセクション。
    pub const HEADERS: u64 = 0x01;
    /// サーバプッシュの取り消し。
    pub const CANCEL_PUSH: u64 = 0x03;
    /// 設定の通知。
    pub const SETTINGS: u64 = 0x04;
    /// サーバプッシュの予告。
    pub const PUSH_PROMISE: u64 = 0x05;
    /// 接続の段階的終了。
    pub const GOAWAY: u64 = 0x07;
    /// プッシュ ID の上限。
    pub const MAX_PUSH_ID: u64 = 0x0d;
}

/// HTTP/3 設定識別子 (RFC 9114 §11.2.2 と各拡張)。
pub mod settings {
    /// QPACK 動的テーブルの最大容量。
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    /// フィールドセクションの最大サイズ。
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    /// QPACK のブロック可能ストリーム数。
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    /// 拡張 CONNECT の有効化 (RFC 9220)。
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
    /// HTTP Datagram の有効化 (RFC 9297 §2.1.1)。
    pub const H3_DATAGRAM: u64 = 0x33;
    /// 受け入れる WebTransport セッション数。
    ///
    /// draft-ietf-webtrans-http3 の -07 から -13 頃の形。**draft-16 には無い。**
    /// -16 §5.2 は同時セッション数を SETTINGS ではなく `H3_REQUEST_REJECTED` と
    /// HTTP 429 で絞る形に変えている (本クレートのサーバは 429 を返すので、
    /// そちらの求めるところは満たしている)。出し続けているのは、途中の版を
    /// 実装した相手と話せなくする理由がないため。
    pub const WEBTRANSPORT_MAX_SESSIONS: u64 = 0xc671_706a;
    /// WebTransport の有効化 (draft-ietf-webtrans-http3-02 §3.1)。
    ///
    /// 数ではなく可否だけを表す古い形。**現行のブラウザはこちらしか出さない。**
    /// 実測 (Chromium 141) では `WEBTRANSPORT_MAX_SESSIONS` を送っても受け取っても
    /// おらず、これが無い相手を「WebTransport 非対応」と判断して
    /// `ERR_METHOD_NOT_SUPPORTED` で打ち切る。両方出すのが唯一通る道。
    ///
    /// draft-16 §9.2 はさらに別の `SETTINGS_WT_ENABLED` (0x2c7cf000) を登録して
    /// いるが、実測したブラウザはまだ出さない。出す相手が現れたら足す。
    pub const ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;
}

/// 一方向ストリームの種別 (RFC 9114 §6.2 と各拡張)。
pub mod stream_types {
    /// 制御ストリーム。
    pub const CONTROL: u64 = 0x00;
    /// プッシュストリーム。
    pub const PUSH: u64 = 0x01;
    /// QPACK エンコーダストリーム。
    pub const QPACK_ENCODER: u64 = 0x02;
    /// QPACK デコーダストリーム。
    pub const QPACK_DECODER: u64 = 0x03;
    /// WebTransport の単方向ストリーム (draft-ietf-webtrans-http3 §4.2)。
    pub const WEBTRANSPORT_UNIDIRECTIONAL: u64 = 0x54;
}

/// WebTransport の双方向ストリームを示す信号値 (draft-ietf-webtrans-http3 §4.2)。
///
/// 双方向ストリームの先頭にこの値とセッション ID を書くと、以降のバイト列は
/// HTTP/3 フレームではなく WebTransport のストリームデータとして扱われる。
pub const WEBTRANSPORT_BIDIRECTIONAL_SIGNAL: u64 = 0x41;

/// HTTP/3 フレーム。ペイロードは入力バッファを借用する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Http3Frame<'a> {
    /// DATA。
    Data {
        /// 本体。
        payload: &'a [u8],
    },
    /// HEADERS。中身は QPACK で符号化されたフィールドセクション。
    Headers {
        /// 符号化済みフィールドセクション。
        block: &'a [u8],
    },
    /// SETTINGS。
    Settings {
        /// 未展開の設定列。[`iterate_settings`] で走査する。
        entries: &'a [u8],
    },
    /// GOAWAY。
    GoAway {
        /// 以降処理しないストリーム ID またはプッシュ ID。
        identifier: u64,
    },
    /// MAX_PUSH_ID。
    MaxPushId {
        /// 許可するプッシュ ID の上限。
        identifier: u64,
    },
    /// CANCEL_PUSH。
    CancelPush {
        /// 取り消すプッシュ ID。
        push_id: u64,
    },
    /// 本実装が解釈しないフレーム。無視してよい (RFC 9114 §9)。
    Unknown {
        /// フレーム型。
        frame_type: u64,
        /// ペイロード。
        payload: &'a [u8],
    },
}

/// HTTP/3 フレームを 1 つ復号する。
pub fn decode_http3_frame<'a>(reader: &mut Reader<'a>) -> Result<Http3Frame<'a>, CodecError> {
    let frame_type = reader.read_var_int()?.to_u64();
    let payload = reader.read_length_prefixed()?;
    match frame_type {
        frame_types::DATA => Ok(Http3Frame::Data { payload }),
        frame_types::HEADERS => Ok(Http3Frame::Headers { block: payload }),
        frame_types::SETTINGS => Ok(Http3Frame::Settings { entries: payload }),
        frame_types::GOAWAY => Ok(Http3Frame::GoAway { identifier: read_single_var_int(payload)? }),
        frame_types::MAX_PUSH_ID => {
            Ok(Http3Frame::MaxPushId { identifier: read_single_var_int(payload)? })
        }
        frame_types::CANCEL_PUSH => {
            Ok(Http3Frame::CancelPush { push_id: read_single_var_int(payload)? })
        }
        _ => Ok(Http3Frame::Unknown { frame_type, payload }),
    }
}

/// ペイロード全体がちょうど 1 つの可変長整数であることを確かめて読む。
fn read_single_var_int(payload: &[u8]) -> Result<u64, CodecError> {
    let mut reader = Reader::new(payload);
    let value = reader.read_var_int()?.to_u64();
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(value)
}

/// HTTP/3 フレームを 1 つ符号化する。
pub fn encode_http3_frame(
    frame: &Http3Frame<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    match frame {
        Http3Frame::Data { payload } => write_framed(writer, frame_types::DATA, payload),
        Http3Frame::Headers { block } => write_framed(writer, frame_types::HEADERS, block),
        Http3Frame::Settings { entries } => write_framed(writer, frame_types::SETTINGS, entries),
        Http3Frame::GoAway { identifier } => {
            write_var_int_frame(writer, frame_types::GOAWAY, *identifier)
        }
        Http3Frame::MaxPushId { identifier } => {
            write_var_int_frame(writer, frame_types::MAX_PUSH_ID, *identifier)
        }
        Http3Frame::CancelPush { push_id } => {
            write_var_int_frame(writer, frame_types::CANCEL_PUSH, *push_id)
        }
        Http3Frame::Unknown { frame_type, payload } => write_framed(writer, *frame_type, payload),
    }
}

/// `型 || 長さ || ペイロード` を書く。
fn write_framed(
    writer: &mut Writer<'_>,
    frame_type: u64,
    payload: &[u8],
) -> Result<(), CodecError> {
    writer.write_var_int_from(frame_type)?;
    writer.write_length_prefixed(payload)
}

/// ペイロードが可変長整数 1 つだけのフレームを書く。
fn write_var_int_frame(
    writer: &mut Writer<'_>,
    frame_type: u64,
    value: u64,
) -> Result<(), CodecError> {
    let mut encoded = [0u8; 8];
    let mut inner = Writer::new(&mut encoded);
    inner.write_var_int_from(value)?;
    let len = inner.to_position();
    write_framed(writer, frame_type, &encoded[..len])
}

/// SETTINGS のペイロードを `(識別子, 値)` の並びとして走査する。
pub fn iterate_settings(entries: &[u8]) -> SettingIterator<'_> {
    SettingIterator { reader: Reader::new(entries) }
}

/// [`iterate_settings`] の走査子。
#[derive(Clone, Debug)]
pub struct SettingIterator<'a> {
    reader: Reader<'a>,
}

impl Iterator for SettingIterator<'_> {
    type Item = Result<(u64, u64), CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        Some(self.read_entry())
    }
}

impl SettingIterator<'_> {
    /// 識別子と値の対を 1 つ読む。
    fn read_entry(&mut self) -> Result<(u64, u64), CodecError> {
        let identifier = self.reader.read_var_int()?.to_u64();
        let value = self.reader.read_var_int()?.to_u64();
        Ok((identifier, value))
    }
}

/// SETTINGS のペイロードを組み立てる。
pub fn encode_settings(
    entries: &[(u64, u64)],
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    for (identifier, value) in entries {
        writer.write_var_int_from(*identifier)?;
        writer.write_var_int_from(*value)?;
    }
    Ok(())
}

/// WebTransport の双方向ストリーム見出しを書く (信号値 + セッション ID)。
pub fn encode_web_transport_stream_header(
    session_id: SessionId,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    writer.write_var_int_from(WEBTRANSPORT_BIDIRECTIONAL_SIGNAL)?;
    writer.write_var_int(session_id.to_stream_id().to_var_int())
}

/// WebTransport の単方向ストリーム見出しを書く (ストリーム型 + セッション ID)。
pub fn encode_web_transport_unidirectional_header(
    session_id: SessionId,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    writer.write_var_int_from(stream_types::WEBTRANSPORT_UNIDIRECTIONAL)?;
    writer.write_var_int(session_id.to_stream_id().to_var_int())
}

/// ストリーム見出しを読み、WebTransport セッション ID を取り出す。
///
/// 見出しの信号値・ストリーム型が WebTransport のものでなければ [`None`] を返す。
pub fn decode_web_transport_stream_header(
    reader: &mut Reader<'_>,
) -> Result<Option<SessionId>, CodecError> {
    let signal = reader.read_var_int()?.to_u64();
    let is_web_transport = signal == WEBTRANSPORT_BIDIRECTIONAL_SIGNAL
        || signal == stream_types::WEBTRANSPORT_UNIDIRECTIONAL;
    if !is_web_transport {
        return Ok(None);
    }
    let stream_id = reader.read_var_int()?.to_u64();
    let session_id = SessionId::try_from_stream_id(
        crate::domain::values::stream_ids::StreamId::try_from_u64(stream_id)?,
    )?;
    Ok(Some(session_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1 つのフレームを符号化してから復号し直す。
    fn round_trip(frame: Http3Frame<'_>) {
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        encode_http3_frame(&frame, &mut writer).expect("buffer is large enough");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(decode_http3_frame(&mut reader).expect("valid encoding"), frame);
        assert!(reader.is_empty());
    }

    #[test]
    fn round_trips_the_payload_carrying_frames() {
        round_trip(Http3Frame::Data { payload: b"response body" });
        round_trip(Http3Frame::Headers { block: &[0x00, 0x00, 0xd1] });
    }

    #[test]
    fn round_trips_the_identifier_frames() {
        round_trip(Http3Frame::GoAway { identifier: 12 });
        round_trip(Http3Frame::MaxPushId { identifier: 100 });
        round_trip(Http3Frame::CancelPush { push_id: 3 });
    }

    #[test]
    fn preserves_an_unknown_frame_for_the_caller_to_ignore() {
        round_trip(Http3Frame::Unknown { frame_type: 0x21, payload: b"greased" });
    }

    #[test]
    fn round_trips_a_web_transport_settings_block() {
        let entries = [
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::H3_DATAGRAM, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 1),
        ];
        let mut payload = [0u8; 64];
        let mut payload_writer = Writer::new(&mut payload);
        encode_settings(&entries, &mut payload_writer).expect("room");
        let payload_len = payload_writer.to_position();

        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        encode_http3_frame(&Http3Frame::Settings { entries: &payload[..payload_len] }, &mut writer)
            .expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Settings { entries: decoded } =
            decode_http3_frame(&mut reader).expect("valid encoding")
        else {
            panic!("expected a SETTINGS frame");
        };
        let parsed: Vec<(u64, u64)> =
            iterate_settings(decoded).map(|entry| entry.expect("valid entry")).collect();
        assert_eq!(parsed, entries.to_vec());
    }

    #[test]
    fn rejects_an_identifier_frame_with_trailing_bytes() {
        // GOAWAY のペイロードに余分な 1 バイトを付ける。
        let encoded = [frame_types::GOAWAY as u8, 0x02, 0x01, 0xff];
        let mut reader = Reader::new(&encoded);
        assert_eq!(decode_http3_frame(&mut reader), Err(CodecError::MalformedField));
    }

    #[test]
    fn round_trips_a_bidirectional_web_transport_stream_header() {
        let session_id = SessionId::try_from_quarter_id(1).expect("client bidi");
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_web_transport_stream_header(session_id, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(
            decode_web_transport_stream_header(&mut reader).expect("valid header"),
            Some(session_id)
        );
    }

    #[test]
    fn round_trips_a_unidirectional_web_transport_stream_header() {
        let session_id = SessionId::try_from_quarter_id(2).expect("client bidi");
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_web_transport_unidirectional_header(session_id, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(
            decode_web_transport_stream_header(&mut reader).expect("valid header"),
            Some(session_id)
        );
    }

    #[test]
    fn reports_a_stream_that_is_not_web_transport() {
        // 制御ストリーム (型 0x00) は WebTransport ではない。
        let encoded = [0x00u8];
        let mut reader = Reader::new(&encoded);
        assert_eq!(decode_web_transport_stream_header(&mut reader).expect("valid"), None);
    }
}
