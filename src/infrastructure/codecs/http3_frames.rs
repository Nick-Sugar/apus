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

/// HTTP/3 で予約されたフレーム型 (RFC 9114 §7.2.8, §11.2.1)。
///
/// HTTP/2 で定義され、HTTP/3 に対応するものが無いもの。順に PRIORITY (0x02)、
/// PING (0x06)、WINDOW_UPDATE (0x08)、CONTINUATION (0x09)。同 §7.2.8 は
/// 「受け取ったら `H3_FRAME_UNEXPECTED` の接続エラーとして扱わなければならない」
/// と定める。
///
/// **知らない型として読み飛ばしてはならない。** RFC 9114 §9 の「知らないフレームは
/// 無視してよい」はこれらを除く。無視すると、HTTP/2 のフレームをそのまま流す
/// 壊れた相手や中継を黙って通すことになる。SETTINGS 側で同じ理由から
/// `RESERVED_SETTINGS` を拒んでいるので、フレーム側だけ緩いのは筋が通らない。
pub const RESERVED_FRAME_TYPES: [u64; 4] = [0x02, 0x06, 0x08, 0x09];

/// HTTP/3 で予約された SETTINGS 識別子 (RFC 9114 §7.2.4.1)。
///
/// HTTP/2 で定義され、HTTP/3 に対応するものが無いもの。順に ENABLE_PUSH (0x02)、
/// MAX_CONCURRENT_STREAMS (0x03)、INITIAL_WINDOW_SIZE (0x04)、MAX_FRAME_SIZE (0x05)。
/// 同節は「送ってはならず、受け取ったら `H3_SETTINGS_ERROR` の接続エラーとして
/// 扱わなければならない」と定める。
///
/// [`RESERVED_FRAME_TYPES`] と並べて置く。どちらも同じ理由で存在し、片方だけを
/// 見ていると HTTP/2 の残りを黙って通す。
pub const RESERVED_SETTINGS: [u64; 4] = [0x02, 0x03, 0x04, 0x05];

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
    /// HTTP 429 で絞る形に変えている (本クレートのサーバは上限を超えた要求を
    /// フロー制御が有効なら 429、無効なら `H3_REQUEST_REJECTED` で断るので、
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
    /// draft-17 §9.2 はさらに別の `SETTINGS_WT_ENABLED` (0x20b8933b、-16 では
    /// 0x2c7cf000) を登録しているが、実測したブラウザはまだ出さない。出す相手が
    /// 現れたら足す。**版ごとに値が変わる** (同 §7.1) ので、足すときは版を確かめる。
    pub const ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;
    /// 相手が 1 セッションに開いてよい単方向ストリーム数の初期値
    /// (draft-ietf-webtrans-http3-16 §5.5.1、§9.2 "Value: 0x2b64")。既定は 0。
    ///
    /// 以下の 3 つのどれかを両端が 0 以外で送ると、セッション単位のフロー制御が
    /// 有効になる (同 §5.1)。接続上のすべてのセッションに掛かる。
    pub const WT_INITIAL_MAX_STREAMS_UNI: u64 = 0x2b64;
    /// 双方向ストリーム数の初期値 (同 §5.5.2、§9.2 "Value: 0x2b65")。既定は 0。
    pub const WT_INITIAL_MAX_STREAMS_BIDI: u64 = 0x2b65;
    /// 1 セッションの本体データ量の初期値 (同 §5.5.3、§9.2 "Value: 0x2b61")。既定は 0。
    pub const WT_INITIAL_MAX_DATA: u64 = 0x2b61;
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
///
/// [`RESERVED_FRAME_TYPES`] は [`Http3Frame::Unknown`] にしない。あちらは
/// 「無視してよい」の印なので、無視してはならない型をそこへ入れると、呼び出し側は
/// 正しく扱いようがなくなる。
pub fn decode_http3_frame<'a>(reader: &mut Reader<'a>) -> Result<Http3Frame<'a>, CodecError> {
    let frame_type = reader.read_var_int()?.to_u64();
    if RESERVED_FRAME_TYPES.contains(&frame_type) {
        return Err(CodecError::MalformedField);
    }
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
///
/// **[`RESERVED_FRAME_TYPES`] は書けない。** 読む側で「受け取ったら接続エラー」と
/// している型を、こちらから送り出せる形にはしない。[`Http3Frame::Unknown`] は
/// 公開されているので、GREASE を通す利用者が受け取った型をそのまま転記する形が
/// ありうる。復号器がその型を `Unknown` にしないのと対になる判定。
pub fn encode_http3_frame(
    frame: &Http3Frame<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    if let Http3Frame::Unknown { frame_type, .. } = frame {
        if RESERVED_FRAME_TYPES.contains(frame_type) {
            return Err(CodecError::MalformedField);
        }
    }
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
///
/// **[`RESERVED_SETTINGS`] は書けない。** 受け取ったら接続を落とす識別子を、
/// こちらから送り出せる形にはしない。読む側だけを厳しくしても、送る側が同じ表を
/// 見ていなければ相手に落とされる。
pub fn encode_settings(
    entries: &[(u64, u64)],
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    for (identifier, value) in entries {
        if RESERVED_SETTINGS.contains(identifier) {
            return Err(CodecError::MalformedField);
        }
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
    fn refuses_the_frame_types_http3_reserved() {
        // RFC 9114 §7.2.8。`Unknown` にすると「無視してよい」の印を付けることに
        // なり、H3_FRAME_UNEXPECTED で落とすべきものを黙って通す。
        for reserved in RESERVED_FRAME_TYPES {
            let encoded = [reserved as u8, 0x00];
            let mut reader = Reader::new(&encoded);
            assert_eq!(
                decode_http3_frame(&mut reader),
                Err(CodecError::MalformedField),
                "{reserved:#x} must not decode"
            );
        }
    }

    #[test]
    fn refuses_to_encode_a_frame_type_it_would_refuse_to_decode() {
        // 読む側で弾いている型を書く側で作れるままにしない。`Http3Frame::Unknown`
        // は公開されているので、GREASE を通す利用者が受け取った型を転記しうる。
        let mut buffer = [0u8; 32];
        for reserved in RESERVED_FRAME_TYPES {
            let mut writer = Writer::new(&mut buffer);
            assert_eq!(
                encode_http3_frame(&Http3Frame::Unknown { frame_type: reserved, payload: b"" }, &mut writer),
                Err(CodecError::MalformedField),
                "{reserved:#x} must not be written"
            );
        }
        // GREASE は通す。弾きすぎると §9 に反する。
        let mut writer = Writer::new(&mut buffer);
        assert!(
            encode_http3_frame(&Http3Frame::Unknown { frame_type: 0x21, payload: b"ok" }, &mut writer)
                .is_ok()
        );
    }

    #[test]
    fn names_the_four_settings_http2_left_behind() {
        // ENABLE_PUSH, MAX_CONCURRENT_STREAMS, INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE。
        // 値を取り違えると、HTTP/3 で定義されている設定まで巻き込む。
        assert_eq!(RESERVED_SETTINGS, [0x02, 0x03, 0x04, 0x05]);
        for defined in [
            settings::QPACK_MAX_TABLE_CAPACITY,
            settings::MAX_FIELD_SECTION_SIZE,
            settings::QPACK_BLOCKED_STREAMS,
            settings::ENABLE_CONNECT_PROTOCOL,
            settings::H3_DATAGRAM,
            settings::WEBTRANSPORT_MAX_SESSIONS,
            settings::ENABLE_WEBTRANSPORT,
            settings::WT_INITIAL_MAX_STREAMS_UNI,
            settings::WT_INITIAL_MAX_STREAMS_BIDI,
            settings::WT_INITIAL_MAX_DATA,
        ] {
            assert!(!RESERVED_SETTINGS.contains(&defined), "{defined:#x} is defined");
        }
    }

    #[test]
    fn pins_the_flow_control_settings_to_the_draft() {
        // draft-ietf-webtrans-http3-16 §9.2 の登録値。記憶で書かない。
        assert_eq!(settings::WT_INITIAL_MAX_STREAMS_UNI, 0x2b64);
        assert_eq!(settings::WT_INITIAL_MAX_STREAMS_BIDI, 0x2b65);
        assert_eq!(settings::WT_INITIAL_MAX_DATA, 0x2b61);
    }

    #[test]
    fn names_the_four_frame_types_http2_left_behind() {
        // PRIORITY, PING, WINDOW_UPDATE, CONTINUATION。値を取り違えると、
        // 予約されていない型 (0x07 = GOAWAY など) まで巻き込む。
        assert_eq!(RESERVED_FRAME_TYPES, [0x02, 0x06, 0x08, 0x09]);
        for defined in [
            frame_types::DATA,
            frame_types::HEADERS,
            frame_types::CANCEL_PUSH,
            frame_types::SETTINGS,
            frame_types::PUSH_PROMISE,
            frame_types::GOAWAY,
            frame_types::MAX_PUSH_ID,
        ] {
            assert!(!RESERVED_FRAME_TYPES.contains(&defined), "{defined:#x} is defined");
        }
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
    fn writes_a_bidirectional_web_transport_stream_header() {
        // 信号値 0x41 (2 バイトの可変長整数) + セッションの CONNECT ストリーム ID 4。
        let session_id = SessionId::try_from_quarter_id(1).expect("client bidi");
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_web_transport_stream_header(session_id, &mut writer).expect("room");
        assert_eq!(writer.peek_written(), &[0x40, 0x41, 0x04]);
    }

    #[test]
    fn writes_a_unidirectional_web_transport_stream_header() {
        // ストリーム型 0x54 (2 バイトの可変長整数) + CONNECT ストリーム ID 8。
        let session_id = SessionId::try_from_quarter_id(2).expect("client bidi");
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        encode_web_transport_unidirectional_header(session_id, &mut writer).expect("room");
        assert_eq!(writer.peek_written(), &[0x40, 0x54, 0x08]);
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    fn frame_strategy() -> impl proptest::strategy::Strategy<Value = (u8, Vec<u8>, u64)> {
        use proptest::prelude::*;
        (0u8..6, proptest::collection::vec(any::<u8>(), 0..64), 0u64..(1 << 62))
    }

    proptest::proptest! {
        #[test]
        fn decodes_any_bytes_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let mut reader = Reader::new(&bytes);
            while !reader.is_empty() {
                let before = reader.to_position();
                if decode_http3_frame(&mut reader).is_err() {
                    break;
                }
                // 1 フレーム読めたら必ず進む。進まないと呼び出し側の繰り返しが止まらない。
                proptest::prop_assert!(reader.to_position() > before);
            }
        }

        #[test]
        fn round_trips_every_frame((kind, payload, number) in frame_strategy()) {
            let frame = match kind {
                0 => Http3Frame::Data { payload: &payload },
                1 => Http3Frame::Headers { block: &payload },
                2 => Http3Frame::Settings { entries: &payload },
                3 => Http3Frame::GoAway { identifier: number },
                4 => Http3Frame::MaxPushId { identifier: number },
                _ => {
                    // 予約型と、意味のある型は Unknown にならない。GREASE の形 (0x1f*N+0x21) で作る。
                    let frame_type = 0x21 + 0x1f * (number % (1 << 50));
                    Http3Frame::Unknown { frame_type, payload: &payload }
                }
            };
            let mut buffer = vec![0u8; payload.len() + 32];
            let mut writer = Writer::new(&mut buffer);
            encode_http3_frame(&frame, &mut writer).expect("encodes");
            let written = writer.to_position();
            let mut reader = Reader::new(&buffer[..written]);
            proptest::prop_assert_eq!(decode_http3_frame(&mut reader).expect("decodes"), frame);
            proptest::prop_assert!(reader.is_empty());
        }
    }
}
