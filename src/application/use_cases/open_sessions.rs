//! ユースケース: WebTransport セッションを開く。
//!
//! クライアントは次の順に進む (draft-ietf-webtrans-http3 §3)。
//!
//! 1. 制御ストリームで SETTINGS を送り、拡張 CONNECT・HTTP Datagram・WebTransport を
//!    有効にする。
//! 2. サーバの SETTINGS を受け取り、同じ 3 つが有効か確かめる。
//! 3. クライアント開始の双方向ストリームで拡張 CONNECT (RFC 9220) を送る。
//!    そのストリーム ID がそのままセッション ID になる。
//! 4. 2xx 応答を受け取ればセッション確立。

use crate::domain::entities::sessions::Session;
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{
    Http3Frame, encode_http3_frame, encode_settings, iterate_settings, settings,
};
use crate::infrastructure::codecs::qpack::{
    encode_indexed_field, encode_literal_field, encode_named_field, encode_section_prefix,
    find_status, static_indexes,
};

/// WebTransport の `:protocol` 値 (draft-ietf-webtrans-http3-16 §3.2)。
pub const PROTOCOL: &str = "webtransport";

/// クライアントが同時に開けるセッション数の既定値。
pub const DEFAULT_MAX_SESSIONS: u64 = 1;

/// SETTINGS で受け取る項目数の上限。
///
/// 重複を見つけるには見たものを覚える必要がある。覚える量を相手に決めさせない
/// ため、ここで頭を打つ。既知の設定は 6 つ、GREASE が数個混じっても足りる。
const MAX_SETTINGS_ENTRIES: usize = 32;

/// HTTP/3 で予約された SETTINGS 識別子 (RFC 9114 §7.2.4.1)。
///
/// HTTP/2 で定義され、HTTP/3 に対応するものが無いもの。受け取ったら
/// `H3_SETTINGS_ERROR` で接続を落とす。
const RESERVED_SETTINGS: [u64; 4] = [0x02, 0x03, 0x04, 0x05];

/// 相手の SETTINGS から読み取った対応状況。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PeerCapabilities {
    /// 拡張 CONNECT (RFC 9220) に対応しているか。
    pub accepts_extended_connect: bool,
    /// HTTP Datagram (RFC 9297) に対応しているか。
    pub accepts_datagrams: bool,
    /// 受け入れる WebTransport セッション数。
    pub max_sessions: u64,
}

impl PeerCapabilities {
    /// WebTransport セッションを開ける状態かを判定する。
    pub const fn supports_web_transport(&self) -> bool {
        self.accepts_extended_connect && self.max_sessions > 0
    }
}

/// セッションを開くために必要な設定。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionRequest<'a> {
    /// `:authority`。`host:port` の形式。
    pub authority: &'a str,
    /// `:path`。
    pub path: &'a str,
    /// `origin` ヘッダ。ブラウザ以外のクライアントでは [`None`] でよい。
    pub origin: Option<&'a str>,
}

/// 自分が送る SETTINGS フレームを書き出す。クライアントとサーバで同じ内容。
///
/// WebTransport の可否を **2 通りで通知する**。仕様は改訂で
/// `ENABLE_WEBTRANSPORT` (可否) から `WEBTRANSPORT_MAX_SESSIONS` (数) へ移ったが、
/// ブラウザはまだ古いほうしか読まない。新しいほうだけを出すと、ブラウザは
/// CONNECT を送る前に「非対応」と判断して打ち切る。
pub fn write_client_settings(
    max_sessions: u64,
    writer: &mut Writer<'_>,
) -> Result<()> {
    let entries = [
        (settings::ENABLE_CONNECT_PROTOCOL, 1),
        (settings::H3_DATAGRAM, 1),
        // 受け入れるヘッダの大きさを先に伝える。行儀のよい相手はこれを超える
        // 要求を組み立てない。読み取り側の上限と同じ値にすること。
        (
            settings::MAX_FIELD_SECTION_SIZE,
            crate::infrastructure::http3::connect_requests::MAX_CONNECT_BLOCK_LEN as u64,
        ),
        (settings::WEBTRANSPORT_MAX_SESSIONS, max_sessions),
        (settings::ENABLE_WEBTRANSPORT, u64::from(max_sessions > 0)),
        // 動的テーブルを使わせない。既定も 0 だが、明示しておくと相手の実装が
        // 既定値をどう扱うかに左右されない。容量 0 なら相手は挿入命令を送れず、
        // こちらがブロックされることもない (RFC 9204 §3.2.2)。
        (settings::QPACK_MAX_TABLE_CAPACITY, 0),
        (settings::QPACK_BLOCKED_STREAMS, 0),
    ];
    let mut payload = [0u8; 64];
    let mut payload_writer = Writer::new(&mut payload);
    encode_settings(&entries, &mut payload_writer)?;
    let payload_len = payload_writer.to_position();

    encode_http3_frame(&Http3Frame::Settings { entries: &payload[..payload_len] }, writer)?;
    Ok(())
}

/// 相手の SETTINGS ペイロードから対応状況を読み取る。
///
/// 数を通知する新しい設定と、可否だけの古い設定の両方を受ける。古いほうしか
/// 来なければ 1 本として扱う。可否には本数の情報がないので、いちばん少ない
/// 見積もりを採る。
pub fn read_peer_capabilities(entries: &[u8]) -> Result<PeerCapabilities> {
    let mut capabilities = PeerCapabilities::default();
    let mut enables_web_transport = false;
    let mut seen: Vec<u64> = Vec::new();
    for entry in iterate_settings(entries) {
        let (identifier, value) = entry?;
        // 同じ識別子が 2 度出るのは接続エラー (RFC 9114 §7.2.4.1)。後勝ちで
        // 上書きすると、相手は同じフレームの中でこちらの解釈をずらせる。
        if seen.contains(&identifier) {
            return Err(Error::Http3(Http3ErrorCode::SettingsError));
        }
        if seen.len() >= MAX_SETTINGS_ENTRIES {
            return Err(Error::Http3(Http3ErrorCode::SettingsError));
        }
        seen.push(identifier);
        // HTTP/2 から予約された識別子は「送ってはならず、受け取ったら接続エラー」
        // (RFC 9114 §7.2.4.1)。黙って無視すると、HTTP/2 の設定をそのまま流す
        // 壊れた相手や中継を通してしまう。
        if RESERVED_SETTINGS.contains(&identifier) {
            return Err(Error::Http3(Http3ErrorCode::SettingsError));
        }
        match identifier {
            settings::ENABLE_CONNECT_PROTOCOL => capabilities.accepts_extended_connect = value == 1,
            settings::H3_DATAGRAM => capabilities.accepts_datagrams = value == 1,
            settings::WEBTRANSPORT_MAX_SESSIONS => capabilities.max_sessions = value,
            settings::ENABLE_WEBTRANSPORT => enables_web_transport = value == 1,
            _ => {}
        }
    }
    if enables_web_transport && capabilities.max_sessions == 0 {
        capabilities.max_sessions = 1;
    }
    Ok(capabilities)
}

/// 拡張 CONNECT リクエストのフィールドセクションを書き出す。
///
/// 返るのは QPACK で符号化されたヘッダブロック。これを HEADERS フレームに包んで
/// CONNECT ストリームへ送る。
pub fn write_connect_request(
    request: &SessionRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<()> {
    encode_section_prefix(writer)?;
    encode_indexed_field(static_indexes::METHOD_CONNECT, writer)?;
    encode_indexed_field(static_indexes::SCHEME_HTTPS, writer)?;
    encode_named_field(static_indexes::AUTHORITY, request.authority, writer)?;
    encode_named_field(static_indexes::PATH_ROOT, request.path, writer)?;
    encode_literal_field(":protocol", PROTOCOL, writer)?;
    let Some(origin) = request.origin else {
        return Ok(());
    };
    encode_literal_field("origin", origin, writer)?;
    Ok(())
}

/// 拡張 CONNECT リクエスト全体 (HEADERS フレーム) を書き出す。
pub fn write_connect_frame(
    request: &SessionRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<()> {
    let mut block = [0u8; 512];
    let mut block_writer = Writer::new(&mut block);
    write_connect_request(request, &mut block_writer)?;
    let block_len = block_writer.to_position();

    encode_http3_frame(&Http3Frame::Headers { block: &block[..block_len] }, writer)?;
    Ok(())
}

/// CONNECT ストリームを確保してセッションを開始する。
///
/// `stream_id` はクライアント開始の双方向ストリームでなければならない。
pub fn begin_session(
    stream_id: StreamId,
    capabilities: &PeerCapabilities,
) -> Result<Session> {
    if !capabilities.supports_web_transport() {
        return Err(Error::Http3(Http3ErrorCode::SettingsError));
    }
    let session_id = SessionId::try_from_stream_id(stream_id)?;
    Ok(Session::begin(session_id))
}

/// サーバの応答ヘッダを取り込み、セッションを確立させる。
pub fn finish_session(
    session: &mut Session,
    response_block: &[u8],
    capabilities: &PeerCapabilities,
) -> Result<()> {
    let status = find_status(response_block)?;
    session.record_connect_response(status, capabilities.accepts_datagrams)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::entities::sessions::SessionState;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::codecs::http3_frames::decode_http3_frame;
    use crate::infrastructure::codecs::qpack::FieldIterator;

    fn make_capabilities() -> PeerCapabilities {
        PeerCapabilities {
            accepts_extended_connect: true,
            accepts_datagrams: true,
            max_sessions: 1,
        }
    }

    #[test]
    fn advertises_the_three_settings_web_transport_needs() {
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        write_client_settings(4, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Settings { entries } =
            decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a SETTINGS frame");
        };
        let capabilities = read_peer_capabilities(entries).expect("valid settings");
        assert!(capabilities.accepts_extended_connect);
        assert!(capabilities.accepts_datagrams);
        assert_eq!(capabilities.max_sessions, 4);
    }

    #[test]
    fn advertises_web_transport_in_both_the_old_and_new_form() {
        // ブラウザは古い可否だけの設定しか読まない。新しい数の設定だけを出すと、
        // CONNECT を送る前に「非対応」と判断されて打ち切られる。
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        write_client_settings(4, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Settings { entries } =
            decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a SETTINGS frame");
        };
        let advertised: Vec<(u64, u64)> =
            iterate_settings(entries).map(|entry| entry.expect("valid")).collect();
        assert!(advertised.contains(&(settings::WEBTRANSPORT_MAX_SESSIONS, 4)));
        assert!(advertised.contains(&(settings::ENABLE_WEBTRANSPORT, 1)));
    }

    #[test]
    fn reads_a_peer_that_only_knows_the_old_web_transport_setting() {
        // Chromium 141 が実際に出す形。数の設定は無く、可否だけが来る。
        let entries = [
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::H3_DATAGRAM, 1),
            (settings::ENABLE_WEBTRANSPORT, 1),
        ];
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_settings(&entries, &mut writer).expect("room");
        let written = writer.to_position();

        let capabilities = read_peer_capabilities(&buffer[..written]).expect("valid settings");
        assert!(capabilities.supports_web_transport());
        // 可否には本数が無いので、いちばん少ない見積もりを採る。
        assert_eq!(capabilities.max_sessions, 1);
    }

    #[test]
    fn prefers_the_declared_count_over_the_old_boolean() {
        let entries = [
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::ENABLE_WEBTRANSPORT, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 8),
        ];
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_settings(&entries, &mut writer).expect("room");
        let written = writer.to_position();

        let capabilities = read_peer_capabilities(&buffer[..written]).expect("valid settings");
        assert_eq!(capabilities.max_sessions, 8);
    }

    #[test]
    fn rejects_a_settings_frame_that_repeats_an_identifier() {
        // RFC 9114 §7.2.4.1。後勝ちで上書きすると、相手は 1 フレームの中で
        // こちらの解釈をずらせる。
        let entries = [
            (settings::H3_DATAGRAM, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 8),
            (settings::H3_DATAGRAM, 0),
        ];
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_settings(&entries, &mut writer).expect("room");
        let written = writer.to_position();

        assert!(matches!(
            read_peer_capabilities(&buffer[..written]),
            Err(Error::Http3(Http3ErrorCode::SettingsError))
        ));
    }

    #[test]
    fn rejects_settings_reserved_for_http2() {
        // RFC 9114 §7.2.4.1 は「送ってはならず、受け取ったら H3_SETTINGS_ERROR」
        // と定める。黙って無視すると、HTTP/2 の設定を流す壊れた相手を通す。
        for reserved in RESERVED_SETTINGS {
            let entries = [(settings::H3_DATAGRAM, 1), (reserved, 1)];
            let mut buffer = [0u8; 64];
            let mut writer = Writer::new(&mut buffer);
            encode_settings(&entries, &mut writer).expect("room");
            let written = writer.to_position();

            assert!(
                matches!(
                    read_peer_capabilities(&buffer[..written]),
                    Err(Error::Http3(Http3ErrorCode::SettingsError))
                ),
                "{reserved:#x} must be a connection error"
            );
        }
    }

    #[test]
    fn refuses_to_remember_an_unbounded_number_of_settings() {
        // 重複を見つけるには見たものを覚える必要がある。覚える量は相手に
        // 決めさせない。GREASE を並べるだけで確保を伸ばされないこと。
        let mut payload = Vec::new();
        let mut writer_buffer = [0u8; 1024];
        let mut writer = Writer::new(&mut writer_buffer);
        for index in 0..(MAX_SETTINGS_ENTRIES as u64 + 2) {
            // 予約されていない識別子を毎回変えて並べる。
            payload.push((0x21 + index * 0x1f, 0));
        }
        encode_settings(&payload, &mut writer).expect("room");
        let written = writer.to_position();

        assert!(matches!(
            read_peer_capabilities(&writer_buffer[..written]),
            Err(Error::Http3(Http3ErrorCode::SettingsError))
        ));
    }

    #[test]
    fn builds_an_extended_connect_request() {
        let request = SessionRequest {
            authority: "example.com:4433",
            path: "/counter",
            origin: Some("https://example.com"),
        };
        let mut buffer = [0u8; 512];
        let mut writer = Writer::new(&mut buffer);
        write_connect_frame(&request, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        let fields: Vec<(String, String)> = FieldIterator::new(block)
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
            fields,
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
    fn omits_the_origin_header_when_not_supplied() {
        let request =
            SessionRequest { authority: "example.com", path: "/", origin: None };
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write_connect_request(&request, &mut writer).expect("room");
        let written = writer.to_position();

        let names: Vec<String> = FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| String::from_utf8(line.expect("valid").name.to_vec()).expect("utf8"))
            .collect();
        assert!(!names.contains(&"origin".to_string()));
    }

    #[test]
    fn refuses_to_open_a_session_when_the_peer_lacks_extended_connect() {
        let capabilities = PeerCapabilities {
            accepts_extended_connect: false,
            ..make_capabilities()
        };
        let stream_id = StreamId::try_from_u64(0).expect("in range");
        assert!(matches!(
            begin_session(stream_id, &capabilities),
            Err(Error::Http3(Http3ErrorCode::SettingsError))
        ));
    }

    #[test]
    fn refuses_to_open_a_session_when_the_peer_accepts_none() {
        let capabilities = PeerCapabilities { max_sessions: 0, ..make_capabilities() };
        let stream_id = StreamId::try_from_u64(0).expect("in range");
        assert!(begin_session(stream_id, &capabilities).is_err());
    }

    #[test]
    fn refuses_a_connect_stream_the_server_initiated() {
        let stream_id = StreamId::try_from_u64(1).expect("in range");
        assert!(begin_session(stream_id, &make_capabilities()).is_err());
    }

    #[test]
    fn establishes_the_session_on_a_two_hundred_response() {
        let stream_id = StreamId::try_from_u64(0).expect("in range");
        let mut session = begin_session(stream_id, &make_capabilities()).expect("client bidi");

        let mut block = [0u8; 32];
        let mut block_writer = Writer::new(&mut block);
        encode_section_prefix(&mut block_writer).expect("room");
        encode_indexed_field(static_indexes::STATUS_200, &mut block_writer).expect("room");
        let block_len = block_writer.to_position();

        finish_session(&mut session, &block[..block_len], &make_capabilities())
            .expect("2xx response");
        assert_eq!(session.to_state(), SessionState::Established);
        assert!(session.accepts_datagrams());
    }

    #[test]
    fn fails_the_session_on_a_rejection() {
        let stream_id = StreamId::try_from_u64(0).expect("in range");
        let mut session = begin_session(stream_id, &make_capabilities()).expect("client bidi");

        let mut block = [0u8; 32];
        let mut block_writer = Writer::new(&mut block);
        encode_section_prefix(&mut block_writer).expect("room");
        encode_named_field(static_indexes::STATUS_200, "404", &mut block_writer).expect("room");
        let block_len = block_writer.to_position();

        assert!(matches!(
            finish_session(&mut session, &block[..block_len], &make_capabilities()),
            Err(Error::Http3(Http3ErrorCode::ConnectError))
        ));
        assert_eq!(session.to_state(), SessionState::Failed);
    }

    #[test]
    fn reports_a_peer_that_omits_the_web_transport_settings() {
        let capabilities = read_peer_capabilities(&[]).expect("empty is valid");
        assert!(!capabilities.supports_web_transport());
    }
}
