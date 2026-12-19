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

use crate::domain::entities::flow_controls::FlowLimits;
use crate::domain::entities::sessions::Session;
use crate::domain::errors::{CodecError, Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{
    Http3Frame, RESERVED_SETTINGS, encode_http3_frame, encode_settings, iterate_settings, settings,
};
use crate::infrastructure::codecs::structured_fields::serialize_string_list;
use crate::infrastructure::transports::{
    DEFAULT_MAX_BIDI_STREAMS, DEFAULT_MAX_UNI_STREAMS, DEFAULT_RECEIVE_WINDOW,
};
use crate::infrastructure::codecs::qpack::{
    encode_indexed_field, encode_literal_field, encode_named_field, encode_section_prefix,
    find_status, static_indexes,
};
// 形の判定は読む側と同じ関数を通す。2 つ書くと必ずずれる。
use crate::infrastructure::http3::connect_requests::{
    AVAILABLE_PROTOCOLS_FIELD, MAX_CONNECT_BLOCK_LEN, verify_authority, verify_path,
};

/// WebTransport の `:protocol` 値 (draft-ietf-webtrans-http3-16 §3.2)。
pub const PROTOCOL: &str = "webtransport";

/// クライアントが同時に開けるセッション数の既定値。
pub const DEFAULT_MAX_SESSIONS: u64 = 1;

/// SETTINGS で受け取る項目数の上限。
///
/// 重複を見つけるには見たものを覚える必要がある。覚える量を相手に決めさせない
/// ため、ここで頭を打つ。既知の設定は 10 個、GREASE が数個混じっても足りる。
const MAX_SETTINGS_ENTRIES: usize = 32;

/// 自分が SETTINGS で通知するセッション単位のフロー制御の初期値
/// (draft-ietf-webtrans-http3-16 §5.5)。相手に許す窓の幅にもなる。
///
/// **どれも QUIC の窓の半分。** セッション単位の上限は「1 本のセッションが接続の
/// 資源を食い尽くして他のセッションを干上がらせない」ためにある (同 §5.1)。
/// 接続全体と同じ幅を許すと、1 本で接続の窓をすべて埋められて意味がない。
/// 小さくしすぎると、読んでいるのに更新の往復で止まる。
///
/// - データ量: 接続全体の受信窓 (`DEFAULT_RECEIVE_WINDOW`、10 MB) の半分。
/// - ストリーム数: QUIC の同時ストリーム上限 (方向ごとに 64) の半分。CONNECT
///   ストリームも双方向の枠を使うので、使い切らせると次のセッションが開けない。
///
/// 0 以外を出すことが、そのまま「フロー制御を使う」意思表示になる (同 §5.1)。
/// 1 接続に複数のセッションを載せる端点は有効にしなければならない (MUST) ので、
/// 常に出す。
pub const LOCAL_FLOW_LIMITS: FlowLimits = FlowLimits {
    max_streams_bidi: DEFAULT_MAX_BIDI_STREAMS as u64 / 2,
    max_streams_uni: DEFAULT_MAX_UNI_STREAMS as u64 / 2,
    max_data: DEFAULT_RECEIVE_WINDOW as u64 / 2,
};

// 意思表示にならない値を置くと、黙ってフロー制御が無効になり 1 接続 1 セッションへ
// 落ちる。
const _: () = assert!(LOCAL_FLOW_LIMITS.max_streams_bidi > 0);
const _: () = assert!(LOCAL_FLOW_LIMITS.max_streams_uni > 0);
const _: () = assert!(LOCAL_FLOW_LIMITS.max_data > 0);

/// 相手の SETTINGS から読み取った対応状況。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PeerCapabilities {
    /// 拡張 CONNECT (RFC 9220) に対応しているか。
    pub accepts_extended_connect: bool,
    /// HTTP Datagram (RFC 9297) に対応しているか。
    pub accepts_datagrams: bool,
    /// 受け入れる WebTransport セッション数。
    pub max_sessions: u64,
    /// セッション単位のフロー制御の初期値 (draft-ietf-webtrans-http3-16 §5.5)。
    /// 送ってこなければすべて 0。
    pub flow_limits: FlowLimits,
}

impl PeerCapabilities {
    /// WebTransport セッションを開ける状態かを判定する。
    pub const fn supports_web_transport(&self) -> bool {
        self.accepts_extended_connect && self.max_sessions > 0
    }

    /// セッション単位のフロー制御が有効かを判定する (draft-ietf-webtrans-http3-16 §5.1)。
    ///
    /// 自分は常に [`LOCAL_FLOW_LIMITS`] で意思表示しているので、相手しだい。
    /// **実測した Chromium (141、156) は出さない** ので、ブラウザ相手では無効。
    pub const fn enables_flow_control(&self) -> bool {
        LOCAL_FLOW_LIMITS.declares_flow_control() && self.flow_limits.declares_flow_control()
    }

    /// 同時に張ってよいセッション数を返す。
    ///
    /// フロー制御が無効なら 1 本まで (同 §5.1: "clients MUST NOT attempt to establish
    /// more than one simultaneous WebTransport session")。`advertised` はどちら向きでも
    /// 使う — クライアントでは相手が通知した数、サーバでは自分が通知した数。
    pub const fn limit_sessions(&self, advertised: u64) -> u64 {
        if self.enables_flow_control() || advertised == 0 {
            return advertised;
        }
        1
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
    /// `wt-available-protocols` に載せるアプリケーションプロトコル。優先順に並べる。
    /// 空なら載せない (draft-ietf-webtrans-http3-16 §3.3)。
    pub protocols: &'a [&'a str],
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
        // セッション単位のフロー制御 (draft-ietf-webtrans-http3-16 §5.5)。知らない
        // 相手は読み飛ばす (RFC 9114 §7.2.4) ので、ブラウザとの握手は変わらない。
        (settings::WT_INITIAL_MAX_STREAMS_UNI, LOCAL_FLOW_LIMITS.max_streams_uni),
        (settings::WT_INITIAL_MAX_STREAMS_BIDI, LOCAL_FLOW_LIMITS.max_streams_bidi),
        (settings::WT_INITIAL_MAX_DATA, LOCAL_FLOW_LIMITS.max_data),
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
            settings::ENABLE_CONNECT_PROTOCOL => {
                capabilities.accepts_extended_connect = read_flag(value)?;
            }
            settings::H3_DATAGRAM => capabilities.accepts_datagrams = read_flag(value)?,
            settings::WEBTRANSPORT_MAX_SESSIONS => capabilities.max_sessions = value,
            settings::ENABLE_WEBTRANSPORT => enables_web_transport = read_flag(value)?,
            settings::WT_INITIAL_MAX_STREAMS_UNI => capabilities.flow_limits.max_streams_uni = value,
            settings::WT_INITIAL_MAX_STREAMS_BIDI => {
                capabilities.flow_limits.max_streams_bidi = value;
            }
            settings::WT_INITIAL_MAX_DATA => capabilities.flow_limits.max_data = value,
            _ => {}
        }
    }
    if enables_web_transport && capabilities.max_sessions == 0 {
        capabilities.max_sessions = 1;
    }
    Ok(capabilities)
}

/// 可否を表す設定の値を読む。0 と 1 以外は接続エラー。
///
/// **`value == 1` で済ませない。** 済ませると 0 でも 1 でもない値が「無効」として
/// 黙って通る。安全側に倒れるので害は無いように見えるが、仕様は無視ではなく接続を
/// 落とすことを求めている。
///
/// - `SETTINGS_H3_DATAGRAM`: 「0 でも 1 でもない値で受け取ったら、受け手は
///   `H3_SETTINGS_ERROR` で接続を終了しなければならない」(RFC 9297 §2.1.1)。
/// - `SETTINGS_ENABLE_WEBTRANSPORT`: 「0 か 1 以外の値を受け取った端点は
///   `H3_SETTINGS_ERROR` で接続を閉じなければならない」
///   (draft-ietf-webtrans-http3-02 §3.1)。
/// - `SETTINGS_ENABLE_CONNECT_PROTOCOL`: RFC 8441 §3 は「値は 0 か 1 でなければ
///   ならない」と定めるが、受け手の振る舞いは書いていない。同じ形の設定なので
///   同じ扱いにする。**これはブラウザ相互運用を壊さない** — 同節が「サーバが
///   受け取っても効果はない」と述べるとおり、ブラウザはこの設定を送ってこない。
fn read_flag(value: u64) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Http3(Http3ErrorCode::SettingsError)),
    }
}

/// 拡張 CONNECT リクエストのフィールドセクションを書き出す。
///
/// 返るのは QPACK で符号化されたヘッダブロック。これを HEADERS フレームに包んで
/// CONNECT ストリームへ送る。
///
/// **読む側で弾く形は書けない。** `:authority` と `:path` の形は、受け取る側
/// ([`crate::infrastructure::http3::connect_requests`]) が権限要素と絶対経路である
/// ことを要求する。同じものを書けるままにすると 2 つ困る。自分が送った要求を
/// 自分のサーバが 400 で断る形が残ること、そして応用が渡す値は相手から受けた値の
/// 転記でありうるので、中継を書く利用者が「権限に見えて権限でない」値をこちらから
/// 送り出す側になること。値の中身 (制御文字・前後の空白) は
/// [`encode_string`] が別に閉じている。
///
/// [`encode_string`]: crate::infrastructure::codecs::qpack
pub fn write_connect_request(
    request: &SessionRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<()> {
    verify_authority(request.authority)?;
    verify_path(request.path)?;
    encode_section_prefix(writer)?;
    encode_indexed_field(static_indexes::METHOD_CONNECT, writer)?;
    encode_indexed_field(static_indexes::SCHEME_HTTPS, writer)?;
    encode_named_field(static_indexes::AUTHORITY, request.authority, writer)?;
    encode_named_field(static_indexes::PATH_ROOT, request.path, writer)?;
    encode_literal_field(":protocol", PROTOCOL, writer)?;
    if let Some(origin) = request.origin {
        encode_literal_field("origin", origin, writer)?;
    }
    // 空の List は送らずフィールドごと省く (RFC 9651 §3.1)。
    if !request.protocols.is_empty() {
        let offered = serialize_string_list(request.protocols)?;
        encode_literal_field(AVAILABLE_PROTOCOLS_FIELD, &offered, writer)?;
    }
    Ok(())
}

/// HEADERS フレームの見出し (型と長さの可変長整数) に足りる大きさ。
const FRAME_HEADER_ROOM: usize = 16;

/// 拡張 CONNECT リクエスト全体 (HEADERS フレーム) を書き出す。
///
/// ヘッダブロックの上限は [`MAX_CONNECT_BLOCK_LEN`]。読む側の上限であり、
/// `MAX_FIELD_SECTION_SIZE` として通知している値と同じ。固定の小さな作業領域に
/// すると、長いトークンを載せた `:path` が上限よりずっと手前で書けなくなる。
/// 超えたら `H3_MESSAGE_ERROR` — 自分のサーバでも読めない要求を送り出さない。
///
/// [`MAX_CONNECT_BLOCK_LEN`]: crate::infrastructure::http3::connect_requests::MAX_CONNECT_BLOCK_LEN
pub fn write_connect_frame(
    request: &SessionRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<()> {
    let mut block = vec![0u8; MAX_CONNECT_BLOCK_LEN];
    let mut block_writer = Writer::new(&mut block);
    write_connect_request(request, &mut block_writer).map_err(|error| match error {
        Error::Codec(CodecError::BufferTooSmall) => Error::Http3(Http3ErrorCode::MessageError),
        other => other,
    })?;
    let block_len = block_writer.to_position();

    encode_http3_frame(&Http3Frame::Headers { block: &block[..block_len] }, writer)?;
    Ok(())
}

/// 拡張 CONNECT の HEADERS フレームを組み立てて返す。
///
/// **ストリームを開く前に呼ぶ。** 書けない要求 (形の不正、上限超え) で失敗するのを
/// `open_bi` の後に回すと、使いもしない双方向ストリームを 1 本ずつ失う。
pub fn encode_connect_frame(request: &SessionRequest<'_>) -> Result<Vec<u8>> {
    let mut frame = vec![0u8; MAX_CONNECT_BLOCK_LEN + FRAME_HEADER_ROOM];
    let mut writer = Writer::new(&mut frame);
    write_connect_frame(request, &mut writer)?;
    let frame_len = writer.to_position();
    frame.truncate(frame_len);
    Ok(frame)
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

/// サーバが選んだアプリケーションプロトコルを確かめる
/// (draft-ietf-webtrans-http3-16 §3.3)。
///
/// 提示していなければ交渉はしていないので、何が来ても [`None`]。提示したなら、
/// **選ばれた値が一覧の中にあることを要求する。** 無い・読めない (フィールドごと
/// 無視された) も一覧の外も `WT_ALPN_ERROR`。
///
/// 同節は「交渉を必要とするクライアント」にだけ欠落を誤りとさせるが、本クレートは
/// 提示したことを「必要とする」と見なす。提示しておいて欠落を通すと、応用は
/// 何で話すのか決まらないまま始めることになる。
pub fn verify_selected_protocol(
    offered: &[&str],
    selected: Option<&str>,
) -> Result<Option<String>> {
    if offered.is_empty() {
        return Ok(None);
    }
    match selected {
        Some(selected) if offered.contains(&selected) => Ok(Some(selected.to_string())),
        _ => Err(Error::Http3(Http3ErrorCode::AlpnError)),
    }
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
            flow_limits: FlowLimits::default(),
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
    fn declares_flow_control_so_sessions_can_share_a_connection() {
        // draft-ietf-webtrans-http3-16 §5.1: 1 接続に複数のセッションを載せる端点は
        // フロー制御を有効にしなければならない。0 以外を出すのがその意思表示。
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
        assert_eq!(capabilities.flow_limits, LOCAL_FLOW_LIMITS);
        assert!(capabilities.enables_flow_control());
        assert_eq!(capabilities.limit_sessions(4), 4);
    }

    #[test]
    fn allows_a_single_session_when_the_peer_does_not_declare_flow_control() {
        // Chromium 141・156 の形。§5.1 は 2 本目を開くことも受けることも禁じる。
        let capabilities = make_capabilities();
        assert!(!capabilities.enables_flow_control());
        assert_eq!(capabilities.limit_sessions(8), 1);
        // 0 は 0 のまま。1 に持ち上げると、断ると言った相手に開いてしまう。
        assert_eq!(capabilities.limit_sessions(0), 0);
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

    /// SETTINGS のペイロードを可変長整数から手で組み立てる。
    ///
    /// **敵の入力を符号化器で作らない。** `encode_settings` は予約識別子を書けない
    /// ので、これを符号化器で組もうとすると組み立て自体が失敗する。相手は
    /// 符号化器を使わないのだから、ここも使わない。
    fn build_raw_settings(entries: &[(u64, u64)]) -> Vec<u8> {
        let mut payload = Vec::new();
        for (identifier, value) in entries {
            push_var_int(&mut payload, *identifier);
            push_var_int(&mut payload, *value);
        }
        payload
    }

    /// 可変長整数を 1 つ書く (RFC 9000 §16)。
    fn push_var_int(payload: &mut Vec<u8>, value: u64) {
        match value {
            0..=63 => payload.push(value as u8),
            64..=16_383 => payload.extend(((value as u16) | 0x4000).to_be_bytes()),
            16_384..=1_073_741_823 => payload.extend(((value as u32) | 0x8000_0000).to_be_bytes()),
            _ => payload.extend((value | 0xc000_0000_0000_0000).to_be_bytes()),
        }
    }

    #[test]
    fn reads_a_setting_out_of_a_hand_built_payload() {
        // 手組みが正しいことを先に固定する。これが崩れていると、下の「弾く」試験が
        // 理由の違うところで通ってしまう。
        let payload = build_raw_settings(&[(settings::H3_DATAGRAM, 1)]);
        let capabilities = read_peer_capabilities(&payload).expect("valid settings");
        assert!(capabilities.accepts_datagrams);
    }

    #[test]
    fn rejects_settings_reserved_for_http2() {
        // RFC 9114 §7.2.4.1 は「送ってはならず、受け取ったら H3_SETTINGS_ERROR」
        // と定める。黙って無視すると、HTTP/2 の設定を流す壊れた相手を通す。
        for reserved in RESERVED_SETTINGS {
            let payload = build_raw_settings(&[(settings::H3_DATAGRAM, 1), (reserved, 1)]);
            assert!(
                matches!(
                    read_peer_capabilities(&payload),
                    Err(Error::Http3(Http3ErrorCode::SettingsError))
                ),
                "{reserved:#x} must be a connection error"
            );
        }
    }

    #[test]
    fn refuses_to_encode_a_setting_the_peer_would_reject() {
        // 読む側で「受け取ったら接続エラー」としている識別子を、こちらから
        // 送り出せる形にはしない。送る側が同じ表を見ていないと相手に落とされる。
        for reserved in RESERVED_SETTINGS {
            let mut buffer = [0u8; 64];
            let mut writer = Writer::new(&mut buffer);
            assert!(
                encode_settings(&[(reserved, 1)], &mut writer).is_err(),
                "{reserved:#x} must not be written"
            );
        }
    }

    #[test]
    fn rejects_a_flag_setting_that_is_neither_zero_nor_one() {
        // RFC 9297 §2.1.1 と draft-ietf-webtrans-http3-02 §3.1 はどちらも
        // `H3_SETTINGS_ERROR` で接続を落とすことを求める。`value == 1` で
        // 済ませると、2 以上の値が「無効」として黙って通る。
        for flag in [
            settings::H3_DATAGRAM,
            settings::ENABLE_WEBTRANSPORT,
            settings::ENABLE_CONNECT_PROTOCOL,
        ] {
            for value in [2u64, 3, u64::from(u32::MAX)] {
                let entries = [(flag, value)];
                let mut buffer = [0u8; 64];
                let mut writer = Writer::new(&mut buffer);
                encode_settings(&entries, &mut writer).expect("room");
                let written = writer.to_position();

                assert!(
                    matches!(
                        read_peer_capabilities(&buffer[..written]),
                        Err(Error::Http3(Http3ErrorCode::SettingsError))
                    ),
                    "{flag:#x} = {value} must be a connection error"
                );
            }
        }
    }

    #[test]
    fn keeps_accepting_the_two_values_a_flag_may_hold() {
        // 弾きすぎないこと。0 は「対応しない」で、それ自体は正当な通知。
        for value in [0u64, 1] {
            let entries = [(settings::H3_DATAGRAM, value)];
            let mut buffer = [0u8; 64];
            let mut writer = Writer::new(&mut buffer);
            encode_settings(&entries, &mut writer).expect("room");
            let written = writer.to_position();

            let capabilities =
                read_peer_capabilities(&buffer[..written]).expect("0 and 1 are both valid");
            assert_eq!(capabilities.accepts_datagrams, value == 1);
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
            protocols: &[],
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
    fn refuses_to_write_a_target_the_server_side_would_refuse_to_read() {
        // **読む側だけを厳しくしない。** サーバは `:authority` に権限要素を、
        // `:path` に絶対経路を要求する。書ける形を揃えておかないと、自分が送った
        // 要求を自分のサーバが 400 で断る。応用が渡す値は相手から受けたものの
        // 転記でありうるので、中継を書く利用者にも同じ穴が渡る。
        let mut buffer = [0u8; 512];
        for hostile in ["good.example@evil.example", "evil.example/x", "host name"] {
            let request = SessionRequest { authority: hostile, path: "/echo", origin: None, protocols: &[] };
            let mut writer = Writer::new(&mut buffer);
            assert!(
                matches!(
                    write_connect_request(&request, &mut writer),
                    Err(Error::Http3(Http3ErrorCode::MessageError))
                ),
                "{hostile:?} must not be written as an authority"
            );
        }
        for hostile in ["../secret", "echo", "https://evil.example/echo"] {
            let request =
                SessionRequest { authority: "example.com:4433", path: hostile, origin: None, protocols: &[] };
            let mut writer = Writer::new(&mut buffer);
            assert!(
                matches!(
                    write_connect_request(&request, &mut writer),
                    Err(Error::Http3(Http3ErrorCode::MessageError))
                ),
                "{hostile:?} must not be written as a path"
            );
        }
    }

    #[test]
    fn encodes_a_path_longer_than_the_old_fixed_buffer() {
        // 512 バイトの作業領域では、ハフマンで縮めても 600 バイト級のトークンが
        // 書けなかった。上限は読む側と同じ 16 KiB。
        let path = format!("/echo?token={}", "Zq9-".repeat(1024));
        let request = SessionRequest { authority: "example.com", path: &path, origin: None, protocols: &[] };
        let frame = encode_connect_frame(&request).expect("fits the advertised limit");
        assert!(frame.len() > 512);
    }

    #[test]
    fn refuses_to_encode_a_block_beyond_the_advertised_limit() {
        // 自分のサーバでも読めない要求を送り出さない。符号化の失敗は
        // `BufferTooSmall` のままにせず、要求が不正であることとして返す。
        let path = format!("/{}", "Zq9-".repeat(MAX_CONNECT_BLOCK_LEN));
        let request = SessionRequest { authority: "example.com", path: &path, origin: None, protocols: &[] };
        assert!(matches!(
            encode_connect_frame(&request),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn omits_the_origin_header_when_not_supplied() {
        let request =
            SessionRequest { authority: "example.com", path: "/", origin: None, protocols: &[] };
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

    /// 要求ヘッダを書き、`(名前, 値)` の並びへ戻す。
    fn write_request_pairs(request: &SessionRequest<'_>) -> Vec<(String, String)> {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write_connect_request(request, &mut writer).expect("room");
        let written = writer.to_position();
        FieldIterator::new(&buffer[..written])
            .expect("valid prefix")
            .map(|line| {
                let line = line.expect("valid");
                (
                    String::from_utf8(line.name.to_vec()).expect("utf8"),
                    String::from_utf8(line.value.to_vec()).expect("utf8"),
                )
            })
            .collect()
    }

    #[test]
    fn offers_the_protocols_as_a_structured_list() {
        let request = SessionRequest {
            authority: "example.com",
            path: "/",
            origin: None,
            protocols: &["echo/2", "echo/1"],
        };
        let pairs = write_request_pairs(&request);
        assert!(pairs.contains(&(
            "wt-available-protocols".to_string(),
            r#""echo/2", "echo/1""#.to_string()
        )));
    }

    #[test]
    fn omits_the_protocol_offer_when_there_is_nothing_to_offer() {
        // 空の List は送らない (RFC 9651 §3.1)。
        let request =
            SessionRequest { authority: "example.com", path: "/", origin: None, protocols: &[] };
        let pairs = write_request_pairs(&request);
        assert!(!pairs.iter().any(|(name, _)| name == AVAILABLE_PROTOCOLS_FIELD));
    }

    #[test]
    fn refuses_to_offer_a_protocol_a_string_cannot_hold() {
        // 読む側で String として解けない値を書かない。判定は structured_fields と共有。
        for hostile in ["echo\n1", "caf\u{e9}", "a\tb"] {
            let protocols = [hostile];
            let request = SessionRequest {
                authority: "example.com",
                path: "/",
                origin: None,
                protocols: &protocols,
            };
            assert!(encode_connect_frame(&request).is_err(), "{hostile:?}");
        }
    }

    #[test]
    fn accepts_a_protocol_the_client_offered() {
        let selected = verify_selected_protocol(&["echo/2", "echo/1"], Some("echo/1"));
        assert_eq!(selected.expect("offered"), Some("echo/1".to_string()));
    }

    #[test]
    fn fails_with_the_alpn_error_when_the_server_strays_from_the_offer() {
        // draft-ietf-webtrans-http3-16 §3.3: 一覧に無い値・欠落はどちらも WT_ALPN_ERROR。
        for selected in [Some("echo/3"), None] {
            assert!(matches!(
                verify_selected_protocol(&["echo/2", "echo/1"], selected),
                Err(Error::Http3(Http3ErrorCode::AlpnError))
            ));
        }
    }

    #[test]
    fn ignores_a_selection_the_client_never_asked_for() {
        assert_eq!(verify_selected_protocol(&[], Some("echo/1")).expect("no offer"), None);
    }

    #[test]
    fn reports_a_peer_that_omits_the_web_transport_settings() {
        let capabilities = read_peer_capabilities(&[]).expect("empty is valid");
        assert!(!capabilities.supports_web_transport());
    }
}
