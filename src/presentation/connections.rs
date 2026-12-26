//! 1 本の QUIC 接続。複数の WebTransport セッションを載せられる。
//!
//! draft-ietf-webtrans-http3 §3 では、1 つの HTTP/3 接続の上に複数の WebTransport
//! セッションを多重化できる。セッションごとに接続を張り直すより、TLS ハンドシェイクも
//! 輻輳ウィンドウも共有できるぶん有利になる。
//!
//! 受信はこの層でまとめて引き受け、宛先セッションへ配る
//! ([`crate::infrastructure::http3::dispatchers`])。各セッションが直接 quinn を
//! 読むと、他のセッション宛のものを取りこぼす。

use crate::application::use_cases::accept_sessions::{
    accept_session, verify_web_transport_request,
};
use crate::application::use_cases::open_sessions::{
    PeerCapabilities, SessionRequest, begin_session, encode_connect_frame,
    verify_selected_protocol,
};
use crate::domain::errors::{CodecError, Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::http3::connect_requests::{
    ConnectRequest, read_connect_request, send_connect_request, write_connect_response,
};
use crate::infrastructure::http3::control_streams::{open_control_stream, read_peer_settings};
use crate::infrastructure::http3::dispatchers::{
    BidirectionalStream, Dispatcher, close_connection, drive,
};
use crate::infrastructure::http3::writers::write_all_within_deadline;
use crate::presentation::sessions::Session;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{Http3Frame, encode_http3_frame};
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

/// HTTP/3 が確立した 1 本の接続。
///
/// クライアントもサーバもこの型を共有する。違うのはセッションの開き方だけで、
/// クライアントは [`WebTransportConnection::open_session`]、サーバは
/// [`WebTransportConnection::accept_session`] を使う。
#[derive(Clone, Debug)]
pub struct WebTransportConnection {
    inner: Arc<ConnectionState>,
}

/// 接続を共有するための内側の状態。
#[derive(Debug)]
struct ConnectionState {
    connection: quinn::Connection,
    dispatcher: Dispatcher,
    capabilities: PeerCapabilities,
    /// 自分の制御ストリーム。閉じると相手が接続を落とすので保持し続ける。
    /// GOAWAY もここへ書く。
    control: AsyncMutex<quinn::SendStream>,
    /// 拡張 CONNECT を運ぶ双方向ストリームの受け口。サーバ側だけが用意する。
    requests: Option<AsyncMutex<mpsc::UnboundedReceiver<BidirectionalStream>>>,
    /// クライアント側で CONNECT に載せる `:authority`。
    authority: Option<String>,
    /// SETTINGS で相手に通知した、自分が受け入れるセッション数の上限。
    max_sessions: u64,
    /// まだ成立も拒否もしていない要求の数。サーバは受け入れ待ち、クライアントは
    /// CONNECT の応答待ち。
    reserved: Arc<AtomicUsize>,
    /// 受け取った CONNECT ストリーム ID の「次」。線 (`refuse_from`) を引くときの候補。
    ///
    /// RFC 9114 §5.2 では**通知した識別子以上**が拒否対象なので、いま処理中のものを
    /// 含めないために 1 つ先を指す。何も受け取っていなければ 0。**GOAWAY に直接
    /// 出さない** — 線を引いた後に届いて断った要求でも進む。
    next_rejected: AtomicU64,
    /// GOAWAY で通知済みの識別子。まだなら [`NOT_SENT`]。
    goaway_sent: AtomicU64,
    /// これ以上の要求 ID は断る、という境目。GOAWAY を出すまでは [`NOT_SENT`]。
    refuse_from: AtomicU64,
    /// 制御ストリームへの書き込みが途中で失敗したか。
    ///
    /// **途中まで書けたストリームを使い回さない。** `write_all_within_deadline` は
    /// 期限で打ち切るので、窓を開けない相手には GOAWAY を数バイトだけ書いた状態で
    /// 返りうる。そこへ次の GOAWAY を書くと、切れたフレームの尻に次のフレームが
    /// 継ぎ足された制御ストリームが相手に届く。**2 段階で送る手順 (RFC 9114 §5.2)
    /// はまさに 2 度呼ぶ形なので、これは実際に踏まれる。** 相手はフレームの
    /// 取り違えを起こし、こちらは「識別子を増やした」ように見えて `H3_ID_ERROR`
    /// で落とされうる。
    ///
    /// 制御ストリームはリセットも終了もできない (同 §6.2.1 は
    /// `H3_CLOSED_CRITICAL_STREAM` と定める) ので、印を立てて以後の書き込みを
    /// 断るほかない。
    control_broken: AtomicBool,
}

/// GOAWAY をまだ送っていないことを表す番兵。
///
/// 識別子は 62 ビットに収まるので、この値と衝突しない。
const NOT_SENT: u64 = u64::MAX;

/// 台帳への登録。畳む前に手放すと登録が消える。
///
/// 失敗経路ごとに `unregister` を書くと、`?` を 1 つ足した時点で漏れる。実際に
/// `send_connect_request` と `write_connect_response` の 2 箇所で漏れていて、
/// セッション枠が恒久的に失われていた。所有物にして、成立したときだけ残す。
#[derive(Debug)]
struct SessionRegistration {
    dispatcher: Dispatcher,
    session_id: SessionId,
    committed: bool,
}

impl SessionRegistration {
    /// 登録した直後の状態を包む。
    const fn hold(dispatcher: Dispatcher, session_id: SessionId) -> Self {
        Self { dispatcher, session_id, committed: false }
    }

    /// セッションが立った。登録を残す。
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        if !self.committed {
            self.dispatcher.unregister(self.session_id);
        }
    }
}

/// 初期化中の接続。成立しなければ落ちた時点で QUIC 接続を閉じる。
///
/// # ハンドルを落とすだけでは閉じない
///
/// [`Dispatcher::adopt`] は制御ストリームの見張りと引き取り役を起こし、どちらも
/// 接続の複製を握る。`read_peer_settings` が起こす型読みのタスクもストリームを
/// 握り、quinn ではストリームも接続の生存に数える。**初期化が失敗した時点で
/// こちらの `quinn::Connection` を落としても、それらが残るかぎり接続は閉じない。**
/// 生存確認を入れているぶんアイドルタイムアウトも効かない。
///
/// 実際に漏れていた。SETTINGS に `H3_DATAGRAM` を載せない相手 1 本ごとに、
/// QUIC 接続とタスク 2 つが恒久的に残る。無認証で、送るのは数十バイトの
/// SETTINGS だけ。並べたぶんだけ積み上がる。
///
/// # 所有物にする理由
///
/// 失敗経路ごとに `close` を書くと、`?` を 1 つ足した時点で漏れる
/// ([`SessionRegistration`] と同じ)。加えて**期限による打ち切りは cancel なので、
/// 後始末を書く場所そのものが無い。** 外側の `SETUP_DEADLINE` は初期化の途中で
/// 未来を捨てるだけなので、`Drop` に載せる以外に手がない。
#[derive(Debug)]
struct SetupGuard {
    connection: quinn::Connection,
    code: Http3ErrorCode,
    committed: bool,
}

impl SetupGuard {
    /// 初期化に入る接続を包む。
    ///
    /// 既定の符号は `H3_MISSING_SETTINGS`。commit も blame もされずに落ちる道は
    /// 期限による打ち切りだけで、それは「初期化が終わらなかった」に当たる。
    fn hold(connection: quinn::Connection) -> Self {
        Self { connection, code: Http3ErrorCode::MissingSettings, committed: false }
    }

    /// 初期化の結果を記録する。
    ///
    /// 成立したら手を引く。以後閉じる役目は [`ConnectionState::drop`] が引き継ぐ。
    /// 失敗なら理由を符号へ写して、相手に「なぜ閉じたか」を伝える。
    fn record<T>(&mut self, outcome: &Result<T>) {
        match outcome {
            Ok(_) => self.committed = true,
            Err(Error::Http3(code)) => self.code = *code,
            // 相手は仕様に反していない。WebTransport を扱わないだけなので、
            // 「用が済んだ」として閉じる (RFC 9114 §8.1 の `H3_NO_ERROR`)。
            // ここを違反の符号にすると、対応していないサーバに違反を着せる。
            Err(Error::WebTransportUnsupported) => self.code = Http3ErrorCode::NoError,
            // QUIC やソケットの失敗。相手はもう聞いていないので符号は既定のまま。
            Err(_) => {}
        }
    }
}

impl Drop for SetupGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let code = u32::try_from(self.code.to_u64()).unwrap_or(0);
        self.connection.close(code.into(), b"http/3 setup failed");
    }
}

/// 受け入れ待ちの 1 枠。落ちた時点で数が戻る。
#[derive(Debug)]
struct ReservedSlot(Arc<AtomicUsize>);

impl Drop for ReservedSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// GOAWAY より後に来た要求を打ち切る。
///
/// 応答は書かない。RFC 9114 §5.2 は識別子以上の要求を明示的に取り消すことを
/// 求め、§4.1.1 は「クライアントは、サーバに拒否された要求をそもそも送らなかった
/// ものとして扱え、後で再試行できる」と述べる。`H3_REQUEST_REJECTED` はその
/// 「処理していない」を伝える符号。応答を書くと処理したことになり、再試行して
/// よいかどうかが伝わらない。
fn cancel_request(send: &mut quinn::SendStream, receive: &mut quinn::RecvStream) {
    abort_connect_stream(send, receive, Http3ErrorCode::RequestRejected);
}

/// CONNECT ストリームを両方向とも `code` で打ち切る。
fn abort_connect_stream(
    send: &mut quinn::SendStream,
    receive: &mut quinn::RecvStream,
    code: Http3ErrorCode,
) {
    let code = quinn::VarInt::from_u64(code.to_u64()).unwrap_or(quinn::VarInt::from_u32(0));
    let _ = send.reset(code);
    let _ = receive.stop(code);
}

/// まだ応答していない CONNECT ストリーム。
///
/// **応答せずに落ちたら `H3_REQUEST_REJECTED` でリセットする。** quinn の既定は
/// 暗黙の FIN で、クライアントには「応答の無いまま終わった要求」に見え、何が
/// 起きたか分からない。リセットなら「処理していない、試し直してよい」
/// (RFC 9114 §4.1.1) と伝わり、`RESPONSE_DEADLINE` を待たずに失敗を知れる。
/// 応用が `accept` も `reject` も呼ばずに捨てた場合と、検証で断った場合の両方に効く。
#[derive(Debug)]
struct UnansweredStreams {
    inner: Option<(quinn::SendStream, quinn::RecvStream)>,
}

impl UnansweredStreams {
    /// 送信側を借りる。応答を書くため。
    fn peek_send(&mut self) -> Result<&mut quinn::SendStream> {
        self.inner.as_mut().map(|(send, _)| send).ok_or(Error::Closed)
    }

    /// 応答を書き終えたストリームを取り出す。以後は落ちてもリセットしない。
    fn take(&mut self) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        self.inner.take().ok_or(Error::Closed)
    }
}

impl Drop for UnansweredStreams {
    fn drop(&mut self) {
        if let Some((mut send, mut receive)) = self.inner.take() {
            abort_connect_stream(&mut send, &mut receive, Http3ErrorCode::RequestRejected);
        }
    }
}

/// 1 本の要求ストリームだけを断る。接続には触れない。
async fn refuse_stream(send: &mut quinn::SendStream, status: u16) -> Result<()> {
    write_connect_response(send, status, None).await?;
    send.finish()?;
    Ok(())
}

/// 断るための状態コードとして使えるかを確かめる。
///
/// **2xx は「確立した」を意味する** (RFC 9220 §3、draft-ietf-webtrans-http3-16 §3.3)。
/// 断るつもりで 2xx を書くと、クライアントだけがセッションが立ったと考える。
/// こちらは台帳に載せていないので、受信も送信も宛先がない。
///
/// 応用が状態コードを変数で組み立てて渡す形は普通にあるので、ライブラリ側で
/// 閉じる。書かずに失敗させるのは、それが安全側だから — 呼び出し側が
/// [`IncomingSession`] を失えば CONNECT ストリームはリセットされ、クライアントは
/// 期限を待たずに失敗を知る。
fn verify_refusal_status(status: u16) -> Result<()> {
    if (200..300).contains(&status) {
        return Err(Error::Http3(Http3ErrorCode::GeneralProtocolError));
    }
    Ok(())
}

/// 選んだアプリケーションプロトコルがクライアントの一覧にあるかを確かめる。
///
/// 一覧が空 (提示が無いか、読めずに無視された) なら何も選べない。
fn verify_offered_protocol(request: &ConnectRequest, protocol: &str) -> Result<()> {
    if request.available_protocols.iter().any(|offered| offered == protocol) {
        return Ok(());
    }
    Err(Error::Http3(Http3ErrorCode::AlpnError))
}

/// 期限つきで拡張 CONNECT を読み、WebTransport のものか確かめる。
async fn read_web_transport_request(receive: &mut quinn::RecvStream) -> Result<ConnectRequest> {
    let request = tokio::time::timeout(REQUEST_DEADLINE, read_connect_request(receive))
        .await
        .map_err(|_| Error::Http3(Http3ErrorCode::RequestIncomplete))??;
    verify_web_transport_request(&request)?;
    Ok(request)
}

impl Drop for ConnectionState {
    /// 最後のハンドルが落ちたら QUIC 接続を閉じる。
    ///
    /// 受信を回す駆動役が接続の複製を握っているので、黙って落とすだけでは閉じない。
    /// 生存確認を有効にしているぶんアイドルタイムアウトも効かず、誰も使わない接続と
    /// タスクが残り続ける。quinn の「最後のハンドルで閉じる」に合わせて明示的に閉じる。
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

/// 自分の上限を超えた要求へ返す状態コード。
///
/// 429 は「いまは多すぎる」であって「その経路が無い」ではない。1 本閉じれば
/// 通るので、後で試し直せることが相手に伝わる。
const SESSION_LIMIT_STATUS: u16 = 429;

/// 読めない要求へ返す状態コード。
const BAD_REQUEST_STATUS: u16 = 400;

// 断るための状態コードが 2xx に入ると、クライアントだけがセッションが立ったと
// 考える。値を書き換えたときにここで止める。
const _: () = assert!(SESSION_LIMIT_STATUS >= 300);
const _: () = assert!(BAD_REQUEST_STATUS >= 300);

/// 拡張 CONNECT を読み切るのに待つ上限。
///
/// HEADERS のフレーム型だけ書いて黙る相手に、その接続の受け入れを止めさせない。
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// GOAWAY フレームを組み立てる作業バッファの大きさ。
const GOAWAY_BUFFER_LEN: usize = 16;

/// HTTP/3 の初期化を待つ上限。
///
/// 向きを問わない。相手が制御ストリームを開かないまま黙る形は、こちらが
/// クライアントでもサーバでも同じ。
///
/// **読み取りだけでなく初期化全体を囲う。** こちらから制御ストリームを開く
/// `open_uni` は、相手が通知した単方向ストリームの本数が 0 なら待つ。相手が
/// 決める待ちなので、読み取りに期限を置いても、その手前で永久に止められる。
const SETTINGS_DEADLINE: Duration = Duration::from_secs(10);

/// CONNECT ストリームを開けるようになるまで待つ上限。
///
/// **初期化と同じ穴が、セッションを開くところにも空いていた。** `open_bi` は、
/// 相手が通知したクライアント開始の双方向ストリームの本数が尽きていれば待つ。
/// `initial_max_streams_bidi` を 0 で通知して広げない相手には永久に返らない。
///
/// 単方向のぶん ([`SETTINGS_DEADLINE`]) は初期化ごと囲ってあるが、そちらを満たす
/// 相手が双方向だけ 0 にすると、HTTP/3 の確立までは通って `open_session` で止まる。
/// **[`RESPONSE_DEADLINE`] を置いた意味がそこで消える** — 応答しないサーバに
/// 握らせない期限を、その 1 つ手前で素通りできてしまう。生存確認を入れているので
/// アイドルタイムアウトでも解けない。
///
/// # 代償は承知の上
///
/// WebTransport の双方向ストリームは CONNECT ストリームと同じ枠を使う。応用が枠を
/// 使い切ったまま `open_session` を呼ぶと、以前は空くまで待っていたものが 10 秒で
/// 失敗するようになる。それでよいのは、待ち続けても「相手が渋っている」のか
/// 「自分が使い切っている」のかが呼び出し側から区別できないため。失敗を返せば
/// 手持ちを畳んでから呼び直せる。応用がストリームを開く口
/// ([`crate::presentation::sessions::Session::open_bi`]) には同じ期限を置かない —
/// あちらで待つのは背圧そのもの。
///
/// [`RESPONSE_DEADLINE`]:
///     crate::infrastructure::http3::connect_requests
const CONNECT_STREAM_DEADLINE: Duration = Duration::from_secs(10);

/// サーバが段階的終了の 1 段階目に通知する識別子。
///
/// RFC 9114 §5.2 が定める手順そのもの。「段階的に終了しようとしている端点は、
/// 取りうる最大値 (サーバは 2^62-4、クライアントは 2^62-1) を入れた GOAWAY を
/// 送ってよい。これにより相手は新しい要求やプッシュの作成をやめる」。
/// 飛んでいる途中の要求が届くのを待ってから、2 段階目で実際に処理する範囲を
/// 通知する。
pub const SERVER_GOAWAY_MAXIMUM: u64 = (1 << 62) - 4;

/// クライアントが通知する識別子。
///
/// クライアントが出すのはプッシュ ID。本クレートはサーバプッシュを 1 つも
/// 受け取らないので、範囲は最初から確定していて 0 でよい。2 段階に分ける理由が
/// ない。要求 ID を出してはならない。
pub const CLIENT_GOAWAY_IDENTIFIER: u64 = 0;

// 通知する識別子は可変長整数に収まらなければならない (RFC 9000 §16)。
const _: () = assert!(SERVER_GOAWAY_MAXIMUM < (1 << 62));
// クライアント開始の双方向ストリーム ID は 4 の倍数 (RFC 9000 §2.1)。
const _: () = assert!(SERVER_GOAWAY_MAXIMUM.is_multiple_of(4));

impl WebTransportConnection {
    /// クライアントとして HTTP/3 を確立する。
    ///
    /// **失敗したら QUIC 接続を閉じる。** 初期化の途中で起こしたタスクが接続の
    /// 複製を握るので、ハンドルを落とすだけでは残る (`SetupGuard`)。
    pub async fn establish_as_client(
        connection: quinn::Connection,
        authority: &str,
        max_sessions: u64,
    ) -> Result<Self> {
        let mut guard = SetupGuard::hold(connection.clone());
        let outcome = Self::set_up_as_client(connection, authority, max_sessions).await;
        guard.record(&outcome);
        outcome
    }

    /// クライアント側の初期化そのもの。閉じる判断は呼び出し側が持つ。
    async fn set_up_as_client(
        connection: quinn::Connection,
        authority: &str,
        max_sessions: u64,
    ) -> Result<Self> {
        let (dispatcher, control, capabilities) =
            initialise(&connection, max_sessions).await?;
        verify_client_side(&capabilities)?;
        tokio::spawn(drive(connection.clone(), dispatcher.clone()));
        Ok(Self {
            inner: Arc::new(ConnectionState {
                connection,
                dispatcher,
                capabilities,
                control: AsyncMutex::new(control),
                requests: None,
                authority: Some(authority.to_string()),
                max_sessions,
                reserved: Arc::new(AtomicUsize::new(0)),
                next_rejected: AtomicU64::new(0),
                goaway_sent: AtomicU64::new(NOT_SENT),
                refuse_from: AtomicU64::new(NOT_SENT),
                control_broken: AtomicBool::new(false),
            }),
        })
    }

    /// サーバとして HTTP/3 を確立する。
    ///
    /// **失敗したら QUIC 接続を閉じる。** 待ち受け側では効きが大きい。閉じないと、
    /// SETTINGS を送るだけの相手 1 本ごとに接続とタスクが恒久的に残る
    /// (`SetupGuard`)。
    pub async fn establish_as_server(
        connection: quinn::Connection,
        max_sessions: u64,
    ) -> Result<Self> {
        let mut guard = SetupGuard::hold(connection.clone());
        let outcome = Self::set_up_as_server(connection, max_sessions).await;
        guard.record(&outcome);
        outcome
    }

    /// サーバ側の初期化そのもの。閉じる判断は呼び出し側が持つ。
    async fn set_up_as_server(
        connection: quinn::Connection,
        max_sessions: u64,
    ) -> Result<Self> {
        let (dispatcher, control, capabilities) =
            initialise(&connection, max_sessions).await?;
        crate::application::use_cases::accept_sessions::verify_client_capabilities(
            &capabilities,
        )?;
        // 受け口を用意してから回す。順序を逆にすると最初の CONNECT を落とす。
        let requests = dispatcher.accept_requests();
        tokio::spawn(drive(connection.clone(), dispatcher.clone()));
        Ok(Self {
            inner: Arc::new(ConnectionState {
                connection,
                dispatcher,
                capabilities,
                control: AsyncMutex::new(control),
                requests: Some(AsyncMutex::new(requests)),
                authority: None,
                max_sessions,
                reserved: Arc::new(AtomicUsize::new(0)),
                next_rejected: AtomicU64::new(0),
                goaway_sent: AtomicU64::new(NOT_SENT),
                refuse_from: AtomicU64::new(NOT_SENT),
                control_broken: AtomicBool::new(false),
            }),
        })
    }

    /// 相手のアドレスを返す。
    pub fn to_peer_address(&self) -> SocketAddr {
        self.inner.connection.remote_address()
    }

    /// 相手の対応状況を返す。
    pub fn to_capabilities(&self) -> PeerCapabilities {
        self.inner.capabilities
    }

    /// いま張られているセッション数を返す。
    pub fn count_sessions(&self) -> usize {
        self.inner.dispatcher.count_sessions()
    }

    /// 相手から GOAWAY を受け取っていればその識別子を返す。
    ///
    /// 受け取った後に新しいセッションを開いてはならない (RFC 9114 §5.2)。
    pub fn peek_goaway(&self) -> Option<u64> {
        self.inner.dispatcher.peek_goaway()
    }

    /// クライアントとして新しいセッションを開く。
    ///
    /// 同じ接続の上に何本でも開ける。相手が通知した上限
    /// ([`PeerCapabilities::max_sessions`]) を超える要求は送らない。
    ///
    /// **相手がフロー制御を有効にしていなければ 1 本まで。** draft-ietf-webtrans-http3-16
    /// §5.1: "If flow control is not enabled, clients MUST NOT attempt to establish
    /// more than one simultaneous WebTransport session." 2 本目は送らずに
    /// [`Error::WouldExceedSessionLimit`] で失敗する。実測した Chromium を含め、
    /// `SETTINGS_WT_INITIAL_*` を出さないサーバがそれにあたる。
    ///
    /// **相手に無期限で握らせない。** 双方向ストリームの枠を出さないサーバは
    /// `CONNECT_STREAM_DEADLINE` で、CONNECT に応答しないサーバは
    /// `RESPONSE_DEADLINE` で打ち切る。どちらも 10 秒。
    pub async fn open_session(&self, path: &str, origin: Option<&str>) -> Result<Session> {
        self.open_session_with_protocols(path, origin, &[]).await
    }

    /// アプリケーションプロトコルを提示してセッションを開く
    /// (draft-ietf-webtrans-http3-16 §3.3)。
    ///
    /// `protocols` は優先順。空なら [`WebTransportConnection::open_session`] と同じ。
    /// サーバが選んだものは [`Session::peek_protocol`] で読める。
    ///
    /// **提示したら、選ばれなかったときは開かない。** 応答に `wt-protocol` が無い、
    /// 読めない、または一覧に無い値なら、CONNECT ストリームを `WT_ALPN_ERROR` で
    /// リセットして [`Http3ErrorCode::AlpnError`] を返す。同節は交渉を必要とする
    /// クライアントにこれを求めており、提示したことを「必要とする」と見なしている。
    /// Structured Field の String に置けない文字 (0x20〜0x7E の外) を含む値は、
    /// ストリームを開く前に失敗する。
    pub async fn open_session_with_protocols(
        &self,
        path: &str,
        origin: Option<&str>,
        protocols: &[&str],
    ) -> Result<Session> {
        let authority = self
            .inner
            .authority
            .as_deref()
            .ok_or(Error::Http3(Http3ErrorCode::GeneralProtocolError))?;
        let request = SessionRequest { authority, path, origin, protocols };
        // 書けない要求 (形の不正、上限超え) はストリームを開く前に落とす。
        let frame = encode_connect_frame(&request)?;
        // 枠は開く前に取り、成立するまで握る。落ちれば戻る (`ReservedSlot`)。
        let _slot = self.reserve_opening_slot()?;

        let (mut send, mut receive) = self.open_connect_stream().await?;
        let stream_id = StreamId::try_from_u64(send.id().into())?;
        let mut entity = begin_session(stream_id, &self.inner.capabilities)?;

        // 応答より前に相手がストリームを開いてくることがあるので、先に登録する。
        // 立たなかったときに登録を戻すのは `registration` の役目。
        let session_id = entity.to_id();
        let inbox = self.inner.dispatcher.register(session_id);
        let registration =
            SessionRegistration::hold(self.inner.dispatcher.clone(), session_id);

        let response = match send_connect_request(&mut send, &mut receive, &frame).await {
            Ok(response) => response,
            Err(error) => {
                // 応答の前に要求ストリームに載ってはならないフレームが来た。サーバ側の
                // 判定 (`route_request`) と同じく接続ごと畳む (RFC 9114 §4.1)。
                if let Error::Http3(code @ Http3ErrorCode::FrameUnexpected) = error {
                    close_connection(self.peek_quinn(), code);
                }
                self.settle_qpack_failure(&error, &mut send, &mut receive);
                return Err(error);
            }
        };
        entity.record_connect_response(response.status, self.inner.capabilities.accepts_datagrams)?;
        let protocol = match verify_selected_protocol(protocols, response.protocol.as_deref()) {
            Ok(protocol) => protocol,
            Err(error) => {
                // 同 §3.3: "MUST close the WebTransport session with a WT_ALPN_ERROR
                // error code"。応用の符号ではないので終了カプセルには載せず、
                // CONNECT ストリームのリセットで伝える (§6)。
                abort_connect_stream(&mut send, &mut receive, Http3ErrorCode::AlpnError);
                return Err(error);
            }
        };

        registration.commit();
        Ok(Session::assemble(self.clone(), entity, send, receive, inbox, protocol))
    }

    /// 拡張 CONNECT を載せる双方向ストリームを、期限つきで開く。
    ///
    /// 待つのは相手が決める本数の枠。**期限を置く場所はここしかない。** 開けた後の
    /// 書き込みと読み取りには既に期限があるが、どちらも「ストリームが手に入った後」
    /// の話で、手前で止められると効かない。
    ///
    /// 符号は `H3_EXCESSIVE_LOAD`。RFC 9114 §8.1 の「相手が過大な負荷を生みかねない
    /// 振る舞いを見せた」に載せる。枠を開けないままこちらに待ちを握らせ続けるのが
    /// まさにそれで、[`write_all_within_deadline`] が窓を開けない相手へ使うのと
    /// 同じ理由。仕様違反ではないので、違反の符号は着せない。
    async fn open_connect_stream(&self) -> Result<BidirectionalStream> {
        tokio::time::timeout(CONNECT_STREAM_DEADLINE, self.inner.connection.open_bi())
            .await
            .map_err(|_| Error::Http3(Http3ErrorCode::ExcessiveLoad))?
            .map_err(Error::from)
    }

    /// 新しいセッションを開いてよいかを確かめ、相手の上限の中に 1 枠を取る。
    ///
    /// **確かめるだけでは足りない。** 台帳への登録は `open_bi` と CONNECT の後なので、
    /// 数えてから開くまでの間に並行した `open_session` が同じ空きを見る。上限 1 の
    /// 相手へ 2 本同時に送ると、片方は相手の 429 で落ち、ストリームも 1 本失う。
    /// サーバ側の受け入れと同じ `try_reserve_session_slot` で判定と確保を 1 つにする。
    fn reserve_opening_slot(&self) -> Result<ReservedSlot> {
        if self.peek_goaway().is_some() {
            return Err(Error::Closed);
        }
        let capabilities = self.inner.capabilities;
        let limit = capabilities.limit_sessions(capabilities.max_sessions);
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        self.try_reserve_session_slot(limit).ok_or(Error::WouldExceedSessionLimit)
    }

    /// サーバとして次の拡張 CONNECT を受け取る。
    ///
    /// 同じ接続の上で何度でも呼べる。接続が閉じられたら [`Error::Closed`]。
    ///
    /// **自分が通知した上限を超える要求はここで断る。** 応用側には渡さない。
    /// 通知した数を守らないなら通知する意味がないうえ、セッションごとに
    /// 受信キューを確保するので、相手に確保量を決めさせることになる。
    ///
    /// **相手がフロー制御を有効にしていなければ上限は 1 本で、超えたら 429 ではなく
    /// `H3_REQUEST_REJECTED` でリセットする** (draft-ietf-webtrans-http3-16 §5.1 の
    /// MUST)。実測した Chromium がこれにあたる。数えるのは読めた拡張 CONNECT だけで、
    /// 読めない要求は従来どおり 400 で断る — セッションの要求ではないので。
    pub async fn accept_session(&self) -> Result<IncomingSession> {
        loop {
            let (mut send, mut receive) = self.receive_request_stream().await?;
            // 受け入れなかった要求のセッション ID は「終わった」と記録する。記録しないと、
            // CONNECT の直後に届いたそのセッション宛のストリームが接続の寿命まで
            // 保留に残る (draft-ietf-webtrans-http3-16 §6)。断る経路は 4 つあり
            // (GOAWAY 後、読めない要求、上限、応用の reject)、どれも落とせば戻る形にする。
            let retirement = self.hold_retirement(send.id().into());
            if self.refuses_after_goaway(send.id().into()) {
                cancel_request(&mut send, &mut receive);
                continue;
            }
            let Some((request, mut send, receive)) = self.qualify_request(send, receive).await
            else {
                continue;
            };
            let Some(reserved) = self.try_reserve_session_slot(self.to_session_limit()) else {
                // 断っても接続は残す。1 本閉じれば次は受けられる。
                self.refuse_excess_session(&mut send, receive).await;
                continue;
            };
            return Ok(IncomingSession {
                connection: self.clone(),
                request,
                streams: UnansweredStreams { inner: Some((send, receive)) },
                _reserved: reserved,
                retirement,
            });
        }
    }

    /// 要求を運ぶ双方向ストリームを 1 本受け取る。
    ///
    /// [`Err`] を返すのは接続が終わったときだけ。個々の要求の失敗はここには来ない。
    async fn receive_request_stream(&self) -> Result<BidirectionalStream> {
        let requests = self
            .inner
            .requests
            .as_ref()
            .ok_or(Error::Http3(Http3ErrorCode::GeneralProtocolError))?;
        let stream = {
            let mut guard = requests.lock().await;
            guard.recv().await.ok_or(Error::Closed)?
        };
        // GOAWAY で「ここから先は断る」と言える位置を進めておく。いま受け取った
        // ものは処理するので、指すのは 1 つ先。
        let identifier: u64 = stream.0.id().into();
        self.inner.next_rejected.fetch_max(identifier + 4, Ordering::Relaxed);
        Ok(stream)
    }

    /// HTTP/3 接続全体の段階的終了を告げる (RFC 9114 §5.2)。
    ///
    /// 効くのは接続全体で、セッション 1 本ではない。相手はこの接続で新しい
    /// WebTransport セッションを開けなくなり、同じ相手と新しくセッションを張るには
    /// 別の HTTP/3 接続を開かなければならない (draft-ietf-webtrans-http3-16 §4.7)。
    /// 既にあるセッションへは「接続の終了が始まった」という通知にもなる。
    ///
    /// QUIC 接続は閉じない。いつ閉じるかは呼び出し側が決める。
    ///
    /// **セッションを 1 本だけ畳みたいなら [`Session::send_drain`]。** 同 §4.7 は
    /// GOAWAY を受けた後も既にあるセッションを使い続けてよい (MAY) としているが、
    /// 続けることを要求してはいない。実測した Chromium 141 は続けず、GOAWAY の
    /// 直後にセッションごと終了した。どちらも仕様の範囲内なので、1 本だけ畳む
    /// つもりで GOAWAY を使うと相手次第で結果が変わる。
    ///
    /// # 2 段階で送る
    ///
    /// サーバの 1 回目は [`SERVER_GOAWAY_MAXIMUM`]。これは「新しい要求を作るな」と
    /// だけ伝える段で、飛んでいる途中のものはまだ受け取る。2 回目以降で実際に
    /// 処理する範囲を通知する。何度呼んでもよく、識別子は決して増えない
    /// (増やすのは `H3_ID_ERROR` にあたる違反)。
    ///
    /// [`Session::send_drain`]: crate::presentation::sessions::Session::send_drain
    pub async fn send_goaway(&self) -> Result<()> {
        // **決定・記録・書き込みを 1 つの錠の中で行う。** 決定を外に出すと、
        // 同時に呼ばれたときに「後から計算したほうが先に書く」順序が起きる。
        // 間に新しい要求が届いていると、ワイヤ上で識別子が増える。増やすのは
        // `H3_ID_ERROR` にあたる違反で、相手は接続ごと落としてよい。
        let mut control = self.inner.control.lock().await;
        // **一度切れたストリームへは二度と書かない。** 詳細は
        // [`ConnectionState::control_broken`]。
        if self.inner.control_broken.load(Ordering::Relaxed) {
            return Err(Error::Closed);
        }
        let identifier = self.to_next_goaway_identifier();
        self.draw_the_line();
        // 書き込みが途中で失敗しても、以後の判定が揺れないように先に記録する。
        self.inner.goaway_sent.store(identifier, Ordering::Relaxed);

        let mut buffer = [0u8; GOAWAY_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        encode_http3_frame(&Http3Frame::GoAway { identifier }, &mut writer)?;
        let written = writer.to_position();

        // 期限つきで書く。錠の内側なので、窓を開けない相手に止められると以後の
        // `send_goaway` がすべて止まり、接続を畳む手立てが消える。
        if let Err(error) = write_all_within_deadline(&mut control, &buffer[..written]).await {
            // 途中まで書けている。継ぎ足すと相手には壊れたフレームが届く。
            self.inner.control_broken.store(true, Ordering::Relaxed);
            return Err(error);
        }
        Ok(())
    }

    /// 次に通知する識別子を決める (RFC 9114 §5.2)。
    ///
    /// サーバの 1 回目は最大値。2 回目以降は実際の境目を出し、前回値を上回らせない。
    /// クライアントはプッシュ ID で、最初から確定している。
    fn to_next_goaway_identifier(&self) -> u64 {
        if self.inner.requests.is_none() {
            return CLIENT_GOAWAY_IDENTIFIER;
        }
        choose_server_goaway_identifier(
            self.inner.goaway_sent.load(Ordering::Relaxed),
            self.inner.refuse_from.load(Ordering::Relaxed),
        )
    }

    /// ここから先の要求は受けない、という線を引く。
    ///
    /// 線は要求 ID で持つ。ワイヤに出す識別子とは別で、1 回目に最大値を通知した
    /// 時点でも、こちらは「GOAWAY を出した時点で受け取っていた要求の 1 つ先」から
    /// 断る。通知より厳しくなるが、断るときは処理していないと伝えるので
    /// (`H3_REQUEST_REJECTED`)、相手は別の接続で試し直せる。RFC 9114 §4.1.1 は
    /// 「拒否された要求は送らなかったものとして扱える」と述べている。
    ///
    /// 線は一度引いたら動かさない。後から来た要求で緩めると、断ると言った相手を
    /// 受け入れてしまう。
    /// 呼び出しは `send_goaway` が制御ストリームの錠で直列化しているが、読んで
    /// 書くのを分けない。分けたままだと、順序を守っているのが錠であることが
    /// 見えず、外へ出した瞬間に線が緩む。
    fn draw_the_line(&self) {
        let proposed = self.inner.next_rejected.load(Ordering::Relaxed);
        // 下げる向きにしか動かさない。`fetch_min` がそのまま 1 つの原子操作になる。
        self.inner.refuse_from.fetch_min(proposed, Ordering::Relaxed);
    }

    /// 自分が通知した GOAWAY の識別子を返す。まだなら [`None`]。
    pub fn peek_goaway_sent(&self) -> Option<u64> {
        match self.inner.goaway_sent.load(Ordering::Relaxed) {
            NOT_SENT => None,
            identifier => Some(identifier),
        }
    }

    /// 要求ストリームのセッション ID を、受け入れるまで「終わった」扱いで握る。
    ///
    /// 振り分け役の `unregister` は登録していない ID も受け付け、終わった印だけを
    /// 残す。だから断る経路では [`SessionRegistration`] を落とすだけでよい。
    fn hold_retirement(&self, stream_id: u64) -> Option<SessionRegistration> {
        let stream_id = StreamId::try_from_u64(stream_id).ok()?;
        let session_id = SessionId::try_from_stream_id(stream_id).ok()?;
        Some(SessionRegistration::hold(self.inner.dispatcher.clone(), session_id))
    }

    /// GOAWAY の後に来た要求かを判定する。
    ///
    /// 断るときは応答を書かず `H3_REQUEST_REJECTED` で流す。処理していない以上、
    /// 相手は別の接続で試し直してよい (RFC 9114 §5.2)。
    fn refuses_after_goaway(&self, identifier: u64) -> bool {
        identifier >= self.inner.refuse_from.load(Ordering::Relaxed)
    }

    /// フィールドセクションを解けなかったとき、RFC 9204 の定める単位で畳む。
    /// QPACK の失敗でなければ何もせず `false`。
    ///
    /// - **参照の誤りは接続ごと** (§2.2.3、§3.1、§4.5.1.1 の MUST)。存在しない
    ///   静的索引も、容量 0 なのに来た動的テーブルの参照も、相手の符号化器が
    ///   壊れている印。
    /// - **解けなかっただけならそのストリームだけ** (§7.4)。応答は書かない —
    ///   読めていない要求に状態コードで答えると、何を断ったのかが曖昧になる。
    ///
    /// 名前・値の形の誤りは HTTP のメッセージの誤り (`H3_MESSAGE_ERROR`) で、
    /// こちらでは扱わない。呼び出し側が 400 で断る。
    fn settle_qpack_failure(
        &self,
        error: &Error,
        send: &mut quinn::SendStream,
        receive: &mut quinn::RecvStream,
    ) -> bool {
        match error {
            Error::Codec(CodecError::QpackInvalidReference) => {
                close_connection(self.peek_quinn(), Http3ErrorCode::QpackDecompressionFailed);
            }
            Error::Codec(CodecError::QpackDecompression) => {
                abort_connect_stream(send, receive, Http3ErrorCode::QpackDecompressionFailed);
            }
            _ => return false,
        }
        true
    }

    /// 要求を読み、WebTransport の拡張 CONNECT か確かめる。
    ///
    /// **読めない要求はそのストリームだけ断り、[`None`] を返す。** 接続ごと落とすと、
    /// 同じ接続に載っている他のセッションまで巻き添えになる。`GET /` を 1 本
    /// 投げるだけで全部切れる、という壊し方ができてしまう。
    async fn qualify_request(
        &self,
        mut send: quinn::SendStream,
        mut receive: quinn::RecvStream,
    ) -> Option<(ConnectRequest, quinn::SendStream, quinn::RecvStream)> {
        let request = match read_web_transport_request(&mut receive).await {
            Ok(request) => request,
            Err(error) => {
                if !self.settle_qpack_failure(&error, &mut send, &mut receive) {
                    let _ = refuse_stream(&mut send, BAD_REQUEST_STATUS).await;
                }
                return None;
            }
        };
        Some((request, send, receive))
    }

    /// `limit` に空きがあれば成立待ちを 1 つ確保する。無ければ [`None`]。
    ///
    /// 判定と確保を `fetch_update` で 1 つにする。分けると、`accept_session` や
    /// `open_session` を複数のタスクから呼んだときに同時呼び出し数ぶん上限を越えられる。
    ///
    /// 登録はセッションが成立するまで起きない (サーバは応用が
    /// [`IncomingSession::accept`] を呼ぶまで、クライアントは CONNECT の応答まで)
    /// ので、台帳の数だけでは足りない。成立待ちのぶんも足して見る。
    // 新しい stable は `fetch_update` を `try_update` へ改名して非推奨にしたが、
    // `try_update` は rust-version (1.87) に無い。上げるまでは旧名を使う。
    #[allow(deprecated)]
    fn try_reserve_session_slot(&self, limit: usize) -> Option<ReservedSlot> {
        self.inner
            .reserved
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                // 台帳は錠の中で読み直す。外で 1 度読むと、その隙に `accept` が
                // 終わったとき (登録 +1、予約 −1) 合計が実際より少なく出る。
                let registered = self.count_sessions();
                (registered.saturating_add(reserved) < limit).then_some(reserved + 1)
            })
            .ok()?;
        Some(ReservedSlot(Arc::clone(&self.inner.reserved)))
    }

    /// 自分が受け入れるセッション数の上限を返す。
    ///
    /// 通知した数。ただし相手がフロー制御を有効にしていなければ 1 本
    /// ([`PeerCapabilities::limit_sessions`])。
    fn to_session_limit(&self) -> usize {
        let limit = self.inner.capabilities.limit_sessions(self.inner.max_sessions);
        usize::try_from(limit).unwrap_or(usize::MAX)
    }

    /// 上限を超えた要求を断る。
    ///
    /// フロー制御が有効なら 429 (§5.2 の「数で絞った」)。無効なら応答を書かずに
    /// `H3_REQUEST_REJECTED` でリセットする — §5.1 が "MUST reset the excessive
    /// CONNECT streams with a H3_REQUEST_REJECTED status" と定めている。
    async fn refuse_excess_session(
        &self,
        send: &mut quinn::SendStream,
        mut receive: quinn::RecvStream,
    ) {
        if self.inner.capabilities.enables_flow_control() {
            let _ = refuse_stream(send, SESSION_LIMIT_STATUS).await;
            return;
        }
        cancel_request(send, &mut receive);
    }

    /// 内側の quinn 接続を借用する。
    pub fn peek_quinn(&self) -> &quinn::Connection {
        &self.inner.connection
    }

    /// 振り分け表を借用する。セッションの登録解除に使う。
    pub(crate) fn peek_dispatcher(&self) -> &Dispatcher {
        &self.inner.dispatcher
    }

    /// QUIC 接続ごと閉じる。載っているセッションはすべて終わる。
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.inner.connection.close(code.into(), reason);
    }
}

/// 制御ストリームを交換し、受信の振り分けを始める。
///
/// **期限は初期化ぜんぶに掛ける。** 期限はクライアント側にも要る。相手が握手だけ
/// 済ませて制御ストリームを開かないと、`connect` が永久に返らない。生存確認を
/// 入れているのでアイドルタイムアウトでも解けない。サーバ側は待ち受け全体を
/// 止められるぶん目立つが、待たされること自体は向きに関係ない。
///
/// 読み取りだけを囲うのでは足りない。手前の [`open_control_stream`] にも、相手が
/// 決める待ちが 2 つある (単方向ストリームの本数と、書き込みの窓)。サーバ側は
/// `SETUP_DEADLINE` が外から囲っていたが、クライアント側には何も無かった。
///
/// [`open_control_stream`]: crate::infrastructure::http3::control_streams::open_control_stream
async fn initialise(
    connection: &quinn::Connection,
    max_sessions: u64,
) -> Result<(Dispatcher, quinn::SendStream, PeerCapabilities)> {
    tokio::time::timeout(SETTINGS_DEADLINE, exchange_settings(connection, max_sessions))
        .await
        .map_err(|_| Error::Http3(Http3ErrorCode::MissingSettings))?
}

/// 制御ストリームを開いて SETTINGS を交換する。期限は呼び出し側が掛ける。
async fn exchange_settings(
    connection: &quinn::Connection,
    max_sessions: u64,
) -> Result<(Dispatcher, quinn::SendStream, PeerCapabilities)> {
    let control = open_control_stream(connection, max_sessions).await?;
    let exchange = read_peer_settings(connection).await?;

    let dispatcher = Dispatcher::new();
    dispatcher.adopt(connection, exchange.control, exchange.early);
    // **駆動役はここでは回さない。** 回すと、受け口を用意し終える前に相手の
    // 拡張 CONNECT を受け取って捨てうる。クライアントは制御ストリームの直後に
    // CONNECT を書いてよいので、この隙間は実際に踏まれる。回すのは呼び出し側が
    // `accept_requests` を済ませてから。
    Ok((dispatcher, control, exchange.capabilities))
}

/// サーバが次に通知する GOAWAY の識別子を決める (RFC 9114 §5.2)。
///
/// `previous` は前回通知した値 (まだなら [`NOT_SENT`])、`refuse_from` は 1 回目で
/// 引いた線 (`draw_the_line`)。1 回目は最大値。2 回目以降は**線そのもの**を出す。
///
/// **`next_rejected` を使わない。** あちらは 1 回目の後に届いて
/// `H3_REQUEST_REJECTED` で断った要求でも進む。それを通知すると「識別子より下は
/// 処理した」と告げることになり、断った要求を相手は再試行しなくなる。線より上は
/// 1 つも処理していないので、線をそのまま通知してよい。
fn choose_server_goaway_identifier(previous: u64, refuse_from: u64) -> u64 {
    if previous == NOT_SENT {
        return SERVER_GOAWAY_MAXIMUM;
    }
    // 増やすのは `H3_ID_ERROR`。前回値で頭を押さえる。
    refuse_from.min(previous)
}

/// クライアント側から見て、相手が WebTransport を受け入れるかを確かめる。
fn verify_client_side(capabilities: &PeerCapabilities) -> Result<()> {
    if !capabilities.supports_web_transport() {
        return Err(Error::WebTransportUnsupported);
    }
    Ok(())
}

/// 拡張 CONNECT が届いたところまで進んだセッション。
///
/// [`IncomingSession::accept`] か [`IncomingSession::reject`] のどちらかを呼ぶこと。
/// どちらも呼ばずに捨てると、クライアントは応答を待ち続ける。
#[derive(Debug)]
pub struct IncomingSession {
    connection: WebTransportConnection,
    request: ConnectRequest,
    /// まだ応答していない CONNECT ストリーム。応答せずに落ちればリセットする。
    streams: UnansweredStreams,
    /// 上限の勘定に入れておく枠。この型が落ちれば戻る。
    _reserved: ReservedSlot,
    /// 受け入れずに落ちたら、このセッション ID を「終わった」と記録する。
    retirement: Option<SessionRegistration>,
}

impl IncomingSession {
    /// 受け取った拡張 CONNECT の内容を返す。受け入れ可否の判断材料。
    pub const fn peek_request(&self) -> &ConnectRequest {
        &self.request
    }

    /// この要求が乗っている接続を返す。
    pub const fn peek_connection(&self) -> &WebTransportConnection {
        &self.connection
    }

    /// 相手のアドレスを返す。
    pub fn to_peer_address(&self) -> SocketAddr {
        self.connection.to_peer_address()
    }

    /// セッションを受け入れて 200 を返す。
    ///
    /// クライアントがアプリケーションプロトコルを提示していても選ばない。選ぶなら
    /// [`IncomingSession::accept_with_protocol`]。
    pub async fn accept(self) -> Result<Session> {
        self.accept_selecting(None).await
    }

    /// クライアントが提示したアプリケーションプロトコルから 1 つ選んで受け入れる
    /// (draft-ietf-webtrans-http3-16 §3.3)。200 応答の `wt-protocol` に載る。
    ///
    /// `protocol` は [`ConnectRequest::available_protocols`] の中の 1 つでなければ
    /// ならない — 同節は「クライアントの一覧から 1 つ」を要求する (MUST)。**一覧に
    /// 無ければ何も書かずに [`Http3ErrorCode::AlpnError`] で失敗する。** 書けば
    /// クライアントは `WT_ALPN_ERROR` で閉じるだけなので、書く前に止める。この型は
    /// 落ちるので、CONNECT ストリームはリセットされる (`reject` と同じ)。
    ///
    /// 提示が無い要求を断りたいなら、先に `available_protocols` を見て
    /// [`IncomingSession::reject`] を呼ぶこと (同節は断ってよいとしている)。
    ///
    /// 選べるかは先に [`IncomingSession::offers_protocol`] で確かめられる。確かめずに
    /// 一覧に無いものを渡すと、何も書かずに失敗し、CONNECT ストリームはリセットされる
    /// (やり直しはできない)。
    pub async fn accept_with_protocol(self, protocol: &str) -> Result<Session> {
        verify_offered_protocol(&self.request, protocol)?;
        self.accept_selecting(Some(protocol)).await
    }

    /// クライアントが `protocol` を提示したかを返す。
    pub fn offers_protocol(&self, protocol: &str) -> bool {
        verify_offered_protocol(&self.request, protocol).is_ok()
    }

    /// 受け入れの本体。`protocol` は確かめ終えたもの。
    async fn accept_selecting(mut self, protocol: Option<&str>) -> Result<Session> {
        let send = self.streams.peek_send()?;
        let stream_id = StreamId::try_from_u64(send.id().into())?;
        let mut entity = accept_session(stream_id)?;
        let session_id = entity.to_id();

        // 応答を書く前に登録する。クライアントは CONNECT を送った直後から
        // ストリームを開いてよい (draft-ietf-webtrans-http3 §4.2)。
        let inbox = self.connection.peek_dispatcher().register(session_id);
        let registration =
            SessionRegistration::hold(self.connection.peek_dispatcher().clone(), session_id);

        write_connect_response(self.streams.peek_send()?, 200, protocol).await?;
        let accepts_datagrams = self.connection.to_capabilities().accepts_datagrams;
        entity.record_connect_accepted(accepts_datagrams)?;

        let (connect_send, connect_recv) = self.streams.take()?;
        registration.commit();
        if let Some(retirement) = self.retirement {
            retirement.commit();
        }
        Ok(Session::assemble(
            self.connection,
            entity,
            connect_send,
            connect_recv,
            inbox,
            protocol.map(str::to_string),
        ))
    }

    /// セッションを拒否する。
    ///
    /// `status` は 4xx か 5xx。**2xx を渡すと何も書かずに失敗する** — 2xx は
    /// 確立を意味するので、断るための値として通せない (`verify_refusal_status`)。
    ///
    /// CONNECT ストリームは応答を書いてから閉じるが、QUIC 接続は開いたままにする。
    /// 同じ接続で別のセッションを受けられる。
    ///
    /// **接続を戻り値で返すのは、それが最後のハンドルでありうるため。** 捨てると
    /// その場で QUIC 接続が閉じ、クライアントは応答を読む前に通信障害を見る。
    /// 拒否したことすら伝わらない。同じ接続を使い続けるなら受け取ること。
    pub async fn reject(mut self, status: u16) -> Result<WebTransportConnection> {
        // 通らなければここで落ち、CONNECT ストリームはリセットされる
        // (`UnansweredStreams`)。クライアントは応答を待たずに失敗を知る。
        verify_refusal_status(status)?;
        let send = self.streams.peek_send()?;
        write_connect_response(send, status, None).await?;
        send.finish()?;
        // 応答を書き終えた。リセットせずに手放す。
        drop(self.streams.take());
        Ok(self.connection)
    }

    /// 拒否したうえで QUIC 接続も閉じる。
    ///
    /// `status` の制約は [`IncomingSession::reject`] と同じ。2xx は通らない。
    pub async fn reject_and_close(self, status: u16) -> Result<()> {
        let connection = self.connection.clone();
        let outcome = self.reject(status).await;
        connection.close(
            u32::try_from(Http3ErrorCode::RequestRejected.to_u64()).unwrap_or(0),
            b"connect rejected",
        );
        connection.inner.connection.closed().await;
        outcome.map(drop)
    }
}

/// セッション ID から、そのセッションが所属する接続を辿るための補助。
pub(crate) fn unregister_session(connection: &WebTransportConnection, session_id: SessionId) {
    connection.peek_dispatcher().unregister(session_id);
}

// このモジュールのほとんどは接続がないと何も確かめられない。振る舞いは tests/ の
// 結合テストが両端を立てて検証する。ここに置くのは接続を要らない判定だけ。
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_to_dress_a_rejection_as_an_acceptance() {
        // 2xx は確立を意味する。断るつもりで渡されたら書かずに失敗する。
        for accepting in [200u16, 201, 204, 299] {
            assert!(
                matches!(
                    verify_refusal_status(accepting),
                    Err(Error::Http3(Http3ErrorCode::GeneralProtocolError))
                ),
                "{accepting} must not be usable as a refusal"
            );
        }
    }

    #[test]
    fn keeps_accepting_the_statuses_a_refusal_may_carry() {
        // 弾きすぎないこと。4xx と 5xx はもちろん、3xx も 1xx も確立にはならない。
        for refusing in [100u16, 300, 400, BAD_REQUEST_STATUS, SESSION_LIMIT_STATUS, 503] {
            assert!(verify_refusal_status(refusing).is_ok(), "{refusing} must be allowed");
        }
    }

    #[test]
    fn selects_only_a_protocol_the_client_offered() {
        let request = ConnectRequest {
            available_protocols: vec!["echo/2".to_string(), "echo/1".to_string()],
            ..ConnectRequest::default()
        };
        assert!(verify_offered_protocol(&request, "echo/1").is_ok());
        assert!(matches!(
            verify_offered_protocol(&request, "echo/3"),
            Err(Error::Http3(Http3ErrorCode::AlpnError))
        ));
        // 提示が無ければ何も選べない。
        assert!(verify_offered_protocol(&ConnectRequest::default(), "echo/1").is_err());
    }

    #[test]
    fn opens_the_graceful_shutdown_with_the_maximum() {
        assert_eq!(choose_server_goaway_identifier(NOT_SENT, NOT_SENT), SERVER_GOAWAY_MAXIMUM);
    }

    #[test]
    fn announces_the_line_rather_than_requests_refused_after_it() {
        // 1 回目で線を 4 に引いた後、ストリーム 4 と 8 が届いて断られた。
        // `next_rejected` は 12 まで進むが、4 以上は 1 つも処理していないので 4。
        assert_eq!(choose_server_goaway_identifier(SERVER_GOAWAY_MAXIMUM, 4), 4);
    }

    #[test]
    fn never_raises_the_announced_identifier() {
        assert_eq!(choose_server_goaway_identifier(4, 8), 4);
    }
}
