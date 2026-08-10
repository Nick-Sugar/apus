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
use crate::application::use_cases::open_sessions::{PeerCapabilities, SessionRequest, begin_session};
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::http3::connect_requests::{
    ConnectRequest, read_connect_request, send_connect_request, write_connect_response,
};
use crate::infrastructure::http3::control_streams::{open_control_stream, read_peer_settings};
use crate::infrastructure::http3::dispatchers::{BidirectionalStream, Dispatcher, drive};
use crate::presentation::sessions::Session;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{Http3Frame, encode_http3_frame};
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
    /// まだ受け入れも拒否もされていない要求の数。
    reserved: Arc<AtomicUsize>,
    /// GOAWAY で拒否を宣言することになる最小の要求識別子。
    ///
    /// 受け取った CONNECT ストリーム ID の「次」を保つ。RFC 9114 §5.2 では
    /// **通知した識別子以上**が拒否対象なので、いま処理中のものを含めないために
    /// 1 つ先を指す必要がある。何も受け取っていなければ 0。
    next_rejected: AtomicU64,
    /// GOAWAY で通知済みの識別子。まだなら [`NOT_SENT`]。
    goaway_sent: AtomicU64,
    /// これ以上の要求 ID は断る、という境目。GOAWAY を出すまでは [`NOT_SENT`]。
    refuse_from: AtomicU64,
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
    let code = quinn::VarInt::from_u64(Http3ErrorCode::RequestRejected.to_u64())
        .unwrap_or(quinn::VarInt::from_u32(0));
    let _ = send.reset(code);
    let _ = receive.stop(code);
}

/// 1 本の要求ストリームだけを断る。接続には触れない。
async fn refuse_stream(send: &mut quinn::SendStream, status: u16) -> Result<()> {
    write_connect_response(send, status).await?;
    send.finish()?;
    Ok(())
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

/// 拡張 CONNECT を読み切るのに待つ上限。
///
/// HEADERS のフレーム型だけ書いて黙る相手に、その接続の受け入れを止めさせない。
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// GOAWAY フレームを組み立てる作業バッファの大きさ。
const GOAWAY_BUFFER_LEN: usize = 16;

/// 相手の SETTINGS を待つ上限。
///
/// 向きを問わない。相手が制御ストリームを開かないまま黙る形は、こちらが
/// クライアントでもサーバでも同じ。
const SETTINGS_DEADLINE: Duration = Duration::from_secs(10);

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
const _: () = assert!(SERVER_GOAWAY_MAXIMUM % 4 == 0);

impl WebTransportConnection {
    /// クライアントとして HTTP/3 を確立する。
    pub async fn establish_as_client(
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
            }),
        })
    }

    /// サーバとして HTTP/3 を確立する。
    pub async fn establish_as_server(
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
    pub async fn open_session(&self, path: &str, origin: Option<&str>) -> Result<Session> {
        let authority = self
            .inner
            .authority
            .as_deref()
            .ok_or(Error::Http3(Http3ErrorCode::GeneralProtocolError))?;
        self.verify_can_open()?;

        let (mut send, mut receive) = self.inner.connection.open_bi().await?;
        let stream_id = StreamId::try_from_u64(send.id().into())?;
        let mut entity = begin_session(stream_id, &self.inner.capabilities)?;

        // 応答より前に相手がストリームを開いてくることがあるので、先に登録する。
        // 立たなかったときに登録を戻すのは `registration` の役目。
        let session_id = entity.to_id();
        let inbox = self.inner.dispatcher.register(session_id);
        let registration =
            SessionRegistration::hold(self.inner.dispatcher.clone(), session_id);

        let request = SessionRequest { authority, path, origin };
        let status = send_connect_request(&mut send, &mut receive, &request).await?;
        entity.record_connect_response(status, self.inner.capabilities.accepts_datagrams)?;

        registration.commit();
        Ok(Session::assemble(self.clone(), entity, send, receive, inbox))
    }

    /// 新しいセッションを開いてよいかを確かめる。
    fn verify_can_open(&self) -> Result<()> {
        if self.peek_goaway().is_some() {
            return Err(Error::Closed);
        }
        let limit = usize::try_from(self.inner.capabilities.max_sessions).unwrap_or(usize::MAX);
        if self.count_sessions() >= limit {
            return Err(Error::WouldExceedSessionLimit);
        }
        Ok(())
    }

    /// サーバとして次の拡張 CONNECT を受け取る。
    ///
    /// 同じ接続の上で何度でも呼べる。接続が閉じられたら [`Error::Closed`]。
    ///
    /// **自分が通知した上限を超える要求はここで断る。** 応用側には渡さない。
    /// 通知した数を守らないなら通知する意味がないうえ、セッションごとに
    /// 受信キューを確保するので、相手に確保量を決めさせることになる。
    pub async fn accept_session(&self) -> Result<IncomingSession> {
        loop {
            let (mut send, mut receive) = self.receive_request_stream().await?;
            if self.refuses_after_goaway(send.id().into()) {
                cancel_request(&mut send, &mut receive);
                continue;
            }
            let Some((request, mut send, receive)) = self.qualify_request(send, receive).await
            else {
                continue;
            };
            let Some(reserved) = self.try_reserve_session_slot() else {
                // 断っても接続は残す。1 本閉じれば次は受けられる。
                let _ = refuse_stream(&mut send, SESSION_LIMIT_STATUS).await;
                continue;
            };
            return Ok(IncomingSession {
                connection: self.clone(),
                request,
                connect_send: send,
                connect_recv: receive,
                _reserved: reserved,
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
        let identifier = self.to_next_goaway_identifier();
        self.draw_the_line();
        // 書き込みが途中で失敗しても、以後の判定が揺れないように先に記録する。
        self.inner.goaway_sent.store(identifier, Ordering::Relaxed);

        let mut buffer = [0u8; GOAWAY_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        encode_http3_frame(&Http3Frame::GoAway { identifier }, &mut writer)?;
        let written = writer.to_position();

        control.write_all(&buffer[..written]).await?;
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
        let previous = self.inner.goaway_sent.load(Ordering::Relaxed);
        if previous == NOT_SENT {
            return SERVER_GOAWAY_MAXIMUM;
        }
        self.inner.next_rejected.load(Ordering::Relaxed).min(previous)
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
        let _ = self.inner.refuse_from.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |existing| (proposed < existing).then_some(proposed),
        );
    }

    /// 自分が通知した GOAWAY の識別子を返す。まだなら [`None`]。
    pub fn peek_goaway_sent(&self) -> Option<u64> {
        match self.inner.goaway_sent.load(Ordering::Relaxed) {
            NOT_SENT => None,
            identifier => Some(identifier),
        }
    }

    /// GOAWAY の後に来た要求かを判定する。
    ///
    /// 断るときは応答を書かず `H3_REQUEST_REJECTED` で流す。処理していない以上、
    /// 相手は別の接続で試し直してよい (RFC 9114 §5.2)。
    fn refuses_after_goaway(&self, identifier: u64) -> bool {
        identifier >= self.inner.refuse_from.load(Ordering::Relaxed)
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
        let Ok(request) = read_web_transport_request(&mut receive).await else {
            let _ = refuse_stream(&mut send, BAD_REQUEST_STATUS).await;
            return None;
        };
        Some((request, send, receive))
    }

    /// 空きがあれば受け入れ待ちを 1 つ確保する。無ければ [`None`]。
    ///
    /// 判定と確保を `fetch_update` で 1 つにする。分けると、`accept_session` を
    /// 複数のタスクから呼んだときに同時呼び出し数ぶん上限を越えられる。
    ///
    /// 登録は応用が [`IncomingSession::accept`] を呼ぶまで起きないので、台帳の数
    /// だけでは足りない。受け入れ待ちのぶんも足して見る。
    fn try_reserve_session_slot(&self) -> Option<ReservedSlot> {
        let limit = self.to_session_limit();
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

    /// 自分が相手に通知したセッション数の上限を返す。
    fn to_session_limit(&self) -> usize {
        usize::try_from(self.inner.max_sessions).unwrap_or(usize::MAX)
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
async fn initialise(
    connection: &quinn::Connection,
    max_sessions: u64,
) -> Result<(Dispatcher, quinn::SendStream, PeerCapabilities)> {
    let control = open_control_stream(connection, max_sessions).await?;
    // 期限はクライアント側にも要る。相手が握手だけ済ませて制御ストリームを
    // 開かないと、`connect` が永久に返らない。生存確認を入れているので
    // アイドルタイムアウトでも解けない。サーバ側は待ち受け全体を止められる
    // ぶん目立つが、待たされること自体は向きに関係ない。
    let exchange = tokio::time::timeout(SETTINGS_DEADLINE, read_peer_settings(connection))
        .await
        .map_err(|_| Error::Http3(Http3ErrorCode::MissingSettings))??;

    let dispatcher = Dispatcher::new();
    dispatcher.adopt(exchange.control, exchange.early);
    // **駆動役はここでは回さない。** 回すと、受け口を用意し終える前に相手の
    // 拡張 CONNECT を受け取って捨てうる。クライアントは制御ストリームの直後に
    // CONNECT を書いてよいので、この隙間は実際に踏まれる。回すのは呼び出し側が
    // `accept_requests` を済ませてから。
    Ok((dispatcher, control, exchange.capabilities))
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
    connect_send: quinn::SendStream,
    connect_recv: quinn::RecvStream,
    /// 上限の勘定に入れておく枠。この型が落ちれば戻る。
    _reserved: ReservedSlot,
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
    pub async fn accept(mut self) -> Result<Session> {
        let stream_id = StreamId::try_from_u64(self.connect_send.id().into())?;
        let mut entity = accept_session(stream_id)?;
        let session_id = entity.to_id();

        // 応答を書く前に登録する。クライアントは CONNECT を送った直後から
        // ストリームを開いてよい (draft-ietf-webtrans-http3 §4.2)。
        let inbox = self.connection.peek_dispatcher().register(session_id);
        let registration =
            SessionRegistration::hold(self.connection.peek_dispatcher().clone(), session_id);

        write_connect_response(&mut self.connect_send, 200).await?;
        let accepts_datagrams = self.connection.to_capabilities().accepts_datagrams;
        entity.record_connect_accepted(accepts_datagrams)?;

        registration.commit();
        Ok(Session::assemble(
            self.connection,
            entity,
            self.connect_send,
            self.connect_recv,
            inbox,
        ))
    }

    /// セッションを拒否する。
    ///
    /// `status` は 4xx か 5xx。CONNECT ストリームは応答を書いてから閉じるが、
    /// QUIC 接続は開いたままにする。同じ接続で別のセッションを受けられる。
    ///
    /// **接続を戻り値で返すのは、それが最後のハンドルでありうるため。** 捨てると
    /// その場で QUIC 接続が閉じ、クライアントは応答を読む前に通信障害を見る。
    /// 拒否したことすら伝わらない。同じ接続を使い続けるなら受け取ること。
    pub async fn reject(mut self, status: u16) -> Result<WebTransportConnection> {
        write_connect_response(&mut self.connect_send, status).await?;
        self.connect_send.finish()?;
        Ok(self.connection)
    }

    /// 拒否したうえで QUIC 接続も閉じる。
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

// このモジュールは接続がないと何も確かめられないため、単体テストは置かない。
// 振る舞いは tests/ の結合テストが両端を立てて検証する。
