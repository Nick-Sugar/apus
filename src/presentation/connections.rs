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
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
    #[allow(dead_code)]
    control: Mutex<quinn::SendStream>,
    /// 拡張 CONNECT を運ぶ双方向ストリームの受け口。サーバ側だけが用意する。
    requests: Option<AsyncMutex<mpsc::UnboundedReceiver<BidirectionalStream>>>,
    /// クライアント側で CONNECT に載せる `:authority`。
    authority: Option<String>,
    /// SETTINGS で相手に通知した、自分が受け入れるセッション数の上限。
    max_sessions: u64,
    /// まだ受け入れも拒否もされていない要求の数。
    reserved: Arc<AtomicUsize>,
}

/// 受け入れ待ちの 1 枠。落ちた時点で数が戻る。
#[derive(Debug)]
struct ReservedSlot(Arc<AtomicUsize>);

impl Drop for ReservedSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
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
        Ok(Self {
            inner: Arc::new(ConnectionState {
                connection,
                dispatcher,
                capabilities,
                control: Mutex::new(control),
                requests: None,
                authority: Some(authority.to_string()),
                max_sessions,
                reserved: Arc::new(AtomicUsize::new(0)),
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
        let requests = dispatcher.accept_requests();
        Ok(Self {
            inner: Arc::new(ConnectionState {
                connection,
                dispatcher,
                capabilities,
                control: Mutex::new(control),
                requests: Some(AsyncMutex::new(requests)),
                authority: None,
                max_sessions,
                reserved: Arc::new(AtomicUsize::new(0)),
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
        let session_id = entity.to_id();
        let inbox = self.inner.dispatcher.register(session_id);

        let request = SessionRequest { authority, path, origin };
        let status = send_connect_request(&mut send, &mut receive, &request).await?;
        if let Err(error) =
            entity.record_connect_response(status, self.inner.capabilities.accepts_datagrams)
        {
            self.inner.dispatcher.unregister(session_id);
            return Err(error);
        }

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
            let (send, receive) = self.receive_request_stream().await?;
            let Some((request, mut send, receive)) = self.qualify_request(send, receive).await
            else {
                continue;
            };
            if self.count_pending_sessions() >= self.to_session_limit() {
                // 断っても接続は残す。1 本閉じれば次は受けられる。
                let _ = refuse_stream(&mut send, SESSION_LIMIT_STATUS).await;
                continue;
            }
            return Ok(IncomingSession {
                connection: self.clone(),
                request,
                connect_send: send,
                connect_recv: receive,
                _reserved: self.reserve_session_slot(),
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
        let mut guard = requests.lock().await;
        guard.recv().await.ok_or(Error::Closed)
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

    /// 受け入れ待ちを 1 つ数え上げる。落ちたら減る。
    fn reserve_session_slot(&self) -> ReservedSlot {
        self.inner.reserved.fetch_add(1, Ordering::Relaxed);
        ReservedSlot(Arc::clone(&self.inner.reserved))
    }

    /// 台帳に載っているぶんと、受け入れ待ちのぶんを足して返す。
    ///
    /// 登録は応用が [`IncomingSession::accept`] を呼ぶまで起きない。台帳だけを
    /// 見ていると、受け入れる前に何本も取り出して上限を越えられる。
    fn count_pending_sessions(&self) -> usize {
        self.count_sessions() + self.inner.reserved.load(Ordering::Relaxed)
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
    let exchange = read_peer_settings(connection).await?;

    let dispatcher = Dispatcher::new();
    dispatcher.adopt(exchange.control, exchange.early);
    tokio::spawn(drive(connection.clone(), dispatcher.clone()));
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

        write_connect_response(&mut self.connect_send, 200).await?;
        let accepts_datagrams = self.connection.to_capabilities().accepts_datagrams;
        if let Err(error) = entity.record_connect_accepted(accepts_datagrams) {
            self.connection.peek_dispatcher().unregister(session_id);
            return Err(error);
        }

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
