//! WebTransport サーバ。
//!
//! 受け入れの順序は draft-ietf-webtrans-http3 §3 のとおりで、クライアント側
//! ([`crate::presentation::clients`]) と鏡写しになる。
//!
//! 1. ALPN `h3` で QUIC 接続を受ける。
//! 2. 制御ストリームを開いて SETTINGS を送り、クライアントの SETTINGS を読む。
//! 3. クライアントが開いた双方向ストリームで拡張 CONNECT を受ける。
//! 4. 受け入れるか拒否するかをアプリケーションが決める。
//!
//! 4 を [`IncomingSession`] として一度呼び出し側へ返すのは、`:path` や `origin` を
//! 見てから判断できるようにするため。認可はライブラリが決めることではない。

use crate::application::use_cases::accept_sessions::{
    accept_session, verify_client_capabilities, verify_web_transport_request,
};
use crate::application::use_cases::open_sessions::PeerCapabilities;
use crate::domain::errors::{Http3ErrorCode, Result};
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::http3::connect_requests::{
    ConnectRequest, read_connect_request, write_connect_response,
};
use crate::infrastructure::http3::control_streams::{open_control_stream, read_peer_settings};
use crate::infrastructure::transports::ServerTransport;
use crate::presentation::sessions::Session;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;

/// サーバが同時に受け入れる WebTransport セッション数の既定値。
pub const DEFAULT_MAX_SESSIONS: u64 = 1;

/// WebTransport のサーバ。
#[derive(Debug, Clone)]
pub struct WebTransportServer {
    transport: ServerTransport,
    max_sessions: u64,
}

impl WebTransportServer {
    /// 証明書と鍵を与えて待ち受けを始める。
    ///
    /// `certificate_chain` は葉証明書を先頭に、中間 CA を続ける。
    pub fn bind(
        address: SocketAddr,
        certificate_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Result<Self> {
        Ok(Self {
            transport: ServerTransport::bind(address, certificate_chain, private_key)?,
            max_sessions: DEFAULT_MAX_SESSIONS,
        })
    }

    /// 組み立て済みの rustls 設定で待ち受けを始める。
    ///
    /// ALPN は上書きしない。`h3` を自分で入れること。
    pub fn bind_with_tls(address: SocketAddr, tls: rustls::ServerConfig) -> Result<Self> {
        Ok(Self {
            transport: ServerTransport::bind_with_tls(address, tls)?,
            max_sessions: DEFAULT_MAX_SESSIONS,
        })
    }

    /// TLS とトランスポートの両方を指定して待ち受けを始める。
    pub fn bind_with_tls_and_transport(
        address: SocketAddr,
        tls: rustls::ServerConfig,
        transport: quinn::TransportConfig,
    ) -> Result<Self> {
        Ok(Self {
            transport: ServerTransport::bind_with_tls_and_transport(address, tls, transport)?,
            max_sessions: DEFAULT_MAX_SESSIONS,
        })
    }

    /// SETTINGS で通知するセッション数の上限を設定する。
    pub const fn with_max_sessions(mut self, max_sessions: u64) -> Self {
        self.max_sessions = max_sessions;
        self
    }

    /// 待ち受けているアドレスを返す。
    pub fn read_local_address(&self) -> Result<SocketAddr> {
        self.transport.read_local_address()
    }

    /// 次の接続を受け、拡張 CONNECT が届くまで進める。
    ///
    /// エンドポイントが閉じられていれば [`None`]。HTTP/3 の初期化に失敗した接続は
    /// エラーとして返し、呼び出し側が記録して次に進めるようにする。
    pub async fn accept(&self) -> Option<Result<IncomingSession>> {
        let incoming = self.transport.accept().await?;
        Some(self.receive_request(incoming).await)
    }

    /// 握手を終えてから HTTP/3 の初期化と拡張 CONNECT の受信まで進める。
    async fn receive_request(&self, incoming: quinn::Incoming) -> Result<IncomingSession> {
        let connection = incoming.await?;
        IncomingSession::negotiate(connection, self.max_sessions).await
    }

    /// 新しい接続の受け入れを止め、既存の接続が終わるまで待つ。
    pub async fn shutdown(&self) {
        self.transport.shutdown().await;
    }
}

/// 拡張 CONNECT が届いたところまで進んだセッション。
///
/// [`IncomingSession::accept`] か [`IncomingSession::reject`] のどちらかを呼ぶこと。
/// どちらも呼ばずに捨てると、クライアントは応答を待ち続けたままアイドルタイムアウトを
/// 迎える。
#[derive(Debug)]
pub struct IncomingSession {
    connection: quinn::Connection,
    capabilities: PeerCapabilities,
    request: ConnectRequest,
    connect_send: quinn::SendStream,
    connect_recv: quinn::RecvStream,
    control: quinn::SendStream,
    retained: Vec<quinn::RecvStream>,
}

impl IncomingSession {
    /// HTTP/3 を初期化し、拡張 CONNECT を読み取るところまで進める。
    async fn negotiate(connection: quinn::Connection, max_sessions: u64) -> Result<Self> {
        let control = open_control_stream(&connection, max_sessions).await?;
        let (capabilities, retained) = read_peer_settings(&connection).await?;
        verify_client_capabilities(&capabilities)?;

        let (connect_send, mut connect_recv) = connection.accept_bi().await?;
        let request = read_connect_request(&mut connect_recv).await?;
        verify_web_transport_request(&request)?;

        Ok(Self {
            connection,
            capabilities,
            request,
            connect_send,
            connect_recv,
            control,
            retained,
        })
    }

    /// 受け取った拡張 CONNECT の内容を返す。受け入れ可否の判断材料。
    pub const fn peek_request(&self) -> &ConnectRequest {
        &self.request
    }

    /// 相手のアドレスを返す。
    pub fn to_peer_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// 相手の対応状況を返す。
    pub const fn to_capabilities(&self) -> PeerCapabilities {
        self.capabilities
    }

    /// セッションを受け入れて 200 を返す。
    pub async fn accept(mut self) -> Result<Session> {
        let stream_id = StreamId::try_from_u64(self.connect_send.id().into())?;
        let mut entity = accept_session(stream_id)?;

        write_connect_response(&mut self.connect_send, 200).await?;
        entity.record_connect_accepted(self.capabilities.accepts_datagrams)?;

        Ok(Session::assemble(
            self.connection,
            entity,
            self.capabilities,
            self.connect_send,
            self.connect_recv,
            self.control,
            self.retained,
        ))
    }

    /// セッションを拒否し、QUIC 接続を呼び出し側へ返す。
    ///
    /// `status` は 4xx か 5xx。CONNECT ストリームには応答を書いて FIN を立てるが、
    /// QUIC 接続は閉じない。
    ///
    /// **返った接続は保持すること。** quinn は最後の [`quinn::Connection`] が
    /// 落ちた時点で接続を閉じる。ここで捨てると、クライアントが応答を読む前に
    /// 接続断になり、拒否ではなく通信障害として見える。もう用がなければ
    /// [`IncomingSession::reject_and_close`] を使う。
    pub async fn reject(mut self, status: u16) -> Result<quinn::Connection> {
        write_connect_response(&mut self.connect_send, status).await?;
        self.connect_send.finish()?;
        Ok(self.connection)
    }

    /// 拒否したうえで QUIC 接続も閉じる。
    ///
    /// クライアントが応答を読み終えるのを待ってから閉じる。待たずに閉じると
    /// 応答が届かないことがある。
    pub async fn reject_and_close(self, status: u16) -> Result<()> {
        let connection = self.reject(status).await?;
        // 応答を読んだクライアントは CONNECT ストリームへの関心を失う。それを
        // 待ってから閉じることで、応答の取りこぼしを避ける。
        connection.close(
            u32::try_from(Http3ErrorCode::RequestRejected.to_u64())
                .unwrap_or(0)
                .into(),
            b"connect rejected",
        );
        connection.closed().await;
        Ok(())
    }
}

// このモジュールは証明書と待ち受けソケットがないと何も確かめられないため、
// 単体テストは置かない。振る舞いは tests/web_transport_sessions.rs が
// 本物のクライアントを相手に検証する。
