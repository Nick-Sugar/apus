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
//! 1〜2 は接続ごとに 1 度で、3〜4 はセッションごと。[`WebTransportServer::accept`]
//! が返すのは接続で、そこから [`WebTransportConnection::accept_session`] を
//! 繰り返して複数のセッションを受ける。
//!
//! ```no_run
//! # use rustport::WebTransportServer;
//! # async fn run(server: WebTransportServer) -> rustport::Result<()> {
//! while let Some(connection) = server.accept().await {
//!     let connection = connection?;
//!     tokio::spawn(async move {
//!         while let Ok(incoming) = connection.accept_session().await {
//!             let _session = incoming.accept().await;
//!         }
//!     });
//! }
//! # Ok(())
//! # }
//! ```

use crate::domain::errors::Result;
use crate::infrastructure::transports::ServerTransport;
use crate::presentation::connections::WebTransportConnection;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;

/// サーバが同時に受け入れる WebTransport セッション数の既定値。
pub const DEFAULT_MAX_SESSIONS: u64 = 16;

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
    ///
    /// クライアントはこの数を超えて CONNECT を送ってこない。
    pub const fn with_max_sessions(mut self, max_sessions: u64) -> Self {
        self.max_sessions = max_sessions;
        self
    }

    /// 待ち受けているアドレスを返す。
    pub fn read_local_address(&self) -> Result<SocketAddr> {
        self.transport.read_local_address()
    }

    /// 次の接続を受け、HTTP/3 の初期化まで進める。
    ///
    /// エンドポイントが閉じられていれば [`None`]。初期化に失敗した接続はエラーとして
    /// 返し、呼び出し側が記録して次に進めるようにする。
    pub async fn accept(&self) -> Option<Result<WebTransportConnection>> {
        let incoming = self.transport.accept().await?;
        Some(self.initialise(incoming).await)
    }

    /// 握手を終えてから HTTP/3 の初期化まで進める。
    async fn initialise(&self, incoming: quinn::Incoming) -> Result<WebTransportConnection> {
        let connection = incoming.await?;
        WebTransportConnection::establish_as_server(connection, self.max_sessions).await
    }

    /// 待ち受けを閉じ、既存の接続が終わるまで待つ。
    pub async fn shutdown(&self) {
        self.transport.shutdown().await;
    }
}

// 証明書と待ち受けソケットがないと何も確かめられないため、単体テストは置かない。
// 振る舞いは tests/ の結合テストが本物のクライアントを相手に検証する。
