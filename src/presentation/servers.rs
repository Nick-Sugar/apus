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
//! 初期化に失敗した接続はエラーとして返る。**受け入れの繰り返しを抜けないこと。**
//! 抜けると、まともに喋らない相手 1 本で待ち受けが終わる。
//!
//! ```no_run
//! # use rustport::WebTransportServer;
//! # async fn run(server: WebTransportServer) -> rustport::Result<()> {
//! while let Some(connection) = server.accept().await {
//!     let Ok(connection) = connection else {
//!         continue; // この接続だけ諦める。待ち受けは続ける。
//!     };
//!     tokio::spawn(async move {
//!         while let Ok(incoming) = connection.accept_session().await {
//!             let _session = incoming.accept().await;
//!         }
//!     });
//! }
//! # Ok(())
//! # }
//! ```

use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::infrastructure::transports::ServerTransport;
use crate::presentation::connections::WebTransportConnection;
use core::time::Duration;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};

/// サーバが同時に受け入れる WebTransport セッション数の既定値。
pub const DEFAULT_MAX_SESSIONS: u64 = 16;

/// HTTP/3 の初期化を待つ上限。
///
/// QUIC の握手だけ済ませて制御ストリームを開かない相手を、いつまでも抱えない。
pub const SETUP_DEADLINE: Duration = Duration::from_secs(10);

/// 同時に進める初期化の数。
///
/// 初期化 1 つにつきタスクが 1 つ動く。上限が無いと、握手して黙る相手を
/// 並べるだけでタスクを積み上げられる。超えたぶんは握手の前に断る。
pub const MAX_CONCURRENT_SETUPS: usize = 256;

/// WebTransport のサーバ。
#[derive(Debug, Clone)]
pub struct WebTransportServer {
    transport: ServerTransport,
    max_sessions: u64,
    /// 初期化を終えた接続。順不同で届く。
    ready: Arc<AsyncMutex<mpsc::UnboundedReceiver<Result<WebTransportConnection>>>>,
    /// 初期化タスクが結果を返す口。
    finished: mpsc::UnboundedSender<Result<WebTransportConnection>>,
    /// 同時に進める初期化の枠。
    setups: Arc<Semaphore>,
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
        Ok(Self::assemble(ServerTransport::bind(address, certificate_chain, private_key)?))
    }

    /// 組み立て済みの rustls 設定で待ち受けを始める。
    ///
    /// ALPN は上書きしない。`h3` を自分で入れること。
    pub fn bind_with_tls(address: SocketAddr, tls: rustls::ServerConfig) -> Result<Self> {
        Ok(Self::assemble(ServerTransport::bind_with_tls(address, tls)?))
    }

    /// TLS とトランスポートの両方を指定して待ち受けを始める。
    pub fn bind_with_tls_and_transport(
        address: SocketAddr,
        tls: rustls::ServerConfig,
        transport: quinn::TransportConfig,
    ) -> Result<Self> {
        Ok(Self::assemble(ServerTransport::bind_with_tls_and_transport(
            address, tls, transport,
        )?))
    }

    /// 待ち受けを既定値で包む。
    fn assemble(transport: ServerTransport) -> Self {
        let (finished, ready) = mpsc::unbounded_channel();
        Self {
            transport,
            max_sessions: DEFAULT_MAX_SESSIONS,
            ready: Arc::new(AsyncMutex::new(ready)),
            finished,
            setups: Arc::new(Semaphore::new(MAX_CONCURRENT_SETUPS)),
        }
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

    /// 初期化を終えた接続を 1 本受け取る。
    ///
    /// エンドポイントが閉じられていれば [`None`]。初期化に失敗した接続はエラーとして
    /// 返し、呼び出し側が記録して次に進めるようにする。
    ///
    /// **初期化はここでは待たない。** 待つと、QUIC の握手だけ済ませて制御ストリームを
    /// 開かない相手が 1 本いるだけで、以後どの接続も返らなくなる。生存確認を
    /// 入れているぶんアイドルタイムアウトでも切れず、無認証・送信バイトほぼゼロで
    /// 待ち受け全体が止まる。初期化は接続ごとに別のタスクへ逃がし、終わった順に
    /// ここへ届く。
    pub async fn accept(&self) -> Option<Result<WebTransportConnection>> {
        let mut ready = self.ready.lock().await;
        loop {
            tokio::select! {
                biased;
                outcome = ready.recv() => return outcome,
                incoming = self.transport.accept() => match incoming {
                    Some(incoming) => self.begin_setup(incoming),
                    // 待ち受けが閉じた。出来上がっているぶんだけ返して終わる。
                    None => return ready.try_recv().ok(),
                },
            }
        }
    }

    /// 初期化を別のタスクへ逃がす。
    fn begin_setup(&self, incoming: quinn::Incoming) {
        let Ok(permit) = Arc::clone(&self.setups).try_acquire_owned() else {
            // 進行中が多すぎる。握手する前に断る。
            incoming.refuse();
            return;
        };
        let finished = self.finished.clone();
        let max_sessions = self.max_sessions;
        drop(tokio::spawn(async move {
            let _permit = permit;
            let outcome = tokio::time::timeout(SETUP_DEADLINE, initialise(incoming, max_sessions))
                .await
                .unwrap_or_else(|_| Err(Error::Http3(Http3ErrorCode::MissingSettings)));
            let _ = finished.send(outcome);
        }));
    }

    /// 待ち受けを閉じ、既存の接続が終わるまで待つ。
    pub async fn shutdown(&self) {
        self.transport.shutdown().await;
    }
}

/// 握手を終えてから HTTP/3 の初期化まで進める。
async fn initialise(
    incoming: quinn::Incoming,
    max_sessions: u64,
) -> Result<WebTransportConnection> {
    let connection = incoming.await?;
    WebTransportConnection::establish_as_server(connection, max_sessions).await
}

// 証明書と待ち受けソケットがないと何も確かめられないため、単体テストは置かない。
// 振る舞いは tests/ の結合テストが本物のクライアントを相手に検証する。
