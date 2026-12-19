//! WebTransport クライアント。
//!
//! 接続確立の順序は draft-ietf-webtrans-http3 §3 のとおり。
//!
//! 1. ALPN `h3` で QUIC 接続を張る。
//! 2. 制御ストリームを開いて SETTINGS を送る。
//! 3. サーバの SETTINGS を読み、拡張 CONNECT と WebTransport の対応を確かめる。
//! 4. 双方向ストリームを開いて拡張 CONNECT を送り、2xx を待つ。
//!
//! 3 で対応が確認できなければ CONNECT は送らない。送っても確実に失敗するうえ、
//! サーバ側にはリクエストの処理が残る。
//!
//! 1〜3 は接続ごとに 1 度で、4 はセッションごと。同じ接続に何本もセッションを
//! 載せたい場合は [`WebTransportClient::connect_shared`] で接続を取り出し、
//! [`WebTransportConnection::open_session`] を繰り返す。

use crate::domain::errors::Result;
use crate::infrastructure::transports::ClientTransport;
use crate::presentation::connections::WebTransportConnection;
use crate::presentation::sessions::{Session, SessionConfig};
use std::net::SocketAddr;

/// WebTransport のクライアント。
///
/// 1 つの UDP ソケットを内部に持ち、複数の接続で共有する。接続ごとに作り直す
/// 必要はない。
#[derive(Debug, Clone)]
pub struct WebTransportClient {
    transport: ClientTransport,
}

impl WebTransportClient {
    /// Mozilla のルート証明書を信頼するクライアントを開く。
    pub fn open() -> Result<Self> {
        Ok(Self { transport: ClientTransport::open()? })
    }

    /// 独自の TLS 設定でクライアントを開く。
    ///
    /// 信頼点や証明書検証方針を差し替えたい場合に使う。ALPN に `h3` を入れるのは
    /// 呼び出し側の責任。
    pub fn with_tls(tls: rustls::ClientConfig) -> Result<Self> {
        Ok(Self { transport: ClientTransport::with_tls(tls)? })
    }

    /// TLS とトランスポートの両方を指定してクライアントを開く。
    ///
    /// アイドルタイムアウトや生存確認の間隔を変えたい場合に使う。既定値は
    /// [`build_transport_config`] を参照。
    ///
    /// [`build_transport_config`]: crate::infrastructure::transports::build_transport_config
    pub fn with_tls_and_transport(
        tls: rustls::ClientConfig,
        transport: quinn::TransportConfig,
    ) -> Result<Self> {
        Ok(Self { transport: ClientTransport::with_tls_and_transport(tls, transport)? })
    }

    /// 束縛しているローカルアドレスを返す。
    pub fn read_local_address(&self) -> Result<SocketAddr> {
        self.transport.read_local_address()
    }

    /// セッションを 1 つ確立する。
    ///
    /// 接続を張ってその上にセッションを 1 本開く、いちばん短い経路。接続は返った
    /// セッションが握るので、[`Session::peek_connection`] から辿れば同じ接続に
    /// セッションを足せる。
    pub async fn connect(
        &self,
        address: SocketAddr,
        config: &SessionConfig<'_>,
    ) -> Result<Session> {
        let connection = self.connect_shared(address, config).await?;
        connection.open_session_with_protocols(config.path, config.origin, config.protocols).await
    }

    /// 接続だけを張り、セッションは開かない。
    ///
    /// 同じ接続に複数のセッションを載せたい場合はこちら。
    pub async fn connect_shared(
        &self,
        address: SocketAddr,
        config: &SessionConfig<'_>,
    ) -> Result<WebTransportConnection> {
        let connection = self.transport.connect(address, config.to_server_name()).await?;
        WebTransportConnection::establish_as_client(
            connection,
            config.authority,
            config.max_sessions,
        )
        .await
    }

    /// 送出中のパケットを出し切ってから閉じる。
    pub async fn shutdown(&self) {
        self.transport.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // quinn がソケットを tokio ランタイムに登録するので、非同期文脈が要る。
    #[tokio::test]
    async fn opens_a_client_on_an_ephemeral_port() {
        let client = WebTransportClient::open().expect("can bind");
        assert_ne!(client.read_local_address().expect("bound").port(), 0);
    }
}
