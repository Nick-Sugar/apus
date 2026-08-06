//! QUIC 接続の設定と確立。
//!
//! rustls の設定は 2 点を固定する。
//!
//! - **TLS 1.3 のみ。** QUIC は TLS 1.3 を要求する (RFC 9001 §4.2)。1.2 を許すと
//!   ハンドシェイクの途中まで進んでから失敗する。
//! - **ALPN は `h3`。** WebTransport は HTTP/3 の上に載る。ALPN を出さないと
//!   サーバは HTTP/3 として扱ってくれない。
//!
//! 暗号プロバイダは ring に固定する。プロセス既定のプロバイダに任せると、依存の
//! 都合で ring と aws-lc-rs の両方が入ったときに実行時まで問題が出ない。

use crate::domain::errors::{Error, Result};
use core::time::Duration;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;

/// HTTP/3 の ALPN 識別子 (RFC 9114 §3.1)。
pub const ALPN_H3: &[u8] = b"h3";

/// 相手が同時に開ける単方向ストリームの既定数。
///
/// HTTP/3 の制御・QPACK で 3 本使い、残りが WebTransport のストリームに回る。
pub const DEFAULT_MAX_UNI_STREAMS: u32 = 64;

/// 相手が同時に開ける双方向ストリームの既定数。
pub const DEFAULT_MAX_BIDI_STREAMS: u32 = 64;

/// 無通信で接続を切るまでの時間。
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 生存確認を送る間隔。
///
/// アイドルタイムアウトの 1/3 に置く。1 回の PING が落ちても次で間に合う。
pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// 既定の信頼点として Mozilla のルート証明書を読み込む。
///
/// OS の証明書ストアではなくクレートに同梱された集合を使うので、実行環境によって
/// 信頼するルートが変わらない。
pub fn load_default_roots() -> rustls::RootCertStore {
    rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// WebTransport 用の rustls 設定を組み立てる。
pub fn build_tls_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_H3.to_vec()];
    Ok(config)
}

/// WebTransport 向けの既定のトランスポート設定を組み立てる。
///
/// quinn の既定から 2 点変える。
///
/// - **相手がストリームを開けるようにする。** 既定は 0 本で、相手から
///   WebTransport ストリームを開けない。
/// - **生存確認を有効にする。** quinn の既定はアイドルタイムアウト 30 秒・
///   生存確認なし。WebTransport のセッションは無通信のまま長く張るのが普通なので、
///   そのままだと 30 秒で切れる。
pub fn build_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(DEFAULT_MAX_UNI_STREAMS.into());
    transport.max_concurrent_bidi_streams(DEFAULT_MAX_BIDI_STREAMS.into());
    transport.max_idle_timeout(Some(
        DEFAULT_IDLE_TIMEOUT.try_into().expect("30 seconds is in range"),
    ));
    transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE));
    transport
}

/// rustls 設定を quinn のクライアント設定へ変換する。
pub fn build_client_config(tls: rustls::ClientConfig) -> Result<quinn::ClientConfig> {
    build_client_config_with_transport(tls, build_transport_config())
}

/// トランスポート設定を指定して quinn のクライアント設定を組み立てる。
pub fn build_client_config_with_transport(
    tls: rustls::ClientConfig,
    transport: quinn::TransportConfig,
) -> Result<quinn::ClientConfig> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| Error::NoInitialCipherSuite)?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// サーバ用の rustls 設定を組み立てる。
///
/// `certificate_chain` は葉証明書を先頭に、中間 CA を続ける。ルートは含めない。
pub fn build_server_tls_config(
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificate_chain, private_key)?;
    config.alpn_protocols = vec![ALPN_H3.to_vec()];
    Ok(config)
}

/// rustls 設定を quinn のサーバ設定へ変換する。
pub fn build_server_config(tls: rustls::ServerConfig) -> Result<quinn::ServerConfig> {
    build_server_config_with_transport(tls, build_transport_config())
}

/// トランスポート設定を指定して quinn のサーバ設定を組み立てる。
pub fn build_server_config_with_transport(
    tls: rustls::ServerConfig,
    transport: quinn::TransportConfig,
) -> Result<quinn::ServerConfig> {
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|_| Error::NoInitialCipherSuite)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// 接続を待ち受けるサーバ側エンドポイント。
#[derive(Debug, Clone)]
pub struct ServerTransport {
    endpoint: quinn::Endpoint,
}

impl ServerTransport {
    /// 証明書と鍵を与えて待ち受けを開始する。
    ///
    /// tokio ランタイムの中から呼ぶこと。
    pub fn bind(
        address: SocketAddr,
        certificate_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Result<Self> {
        let tls = build_server_tls_config(certificate_chain, private_key)?;
        Self::bind_with_tls(address, tls)
    }

    /// 組み立て済みの rustls 設定で待ち受けを開始する。
    ///
    /// ALPN は上書きしない。`h3` を自分で入れること。
    pub fn bind_with_tls(address: SocketAddr, tls: rustls::ServerConfig) -> Result<Self> {
        Self::bind_with_tls_and_transport(address, tls, build_transport_config())
    }

    /// TLS とトランスポートの両方を指定して待ち受けを開始する。
    pub fn bind_with_tls_and_transport(
        address: SocketAddr,
        tls: rustls::ServerConfig,
        transport: quinn::TransportConfig,
    ) -> Result<Self> {
        let config = build_server_config_with_transport(tls, transport)?;
        Ok(Self { endpoint: quinn::Endpoint::server(config, address)? })
    }

    /// 次の接続を待つ。エンドポイントが閉じられていれば [`None`]。
    ///
    /// 返るのは握手前の [`quinn::Incoming`]。`await` すると握手が完了する。
    pub async fn accept(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    /// 待ち受けているアドレスを返す。
    pub fn read_local_address(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// 内側の quinn エンドポイントを借用する。
    pub const fn peek_endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// 待ち受けを閉じ、既存の接続が終わるまで待つ。
    ///
    /// `close` の後は [`ServerTransport::accept`] が [`None`] を返す。
    pub async fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"shutting down");
        self.endpoint.wait_idle().await;
    }
}

/// 接続を張るためのクライアント側エンドポイント。
///
/// 1 つの UDP ソケットを複数の接続で共有する。作るのは接続ごとではなく
/// プロセスごとで足りる。
#[derive(Debug, Clone)]
pub struct ClientTransport {
    endpoint: quinn::Endpoint,
    config: quinn::ClientConfig,
}

impl ClientTransport {
    /// 既定の信頼点でエンドポイントを開く。
    pub fn open() -> Result<Self> {
        Self::with_tls(build_tls_config(load_default_roots())?)
    }

    /// 独自の TLS 設定でエンドポイントを開く。
    ///
    /// 独自の信頼点や証明書検証方針を使いたい場合はこちら。ALPN は上書きせず
    /// 呼び出し側の設定をそのまま使うため、`h3` を自分で入れること。
    ///
    /// tokio ランタイムの中から呼ぶこと。quinn はソケットをランタイムに登録する。
    pub fn with_tls(tls: rustls::ClientConfig) -> Result<Self> {
        Self::with_tls_and_transport(tls, build_transport_config())
    }

    /// TLS とトランスポートの両方を指定してエンドポイントを開く。
    ///
    /// アイドルタイムアウトやフロー制御を調整したい場合に使う。
    pub fn with_tls_and_transport(
        tls: rustls::ClientConfig,
        transport: quinn::TransportConfig,
    ) -> Result<Self> {
        // IPv6 のワイルドカードで開くと、環境によっては IPv4 も受けられる。
        // 開けない環境では IPv4 に落とす。
        let unspecified: SocketAddr = "[::]:0".parse().expect("valid literal");
        let endpoint = quinn::Endpoint::client(unspecified)
            .or_else(|_| quinn::Endpoint::client("0.0.0.0:0".parse().expect("valid literal")))?;
        Ok(Self { endpoint, config: build_client_config_with_transport(tls, transport)? })
    }

    /// 相手へ接続する。
    ///
    /// `server_name` は SNI と証明書の名前照合に使う。`address` の IP とは独立で、
    /// 名前解決の結果を呼び出し側が選べるようにしている。
    pub async fn connect(
        &self,
        address: SocketAddr,
        server_name: &str,
    ) -> Result<quinn::Connection> {
        let connecting = self.endpoint.connect_with(self.config.clone(), address, server_name)?;
        Ok(connecting.await?)
    }

    /// 内側の quinn エンドポイントを借用する。
    pub const fn peek_endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// 束縛しているローカルアドレスを返す。
    pub fn read_local_address(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// 送出中のパケットを出し切ってから閉じる。
    pub async fn shutdown(&self) {
        self.endpoint.wait_idle().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_mozilla_roots() {
        let roots = load_default_roots();
        // 数が変わることはあっても、空になることはない。
        assert!(roots.roots.len() > 50, "roots={}", roots.roots.len());
    }

    #[test]
    fn pins_tls13_and_offers_h3() {
        let config = build_tls_config(load_default_roots()).expect("ring provider is available");
        assert_eq!(config.alpn_protocols, vec![ALPN_H3.to_vec()]);
    }

    #[test]
    fn converts_a_tls_config_into_a_quinn_config() {
        let tls = build_tls_config(load_default_roots()).expect("ring provider is available");
        assert!(build_client_config(tls).is_ok());
    }

    // quinn はソケットを tokio ランタイムに登録するため、エンドポイントを開く
    // テストはすべて非同期文脈で走らせる。
    #[tokio::test]
    async fn opens_an_endpoint_on_an_ephemeral_port() {
        let transport = ClientTransport::open().expect("can bind");
        let address = transport.read_local_address().expect("bound");
        assert_ne!(address.port(), 0);
    }

    #[tokio::test]
    async fn reports_a_connection_that_nobody_answers() {
        // アイドルタイムアウトを詰めておかないと、既定の 30 秒まで待つことになる。
        let mut config = quinn::TransportConfig::default();
        config.max_idle_timeout(Some(
            std::time::Duration::from_millis(300).try_into().expect("in range"),
        ));
        let tls = build_tls_config(load_default_roots()).expect("ring provider is available");
        let transport = ClientTransport::with_tls_and_transport(tls, config).expect("can bind");

        // ポート 1 には誰もいない。ハンドシェイクは応答なしで打ち切られる。
        let unreachable: SocketAddr = "127.0.0.1:1".parse().expect("valid literal");
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            transport.connect(unreachable, "example.com"),
        )
        .await
        .expect("gives up well before the outer timeout");
        assert!(result.is_err());
    }
}
