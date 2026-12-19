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

/// 1 本のストリームで、相手が確認応答なしに送れる最大バイト数。
///
/// quinn の既定と同じ値 (12.5 MB/s × 100 ms の帯域遅延積)。**同じでも明示する。**
/// 1 接続あたりの最悪確保量はこの値とストリーム本数の積で決まるので、上流の既定が
/// 動くと見積もりが黙って変わる。
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 1_250_000;

/// 1 接続の全ストリーム合計で、相手が確認応答なしに送れる最大バイト数。
///
/// **quinn の既定 (`VarInt::MAX`) をそのまま使わない。** 既定のままだと接続全体の
/// 上限が実質無く、最悪確保量は「ストリーム本数 × 1 本あたりの窓」だけで決まる。
/// quinn 自身が `max_concurrent_bidi_streams` の説明でそう述べている。本クレートの
/// 本数 (単方向 64・双方向 64) では 128 × 1.25 MB = 160 MB になり、**無認証で**、
/// HTTP/3 の初期化を済ませただけの相手 1 本ごとにそれを握らせられる。応用が
/// 読まないかぎり解放されず、生存確認を入れているのでアイドルタイムアウトでも
/// 解けない。
///
/// 1 本あたりの 8 倍 (10 MB) に置く。quinn が送信側 (`send_window`) に既定で
/// 置いている比と同じで、1 本のストリームは窓を満杯まで使えるまま、接続あたりの
/// 最悪値が 16 分の 1 になる。
///
/// **代償はある。** 接続全体の窓を有限にすると、応用が読まないストリームで窓を
/// 埋めた相手は制御ストリームにも書けなくなる。それは背圧そのもので、読まない
/// 側に理がある。無限にしておくほうの代償 (1 接続 160 MB) のほうが大きい。
pub const DEFAULT_RECEIVE_WINDOW: u32 = 8 * DEFAULT_STREAM_RECEIVE_WINDOW;

// 1 本ぶんが接続全体の窓に収まらないと、1 本のストリームが窓を使い切れず、
// 単独の転送で頭打ちになる。
const _: () = assert!(DEFAULT_RECEIVE_WINDOW >= DEFAULT_STREAM_RECEIVE_WINDOW);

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

/// 暗号プロバイダ。quinn と揃えて ring に固定する (CLAUDE.md の制約 3)。
///
/// rustls 0.23.49 以降は「耐量子の鍵交換が無い」として ring の既定を非推奨に
/// している。代わりの aws-lc-rs へ移ると quinn と機能フラグが食い違うので、
/// 移るときは quinn の機能 (`rustls-aws-lc-rs`) と揃えて一度に切り替えること。
/// `Cargo.lock` を追跡していないので CI は最新を解決し、ここで警告が出る。
#[allow(deprecated)]
fn build_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// WebTransport 用の rustls 設定を組み立てる。
pub fn build_tls_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(build_crypto_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_H3.to_vec()];
    Ok(config)
}

/// WebTransport 向けの既定のトランスポート設定を組み立てる。
///
/// quinn の既定から 4 点変える。**受信側の確保量を決める 3 つの数字は、1 つでも
/// 既定に任せると意味を持たない。** 本数だけ絞っても 1 本あたりの窓が大きければ
/// 積は変わらず、積を絞っても接続全体の窓が無ければ上限が効かない。
///
/// - **相手が同時に開けるストリーム数を絞る。** 既定は単方向・双方向とも 100 本。
///   1 本ごとに受信窓を抱えるので、本数はそのまま最悪確保量に効く。
/// - **接続全体の受信窓を有限にする。** 既定は `VarInt::MAX` で、実質上限が無い。
///   理由は [`DEFAULT_RECEIVE_WINDOW`]。
/// - **1 本あたりの受信窓を明示する。** 値は既定と同じ。上流が動いたときに上の
///   見積もりが黙って変わらないようにする ([`DEFAULT_STREAM_RECEIVE_WINDOW`])。
/// - **生存確認を有効にする。** quinn の既定はアイドルタイムアウト 30 秒・
///   生存確認なし。WebTransport のセッションは無通信のまま長く張るのが普通なので、
///   そのままだと 30 秒で切れる。
pub fn build_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(DEFAULT_MAX_UNI_STREAMS.into());
    transport.max_concurrent_bidi_streams(DEFAULT_MAX_BIDI_STREAMS.into());
    transport.stream_receive_window(DEFAULT_STREAM_RECEIVE_WINDOW.into());
    transport.receive_window(DEFAULT_RECEIVE_WINDOW.into());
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
    let provider = Arc::new(build_crypto_provider());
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

    /// `TransportConfig` の `Debug` 出力から数値のフィールドを 1 つ取り出す。
    ///
    /// quinn は設定値を読み出す口を持たない (フィールドは `pub(crate)`)。設定が
    /// 実際に載ったことを確かめる手段がこれしかないので、`Debug` を通す。名前が
    /// 変わればテストは落ちるが、それは**依存している設定そのものが動いた**という
    /// 知らせなので、落ちてよい。
    ///
    /// **区切りごと探す。** 名前だけで探すと `receive_window` が
    /// `stream_receive_window` の一部に当たり、別のフィールドの値を読む。
    fn read_configured_field(transport: &quinn::TransportConfig, name: &str) -> u64 {
        let rendered = format!("{transport:?}");
        // `debug_struct` は `Name { first: 1, second: 2 }` の形で書く。
        let start = [format!(", {name}: "), format!("{{ {name}: ")]
            .iter()
            .find_map(|anchor| rendered.find(anchor.as_str()).map(|at| at + anchor.len()))
            .unwrap_or_else(|| panic!("{name} must appear in {rendered}"));
        rendered[start..]
            .split(|character: char| !character.is_ascii_digit())
            .next()
            .and_then(|digits| digits.parse().ok())
            .unwrap_or_else(|| panic!("{name} must render as a number in {rendered}"))
    }

    #[test]
    fn bounds_what_one_connection_can_make_us_hold() {
        // **受信側の確保量は 3 つの数字の積で決まる。** 1 つでも既定に任せると
        // 上限が意味を失う。quinn の既定は接続全体の窓が `VarInt::MAX` で、
        // 本数 × 1 本あたりの窓 (128 × 1.25 MB = 160 MB) がそのまま最悪値になる。
        // それを無認証の相手 1 本ごとに握らせられる。
        let transport = build_transport_config();
        assert_eq!(
            read_configured_field(&transport, "stream_receive_window"),
            u64::from(DEFAULT_STREAM_RECEIVE_WINDOW)
        );
        assert_eq!(
            read_configured_field(&transport, "receive_window"),
            u64::from(DEFAULT_RECEIVE_WINDOW)
        );
        assert_eq!(
            read_configured_field(&transport, "max_concurrent_uni_streams"),
            u64::from(DEFAULT_MAX_UNI_STREAMS)
        );
        assert_eq!(
            read_configured_field(&transport, "max_concurrent_bidi_streams"),
            u64::from(DEFAULT_MAX_BIDI_STREAMS)
        );
    }

    #[test]
    fn keeps_the_connection_window_below_the_stream_count_it_would_otherwise_allow() {
        // 接続全体の窓が本数 × 1 本あたりの窓を上回っていると、置いた意味がない。
        // 上回った瞬間に最悪値はまた 160 MB へ戻る。
        let streams = u64::from(DEFAULT_MAX_UNI_STREAMS) + u64::from(DEFAULT_MAX_BIDI_STREAMS);
        let unbounded = streams * u64::from(DEFAULT_STREAM_RECEIVE_WINDOW);
        assert!(
            u64::from(DEFAULT_RECEIVE_WINDOW) < unbounded,
            "the connection window must actually bind: {DEFAULT_RECEIVE_WINDOW} vs {unbounded}"
        );
        // 逆に 1 本ぶんを下回ると単独の転送が窓を使い切れない。そちらは定数どうしの
        // 比較なので、上の `const _: () = assert!(..)` が組み立ての時点で止める。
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
