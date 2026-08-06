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

use crate::application::use_cases::open_sessions::{
    PeerCapabilities, SessionRequest, begin_session,
};
use crate::domain::errors::{Error, Result};
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::http3::connect_requests::send_connect_request;
use crate::infrastructure::http3::control_streams::{open_control_stream, read_peer_settings};
use crate::infrastructure::transports::ClientTransport;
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

    /// セッションを確立する。
    ///
    /// `address` は接続先の IP とポート。名前解決は呼び出し側が行い、SNI と証明書
    /// 照合には [`SessionConfig::authority`] のホスト名を使う。
    pub async fn connect(
        &self,
        address: SocketAddr,
        config: &SessionConfig<'_>,
    ) -> Result<Session> {
        let connection = self.transport.connect(address, config.to_server_name()).await?;
        establish_session(connection, config).await
    }

    /// 送出中のパケットを出し切ってから閉じる。
    pub async fn shutdown(&self) {
        self.transport.shutdown().await;
    }
}

/// 確立済みの QUIC 接続の上に WebTransport セッションを載せる。
///
/// quinn の接続を自前で用意した場合 (テストサーバ、独自のソケット管理など) は
/// これを直接呼べる。
pub async fn establish_session(
    connection: quinn::Connection,
    config: &SessionConfig<'_>,
) -> Result<Session> {
    let control = open_control_stream(&connection, config.max_sessions).await?;
    let (capabilities, retained) = read_peer_settings(&connection).await?;
    verify_web_transport_support(&capabilities)?;

    let (mut send, mut receive) = connection.open_bi().await?;
    let stream_id = StreamId::try_from_u64(send.id().into())?;
    let mut entity = begin_session(stream_id, &capabilities)?;

    let request = SessionRequest {
        authority: config.authority,
        path: config.path,
        origin: config.origin,
    };
    let status = send_connect_request(&mut send, &mut receive, &request).await?;
    entity.record_connect_response(status, capabilities.accepts_datagrams)?;

    Ok(Session::assemble(
        connection,
        entity,
        capabilities,
        send,
        receive,
        control,
        retained,
    ))
}

/// 相手が WebTransport を受け入れる構成かを確かめる。
fn verify_web_transport_support(capabilities: &PeerCapabilities) -> Result<()> {
    if !capabilities.supports_web_transport() {
        return Err(Error::WebTransportUnsupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_peer_that_did_not_enable_extended_connect() {
        let capabilities = PeerCapabilities {
            accepts_extended_connect: false,
            accepts_datagrams: true,
            max_sessions: 1,
        };
        assert!(matches!(
            verify_web_transport_support(&capabilities),
            Err(Error::WebTransportUnsupported)
        ));
    }

    #[test]
    fn refuses_a_peer_that_accepts_no_sessions() {
        let capabilities = PeerCapabilities {
            accepts_extended_connect: true,
            accepts_datagrams: true,
            max_sessions: 0,
        };
        assert!(matches!(
            verify_web_transport_support(&capabilities),
            Err(Error::WebTransportUnsupported)
        ));
    }

    #[test]
    fn accepts_a_peer_that_advertised_both() {
        let capabilities = PeerCapabilities {
            accepts_extended_connect: true,
            accepts_datagrams: true,
            max_sessions: 1,
        };
        assert!(verify_web_transport_support(&capabilities).is_ok());
    }

    // quinn がソケットを tokio ランタイムに登録するので、非同期文脈が要る。
    #[tokio::test]
    async fn opens_a_client_on_an_ephemeral_port() {
        let client = WebTransportClient::open().expect("can bind");
        assert_ne!(client.read_local_address().expect("bound").port(), 0);
    }
}
