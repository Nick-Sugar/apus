//! ユースケース: サーバ側で WebTransport セッションを受け入れる。
//!
//! [`open_sessions`] と対になる。サーバは次の順に進む
//! (draft-ietf-webtrans-http3 §3)。
//!
//! 1. 制御ストリームで SETTINGS を送り、拡張 CONNECT・HTTP Datagram・
//!    WebTransport を有効にする。
//! 2. クライアントの SETTINGS を受け取る。
//! 3. クライアントが開いた双方向ストリームで拡張 CONNECT を受け、内容を検証する。
//! 4. 2xx を返せばセッション確立。
//!
//! [`open_sessions`]: super::open_sessions

use crate::application::use_cases::open_sessions::{PROTOCOL, PeerCapabilities};
use crate::domain::entities::sessions::Session;
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;
use crate::infrastructure::http3::connect_requests::ConnectRequest;

/// 拡張 CONNECT が要求する `:method`。
pub const METHOD_CONNECT: &str = "CONNECT";

/// 受け取った拡張 CONNECT が WebTransport のものか検証する。
///
/// `:method` と `:protocol` が違えば、それは別のリクエスト。`:authority` と
/// `:path` の欠落は不正なメッセージ (RFC 9114 §4.3.1)。
pub fn verify_web_transport_request(request: &ConnectRequest) -> Result<()> {
    if request.method != METHOD_CONNECT {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    if request.protocol.as_deref() != Some(PROTOCOL) {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    if request.authority.is_empty() || request.path.is_empty() {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    Ok(())
}

/// クライアントが WebTransport を扱える構成かを確かめる。
///
/// クライアント側の判定と非対称になる。設定はどちら向きにも同じ意味を持たない。
///
/// - `ENABLE_CONNECT_PROTOCOL` は**サーバが出す**もの。RFC 8441 §3 は
///   「サーバがこの設定を受け取っても何の効果もない」と述べている。
///   クライアントに要求してはならない。**ブラウザは送ってこない。**
/// - `WEBTRANSPORT_MAX_SESSIONS` は「自分が受け入れる数」。サーバ側から
///   セッションを開くことはないので、クライアントの値は使い道がない。
/// - `H3_DATAGRAM` は draft-ietf-webtrans-http3 §3.1 が両端に要求する。
///   ここだけがサーバの見るべき値。
pub fn verify_client_capabilities(capabilities: &PeerCapabilities) -> Result<()> {
    if !capabilities.accepts_datagrams {
        return Err(Error::Http3(Http3ErrorCode::SettingsError));
    }
    Ok(())
}

/// CONNECT ストリームからサーバ側のセッションを開始する。
///
/// `stream_id` はクライアントが開いた双方向ストリーム。これがセッション ID になる。
pub fn accept_session(stream_id: StreamId) -> Result<Session> {
    let session_id = SessionId::try_from_stream_id(stream_id)?;
    Ok(Session::begin(session_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_request() -> ConnectRequest {
        ConnectRequest {
            method: METHOD_CONNECT.to_string(),
            protocol: Some(PROTOCOL.to_string()),
            authority: "example.com:4433".to_string(),
            path: "/echo".to_string(),
            origin: None,
            available_protocols: Vec::new(),
        }
    }

    #[test]
    fn accepts_a_well_formed_extended_connect() {
        assert!(verify_web_transport_request(&make_request()).is_ok());
    }

    #[test]
    fn rejects_a_request_that_is_not_connect() {
        let request = ConnectRequest { method: "GET".to_string(), ..make_request() };
        assert!(matches!(
            verify_web_transport_request(&request),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn rejects_a_connect_for_another_protocol() {
        let request =
            ConnectRequest { protocol: Some("websocket".to_string()), ..make_request() };
        assert!(verify_web_transport_request(&request).is_err());

        // 素の CONNECT (トンネル) も WebTransport ではない。
        let plain = ConnectRequest { protocol: None, ..make_request() };
        assert!(verify_web_transport_request(&plain).is_err());
    }

    #[test]
    fn rejects_a_request_missing_a_required_pseudo_header() {
        let no_authority = ConnectRequest { authority: String::new(), ..make_request() };
        assert!(verify_web_transport_request(&no_authority).is_err());

        let no_path = ConnectRequest { path: String::new(), ..make_request() };
        assert!(verify_web_transport_request(&no_path).is_err());
    }

    #[test]
    fn requires_the_client_to_enable_http_datagrams() {
        let disabled = PeerCapabilities {
            accepts_extended_connect: true,
            accepts_datagrams: false,
            max_sessions: 1,
            ..PeerCapabilities::default()
        };
        assert!(matches!(
            verify_client_capabilities(&disabled),
            Err(Error::Http3(Http3ErrorCode::SettingsError))
        ));
    }

    #[test]
    fn accepts_a_client_that_omits_enable_connect_protocol() {
        // RFC 8441 §3 は「サーバがこの設定を受け取っても効果はない」と述べる。
        // 出すのはサーバの側。ブラウザは送ってこないので、要求すると実際の
        // ブラウザを H3_SETTINGS_ERROR で弾く。
        let browser = PeerCapabilities {
            accepts_extended_connect: false,
            accepts_datagrams: true,
            max_sessions: 1,
            ..PeerCapabilities::default()
        };
        assert!(verify_client_capabilities(&browser).is_ok());
    }

    #[test]
    fn ignores_the_client_session_limit() {
        // クライアントが 0 を出していても、サーバが開くわけではないので構わない。
        let capabilities = PeerCapabilities {
            accepts_extended_connect: false,
            accepts_datagrams: true,
            max_sessions: 0,
            ..PeerCapabilities::default()
        };
        assert!(verify_client_capabilities(&capabilities).is_ok());
    }

    #[test]
    fn takes_the_session_id_from_the_connect_stream() {
        let stream_id = StreamId::try_from_u64(4).expect("in range");
        let session = accept_session(stream_id).expect("client bidi");
        assert_eq!(session.to_id().to_stream_id(), stream_id);
    }

    #[test]
    fn refuses_a_connect_stream_the_server_opened() {
        // サーバ開始の双方向ストリーム (下位 2 ビットが 0b01) は CONNECT を運べない。
        let stream_id = StreamId::try_from_u64(1).expect("in range");
        assert!(accept_session(stream_id).is_err());
    }
}
