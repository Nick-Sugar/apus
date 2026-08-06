//! rustport のサーバと rustport のクライアントを突き合わせる結合テスト。
//!
//! [`web_transport_sessions`] がクライアントを手書きの quinn サーバで試すのに対し、
//! こちらは両端とも本クレートを使う。確かめるのは、片方だけでは見えない対称性 —
//! サーバが開いたストリームをクライアントが受け取れるか、拒否がクライアント側で
//! どう見えるか、生存確認が実際に接続を保つか。
//!
//! [`web_transport_sessions`]: ../web_transport_sessions/index.html

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustport::infrastructure::transports::{build_server_tls_config, build_tls_config};
use rustport::{
    Error, IncomingSession, Session, SessionConfig, WebTransportClient, WebTransportServer,
};
use std::net::SocketAddr;
use std::time::Duration;

/// 個々のテストが待つ上限。
const DEADLINE: Duration = Duration::from_secs(10);

/// 自己署名証明書とその秘密鍵。
struct Identity {
    certificate: CertificateDer<'static>,
    private_key: PrivateKeyDer<'static>,
}

impl Identity {
    /// `localhost` 向けに 1 組作る。
    fn generate() -> Self {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_string()]).expect("can generate");
        Self {
            certificate: cert.der().clone(),
            private_key: PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        }
    }
}

/// サーバとクライアントを 1 組立ち上げる。
struct Pair {
    server: WebTransportServer,
    client: WebTransportClient,
    address: SocketAddr,
}

impl Pair {
    /// 既定のトランスポート設定で組み立てる。
    fn start() -> Self {
        Self::build(false)
    }

    /// アイドルタイムアウトを詰めた設定で組み立てる。生存確認の確認に使う。
    fn start_with_short_timeouts() -> Self {
        Self::build(true)
    }

    /// 両端を同じ設定で立ち上げる。
    ///
    /// `quinn::TransportConfig` は `Clone` ではないので、共有せず両端で作り直す。
    fn build(short_timeouts: bool) -> Self {
        let identity = Identity::generate();
        let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");

        let server_tls =
            build_server_tls_config(vec![identity.certificate.clone()], identity.private_key)
                .expect("certificate matches the key");
        let server = if short_timeouts {
            WebTransportServer::bind_with_tls_and_transport(
                bind,
                server_tls,
                build_short_lived_transport(),
            )
        } else {
            WebTransportServer::bind_with_tls(bind, server_tls)
        }
        .expect("can bind");
        let address = server.read_local_address().expect("bound");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.certificate).expect("valid certificate");
        let client_tls = build_tls_config(roots).expect("ring provider is available");
        let client = if short_timeouts {
            WebTransportClient::with_tls_and_transport(client_tls, build_short_lived_transport())
        } else {
            WebTransportClient::with_tls(client_tls)
        }
        .expect("can bind");

        Self { server, client, address }
    }

    /// クライアントからセッションを開く。
    async fn open_session(&self) -> rustport::Result<Session> {
        let authority = format!("localhost:{}", self.address.port());
        let config = SessionConfig::new(&authority, "/echo");
        tokio::time::timeout(DEADLINE, self.client.connect(self.address, &config))
            .await
            .expect("connect finishes within the deadline")
    }

    /// サーバ側で次の CONNECT を受け取る。
    async fn accept_request(&self) -> IncomingSession {
        tokio::time::timeout(DEADLINE, self.server.accept())
            .await
            .expect("a request arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds")
    }
}

/// アイドルタイムアウトを 1 秒、生存確認を 250 ミリ秒にした設定。
fn build_short_lived_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(16u32.into());
    transport.max_concurrent_bidi_streams(16u32.into());
    transport
        .max_idle_timeout(Some(Duration::from_secs(1).try_into().expect("in range")));
    transport.keep_alive_interval(Some(Duration::from_millis(250)));
    transport
}

/// 両端でセッションを確立し、クライアント側とサーバ側の両方を返す。
///
/// クライアントの `connect` はサーバが 200 を書くまで返らない。受け入れを
/// 並行して走らせないと、両者が互いを待って止まる。
async fn establish(pair: &Pair) -> (Session, Session) {
    let accepting = async {
        let incoming = pair.accept_request().await;
        incoming.accept().await.expect("can accept")
    };
    let connecting = pair.open_session();
    let (server_session, client_session) = tokio::join!(accepting, connecting);
    (client_session.expect("session is established"), server_session)
}

#[tokio::test]
async fn establishes_a_session_between_our_own_client_and_server() {
    let pair = Pair::start();
    let expected_authority = format!("localhost:{}", pair.address.port());

    let accepting = async {
        let incoming = pair.accept_request().await;
        // サーバは受け入れる前にリクエストの中身を見られる。
        let request = incoming.peek_request().clone();
        (request, incoming.accept().await.expect("can accept"))
    };
    let connecting = pair.open_session();
    let ((request, server_session), client_session) = tokio::join!(accepting, connecting);
    let client_session = client_session.expect("session is established");

    assert_eq!(request.method, "CONNECT");
    assert_eq!(request.protocol.as_deref(), Some("webtransport"));
    assert_eq!(request.path, "/echo");
    assert_eq!(request.authority, expected_authority);

    assert!(client_session.is_ready());
    assert!(server_session.is_ready());
    // セッション ID は両端で一致する。CONNECT ストリームの ID そのもの。
    assert_eq!(client_session.to_id(), server_session.to_id());
}

#[tokio::test]
async fn carries_a_datagram_from_the_client_to_the_server() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    client_session.send_datagram(b"ping").expect("can send");
    let received = tokio::time::timeout(DEADLINE, server_session.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"ping");
}

#[tokio::test]
async fn carries_a_datagram_from_the_server_to_the_client() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    server_session.send_datagram(b"pong").expect("can send");
    let received = tokio::time::timeout(DEADLINE, client_session.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"pong");
}

#[tokio::test]
async fn opens_a_bidirectional_stream_from_the_client() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let opening = async {
        let (mut send, _receive) = client_session.open_bi().await.expect("can open");
        send.write_all(b"from the client").await.expect("can write");
        send.finish().expect("can finish");
    };
    let accepting = async {
        let (_send, mut receive) = server_session.accept_bi().await.expect("can accept");
        receive.read_to_end(64 * 1024).await.expect("valid stream")
    };
    let (_, body) = tokio::join!(opening, accepting);
    assert_eq!(body, b"from the client");
}

#[tokio::test]
async fn opens_a_bidirectional_stream_from_the_server() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let opening = async {
        let (mut send, _receive) = server_session.open_bi().await.expect("can open");
        send.write_all(b"from the server").await.expect("can write");
        send.finish().expect("can finish");
    };
    let accepting = async {
        let (_send, mut receive) = client_session.accept_bi().await.expect("can accept");
        receive.read_to_end(64 * 1024).await.expect("valid stream")
    };
    let (_, body) = tokio::join!(opening, accepting);
    assert_eq!(body, b"from the server");
}

#[tokio::test]
async fn opens_a_unidirectional_stream_in_both_directions() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let from_client = async {
        let mut send = client_session.open_uni().await.expect("can open");
        send.write_all(b"client says").await.expect("can write");
        send.finish().expect("can finish");
    };
    let at_server = async {
        let mut receive = server_session.accept_uni().await.expect("can accept");
        receive.read_to_end(64 * 1024).await.expect("valid stream")
    };
    let (_, body) = tokio::join!(from_client, at_server);
    assert_eq!(body, b"client says");

    let from_server = async {
        let mut send = server_session.open_uni().await.expect("can open");
        send.write_all(b"server says").await.expect("can write");
        send.finish().expect("can finish");
    };
    let at_client = async {
        let mut receive = client_session.accept_uni().await.expect("can accept");
        receive.read_to_end(64 * 1024).await.expect("valid stream")
    };
    let (_, body) = tokio::join!(from_server, at_client);
    assert_eq!(body, b"server says");
}

#[tokio::test]
async fn surfaces_a_rejection_as_a_connect_error() {
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        // 戻り値の接続を保持し続ける。落とすとクライアントが 403 を読む前に切れる。
        incoming.reject(403).await.expect("can reject")
    };
    let connecting = pair.open_session();
    let (_connection, outcome) = tokio::join!(accepting, connecting);

    assert!(
        matches!(
            outcome,
            Err(Error::Http3(rustport::domain::errors::Http3ErrorCode::ConnectError))
        ),
        "expected the 403 to surface as a connect error, got {outcome:?}"
    );
}

#[tokio::test]
async fn closes_the_connection_when_rejecting_outright() {
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        incoming.reject_and_close(404).await.expect("can reject");
    };
    let connecting = pair.open_session();
    let (_, outcome) = tokio::join!(accepting, connecting);

    // 応答を読めれば CONNECT エラー、間に合わなければ接続断。どちらでも失敗する
    // ことが要点で、成功してはいけない。
    assert!(outcome.is_err(), "a rejected connect must not yield a session");
}

#[tokio::test]
async fn lets_the_server_inspect_the_path_before_deciding() {
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        // `/echo` 以外なら拒否する、という方針を呼び出し側が決められる。
        if incoming.peek_request().path == "/echo" {
            Ok(incoming.accept().await.expect("can accept"))
        } else {
            Err(incoming.reject(404).await.expect("can reject"))
        }
    };
    let connecting = pair.open_session();
    let (decision, session) = tokio::join!(accepting, connecting);

    let server_session = decision.expect("the path matched, so it was accepted");
    assert!(server_session.is_ready());
    assert!(session.expect("session is established").is_ready());
}

#[tokio::test]
async fn keeps_an_idle_session_alive_past_the_idle_timeout() {
    // アイドルタイムアウト 1 秒・生存確認 250 ミリ秒で、2.5 秒放置しても生きていること。
    // 生存確認が効いていなければここで接続が落ちる。
    let pair = Pair::start_with_short_timeouts();
    let (client_session, server_session) = establish(&pair).await;

    tokio::time::sleep(Duration::from_millis(2_500)).await;

    client_session.send_datagram(b"still here").expect("connection survived the idle period");
    let received = tokio::time::timeout(DEADLINE, server_session.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"still here");
}

#[tokio::test]
async fn reports_the_close_capsule_to_the_other_end() {
    let pair = Pair::start();
    let (mut client_session, mut server_session) = establish(&pair).await;

    let closing = async {
        client_session.close(9, "goodbye").await.expect("can close");
    };
    let waiting = async {
        tokio::time::timeout(DEADLINE, server_session.wait_closed())
            .await
            .expect("arrives within the deadline")
            .expect("valid capsule")
    };
    let (_, info) = tokio::join!(closing, waiting);

    assert_eq!(info.code, 9);
    assert_eq!(info.to_reason(), "goodbye");
}
