//! apus のサーバと apus のクライアントを突き合わせる結合テスト。
//!
//! [`web_transport_sessions`] がクライアントを手書きの quinn サーバで試すのに対し、
//! こちらは両端とも本クレートを使う。確かめるのは、片方だけでは見えない対称性 —
//! サーバが開いたストリームをクライアントが受け取れるか、拒否がクライアント側で
//! どう見えるか、生存確認が実際に接続を保つか。
//!
//! [`web_transport_sessions`]: ../web_transport_sessions/index.html

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use apus::infrastructure::transports::{build_server_tls_config, build_tls_config};
use apus::{
    Error, IncomingSession, Session, SessionConfig, WebTransportClient, WebTransportConnection,
    WebTransportServer,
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
    async fn open_session(&self) -> apus::Result<Session> {
        let authority = format!("localhost:{}", self.address.port());
        let config = SessionConfig::new(&authority, "/echo");
        tokio::time::timeout(DEADLINE, self.client.connect(self.address, &config))
            .await
            .expect("connect finishes within the deadline")
    }

    /// サーバ側で次の接続を受け、HTTP/3 の初期化まで進める。
    async fn accept_connection(&self) -> WebTransportConnection {
        tokio::time::timeout(DEADLINE, self.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds")
    }

    /// サーバ側で次の CONNECT を受け取る。
    async fn accept_request(&self) -> IncomingSession {
        let connection = self.accept_connection().await;
        self.accept_on(&connection).await
    }

    /// 既にある接続の上で次の CONNECT を受け取る。
    async fn accept_on(&self, connection: &WebTransportConnection) -> IncomingSession {
        tokio::time::timeout(DEADLINE, connection.accept_session())
            .await
            .expect("a request arrives within the deadline")
            .expect("the request is a valid extended CONNECT")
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

    // 逆向きは近道 (`send_uni`) で送る。3 手で送るのと同じものが届くこと。
    let from_server = async {
        server_session.send_uni(b"server says").await.expect("can send");
    };
    let at_client = async {
        let mut receive = client_session.accept_uni().await.expect("can accept");
        receive.read_to_end(64 * 1024).await.expect("valid stream")
    };
    let (_, body) = tokio::join!(from_server, at_client);
    assert_eq!(body, b"server says");
}

#[tokio::test]
async fn echoes_through_tokio_io_across_the_session_window() {
    // #19。`AsyncRead` / `AsyncWrite` で `tokio::io::copy` が使えること。転送量は
    // セッションの窓 (`LOCAL_FLOW_LIMITS.max_data`、5 MB) を超えるので、poll 型の
    // 書き込みが `WT_MAX_DATA` を待って再開できなければここで止まる。
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const LEN: usize = 8 * 1024 * 1024;
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let echo = async {
        let (mut send, mut receive) = server_session.accept_bi().await.expect("can accept");
        tokio::io::copy(&mut receive, &mut send).await.expect("can copy");
        send.shutdown().await.expect("can finish");
    };
    let exchange = async {
        let (mut send, mut receive) = client_session.open_bi().await.expect("can open");
        let writing = async {
            // 同名の固有メソッドがあるので、トレイトの側を明示して呼ぶ。
            AsyncWriteExt::write_all(&mut send, &vec![0x5au8; LEN]).await.expect("can write");
            send.shutdown().await.expect("can finish");
        };
        let mut body = Vec::new();
        let reading = AsyncReadExt::read_to_end(&mut receive, &mut body);
        let ((), read) = tokio::join!(writing, reading);
        read.expect("can read");
        body
    };
    let ((), body) = tokio::time::timeout(BULK_DEADLINE, async { tokio::join!(echo, exchange) })
        .await
        .expect("transfer finishes");
    assert_eq!(body.len(), LEN);
    assert!(body.iter().all(|&byte| byte == 0x5a));
}

#[tokio::test]
async fn ends_a_pending_tokio_read_when_the_peer_closes_the_session() {
    // poll 型の読み取りも、相手がセッションを閉じたら返ること (`ends_a_held_stream_*`
    // の poll 版)。返らなければ、`copy` の類が去ったセッションで永久に待つ。
    use tokio::io::AsyncReadExt;
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let (mut send, _client_receive) = client_session.open_bi().await.expect("can open");
    send.write_all(b"x").await.expect("can write");
    let (_server_send, mut receive) = tokio::time::timeout(DEADLINE, server_session.accept_bi())
        .await
        .expect("the stream arrives")
        .expect("can accept");
    let mut buffer = [0u8; 16];
    let first = AsyncReadExt::read(&mut receive, &mut buffer).await.expect("reads the byte");
    assert_eq!(first, 1);

    let reading = AsyncReadExt::read(&mut receive, &mut buffer);
    let closing = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        client_session.close(0, "bye").await.expect("can close");
    };
    let (read, ()) = tokio::time::timeout(TEARDOWN_DEADLINE, async { tokio::join!(reading, closing) })
        .await
        .expect("the read must not wait forever once the session is gone");
    assert!(read.is_err(), "a stream of a closed session must not yield data: {read:?}");
    drop(send);
}

/// フロー制御を跨ぐ転送に使うストリーム数。
const BULK_STREAM_COUNT: usize = 4;

/// 1 本あたりの転送量。`DEFAULT_STREAM_RECEIVE_WINDOW` (1.25 MB) より大きい。
const BULK_PAYLOAD_LEN: usize = 3 * 1024 * 1024;

/// 大きな転送を待つ上限。debug ビルドの CI でも余裕があるように取る。
const BULK_DEADLINE: Duration = Duration::from_secs(60);

// 合計が接続全体の窓を超えていないと、窓が滑ることを確かめたことにならない。
const _: () = assert!(
    BULK_STREAM_COUNT * BULK_PAYLOAD_LEN
        > apus::infrastructure::transports::DEFAULT_RECEIVE_WINDOW as usize
);
// 1 本ぶんも窓を超えていること。超えないと 1 本あたりの窓は 1 度も滑らない。
const _: () = assert!(
    BULK_PAYLOAD_LEN
        > apus::infrastructure::transports::DEFAULT_STREAM_RECEIVE_WINDOW as usize
);

#[tokio::test]
async fn carries_more_than_the_receive_windows_hold_at_once() {
    // **窓を有限にしたことで正当な転送が詰まらないこと。** `build_transport_config`
    // は接続全体の受信窓を 10 MB、1 本あたりを 1.25 MB に絞っている。quinn の
    // 既定は接続全体が `VarInt::MAX` で、絞らないと本数 × 1 本あたり
    // (128 × 1.25 MB = 160 MB) を無認証の相手 1 本ごとに握らせられる。
    //
    // 絞る代わりに、窓を跨ぐ転送は「読んだぶんだけ窓が滑る」ことに頼る。合計
    // 12 MiB を 4 本へ同時に流して、どちらの窓も滑ることを固定する。片方でも
    // 滑らなければここで止まる。
    //
    // セッション単位のフロー制御 (draft-ietf-webtrans-http3-16 §5.4) の窓
    // (`LOCAL_FLOW_LIMITS.max_data`、5 MB) も跨ぐ。読んだぶんの `WT_MAX_DATA` が
    // 相手に届かなければ、ここで止まる。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let transfer = async {
        // **先に 4 本とも開く。** 見出しを書く前に本文を流し始めると、開くほうが
        // 送信側の窓を待つことになり、確かめたいものと別のところで詰まりうる。
        let opening = async {
            let mut streams = Vec::new();
            for _ in 0..BULK_STREAM_COUNT {
                streams.push(client_session.open_bi().await.expect("can open"));
            }
            streams
        };
        let accepting = async {
            let mut streams = Vec::new();
            for _ in 0..BULK_STREAM_COUNT {
                streams.push(server_session.accept_bi().await.expect("can accept"));
            }
            streams
        };
        let (outgoing, incoming) = tokio::join!(opening, accepting);

        let writers: Vec<_> = outgoing
            .into_iter()
            .map(|(mut send, receive)| {
                tokio::spawn(async move {
                    send.write_all(&vec![0xa5u8; BULK_PAYLOAD_LEN]).await.expect("can write");
                    send.finish().expect("can finish");
                    // 受信側を落とすと STOP_SENDING が飛ぶ。書き終わるまで持つ。
                    drop(receive);
                })
            })
            .collect();
        let readers: Vec<_> = incoming
            .into_iter()
            .map(|(send, mut receive)| {
                tokio::spawn(async move {
                    let body = receive.read_to_end(BULK_PAYLOAD_LEN).await.expect("valid stream");
                    drop(send);
                    body
                })
            })
            .collect();

        for writer in writers {
            writer.await.expect("the writer finishes");
        }
        let mut bodies = Vec::new();
        for reader in readers {
            bodies.push(reader.await.expect("the reader finishes"));
        }
        bodies
    };

    let bodies = tokio::time::timeout(BULK_DEADLINE, transfer)
        .await
        .expect("the windows slide instead of wedging");

    assert_eq!(bodies.len(), BULK_STREAM_COUNT);
    for body in &bodies {
        assert_eq!(body.len(), BULK_PAYLOAD_LEN, "every byte must arrive");
        assert!(body.iter().all(|byte| *byte == 0xa5), "the payload must survive intact");
    }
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
            Err(Error::Http3(apus::domain::errors::Http3ErrorCode::ConnectError))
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
async fn never_writes_a_rejection_the_client_would_read_as_success() {
    // 2xx は「確立した」を意味する。断るつもりで 2xx を渡せてしまうと、
    // サーバは台帳に載せていないのにクライアントだけがセッションが立ったと
    // 考える。状態コードを変数で組み立てる応用では起こりうる取り違えなので、
    // ライブラリ側で閉じる。
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        let outcome = incoming.reject(200).await;
        assert!(outcome.is_err(), "a 2xx must not be usable as a refusal");
    };
    let connecting = pair.open_session();
    let (_, outcome) = tokio::join!(accepting, connecting);

    // 書かずに失敗するので CONNECT ストリームはリセットされる。クライアントは
    // 期限を待たずに失敗を知る。確立してはいけないことが要点。
    assert!(outcome.is_err(), "the client must not believe the session was established");
}

#[tokio::test]
async fn lets_the_server_inspect_the_path_before_deciding() {
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        // `/echo` 以外なら拒否する、という方針を呼び出し側が決められる。
        if incoming.peek_request().path == "/echo" {
            return Some(incoming.accept().await.expect("can accept"));
        }
        incoming.reject(404).await.expect("can reject");
        None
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
async fn carries_several_sessions_on_one_connection() {
    let pair = Pair::start();
    let authority = format!("localhost:{}", pair.address.port());
    let config = SessionConfig::new(&authority, "/first").with_max_sessions(4);

    // クライアントは接続だけ張り、その上にセッションを 3 本開く。
    let opening = async {
        let connection = pair
            .client
            .connect_shared(pair.address, &config)
            .await
            .expect("connection is established");
        let mut sessions = Vec::new();
        for path in ["/first", "/second", "/third"] {
            sessions.push(connection.open_session(path, None).await.expect("can open"));
        }
        (connection, sessions)
    };
    let accepting = async {
        let connection = pair.accept_connection().await;
        let mut sessions = Vec::new();
        let mut paths = Vec::new();
        for _ in 0..3 {
            let incoming = connection.accept_session().await.expect("valid request");
            paths.push(incoming.peek_request().path.clone());
            sessions.push(incoming.accept().await.expect("can accept"));
        }
        (connection, sessions, paths)
    };
    let ((client_connection, client_sessions), (server_connection, server_sessions, paths)) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(opening, accepting) })
            .await
            .expect("all three sessions establish within the deadline");

    assert_eq!(paths, vec!["/first", "/second", "/third"]);
    assert_eq!(client_connection.count_sessions(), 3);
    assert_eq!(server_connection.count_sessions(), 3);

    // セッション ID はすべて異なる。
    let mut ids: Vec<u64> =
        client_sessions.iter().map(|session| session.to_id().to_stream_id().to_u64()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3);

    // どのセッションも独立して動く。
    for (index, session) in client_sessions.iter().enumerate() {
        session.send_datagram(format!("hello {index}").as_bytes()).expect("can send");
    }
    for (index, session) in server_sessions.iter().enumerate() {
        let received = tokio::time::timeout(DEADLINE, session.read_datagram())
            .await
            .expect("arrives within the deadline")
            .expect("valid datagram");
        assert_eq!(received, format!("hello {index}").as_bytes());
    }
}

#[tokio::test]
async fn routes_a_datagram_to_the_session_it_belongs_to() {
    let pair = Pair::start();
    let authority = format!("localhost:{}", pair.address.port());
    let config = SessionConfig::new(&authority, "/a").with_max_sessions(2);

    let opening = async {
        let connection =
            pair.client.connect_shared(pair.address, &config).await.expect("established");
        let first = connection.open_session("/a", None).await.expect("can open");
        let second = connection.open_session("/b", None).await.expect("can open");
        (connection, first, second)
    };
    let accepting = async {
        let connection = pair.accept_connection().await;
        let first = connection
            .accept_session()
            .await
            .expect("valid request")
            .accept()
            .await
            .expect("can accept");
        let second = connection
            .accept_session()
            .await
            .expect("valid request")
            .accept()
            .await
            .expect("can accept");
        (connection, first, second)
    };
    let ((_client, client_first, client_second), (_server, server_first, server_second)) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(opening, accepting) })
            .await
            .expect("both sessions establish");

    // 2 本目にだけ送る。1 本目の受信口へは流れてこないこと。
    client_second.send_datagram(b"only for b").expect("can send");
    let received = tokio::time::timeout(DEADLINE, server_second.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"only for b");

    // 1 本目には何も届いていない。
    let idle = tokio::time::timeout(Duration::from_millis(200), server_first.read_datagram()).await;
    assert!(idle.is_err(), "the first session must not see the second session's datagram");

    // 逆向きも同じ。
    server_first.send_datagram(b"only for a").expect("can send");
    let received = tokio::time::timeout(DEADLINE, client_first.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"only for a");
}

#[tokio::test]
async fn routes_a_stream_to_the_session_it_belongs_to() {
    let pair = Pair::start();
    let authority = format!("localhost:{}", pair.address.port());
    let config = SessionConfig::new(&authority, "/a").with_max_sessions(2);

    let opening = async {
        let connection =
            pair.client.connect_shared(pair.address, &config).await.expect("established");
        let first = connection.open_session("/a", None).await.expect("can open");
        let second = connection.open_session("/b", None).await.expect("can open");
        (connection, first, second)
    };
    let accepting = async {
        let connection = pair.accept_connection().await;
        let first = connection
            .accept_session()
            .await
            .expect("valid request")
            .accept()
            .await
            .expect("can accept");
        let second = connection
            .accept_session()
            .await
            .expect("valid request")
            .accept()
            .await
            .expect("can accept");
        (connection, first, second)
    };
    let ((_client, _client_first, client_second), (_server, server_first, server_second)) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(opening, accepting) })
            .await
            .expect("both sessions establish");

    let sending = async {
        let mut send = client_second.open_uni().await.expect("can open");
        send.write_all(b"for the second session").await.expect("can write");
        send.finish().expect("can finish");
    };
    let receiving = async {
        let mut receive = server_second.accept_uni().await.expect("can accept");
        receive.read_to_end(64 * 1024).await.expect("valid stream")
    };
    let (_, body) = tokio::time::timeout(DEADLINE, async { tokio::join!(sending, receiving) })
        .await
        .expect("the stream arrives within the deadline");
    assert_eq!(body, b"for the second session");

    // 1 本目のセッションには届かない。
    let idle = tokio::time::timeout(Duration::from_millis(200), server_first.accept_uni()).await;
    assert!(idle.is_err(), "the first session must not see the second session's stream");
}

#[tokio::test]
async fn refuses_to_exceed_the_session_limit_the_peer_advertised() {
    // サーバは 1 本しか受けないと通知する。
    let identity = Identity::generate();
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
    let server_tls =
        build_server_tls_config(vec![identity.certificate.clone()], identity.private_key)
            .expect("certificate matches the key");
    let server = WebTransportServer::bind_with_tls(bind, server_tls)
        .expect("can bind")
        .with_max_sessions(1);
    let address = server.read_local_address().expect("bound");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.certificate).expect("valid certificate");
    let client_tls = build_tls_config(roots).expect("ring provider is available");
    let client = WebTransportClient::with_tls(client_tls).expect("can bind");

    let authority = format!("localhost:{}", address.port());
    let config = SessionConfig::new(&authority, "/only");

    let opening = async {
        let connection =
            client.connect_shared(address, &config).await.expect("established");
        let first = connection.open_session("/only", None).await.expect("can open");
        let second = connection.open_session("/extra", None).await;
        (connection, first, second)
    };
    let accepting = async {
        let connection = tokio::time::timeout(DEADLINE, server.accept())
            .await
            .expect("a connection arrives")
            .expect("still open")
            .expect("http/3 setup succeeds");
        let session = connection
            .accept_session()
            .await
            .expect("valid request")
            .accept()
            .await
            .expect("can accept");
        (connection, session)
    };
    let ((_client_connection, _first, second), (_server_connection, _session)) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(opening, accepting) })
            .await
            .expect("the first session establishes");

    assert!(
        matches!(second, Err(Error::WouldExceedSessionLimit)),
        "the second session must be refused locally, got {second:?}"
    );
}

/// 相手が去ったあとの待ちに許す時間。
///
/// 通れば即座に終わる。長く取ると、終わらない不具合が「遅い試験」に見える。
const TEARDOWN_DEADLINE: Duration = Duration::from_secs(3);

#[tokio::test]
async fn ends_the_receive_paths_when_the_peer_closes_the_session() {
    // 応用側が書く受信ループは `while let Ok(..) = session.read_datagram()`。
    // 相手が閉じてもこれが終わらないと、セッションごとにタスクが残り続ける。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    client_session.close(9, "goodbye").await.expect("can close");

    let outcome = tokio::time::timeout(TEARDOWN_DEADLINE, server_session.read_datagram()).await;
    assert!(outcome.is_ok(), "read_datagram must not wait forever once the session is closed");
    assert!(outcome.expect("did not hang").is_err(), "the closed session must not yield data");

    // 台帳からも外れていること。残ると、通知した上限がやがて埋まって
    // 新しいセッションを一切受けられなくなる。ハンドルはまだ生きている。
    assert_eq!(
        server_session.peek_connection().count_sessions(),
        0,
        "a closed session must leave the ledger even while its handle lives"
    );
}

#[tokio::test]
async fn ends_the_receive_paths_when_the_peer_disappears() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    // クライアント側の最後のハンドル。落とせば接続ごと畳まれる。
    drop(client_session);

    let outcome = tokio::time::timeout(TEARDOWN_DEADLINE, server_session.read_datagram()).await;
    assert!(outcome.is_ok(), "read_datagram must not wait forever once the peer is gone");
    assert!(outcome.expect("did not hang").is_err());
}

#[tokio::test]
async fn closes_a_session_that_is_shared_across_tasks() {
    // 3 経路を並行に扱うには `Arc<Session>` が要る。そこから閉じられないと、
    // 終了カプセルを送る道が実質ふさがる。共有参照だけで閉じられること。
    use std::sync::Arc;

    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let client_session = Arc::new(client_session);

    // 受信を待たせたまま、別のタスクから閉じる。
    let reader = Arc::clone(&client_session);
    let reading = tokio::spawn(async move { reader.read_datagram().await });
    let closer = Arc::clone(&client_session);
    closer.close(9, "goodbye").await.expect("a shared session can be closed");

    assert!(client_session.to_state().is_terminal(), "closing must move the state machine");

    let info = tokio::time::timeout(DEADLINE, server_session.wait_closed())
        .await
        .expect("arrives within the deadline")
        .expect("valid capsule");
    assert_eq!(info.code, 9);
    assert_eq!(info.to_reason(), "goodbye");

    // 待たせていた受信も畳まれること。
    let outcome = tokio::time::timeout(TEARDOWN_DEADLINE, reading).await;
    assert!(outcome.is_ok(), "the waiting reader must not be left behind");
}

#[tokio::test]
async fn writes_one_capsule_even_when_closed_twice() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    client_session.close(9, "goodbye").await.expect("can close");
    // 2 度目は何も書かずに戻る。書くと相手は 2 通目のカプセルを読むことになる。
    client_session.close(1, "again").await.expect("closing twice is not an error");

    let info = tokio::time::timeout(DEADLINE, server_session.wait_closed())
        .await
        .expect("arrives within the deadline")
        .expect("valid capsule");
    assert_eq!(info.code, 9, "the first close is the one that counts");
}

#[tokio::test]
async fn reflects_the_peer_close_without_being_asked() {
    // 見張り役が状態機械も進めること。`wait_closed` を呼ばない応用でも、
    // 終わったセッションを「まだ使える」と言わない。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    assert!(server_session.is_ready());

    client_session.close(3, "bye").await.expect("can close");

    // 受信が畳まれるのを待てば、状態も進んでいる。
    let _ = tokio::time::timeout(TEARDOWN_DEADLINE, server_session.read_datagram()).await;
    assert!(!server_session.is_ready(), "a closed session must not look usable");
    assert_eq!(server_session.to_close_info().expect("closed").code, 3);
}

/// GOAWAY が相手へ届くまで待つ。制御ストリームを読むのは駆動役なので即時ではない。
async fn wait_for_goaway(connection: &WebTransportConnection) -> u64 {
    tokio::time::timeout(DEADLINE, async {
        loop {
            if let Some(identifier) = connection.peek_goaway() {
                return identifier;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the goaway arrives within the deadline")
}

#[tokio::test]
async fn stops_the_peer_from_opening_sessions_after_goaway() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let server_connection = server_session.peek_connection().clone();
    let client_connection = client_session.peek_connection().clone();

    // GOAWAY の前なら、同じ接続にもう 1 本開ける。
    let extra = client_connection.open_session("/echo", None);
    let accepting = async {
        pair.accept_on(&server_connection).await.accept().await.expect("can accept")
    };
    let (extra, _accepted) = tokio::join!(extra, accepting);
    let extra = extra.expect("a second session fits before the goaway");

    server_connection.send_goaway().await.expect("can send a goaway");
    let identifier = wait_for_goaway(&client_connection).await;

    // 1 回目は最大値。RFC 9114 §5.2 の 1 段階目で、「新しい要求を作るな」とだけ
    // 伝える。実際に処理する範囲は 2 回目で通知する。
    assert_eq!(identifier, apus::presentation::connections::SERVER_GOAWAY_MAXIMUM);

    let refused = client_connection.open_session("/echo", None).await;
    assert!(
        matches!(refused, Err(Error::Closed)),
        "opening after a goaway must be refused locally, got {refused:?}"
    );

    // 既にあるセッションは巻き添えにしない。
    assert!(client_session.is_ready());
    assert!(extra.is_ready());
}

#[tokio::test]
async fn narrows_the_goaway_identifier_on_the_second_pass() {
    // RFC 9114 §5.2 の 2 段階。1 回目は最大値で「新しい要求を作るな」とだけ伝え、
    // 飛んでいる途中のものが届くのを待ってから、2 回目で実際の範囲を伝える。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let server_connection = server_session.peek_connection().clone();

    server_connection.send_goaway().await.expect("can send");
    let first = server_connection.peek_goaway_sent().expect("an identifier was sent");
    assert_eq!(first, apus::presentation::connections::SERVER_GOAWAY_MAXIMUM);

    server_connection.send_goaway().await.expect("can send twice");
    let second = server_connection.peek_goaway_sent().expect("an identifier was sent");

    // 受け取った CONNECT はストリーム 0 だけ。処理した範囲を伝えるので 4。
    assert_eq!(second, 4, "the second pass names the first request we will not process");
    assert!(second <= first, "the identifier must never rise (H3_ID_ERROR)");

    // 3 回目以降も上回らない。
    server_connection.send_goaway().await.expect("can send again");
    assert!(server_connection.peek_goaway_sent().expect("sent") <= second);
    drop(client_session);
}

#[tokio::test]
async fn sends_a_push_identifier_of_zero_from_the_client() {
    // クライアントが通知するのはプッシュ ID。本クレートはプッシュを扱わないので
    // 「1 つも受け取らない」を意味する 0 になる。要求 ID を出してはならない。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let client_connection = client_session.peek_connection().clone();
    let server_connection = server_session.peek_connection().clone();

    client_connection.send_goaway().await.expect("can send");
    assert_eq!(client_connection.peek_goaway_sent(), Some(0));
    assert_eq!(wait_for_goaway(&server_connection).await, 0);
}

#[tokio::test]
async fn passes_a_drain_notice_without_ending_the_session() {
    // 予告は「そろそろ終わらせてくれ」であって終了ではない。受け取った側は
    // そのまま通信できなければならない。読み切ってから解くと、この時点では
    // 何も分からない。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    assert!(!client_session.is_draining());

    server_session.send_drain().await.expect("can send a drain notice");
    tokio::time::timeout(TEARDOWN_DEADLINE, client_session.wait_draining())
        .await
        .expect("the notice arrives within the deadline")
        .expect("the session is still open");

    assert!(client_session.is_draining());
    assert!(client_session.is_ready(), "a drain notice must not end the session");

    // 予告のあとも通る。
    client_session.send_datagram(b"still here").expect("can send");
    let received = tokio::time::timeout(DEADLINE, server_session.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"still here");
}

#[tokio::test]
async fn ends_the_session_only_on_the_close_capsule() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    server_session.send_drain().await.expect("can send a drain notice");
    tokio::time::timeout(TEARDOWN_DEADLINE, client_session.wait_draining())
        .await
        .expect("the notice arrives")
        .expect("still open");
    assert!(client_session.to_close_info().is_none(), "a drain is not a close");

    server_session.close(5, "after draining").await.expect("can close");
    let info = tokio::time::timeout(DEADLINE, client_session.wait_closed())
        .await
        .expect("arrives within the deadline")
        .expect("valid capsule");
    assert_eq!(info.code, 5, "the close after a drain must still be read");
    assert_eq!(info.to_reason(), "after draining");
}

#[tokio::test]
async fn returns_the_session_slot_when_accepting_fails() {
    // 登録してから応答を書くまでの間に失敗すると、以前は登録が残った。
    // 枠は上限判定に使われるので、繰り返すとその接続は以後すべて 429 になる。
    let pair = Pair::start();
    let connecting = pair.open_session();
    let accepting = async {
        let incoming = pair.accept_request().await;
        let connection = incoming.peek_connection().clone();
        // 応答を書けない状態にしてから受け入れる。
        incoming.peek_connection().peek_quinn().close(0u32.into(), b"gone");
        let outcome = incoming.accept().await;
        (connection, outcome)
    };
    let (_client, (connection, outcome)) = tokio::join!(connecting, accepting);

    assert!(outcome.is_err(), "writing the response cannot succeed on a closed connection");
    assert_eq!(connection.count_sessions(), 0, "a failed accept must not keep the slot");
}

#[tokio::test]
async fn refuses_a_close_reason_longer_than_the_specification_allows() {
    // 上限を超える理由は符号化できない。以前は状態だけ「終了処理中」に進み、
    // カプセルは出ないまま 2 度目の `close` が成功を返していた。相手には
    // 何も届かず、こちらは畳んだつもりになる。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let too_long = "a".repeat(1025);
    assert!(client_session.close(1, &too_long).await.is_err(), "the reason must be refused");

    // 弾いた時点では状態を進めていないので、短くすればそのまま閉じられる。
    assert!(client_session.is_ready(), "a refused close must leave the session usable");
    client_session.close(2, "short enough").await.expect("can still close");

    let info = tokio::time::timeout(DEADLINE, server_session.wait_closed())
        .await
        .expect("arrives within the deadline")
        .expect("valid capsule");
    assert_eq!(info.code, 2);
}

#[tokio::test]
async fn reports_the_close_capsule_to_the_other_end() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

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

#[tokio::test]
async fn carries_a_kilobyte_long_path_to_the_server() {
    // 以前は CONNECT のヘッダブロックを 512 バイトの固定領域で組んでいて、
    // 長いトークンを載せた `:path` は `open_bi` の後で書けずに失敗した。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let client_connection = client_session.peek_connection().clone();
    let server_connection = server_session.peek_connection().clone();

    let path = format!("/echo?token={}", "Zq9-x7Kb".repeat(128));
    let opening = client_connection.open_session(&path, None);
    let accepting = async {
        let incoming = pair.accept_on(&server_connection).await;
        let seen = incoming.peek_request().path.clone();
        (incoming.accept().await.expect("can accept"), seen)
    };
    let (opened, (_accepted, seen)) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(opening, accepting) })
            .await
            .expect("the session establishes within the deadline");

    assert!(opened.expect("a long path fits the advertised limit").is_ready());
    assert_eq!(seen, path);
}

#[tokio::test]
async fn names_only_the_processed_range_in_the_second_goaway() {
    // 1 回目の GOAWAY の後に届いた要求は `H3_REQUEST_REJECTED` で断る。断った
    // ものを 2 回目の識別子に含めると「処理した」と告げることになり、相手は
    // 再試行しなくなる (RFC 9114 §5.2)。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let client_connection = client_session.peek_connection().clone();
    let server_connection = server_session.peek_connection().clone();

    // GOAWAY が届く前に 2 本目 (ストリーム 4) を送らせる。
    let late = tokio::spawn(async move { client_connection.open_session("/echo", None).await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    server_connection.send_goaway().await.expect("can send");
    // 届いていた 2 本目を取り出させる。線より後なので断られ、受け口には出てこない。
    let accepted =
        tokio::time::timeout(Duration::from_millis(500), server_connection.accept_session()).await;
    assert!(accepted.is_err(), "a request after the line must not reach the application");

    let refused = tokio::time::timeout(DEADLINE, late)
        .await
        .expect("the refusal arrives within the deadline")
        .expect("the task does not panic");
    assert!(refused.is_err(), "the late request must be refused, got {refused:?}");

    server_connection.send_goaway().await.expect("can send twice");
    assert_eq!(
        server_connection.peek_goaway_sent(),
        Some(4),
        "stream 4 was refused, so the second goaway must still name 4"
    );
}

#[tokio::test]
async fn reserves_the_last_session_slot_for_only_one_concurrent_opener() {
    // 上限の判定と確保が分かれていると、並行した 2 本がどちらも空きを見て
    // CONNECT を送り、片方は相手の 429 で落ちる。こちらで先に断ること。
    let identity = Identity::generate();
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
    let server_tls =
        build_server_tls_config(vec![identity.certificate.clone()], identity.private_key)
            .expect("certificate matches the key");
    let server = WebTransportServer::bind_with_tls(bind, server_tls)
        .expect("can bind")
        .with_max_sessions(1);
    let address = server.read_local_address().expect("bound");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.certificate).expect("valid certificate");
    let client_tls = build_tls_config(roots).expect("ring provider is available");
    let client = WebTransportClient::with_tls(client_tls).expect("can bind");

    let authority = format!("localhost:{}", address.port());
    let config = SessionConfig::new(&authority, "/only");

    let opening = async {
        let connection = client.connect_shared(address, &config).await.expect("established");
        let (first, second) = tokio::join!(
            connection.open_session("/first", None),
            connection.open_session("/second", None)
        );
        (connection, first, second)
    };
    let accepting = async {
        let connection = tokio::time::timeout(DEADLINE, server.accept())
            .await
            .expect("a connection arrives")
            .expect("still open")
            .expect("http/3 setup succeeds");
        let session = connection
            .accept_session()
            .await
            .expect("valid request")
            .accept()
            .await
            .expect("can accept");
        (connection, session)
    };
    let ((_client_connection, first, second), (_server_connection, _session)) =
        tokio::time::timeout(DEADLINE, async { tokio::join!(opening, accepting) })
            .await
            .expect("one session establishes and the other is refused locally");

    let outcomes = [first, second];
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert!(
        outcomes.iter().any(|outcome| matches!(outcome, Err(Error::WouldExceedSessionLimit))),
        "the loser must be refused locally, not by the peer's 429"
    );
}

#[tokio::test]
async fn delivers_the_application_code_of_a_reset_unchanged() {
    // ワイヤでは draft-ietf-webtrans-http3-16 §4.4 の範囲へ写し、受け手で戻す。
    // 0x10c は素のまま載せると H3_REQUEST_CANCELLED と取り違えられる値。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let (mut send, _client_receive) = client_session.open_bi().await.expect("can open");
    send.write_all(b"partial").await.expect("can write");
    // 受け手がストリームを受け取ってから打ち切る。先に打ち切ると、見出しを
    // 読む前にリセットが届き、ストリームが応用まで届かない。
    let (_server_send, mut receive) = tokio::time::timeout(DEADLINE, server_session.accept_bi())
        .await
        .expect("the stream arrives")
        .expect("can accept");
    let mut first = [0u8; 7];
    receive.read_exact(&mut first).await.expect("reads what was written");

    send.reset(0x10c).expect("can reset");
    let mut rest = [0u8; 16];
    let outcome = tokio::time::timeout(DEADLINE, receive.read(&mut rest))
        .await
        .expect("the reset arrives within the deadline");
    assert!(
        matches!(outcome, Err(Error::Application(Some(0x10c)))),
        "unexpected outcome: {outcome:?}"
    );
}

#[tokio::test]
async fn ends_a_held_stream_when_the_peer_closes_the_session() {
    // draft-ietf-webtrans-http3-16 §6: セッションが終わったら配下のストリームを
    // WT_SESSION_GONE で閉じる。応用が握っているストリームの読み取りが返らないと、
    // 読み手のタスクが残り続ける。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;

    let (mut send, _client_receive) = client_session.open_bi().await.expect("can open");
    // 見出しを相手へ届けるために 1 バイト書く。FIN は立てない。
    send.write_all(b"x").await.expect("can write");
    let (_server_send, mut receive) = tokio::time::timeout(DEADLINE, server_session.accept_bi())
        .await
        .expect("the stream arrives")
        .expect("can accept");
    let mut first = [0u8; 1];
    receive.read_exact(&mut first).await.expect("reads the byte");

    client_session.close(0, "bye").await.expect("can close");

    let mut rest = [0u8; 16];
    let outcome = tokio::time::timeout(TEARDOWN_DEADLINE, receive.read(&mut rest))
        .await
        .expect("the read must not wait forever once the session is gone");
    assert!(outcome.is_err(), "a stream of a closed session must not yield data: {outcome:?}");
    drop(send);
}

#[tokio::test]
async fn ends_a_held_stream_when_this_side_closes_the_session() {
    // draft-ietf-webtrans-http3-17 §6: 終了カプセルを「送った」時点でもセッションは
    // 終わり、配下のストリームを畳む (#20)。相手の FIN を待つ形だと、相手の応用が
    // ストリームを握ったまま触らない限り、こちらの読み取りが返らない。
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    let (mut send, mut receive) = client_session.open_bi().await.expect("can open");
    send.write_all(b"x").await.expect("can write");
    let _held = tokio::time::timeout(DEADLINE, server_session.accept_bi())
        .await
        .expect("the stream arrives")
        .expect("can accept");

    let reading = async {
        let mut rest = [0u8; 16];
        receive.read(&mut rest).await
    };
    let closing = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        client_session.close(0, "bye").await.expect("can close");
    };
    let (outcome, ()) =
        tokio::time::timeout(TEARDOWN_DEADLINE, async { tokio::join!(reading, closing) })
            .await
            .expect("the read must not wait for the peer once this side has closed");
    assert!(matches!(outcome, Err(apus::Error::Closed)), "{outcome:?}");
}

/// アプリケーションプロトコルを提示してクライアントからセッションを開く。
async fn open_session_offering(pair: &Pair, protocols: &[&str]) -> apus::Result<Session> {
    let authority = format!("localhost:{}", pair.address.port());
    let config = SessionConfig::new(&authority, "/echo").with_protocols(protocols);
    tokio::time::timeout(DEADLINE, pair.client.connect(pair.address, &config))
        .await
        .expect("connect finishes within the deadline")
}

#[tokio::test]
async fn negotiates_an_application_protocol() {
    // draft-ietf-webtrans-http3-16 §3.3。サーバは提示された一覧から 1 つ選ぶ。
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        let offered = incoming.peek_request().available_protocols.clone();
        (offered, incoming.accept_with_protocol("echo/1").await.expect("can accept"))
    };
    let connecting = open_session_offering(&pair, &["echo/2", "echo/1"]);
    let ((offered, server_session), client_session) = tokio::join!(accepting, connecting);
    let client_session = client_session.expect("session is established");

    assert_eq!(offered, ["echo/2", "echo/1"]);
    assert_eq!(server_session.peek_protocol(), Some("echo/1"));
    assert_eq!(client_session.peek_protocol(), Some("echo/1"));
}

#[tokio::test]
async fn leaves_the_protocol_unset_when_nothing_was_offered() {
    let pair = Pair::start();
    let (client_session, server_session) = establish(&pair).await;
    assert_eq!(client_session.peek_protocol(), None);
    assert_eq!(server_session.peek_protocol(), None);
}

#[tokio::test]
async fn refuses_to_select_a_protocol_the_client_did_not_offer() {
    // 一覧の外を選べば、クライアントは WT_ALPN_ERROR で閉じるしかない。書く前に止める。
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        incoming.accept_with_protocol("echo/3").await
    };
    let connecting = open_session_offering(&pair, &["echo/2", "echo/1"]);
    let (selected, client_session) = tokio::join!(accepting, connecting);

    assert!(
        matches!(selected, Err(Error::Http3(apus::domain::errors::Http3ErrorCode::AlpnError))),
        "got {selected:?}"
    );
    assert!(client_session.is_err(), "the client must not believe the session was established");
}

#[tokio::test]
async fn fails_to_open_when_the_server_ignores_the_offer() {
    // 提示したのに選ばれなかった。同 §3.3 は WT_ALPN_ERROR で閉じることを求める。
    let pair = Pair::start();
    let accepting = async {
        let incoming = pair.accept_request().await;
        incoming.accept().await.expect("can accept")
    };
    let connecting = open_session_offering(&pair, &["echo/1"]);
    let (_server_session, client_session) = tokio::join!(accepting, connecting);

    assert!(
        matches!(
            client_session,
            Err(Error::Http3(apus::domain::errors::Http3ErrorCode::AlpnError))
        ),
        "got {client_session:?}"
    );
}

