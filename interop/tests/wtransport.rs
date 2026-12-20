//! apus と wtransport を両方向で繋ぐ。
//!
//! wtransport は quinn の上に HTTP/3 から WebTransport までを独立に書いた実装。
//! QUIC (quinn) は共通なので、ここで確かめるのは本クレートが自前で書いた層 —
//! SETTINGS の交渉、拡張 CONNECT、ストリーム見出し、データグラムの前置き、
//! 終了カプセル。
//!
//! 確かめないもの: ストリームのリセット符号。wtransport 0.7.2 は draft §4.4 の
//! 写像 (`WT_APPLICATION_ERROR` の範囲) をせず、生の値を渡すので、突き合わせても
//! どちらの正しさも言えない。

use apus::infrastructure::transports::{build_server_tls_config, build_tls_config};
use apus::{Session, SessionConfig, WebTransportClient, WebTransportConnection, WebTransportServer};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use wtransport::endpoint::endpoint_side::Server;
use wtransport::error::ConnectionError;
use wtransport::{ClientConfig, Endpoint, Identity, ServerConfig, VarInt};

/// 個々の待ちの上限。
const DEADLINE: Duration = Duration::from_secs(10);

/// 双方向ストリームで往復させる量。既定の 1 本あたりの窓 (1.25 MB) を跨ぐ。
const STREAM_PAYLOAD_LEN: usize = 3 << 20;

/// 読み切るときの上限。
const READ_LIMIT: usize = 8 << 20;

const BIND: &str = "127.0.0.1:0";

// ---- 共通 ----

/// 期限つきで待つ。
async fn finish_within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future).await.expect("finishes within the deadline")
}

/// 位置が分かる中身。ずれや欠けがあれば比較で見える。
fn build_payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// 両端で使う自己署名証明書。wtransport の既定 (ECDSA、14 日) で作る。
fn generate_identity() -> Identity {
    Identity::self_signed(["localhost", "127.0.0.1"]).expect("valid names")
}

fn to_certificate_der(identity: &Identity) -> CertificateDer<'static> {
    CertificateDer::from(identity.certificate_chain().as_slice()[0].der().to_vec())
}

/// wtransport の受信側を最後まで読む。
async fn read_all_wtransport(stream: &mut wtransport::RecvStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    while let Some(read) = stream.read(&mut buffer).await.expect("the stream is readable") {
        data.extend_from_slice(&buffer[..read]);
    }
    data
}

// ---- wtransport のサーバ × apus のクライアント ----

fn start_wtransport_server(identity: &Identity) -> (Endpoint<Server>, SocketAddr) {
    let config = ServerConfig::builder()
        .with_bind_address(BIND.parse().expect("valid literal"))
        .with_identity(identity.clone_identity())
        .build();
    let server = Endpoint::server(config).expect("can bind");
    let address = server.local_addr().expect("bound");
    (server, address)
}

async fn accept_wtransport_session(server: &Endpoint<Server>) -> wtransport::Connection {
    let request = server.accept().await.await.expect("the handshake succeeds");
    request.accept().await.expect("the session is accepted")
}

/// 受け取ったものを返す。双方向は同じストリームで、単方向は新しい単方向で返す。
async fn serve_echo_on_wtransport(connection: wtransport::Connection) {
    let connection = Arc::new(connection);
    loop {
        tokio::select! {
            bi = connection.accept_bi() => {
                let Ok((mut send, mut receive)) = bi else { return };
                tokio::spawn(async move {
                    let data = read_all_wtransport(&mut receive).await;
                    send.write_all(&data).await.expect("can write");
                    send.finish().await.expect("can finish");
                });
            }
            uni = connection.accept_uni() => {
                let Ok(mut receive) = uni else { return };
                let connection = connection.clone();
                tokio::spawn(async move {
                    let data = read_all_wtransport(&mut receive).await;
                    let mut send = connection.open_uni().await.expect("can open").await.expect("opened");
                    send.write_all(&data).await.expect("can write");
                    send.finish().await.expect("can finish");
                });
            }
            datagram = connection.receive_datagram() => {
                let Ok(datagram) = datagram else { return };
                let _ = connection.send_datagram(datagram.payload());
            }
        }
    }
}

fn build_apus_client(identity: &Identity) -> WebTransportClient {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(to_certificate_der(identity)).expect("valid certificate");
    WebTransportClient::with_tls(build_tls_config(roots).expect("ring provider")).expect("can bind")
}

async fn connect_apus(client: &WebTransportClient, address: SocketAddr) -> Session {
    let authority = format!("localhost:{}", address.port());
    finish_within(client.connect(address, &SessionConfig::new(&authority, "/echo")))
        .await
        .expect("the session opens")
}

#[tokio::test]
async fn echoes_through_a_wtransport_server() {
    let identity = generate_identity();
    let (server, address) = start_wtransport_server(&identity);
    tokio::spawn(async move {
        let connection = accept_wtransport_session(&server).await;
        serve_echo_on_wtransport(connection).await;
    });
    let client = build_apus_client(&identity);
    let session = connect_apus(&client, address).await;

    let payload = build_payload(STREAM_PAYLOAD_LEN);
    let (mut send, mut receive) = finish_within(session.open_bi()).await.expect("can open");
    finish_within(send.write_all(&payload)).await.expect("can write");
    send.finish().expect("can finish");
    let echoed = finish_within(receive.read_to_end(READ_LIMIT)).await.expect("can read");
    assert!(echoed == payload, "the bidirectional echo matches");

    finish_within(session.send_uni(b"one way")).await.expect("can send");
    let mut back = finish_within(session.accept_uni()).await.expect("a reply stream arrives");
    let echoed = finish_within(back.read_to_end(READ_LIMIT)).await.expect("can read");
    assert_eq!(echoed, b"one way");

    assert!(session.accepts_datagrams(), "wtransport offers H3_DATAGRAM");
    let echoed = finish_within(async {
        loop {
            session.send_datagram(b"ping").expect("can send");
            if let Ok(Ok(datagram)) =
                tokio::time::timeout(Duration::from_millis(200), session.read_datagram()).await
            {
                return datagram;
            }
        }
    })
    .await;
    assert_eq!(echoed, b"ping");
}

#[tokio::test]
async fn tells_a_wtransport_server_the_close_code_and_reason() {
    let identity = generate_identity();
    let (server, address) = start_wtransport_server(&identity);
    let observed = tokio::spawn(async move {
        let connection = accept_wtransport_session(&server).await;
        match connection.accept_bi().await {
            Err(ConnectionError::ApplicationClosed(close)) => {
                (close.code(), close.reason().to_vec())
            }
            other => panic!("expected the session to be closed, got {other:?}"),
        }
    });
    let client = build_apus_client(&identity);
    let session = connect_apus(&client, address).await;

    finish_within(session.close(42, "bye")).await.expect("can close");

    let (code, reason) = finish_within(observed).await.expect("the server task ends");
    assert_eq!(code, VarInt::from_u32(42));
    assert_eq!(reason, b"bye");
}

// ---- apus のサーバ × wtransport のクライアント ----

fn start_apus_server(identity: &Identity) -> (WebTransportServer, SocketAddr) {
    let key = PrivatePkcs8KeyDer::from(identity.private_key().secret_der().to_vec());
    let tls = build_server_tls_config(vec![to_certificate_der(identity)], key.into())
        .expect("certificate matches the key");
    let server =
        WebTransportServer::bind_with_tls(BIND.parse().expect("valid literal"), tls).expect("can bind");
    let address = server.read_local_address().expect("bound");
    (server, address)
}

/// 接続も返す。落とすと QUIC 接続ごと閉じる。
async fn accept_apus_session(server: &WebTransportServer) -> (WebTransportConnection, Session) {
    let connection = finish_within(server.accept())
        .await
        .expect("the endpoint is open")
        .expect("http/3 setup succeeds");
    let incoming = finish_within(connection.accept_session()).await.expect("a CONNECT arrives");
    let session = finish_within(incoming.accept()).await.expect("can accept");
    (connection, session)
}

/// 受け取ったものを返す。`serve_echo_on_wtransport` と同じ形。
async fn serve_echo_on_apus(session: Session) {
    let session = Arc::new(session);
    loop {
        tokio::select! {
            bi = session.accept_bi() => {
                let Ok((mut send, mut receive)) = bi else { return };
                tokio::spawn(async move {
                    let data = receive.read_to_end(READ_LIMIT).await.expect("can read");
                    send.write_all(&data).await.expect("can write");
                    send.finish().expect("can finish");
                });
            }
            uni = session.accept_uni() => {
                let Ok(mut receive) = uni else { return };
                let session = session.clone();
                tokio::spawn(async move {
                    let data = receive.read_to_end(READ_LIMIT).await.expect("can read");
                    session.send_uni(&data).await.expect("can send");
                });
            }
            datagram = session.read_datagram() => {
                let Ok(datagram) = datagram else { return };
                let _ = session.send_datagram(&datagram);
            }
        }
    }
}

async fn connect_wtransport(identity: &Identity, address: SocketAddr) -> wtransport::Connection {
    let config = ClientConfig::builder()
        .with_bind_address(BIND.parse().expect("valid literal"))
        .with_server_certificate_hashes([identity.certificate_chain().as_slice()[0].hash()])
        .build();
    let client = Endpoint::client(config).expect("can bind");
    // `localhost` は `::1` が先に引けることがあり、IPv4 で開いた手元からは届かない。
    // 証明書は指紋で照合するので、名前でなくアドレスで繋いでよい。
    let url = format!("https://{address}/echo");
    finish_within(client.connect(url)).await.expect("the session opens")
}

#[tokio::test]
async fn echoes_to_a_wtransport_client() {
    let identity = generate_identity();
    let (server, address) = start_apus_server(&identity);
    tokio::spawn(async move {
        let (_connection, session) = accept_apus_session(&server).await;
        serve_echo_on_apus(session).await;
    });
    let connection = connect_wtransport(&identity, address).await;

    let payload = build_payload(STREAM_PAYLOAD_LEN);
    let (mut send, mut receive) =
        finish_within(async { connection.open_bi().await.expect("can open").await })
            .await
            .expect("opened");
    finish_within(send.write_all(&payload)).await.expect("can write");
    finish_within(send.finish()).await.expect("can finish");
    let echoed = finish_within(read_all_wtransport(&mut receive)).await;
    assert!(echoed == payload, "the bidirectional echo matches");

    let mut send = finish_within(async { connection.open_uni().await.expect("can open").await })
        .await
        .expect("opened");
    finish_within(send.write_all(b"one way")).await.expect("can write");
    finish_within(send.finish()).await.expect("can finish");
    let mut back = finish_within(connection.accept_uni()).await.expect("a reply stream arrives");
    let echoed = finish_within(read_all_wtransport(&mut back)).await;
    assert_eq!(echoed, b"one way");

    let echoed = finish_within(async {
        loop {
            connection.send_datagram(b"ping").expect("can send");
            if let Ok(Ok(datagram)) =
                tokio::time::timeout(Duration::from_millis(200), connection.receive_datagram()).await
            {
                return datagram.payload().to_vec();
            }
        }
    })
    .await;
    assert_eq!(echoed, b"ping");
}

#[tokio::test]
async fn tells_a_wtransport_client_the_close_code_and_reason() {
    let identity = generate_identity();
    let (server, address) = start_apus_server(&identity);
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let accepted = accept_apus_session(&server).await;
        let _ = accepted_tx.send(accepted);
        std::future::pending::<()>().await;
    });
    let connection = connect_wtransport(&identity, address).await;
    let (_server_connection, session) = finish_within(accepted_rx).await.expect("accepted");

    finish_within(session.close(42, "bye")).await.expect("can close");

    match finish_within(connection.accept_bi()).await {
        Err(ConnectionError::ApplicationClosed(close)) => {
            assert_eq!(close.code(), VarInt::from_u32(42));
            assert_eq!(close.reason(), b"bye");
        }
        other => panic!("expected the session to be closed, got {other:?}"),
    }
}

#[tokio::test]
async fn ends_the_session_when_a_wtransport_client_closes_the_connection() {
    let identity = generate_identity();
    let (server, address) = start_apus_server(&identity);
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let accepted = accept_apus_session(&server).await;
        let _ = accepted_tx.send(accepted);
        std::future::pending::<()>().await;
    });
    let connection = connect_wtransport(&identity, address).await;
    let (_server_connection, session) = finish_within(accepted_rx).await.expect("accepted");

    connection.close(VarInt::from_u32(7), b"done");

    // wtransport の close は QUIC 接続ごと閉じる。こちらの待ちが期限内に返ればよい。
    let _ = finish_within(session.wait_closed()).await;
    assert!(finish_within(session.accept_bi()).await.is_err(), "the receive path has ended");
}
