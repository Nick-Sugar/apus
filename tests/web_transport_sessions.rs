//! WebTransport セッションの結合テスト。
//!
//! 本物の quinn サーバをループバックに立て、自己署名証明書で TLS を通してから
//! セッションを確立する。検証されるのは、QUIC ハンドシェイクの成立から
//! SETTINGS 交換、拡張 CONNECT、データグラムとストリームの多重化、そして
//! 終了カプセルまでの全経路。
//!
//! サーバ側は quinn を直接叩いて書いてある。クライアントと同じ経路を使うと
//! 「自分の解釈どうしで辻褄が合っているだけ」になるため、HTTP/3 のフレーム組み立ては
//! テスト内で独立に行う。

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustport::infrastructure::codecs::buffers::Writer;
use rustport::infrastructure::codecs::http3_frames::{
    Http3Frame, encode_http3_frame, encode_settings, frame_types, settings, stream_types,
};
use rustport::infrastructure::codecs::qpack::{
    encode_indexed_field, encode_named_field, encode_section_prefix, static_indexes,
};
use rustport::infrastructure::http3::readers::{read_frame, read_var_int};
use rustport::infrastructure::transports::{ALPN_H3, build_tls_config};
use rustport::{Error, SessionConfig, WebTransportClient};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// 個々のテストが待つ上限。これを超えたら握手が進んでいない。
const DEADLINE: Duration = Duration::from_secs(10);

/// テストサーバの振る舞い。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Behaviour {
    /// WebTransport を受け入れ、届いたものをそのまま返す。
    Echoes,
    /// SETTINGS に WebTransport の項目を載せない。
    WithholdsSupport,
    /// SETTINGS は出すが、拡張 CONNECT を 404 で拒否する。
    RejectsConnect,
    /// セッションを受け入れた直後に GOAWAY を送る。
    SendsGoAway,
    /// 知らない型 (GREASE) の単方向ストリームを開く。
    OpensGreaseStream,
    /// CONNECT ストリームに、知らないカプセルを挟んでから終了カプセルを書く。
    BuriesTheCloseUnderUnknownCapsules,
}

/// 知らないカプセル型 (GREASE, `0x1f * 11 + 0x21`)。
const GREASE_CAPSULE: u64 = 0x1f * 11 + 0x21;

/// 知らないカプセルに載せる値の長さ。
///
/// 終了カプセルの読み取り上限 (4 KiB) より大きく取る。長さを理由に打ち切ると
/// RFC 9297 §3.2 の「読み飛ばして次を解く」に反することを、ここで押さえる。
const GREASE_CAPSULE_LEN: usize = 8 * 1024;

/// 立ち上げたテストサーバ。
struct TestServer {
    endpoint: quinn::Endpoint,
    certificate: CertificateDer<'static>,
}

impl TestServer {
    /// `localhost` 向けの自己署名証明書でサーバを立てる。
    fn start(behaviour: Behaviour) -> Self {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_string()]).expect("can generate");
        let certificate = cert.der().clone();
        let private_key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3 is supported")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key.into())
            .expect("certificate matches the key");
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];

        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .expect("aes-128-gcm is available");
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(64u32.into());
        transport.max_concurrent_bidi_streams(64u32.into());
        config.transport_config(Arc::new(transport));

        let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
        let endpoint = quinn::Endpoint::server(config, bind).expect("can bind");
        let server = Self { endpoint, certificate };
        server.spawn_accept_loop(behaviour);
        server
    }

    /// 接続を受けて WebTransport のセッションを 1 つ張るところまで面倒を見る。
    fn spawn_accept_loop(&self, behaviour: Behaviour) {
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                tokio::spawn(serve_connection(connection, behaviour));
            }
        });
    }

    /// サーバの待ち受けアドレスを返す。
    fn to_address(&self) -> SocketAddr {
        self.endpoint.local_addr().expect("bound")
    }

    /// この証明書だけを信頼するクライアントを作る。
    fn open_client(&self) -> WebTransportClient {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).expect("valid certificate");
        let tls = build_tls_config(roots).expect("ring provider is available");
        WebTransportClient::with_tls(tls).expect("can bind")
    }
}

/// 1 本の接続に対して HTTP/3 の初期化と CONNECT の応答を行い、その後エコーする。
async fn serve_connection(connection: quinn::Connection, behaviour: Behaviour) {
    // クライアントの制御ストリームを読む。
    let mut control_recv = connection.accept_uni().await.expect("control stream");
    let stream_type = read_var_int(&mut control_recv).await.expect("stream type");
    assert_eq!(stream_type, stream_types::CONTROL);
    let (frame_type, _) = read_frame(&mut control_recv).await.expect("settings frame");
    assert_eq!(frame_type, frame_types::SETTINGS);

    // 自分の制御ストリームを開いて SETTINGS を返す。
    let mut control_send = connection.open_uni().await.expect("can open");
    control_send.write_all(&build_server_settings(behaviour)).await.expect("can write");

    if behaviour == Behaviour::WithholdsSupport {
        // クライアントはここで諦めるはず。接続を保ったまま待つ。
        control_send.stopped().await.ok();
        return;
    }

    // 拡張 CONNECT を受けて応答する。
    let (mut send, mut receive) = connection.accept_bi().await.expect("connect stream");
    let (frame_type, _) = read_frame(&mut receive).await.expect("headers frame");
    assert_eq!(frame_type, frame_types::HEADERS);

    if behaviour == Behaviour::RejectsConnect {
        send.write_all(&build_rejected_response()).await.expect("can write");
        let _ = send.finish();
        // ここで戻ると `connection` が落ちて接続ごと切れる。クライアントが応答を
        // 読み終える前に切れると、拒否ではなく接続断として見えてしまう。
        connection.closed().await;
        return;
    }
    send.write_all(&build_ok_response()).await.expect("can write");

    if behaviour == Behaviour::SendsGoAway {
        // 制御ストリームの SETTINGS の後ろに GOAWAY を続ける。
        control_send.write_all(&build_goaway(0)).await.expect("can write");
    }
    if behaviour == Behaviour::OpensGreaseStream {
        tokio::spawn(open_grease_stream(connection.clone()));
    }
    if behaviour == Behaviour::BuriesTheCloseUnderUnknownCapsules {
        send.write_all(&build_buried_close()).await.expect("can write");
        let _ = send.finish();
    }
    // 制御ストリームは接続が続く限り開いたままにする。
    let held = control_send;
    echo_forever(connection, receive).await;
    drop(held);
}

/// 知らないカプセルで挟んだ終了カプセルを組み立てる。
///
/// 前後に読み飛ばすべきものを置き、終了カプセルがその先でも読めることを見る。
fn build_buried_close() -> Vec<u8> {
    let mut stream = Vec::new();
    stream.extend(build_capsule(GREASE_CAPSULE, &vec![0xa5; GREASE_CAPSULE_LEN]));
    stream.extend(build_capsule(GREASE_CAPSULE, &[]));

    let mut close_value = 9u32.to_be_bytes().to_vec();
    close_value.extend_from_slice(b"buried");
    stream.extend(build_capsule(0x2843, &close_value));
    stream
}

/// カプセルを 1 つ組み立てる (型、長さ、値)。
fn build_capsule(capsule_type: u64, value: &[u8]) -> Vec<u8> {
    let mut buffer = [0u8; 16];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(capsule_type).expect("room");
    writer.write_var_int_from(value.len() as u64).expect("room");
    let written = writer.to_position();

    let mut capsule = buffer[..written].to_vec();
    capsule.extend_from_slice(value);
    capsule
}

/// 知らない型の単方向ストリームを開き、相手が読み取りを中止するのを待つ。
async fn open_grease_stream(connection: quinn::Connection) {
    let Ok(mut stream) = connection.open_uni().await else {
        return;
    };
    let mut header = Vec::new();
    // GREASE のストリーム型 (`0x1f * 5 + 0x21`)。
    let mut buffer = [0u8; 8];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(0x1f * 5 + 0x21).expect("room");
    header.extend_from_slice(writer.peek_written());
    header.extend(b"nobody should read this");
    let _ = stream.write_all(&header).await;

    // 相手が STOP_SENDING を返せばここが解決する。溜め込む実装では永遠に返らない。
    if let Ok(Some(code)) = stream.stopped().await {
        GREASE_STOP_CODE.store(u64::from(code) as usize, Ordering::SeqCst);
    }
}

/// GREASE ストリームに返ってきた `STOP_SENDING` のコード。
static GREASE_STOP_CODE: AtomicUsize = AtomicUsize::new(usize::MAX);

/// GOAWAY フレームを組み立てる。
fn build_goaway(identifier: u64) -> Vec<u8> {
    let mut buffer = [0u8; 32];
    let mut writer = Writer::new(&mut buffer);
    encode_http3_frame(&Http3Frame::GoAway { identifier }, &mut writer).expect("room");
    let written = writer.to_position();
    buffer[..written].to_vec()
}

/// データグラムとストリームをそのまま返し続ける。
async fn echo_forever(connection: quinn::Connection, mut connect_recv: quinn::RecvStream) {
    let datagrams = connection.clone();
    tokio::spawn(async move {
        while let Ok(payload) = datagrams.read_datagram().await {
            if datagrams.send_datagram(payload).is_err() {
                break;
            }
        }
    });

    let streams = connection.clone();
    tokio::spawn(async move {
        while let Ok((mut send, mut receive)) = streams.accept_bi().await {
            let Ok(body) = receive.read_to_end(64 * 1024).await else {
                break;
            };
            // 見出し (信号値 + セッション ID) ごとそのまま返す。
            if send.write_all(&body).await.is_err() {
                break;
            }
            let _ = send.finish();
        }
    });

    // CONNECT ストリームが閉じるまで保つ。閉じたらセッション終了。
    let _ = connect_recv.read_to_end(4096).await;
}

/// サーバの制御ストリーム見出しと SETTINGS を組み立てる。
fn build_server_settings(behaviour: Behaviour) -> Vec<u8> {
    let entries: Vec<(u64, u64)> = if behaviour == Behaviour::WithholdsSupport {
        vec![(settings::MAX_FIELD_SECTION_SIZE, 65_536)]
    } else {
        vec![
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::H3_DATAGRAM, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 1),
        ]
    };

    let mut payload = [0u8; 64];
    let mut payload_writer = Writer::new(&mut payload);
    encode_settings(&entries, &mut payload_writer).expect("room");
    let payload_len = payload_writer.to_position();

    let mut buffer = [0u8; 128];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(stream_types::CONTROL).expect("room");
    encode_http3_frame(&Http3Frame::Settings { entries: &payload[..payload_len] }, &mut writer)
        .expect("room");
    let written = writer.to_position();
    buffer[..written].to_vec()
}

/// `:status: 200` だけの HEADERS フレームを組み立てる。
fn build_ok_response() -> Vec<u8> {
    let mut block = [0u8; 32];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer).expect("room");
    encode_indexed_field(static_indexes::STATUS_200, &mut block_writer).expect("room");
    let block_len = block_writer.to_position();
    build_headers_frame(&block[..block_len])
}

/// `:status: 404` の HEADERS フレームを組み立てる。
fn build_rejected_response() -> Vec<u8> {
    let mut block = [0u8; 32];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer).expect("room");
    encode_named_field(static_indexes::STATUS_200, "404", &mut block_writer).expect("room");
    let block_len = block_writer.to_position();
    build_headers_frame(&block[..block_len])
}

/// QPACK のフィールドセクションを HEADERS フレームに包む。
fn build_headers_frame(block: &[u8]) -> Vec<u8> {
    let mut buffer = [0u8; 64];
    let mut writer = Writer::new(&mut buffer);
    encode_http3_frame(&Http3Frame::Headers { block }, &mut writer).expect("room");
    let written = writer.to_position();
    buffer[..written].to_vec()
}

/// セッションを確立するところまで進める。
async fn connect_to(server: &TestServer) -> rustport::Session {
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");
    tokio::time::timeout(DEADLINE, client.connect(server.to_address(), &config))
        .await
        .expect("handshake completes within the deadline")
        .expect("session is established")
}

/// IPv4 射影の IPv6 アドレスを IPv4 に畳む。
fn canonicalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(value) => value.to_ipv4_mapped().map_or(address, IpAddr::V4),
        value => value,
    }
}

#[tokio::test]
async fn establishes_a_session_against_a_real_quinn_server() {
    let server = TestServer::start(Behaviour::Echoes);
    let session = connect_to(&server).await;

    assert!(session.is_ready());
    assert!(session.accepts_datagrams());
    // セッション ID は CONNECT ストリームの ID。クライアント開始の双方向ストリーム。
    assert_eq!(session.to_id().to_stream_id().to_u64() % 4, 0);

    // クライアントは `[::]` に束縛するため、相手のアドレスは IPv4 射影 IPv6 で
    // 返ることがある。比較の前に畳む。
    let peer = session.to_peer_address();
    assert_eq!(peer.port(), server.to_address().port());
    assert_eq!(canonicalize(peer.ip()), server.to_address().ip());
}

#[tokio::test]
async fn round_trips_a_datagram() {
    let server = TestServer::start(Behaviour::Echoes);
    let session = connect_to(&server).await;

    assert!(session.measure_datagram_capacity().expect("peer accepts datagrams") > 0);
    session.send_datagram(b"hello webtransport").expect("can send");

    let echoed = tokio::time::timeout(DEADLINE, session.read_datagram())
        .await
        .expect("reply arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(echoed, b"hello webtransport");
}

#[tokio::test]
async fn round_trips_a_bidirectional_stream() {
    let server = TestServer::start(Behaviour::Echoes);
    let session = connect_to(&server).await;

    let (mut send, mut receive) = session.open_bi().await.expect("can open");
    send.write_all(b"stream body").await.expect("can write");
    send.finish().expect("can finish");

    let echoed = tokio::time::timeout(DEADLINE, receive.read_to_end(64 * 1024))
        .await
        .expect("reply arrives within the deadline")
        .expect("valid stream");
    // サーバは見出しごとそのまま返すので、末尾に本文が付く。
    assert!(echoed.ends_with(b"stream body"), "echoed={echoed:?}");
}

#[tokio::test]
async fn carries_a_unidirectional_stream_to_the_server() {
    let server = TestServer::start(Behaviour::Echoes);
    let session = connect_to(&server).await;

    let mut send = session.open_uni().await.expect("can open");
    send.write_all(b"one way").await.expect("can write");
    send.finish().expect("can finish");
    // 下位 2 ビットが 0b10 ならクライアント開始の単方向ストリーム。
    assert_eq!(send.to_id() % 4, 2);
}

#[tokio::test]
async fn refuses_a_server_that_does_not_advertise_web_transport() {
    let server = TestServer::start(Behaviour::WithholdsSupport);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");

    let result = tokio::time::timeout(DEADLINE, client.connect(server.to_address(), &config))
        .await
        .expect("gives up within the deadline");
    assert!(matches!(result, Err(Error::WebTransportUnsupported)));
}

#[tokio::test]
async fn reports_a_connect_the_server_rejected() {
    let server = TestServer::start(Behaviour::RejectsConnect);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/forbidden");

    let result = tokio::time::timeout(DEADLINE, client.connect(server.to_address(), &config))
        .await
        .expect("gives up within the deadline");
    assert!(
        matches!(
            result,
            Err(Error::Http3(rustport::domain::errors::Http3ErrorCode::ConnectError))
        ),
        "expected the 404 to surface as a connect error, got {result:?}"
    );
}

#[tokio::test]
async fn refuses_a_server_whose_certificate_is_not_trusted() {
    let server = TestServer::start(Behaviour::Echoes);
    // 既定の信頼点 (Mozilla のルート) では自己署名証明書は通らない。
    let client = WebTransportClient::open().expect("can bind");
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");

    let result = tokio::time::timeout(DEADLINE, client.connect(server.to_address(), &config))
        .await
        .expect("gives up within the deadline");
    assert!(result.is_err(), "an untrusted certificate must not establish a session");
}

#[tokio::test]
async fn notices_a_goaway_and_stops_opening_sessions() {
    let server = TestServer::start(Behaviour::SendsGoAway);
    let session = connect_to(&server).await;
    let connection = session.peek_connection().clone();

    // GOAWAY は確立の後に届く。制御ストリームを読み続けていなければ気づけない。
    let deadline = std::time::Instant::now() + DEADLINE;
    while connection.peek_goaway().is_none() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(connection.peek_goaway(), Some(0), "the goaway identifier must be recorded");

    // GOAWAY を受けた後に新しいセッションを開いてはならない (RFC 9114 §5.2)。
    assert!(matches!(connection.open_session("/another", None).await, Err(Error::Closed)));
}

#[tokio::test]
async fn stops_reading_a_stream_type_it_does_not_know() {
    // 知らない型を溜め込む実装だと、相手はストリームを開き続けるだけでこちらの
    // 資源を握れる。読み取りを中止して手放すこと。
    let server = TestServer::start(Behaviour::OpensGreaseStream);
    let _session = connect_to(&server).await;

    let deadline = std::time::Instant::now() + DEADLINE;
    while GREASE_STOP_CODE.load(Ordering::SeqCst) == usize::MAX
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // H3_STREAM_CREATION_ERROR = 0x0103。
    assert_eq!(GREASE_STOP_CODE.load(Ordering::SeqCst), 0x0103);
}

#[tokio::test]
async fn skips_unknown_capsules_and_still_reads_the_close() {
    // RFC 9297 §3.2 は、知らない型のカプセルを黙って捨て、読み飛ばして次を解く
    // ことを MUST として求める。長さが読み取り上限より大きくても同じ。打ち切ると
    // その先の終了カプセルが読めなくなる。
    let server = TestServer::start(Behaviour::BuriesTheCloseUnderUnknownCapsules);
    let session = connect_to(&server).await;

    let info = tokio::time::timeout(DEADLINE, session.wait_closed())
        .await
        .expect("the close arrives within the deadline")
        .expect("the buried close capsule is readable");
    assert_eq!(info.code, 9);
    assert_eq!(info.to_reason(), "buried");
}

#[tokio::test]
async fn closes_the_session_with_a_capsule() {
    let server = TestServer::start(Behaviour::Echoes);
    let session = connect_to(&server).await;

    session.close(7, "done").await.expect("can close");
    assert!(session.to_state().is_terminal());
    assert_eq!(session.to_close_info().expect("closed").code, 7);
}
