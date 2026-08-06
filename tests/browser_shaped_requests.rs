//! ブラウザが送る形のリクエストを、本クレートのサーバが読めるかを確かめる。
//!
//! [`client_server_sessions`] が自前クライアント × 自前サーバなのに対し、こちらは
//! **手書きのブラウザ相当クライアント** × 自前サーバ。狙いは、自前クライアントが
//! たまたま選ばない符号化をサーバに投げること。
//!
//! - 値も名前もハフマン符号化する (ブラウザは常にこうする)
//! - GREASE の SETTINGS 識別子と単方向ストリーム型を混ぜる (RFC 9114 §7.2.4.1)
//! - 本クレートが解釈しないヘッダを足す
//!
//! QPACK のフィールド行はテスト内で組み立てる。ハフマンの符号表は RFC 7541
//! Appendix C のベクタで別途検証済みなので、そこを共有しても循環にはならない。
//!
//! [`client_server_sessions`]: ../client_server_sessions/index.html

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustport::infrastructure::codecs::huffman_codes;
use rustport::infrastructure::http3::readers::read_frame;
use rustport::infrastructure::transports::{ALPN_H3, build_server_tls_config};
use rustport::{Session, WebTransportServer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// 個々のテストが待つ上限。
const DEADLINE: Duration = Duration::from_secs(10);

/// HTTP/3 の HEADERS フレーム型。
const FRAME_HEADERS: u64 = 0x01;

/// HTTP/3 の SETTINGS フレーム型。
const FRAME_SETTINGS: u64 = 0x04;

/// 制御ストリームの型。
const STREAM_CONTROL: u64 = 0x00;

/// GREASE のストリーム型 (`0x1f * 5 + 0x21`)。
const STREAM_GREASE: u64 = 0x1f * 5 + 0x21;

/// GREASE の SETTINGS 識別子 (`0x1f * 7 + 0x21`)。
const SETTING_GREASE: u64 = 0x1f * 7 + 0x21;

/// 拡張 CONNECT を有効にする設定。
const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

/// HTTP Datagram を有効にする設定。
const SETTING_H3_DATAGRAM: u64 = 0x33;

/// WebTransport のセッション数上限。
const SETTING_WEBTRANSPORT_MAX_SESSIONS: u64 = 0xc671_706a;

/// 可変長整数を書く (RFC 9000 §16)。
fn write_var_int(destination: &mut Vec<u8>, value: u64) {
    match value {
        0..=63 => destination.push(value as u8),
        64..=16_383 => destination.extend(((value as u16) | 0x4000).to_be_bytes()),
        16_384..=1_073_741_823 => destination.extend(((value as u32) | 0x8000_0000).to_be_bytes()),
        _ => destination.extend((value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// N ビット前置整数を書く (RFC 7541 §5.1)。
fn write_prefixed_integer(destination: &mut Vec<u8>, flags: u8, prefix_bits: u32, value: u64) {
    let ceiling = (1u64 << prefix_bits) - 1;
    if value < ceiling {
        destination.push(flags | value as u8);
        return;
    }
    destination.push(flags | ceiling as u8);
    let mut remainder = value - ceiling;
    while remainder >= 128 {
        destination.push((remainder % 128) as u8 | 0x80);
        remainder /= 128;
    }
    destination.push(remainder as u8);
}

/// ハフマン符号化した文字列リテラルを書く。
fn write_huffman_literal(
    destination: &mut Vec<u8>,
    flags_with_huffman: u8,
    prefix_bits: u32,
    text: &str,
) {
    let mut encoded = Vec::new();
    huffman_codes::encode(text.as_bytes(), &mut encoded);
    write_prefixed_integer(destination, flags_with_huffman, prefix_bits, encoded.len() as u64);
    destination.extend(encoded);
}

/// ブラウザが送る形の拡張 CONNECT のフィールドセクションを組み立てる。
fn build_browser_field_section(authority: &str, path: &str) -> Vec<u8> {
    let mut block = Vec::new();
    // 前置部: 必須挿入数 0、デルタベース 0。
    block.extend([0x00, 0x00]);

    // `:method: CONNECT` と `:scheme: https` は静的テーブルにそのままある。
    write_prefixed_integer(&mut block, 0b1100_0000, 6, 15);
    write_prefixed_integer(&mut block, 0b1100_0000, 6, 23);

    // `:authority` と `:path` は名前だけ参照し、値はハフマン。
    write_prefixed_integer(&mut block, 0b0101_0000, 4, 0);
    write_huffman_literal(&mut block, 0x80, 7, authority);
    write_prefixed_integer(&mut block, 0b0101_0000, 4, 1);
    write_huffman_literal(&mut block, 0x80, 7, path);

    // `:protocol` は静的テーブルにないので名前もリテラル。名前もハフマンにする。
    write_huffman_literal(&mut block, 0b0010_1000, 3, ":protocol");
    write_huffman_literal(&mut block, 0x80, 7, "webtransport");

    // `origin` と、本クレートが解釈しないヘッダ。
    write_huffman_literal(&mut block, 0b0010_1000, 3, "origin");
    write_huffman_literal(&mut block, 0x80, 7, "https://example.com");
    write_huffman_literal(&mut block, 0b0010_1000, 3, "user-agent");
    write_huffman_literal(&mut block, 0x80, 7, "Mozilla/5.0 (pretend browser)");

    block
}

/// HTTP/3 フレームに包む。
fn build_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::new();
    write_var_int(&mut framed, frame_type);
    write_var_int(&mut framed, payload.len() as u64);
    framed.extend(payload);
    framed
}

/// GREASE を混ぜた制御ストリームの中身を組み立てる。
fn build_control_stream() -> Vec<u8> {
    let mut settings = Vec::new();
    // GREASE を先頭に置く。受け手は読み飛ばさなければならない。
    write_var_int(&mut settings, SETTING_GREASE);
    write_var_int(&mut settings, 0xdead);
    write_var_int(&mut settings, SETTING_ENABLE_CONNECT_PROTOCOL);
    write_var_int(&mut settings, 1);
    write_var_int(&mut settings, SETTING_H3_DATAGRAM);
    write_var_int(&mut settings, 1);
    write_var_int(&mut settings, SETTING_WEBTRANSPORT_MAX_SESSIONS);
    write_var_int(&mut settings, 1);

    let mut stream = Vec::new();
    write_var_int(&mut stream, STREAM_CONTROL);
    stream.extend(build_frame(FRAME_SETTINGS, &settings));
    stream
}

/// 立ち上げたサーバと、その証明書。
struct Fixture {
    server: WebTransportServer,
    certificate: CertificateDer<'static>,
    address: SocketAddr,
}

impl Fixture {
    /// `localhost` 向けの自己署名証明書でサーバを立てる。
    fn start() -> Self {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_string()]).expect("can generate");
        let certificate = cert.der().clone();
        let private_key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();

        let tls = build_server_tls_config(vec![certificate.clone()], private_key)
            .expect("certificate matches the key");
        let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
        let server = WebTransportServer::bind_with_tls(bind, tls).expect("can bind");
        let address = server.read_local_address().expect("bound");
        Self { server, certificate, address }
    }

    /// 生の quinn クライアントで接続する。
    async fn connect_raw(&self) -> quinn::Connection {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).expect("valid certificate");

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3 is supported")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];

        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .expect("aes-128-gcm is available");
        let mut config = quinn::ClientConfig::new(Arc::new(quic));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(16u32.into());
        transport.max_concurrent_bidi_streams(16u32.into());
        config.transport_config(Arc::new(transport));

        let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
        let endpoint = quinn::Endpoint::client(bind).expect("can bind");
        endpoint
            .connect_with(config, self.address, "localhost")
            .expect("can start")
            .await
            .expect("handshake succeeds")
    }
}

/// ブラウザ相当の接続で保持しておくもの。
///
/// 制御ストリームと CONNECT ストリームは、落とすとリセットが飛んでサーバが
/// 接続を切る。テストが終わるまで束縛したままにする。
struct BrowserConnection {
    connection: quinn::Connection,
    status: u16,
    _greased: quinn::SendStream,
    _control: quinn::SendStream,
    _connect_send: quinn::SendStream,
    _connect_recv: quinn::RecvStream,
}

/// ブラウザ相当の手順で拡張 CONNECT まで進める。
async fn perform_browser_handshake(
    connection: quinn::Connection,
    authority: &str,
    path: &str,
) -> BrowserConnection {
    // GREASE の単方向ストリームを先に開く。受け手は無視しなければならない。
    let mut greased = connection.open_uni().await.expect("can open");
    let mut header = Vec::new();
    write_var_int(&mut header, STREAM_GREASE);
    header.extend(b"ignore me");
    greased.write_all(&header).await.expect("can write");

    let mut control = connection.open_uni().await.expect("can open");
    control.write_all(&build_control_stream()).await.expect("can write");

    let (mut send, mut receive) = connection.open_bi().await.expect("can open");
    let block = build_browser_field_section(authority, path);
    send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");

    let (frame_type, payload) = read_frame(&mut receive).await.expect("a response arrives");
    assert_eq!(frame_type, FRAME_HEADERS);

    BrowserConnection {
        connection,
        status: read_status(&payload),
        _greased: greased,
        _control: control,
        _connect_send: send,
        _connect_recv: receive,
    }
}

/// 応答の `:status` を読む。200 は静的テーブル索引 25 で来る。
fn read_status(block: &[u8]) -> u16 {
    // 前置部 2 バイトの後、`1` + T=1 + 6 ビット索引。
    assert_eq!(&block[..2], &[0x00, 0x00], "no dynamic table use");
    let indexed = block[2];
    assert_eq!(indexed & 0b1100_0000, 0b1100_0000, "static table reference");
    match indexed & 0b0011_1111 {
        25 => 200,
        other => panic!("unexpected static index {other}"),
    }
}

/// サーバ側で次の接続を受け、最初のセッションを受け入れる。
async fn accept_session(server: &WebTransportServer) -> Session {
    let connection = tokio::time::timeout(DEADLINE, server.accept())
        .await
        .expect("a connection arrives within the deadline")
        .expect("the endpoint is still open")
        .expect("http/3 setup succeeds");
    tokio::time::timeout(DEADLINE, async move {
        connection.accept_session().await.expect("valid request").accept().await
    })
    .await
    .expect("a request arrives within the deadline")
    .expect("can accept")
}

#[tokio::test]
async fn reads_an_extended_connect_whose_fields_are_huffman_coded() {
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        perform_browser_handshake(connection, &authority, "/echo").await
    };
    let accepting = accept_session(&fixture.server);
    let (browser, session) = tokio::join!(connecting, accepting);

    assert_eq!(browser.status, 200);
    assert!(session.is_ready());
}

#[tokio::test]
async fn recovers_the_exact_authority_and_path_from_huffman() {
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());
    let expected = authority.clone();

    let connecting = async {
        let connection = fixture.connect_raw().await;
        perform_browser_handshake(connection, &authority, "/a/deep/path").await
    };
    let inspecting = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let incoming = tokio::time::timeout(DEADLINE, connection.accept_session())
            .await
            .expect("a request arrives within the deadline")
            .expect("valid extended CONNECT");
        let request = incoming.peek_request().clone();
        let session = incoming.accept().await.expect("can accept");
        (request, session)
    };
    let (_browser, (request, _session)) = tokio::join!(connecting, inspecting);

    // ハフマンを解いた結果が元の文字列と一致していること。ここが崩れると
    // 仮想ホストや経路の判定が壊れる。
    assert_eq!(request.authority, expected);
    assert_eq!(request.path, "/a/deep/path");
    assert_eq!(request.method, "CONNECT");
    assert_eq!(request.protocol.as_deref(), Some("webtransport"));
    assert_eq!(request.origin.as_deref(), Some("https://example.com"));
}

#[tokio::test]
async fn carries_a_datagram_after_a_browser_shaped_handshake() {
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        perform_browser_handshake(connection, &authority, "/echo").await
    };
    let accepting = accept_session(&fixture.server);
    let (browser, session) = tokio::join!(connecting, accepting);
    assert_eq!(browser.status, 200);

    // クォータストリーム ID は CONNECT ストリーム (最初のクライアント双方向、ID 0)
    // を 4 で割った 0。
    let payload = vec![0x00, b'h', b'i'];
    browser.connection.send_datagram(payload.into()).expect("can send");

    let received = tokio::time::timeout(DEADLINE, session.read_datagram())
        .await
        .expect("arrives within the deadline")
        .expect("valid datagram");
    assert_eq!(received, b"hi");
}
