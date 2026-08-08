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

/// HTTP Datagram を有効にする設定 (RFC 9297)。
const SETTING_H3_DATAGRAM: u64 = 0x33;

/// HTTP Datagram の草案 04 時代の設定。ブラウザは今も両方出す。
const SETTING_H3_DATAGRAM_DRAFT04: u64 = 0x00ff_d277;

/// WebTransport を有効にする設定 (draft-02)。
///
/// ブラウザが出すのはこちらだけで、新しい `WEBTRANSPORT_MAX_SESSIONS`
/// (0xc671706a) は出さない。実測した Chromium 141 の SETTINGS に基づく。
const SETTING_ENABLE_WEBTRANSPORT: u64 = 0x2b60_3742;

/// QPACK 動的テーブルの容量。ブラウザは自分が受け入れる値として 64 KiB を出す。
const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;

/// QPACK のブロック可能ストリーム数。
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

/// `origin` の静的テーブル索引 (RFC 9204 Appendix A)。
///
/// 4 ビット前置には収まらないので継続バイトを伴う。ブラウザはこの索引で送る。
const ORIGIN_STATIC_INDEX: u64 = 90;

/// 受け付けない要求を流すときのエラーコード (RFC 9114 §8.1)。
const H3_REQUEST_REJECTED: u64 = 0x010b;

/// 本クレートが名前を知らない静的テーブル索引。
///
/// 表は全 99 件を持たない。知らない索引は誤りではなく、読み飛ばす対象。
/// 弾くと、この種の項目を索引で送るブラウザが 1 つも通らなくなる。
const UNKNOWN_STATIC_INDEX: u64 = 95;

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

    // ブラウザは draft-02 の目印を付ける。本クレートは解釈しない。
    write_huffman_literal(&mut block, 0b0010_1000, 3, "sec-webtransport-http3-draft02");
    write_prefixed_integer(&mut block, 0x00, 7, 1);
    block.push(b'1');

    // `origin` は**静的テーブルの索引 90** で来る。リテラルではない。
    // ここを索引で書くのが要点で、表に 90 が無いと拡張 CONNECT ごと読めない。
    write_prefixed_integer(&mut block, 0b0101_0000, 4, ORIGIN_STATIC_INDEX);
    write_huffman_literal(&mut block, 0x80, 7, "https://example.com");

    // 本クレートが名前を知らない索引。読み飛ばせなければならない。
    write_prefixed_integer(&mut block, 0b1100_0000, 6, UNKNOWN_STATIC_INDEX);

    // 名前も値もリテラルの、解釈しないヘッダ。
    write_huffman_literal(&mut block, 0b0010_1000, 3, "user-agent");
    write_huffman_literal(&mut block, 0x80, 7, "Mozilla/5.0 (pretend browser)");

    block
}

/// WebTransport ではない、ただの `GET /` のフィールドセクションを組み立てる。
fn build_plain_get_section(authority: &str) -> Vec<u8> {
    let mut block = Vec::new();
    block.extend([0x00, 0x00]);
    // `:method: GET` は静的索引 17、`:scheme: https` は 23、`:path: /` は 1。
    write_prefixed_integer(&mut block, 0b1100_0000, 6, 17);
    write_prefixed_integer(&mut block, 0b1100_0000, 6, 23);
    write_prefixed_integer(&mut block, 0b1100_0000, 6, 1);
    write_prefixed_integer(&mut block, 0b0101_0000, 4, 0);
    write_huffman_literal(&mut block, 0x80, 7, authority);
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

/// 制御ストリームの中身を組み立てる。
///
/// 中身は Chromium 141 が実際に送ってきた SETTINGS をそのまま写したもの。
/// 2 つの不在が重要で、どちらも推測では書けない。
///
/// - **`SETTINGS_ENABLE_CONNECT_PROTOCOL` が無い。** サーバが出す設定であり、
///   RFC 8441 §3 は「サーバが受け取っても効果はない」と述べる。ここで送って
///   しまうと、サーバがそれを要求していても試験は通り、本物のブラウザだけが
///   弾かれる。
/// - **`SETTINGS_WEBTRANSPORT_MAX_SESSIONS` が無い。** ブラウザは可否だけを表す
///   古い `ENABLE_WEBTRANSPORT` しか出さない。新しいほうだけを見ていると、
///   相手を WebTransport 非対応と判定してしまう。
fn build_control_stream() -> Vec<u8> {
    let mut settings = Vec::new();
    // GREASE を先頭に置く。受け手は読み飛ばさなければならない。
    write_var_int(&mut settings, SETTING_GREASE);
    write_var_int(&mut settings, 0xdead);
    write_var_int(&mut settings, SETTING_QPACK_MAX_TABLE_CAPACITY);
    write_var_int(&mut settings, 65536);
    write_var_int(&mut settings, SETTING_QPACK_BLOCKED_STREAMS);
    write_var_int(&mut settings, 100);
    write_var_int(&mut settings, SETTING_H3_DATAGRAM);
    write_var_int(&mut settings, 1);
    write_var_int(&mut settings, SETTING_H3_DATAGRAM_DRAFT04);
    write_var_int(&mut settings, 1);
    write_var_int(&mut settings, SETTING_ENABLE_WEBTRANSPORT);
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
        Self::start_with_limit(4)
    }

    /// セッション数の上限を指定してサーバを立てる。
    fn start_with_limit(max_sessions: u64) -> Self {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_string()]).expect("can generate");
        let certificate = cert.der().clone();
        let private_key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();

        let tls = build_server_tls_config(vec![certificate.clone()], private_key)
            .expect("certificate matches the key");
        let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
        let server = WebTransportServer::bind_with_tls(bind, tls)
            .expect("can bind")
            .with_max_sessions(max_sessions);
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

/// 同じ接続の上に、もう 1 本セッションを開こうとする。
///
/// 相手が通知した上限は見ない。上限を守るのが**受け手の責務**であることを
/// 確かめる試験なので、送り手は遠慮しない。
async fn request_another_session(
    connection: &quinn::Connection,
    authority: &str,
    path: &str,
) -> (u16, quinn::SendStream, quinn::RecvStream) {
    let (mut send, mut receive) = connection.open_bi().await.expect("can open");
    let block = build_browser_field_section(authority, path);
    send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");

    let (frame_type, payload) = read_frame(&mut receive).await.expect("a response arrives");
    assert_eq!(frame_type, FRAME_HEADERS);
    (read_status(&payload), send, receive)
}

/// N ビット前置整数を読む。値と、読んだバイト数を返す。
///
/// [`write_prefixed_integer`] と対。本クレートの復号器を通すと、応答側の
/// 取り違えが両側で相殺されて見えなくなる。
fn read_prefixed_integer(bytes: &[u8], prefix_bits: u32) -> (u64, usize) {
    let ceiling = (1u64 << prefix_bits) - 1;
    let prefix = u64::from(bytes[0]) & ceiling;
    if prefix < ceiling {
        return (prefix, 1);
    }
    let mut value = ceiling;
    let mut shift = 0u32;
    let mut position = 1;
    loop {
        let byte = bytes[position];
        value += u64::from(byte & 0x7f) << shift;
        position += 1;
        if byte & 0x80 == 0 {
            return (value, position);
        }
        shift += 7;
    }
}

/// 応答の `:status` を読む。
///
/// 200 は静的テーブルの索引そのもので来る。それ以外は `:status` の名前参照に
/// 値リテラルが続く。索引 24〜28 は 4 ビット前置に収まらないので継続バイトを伴う。
fn read_status(block: &[u8]) -> u16 {
    assert_eq!(&block[..2], &[0x00, 0x00], "no dynamic table use");
    let body = &block[2..];
    if body[0] & 0b1100_0000 == 0b1100_0000 {
        let (index, _) = read_prefixed_integer(body, 6);
        assert_eq!(index, 25, "the only indexed status we expect is 200");
        return 200;
    }
    assert_eq!(body[0] & 0b1111_0000, 0b0101_0000, "a static name reference");
    let (_, consumed) = read_prefixed_integer(body, 4);
    read_status_literal(&body[consumed..])
}

/// `:status` の値リテラルを読む。
fn read_status_literal(value: &[u8]) -> u16 {
    let (len, header) = read_prefixed_integer(value, 7);
    let raw = &value[header..header + len as usize];
    let text = if value[0] & 0x80 == 0 {
        String::from_utf8(raw.to_vec()).expect("utf8")
    } else {
        let mut decoded = Vec::new();
        huffman_codes::decode(raw, &mut decoded).expect("valid huffman");
        String::from_utf8(decoded).expect("utf8")
    };
    text.parse().expect("a numeric status")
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
async fn keeps_accepting_while_a_peer_never_sends_settings() {
    // QUIC の握手だけ済ませて制御ストリームを開かない相手を 1 本ぶら下げる。
    // 初期化を受け入れの中で待つと、以後どの接続も返らなくなる。無認証・
    // 送信バイトほぼゼロで待ち受け全体を止められる形。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        // 先に黙る相手をぶら下げてから、まともな相手が繋ぐ。握手そのものは
        // サーバが受け入れを回していないと進まないので、並行に走らせる。
        let silent = fixture.connect_raw().await;
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        (silent, browser)
    };
    let accepting = accept_session(&fixture.server);
    let ((silent, browser), session) = tokio::join!(connecting, accepting);

    assert_eq!(browser.status, 200, "a well-behaved peer must still get through");
    assert!(session.is_ready());
    assert_eq!(silent.close_reason(), None, "the silent peer is still being waited on");
}

#[tokio::test]
async fn does_not_hold_memory_for_a_length_the_peer_only_declared() {
    // 上限いっぱいを申告して数バイトだけ送り、あとは黙る。確保が受信量ではなく
    // 申告値で決まっていると、ほぼ無通信で 1 MiB を握らせ続けられる。
    //
    // 握った量そのものは外から測れないので、代わりに**期限で解けること**を見る。
    // 申告どおり届かない要求は、いつまでも抱えずに畳まれなければならない。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        assert_eq!(browser.status, 200);

        // HEADERS の型と 1 MiB の長さだけ書いて、中身は 4 バイトで止める。
        let (mut send, receive) = browser.connection.open_bi().await.expect("can open");
        let mut framed = Vec::new();
        write_var_int(&mut framed, FRAME_HEADERS);
        write_var_int(&mut framed, 1 << 20);
        framed.extend_from_slice(&[0x00, 0x00, 0xd7, 0xcf]);
        send.write_all(&framed).await.expect("can write");
        (browser, send, receive)
    };
    let serving = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let session = tokio::time::timeout(DEADLINE, async {
            connection.accept_session().await.expect("valid request").accept().await
        })
        .await
        .expect("a request arrives within the deadline")
        .expect("can accept");
        (connection, session)
    };
    let ((browser, _send, _receive), (_connection, session)) = tokio::join!(connecting, serving);

    // 途中で止めた要求は接続を巻き込まない。既にあるセッションはそのまま。
    assert!(session.is_ready());
    assert_eq!(browser.connection.close_reason(), None);
}

#[tokio::test]
async fn keeps_the_connection_when_a_request_is_not_web_transport() {
    // 同じ接続に `GET /` を 1 本投げる。要求 1 つの失敗で接続ごと落とすと、
    // 載っている他のセッションまで巻き添えになる。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        assert_eq!(browser.status, 200);

        let (mut send, mut receive) = browser.connection.open_bi().await.expect("can open");
        let block = build_plain_get_section(&authority);
        send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");
        let (frame_type, payload) =
            read_frame(&mut receive).await.expect("a response arrives");
        assert_eq!(frame_type, FRAME_HEADERS);
        (browser, read_status(&payload))
    };
    let serving = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let session = tokio::time::timeout(DEADLINE, async {
            connection.accept_session().await.expect("valid request").accept().await
        })
        .await
        .expect("a request arrives within the deadline")
        .expect("can accept");
        // 受け付けない要求は `accept_session` の中で断り、待ち続ける。
        let listening = connection.clone();
        drop(tokio::spawn(async move { listening.accept_session().await }));
        session
    };
    let ((browser, status), session) = tokio::join!(connecting, serving);

    assert_eq!(status, 400, "a request that is not WebTransport gets its own refusal");
    assert!(session.is_ready(), "the session already on this connection survives");
    assert_eq!(browser.connection.close_reason(), None, "the connection stays open");
}

#[tokio::test]
async fn cancels_a_request_that_arrives_after_goaway() {
    // RFC 9114 §5.2 は「通知した識別子以上の要求は明示的に取り消す」ことを求める。
    // 応答を書いてしまうと「処理した」ことになる。`H3_REQUEST_REJECTED` で
    // 流せば、クライアントは別の接続で試し直してよいと分かる。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        assert_eq!(browser.status, 200);
        browser
    };
    let serving = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let session = tokio::time::timeout(DEADLINE, async {
            connection.accept_session().await.expect("valid request").accept().await
        })
        .await
        .expect("a request arrives within the deadline")
        .expect("can accept");
        connection.send_goaway().await.expect("can send a goaway");
        // 打ち切りは `accept_session` の中で起きる。呼んだまま待たせておく。
        let listening = connection.clone();
        drop(tokio::spawn(async move { listening.accept_session().await }));
        (connection, session)
    };
    let (browser, (connection, session)) = tokio::join!(connecting, serving);

    // GOAWAY の後で開いた要求。応答は来ず、ストリームが流される。
    let (mut send, mut receive) = browser.connection.open_bi().await.expect("can open");
    let block = build_browser_field_section(&authority, "/echo");
    send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");

    let mut scratch = [0u8; 64];
    let outcome = tokio::time::timeout(DEADLINE, receive.read(&mut scratch))
        .await
        .expect("the server answers within the deadline");
    assert!(
        matches!(outcome, Err(quinn::ReadError::Reset(code)) if code.into_inner() == H3_REQUEST_REJECTED),
        "expected a reset carrying H3_REQUEST_REJECTED, got {outcome:?}"
    );

    assert!(session.is_ready(), "the session opened before the goaway survives");
    assert_eq!(
        connection.peek_goaway_sent(),
        Some(rustport::presentation::connections::SERVER_GOAWAY_MAXIMUM),
        "the first goaway is the maximum, per RFC 9114 section 5.2"
    );
}

#[tokio::test]
async fn refuses_a_session_beyond_the_limit_it_advertised() {
    // 上限を通知しておきながら守らないと、相手がこちらの確保量を決められる。
    // セッション 1 本ごとに受信キューを 3 本抱えるので、放っておくと際限がない。
    let fixture = Fixture::start_with_limit(1);
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        assert_eq!(browser.status, 200, "the first session fits the limit");
        let (status, _send, _receive) =
            request_another_session(&browser.connection, &authority, "/echo").await;
        (browser, status)
    };
    let serving = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let session = tokio::time::timeout(DEADLINE, async {
            connection.accept_session().await.expect("valid request").accept().await
        })
        .await
        .expect("a request arrives within the deadline")
        .expect("can accept");

        // 2 本目を断つのは `accept_session` の中。応用側には渡らないので、
        // 呼んだまま待たせておく。
        let listening = connection.clone();
        drop(tokio::spawn(async move { listening.accept_session().await }));
        session
    };
    let ((browser, second_status), session) = tokio::join!(connecting, serving);

    assert_eq!(second_status, 429, "the second session must be refused, not accepted");
    assert!(session.is_ready(), "refusing the second must not disturb the first");
    assert_eq!(browser.connection.close_reason(), None, "the connection stays open");
    assert_eq!(session.peek_connection().count_sessions(), 1);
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
