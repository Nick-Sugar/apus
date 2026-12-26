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
use apus::infrastructure::codecs::huffman_codes;
use apus::infrastructure::http3::readers::read_frame;
use apus::infrastructure::transports::{ALPN_H3, build_server_tls_config};
use apus::{Session, WebTransportServer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// 個々のテストが待つ上限。
const DEADLINE: Duration = Duration::from_secs(10);

/// HTTP/3 の HEADERS フレーム型。
const FRAME_HEADERS: u64 = 0x01;

/// HTTP/3 の SETTINGS フレーム型。
const FRAME_SETTINGS: u64 = 0x04;

/// HTTP/3 の DATA フレーム型。HEADERS より前に来てはならない (RFC 9114 §4.1)。
const FRAME_DATA: u64 = 0x00;

/// HTTP/3 の GOAWAY フレーム型。制御ストリームにしか載らない (同 §7.2.6)。
const FRAME_GOAWAY: u64 = 0x07;

/// HTTP/2 の PING。HTTP/3 では予約されていて、受け取ったら接続エラー (同 §7.2.8)。
const FRAME_PING: u64 = 0x06;

/// GREASE のフレーム型 (`0x1f * 3 + 0x21`)。知らない型は無視してよい (同 §9)。
const FRAME_GREASE: u64 = 0x1f * 3 + 0x21;

/// 受け取ってはならないフレームを見たときの符号 (同 §8.1)。
const H3_FRAME_UNEXPECTED: u64 = 0x0105;

/// SETTINGS の内容が要求を満たさないときの符号 (同 §8.1)。
const H3_SETTINGS_ERROR: u64 = 0x0109;

/// 初期化が終わらないまま諦めたときの符号 (同 §8.1)。
const H3_MISSING_SETTINGS: u64 = 0x010a;

/// 初期化が自力で諦めるのを待つ上限。
///
/// `SETUP_DEADLINE` (10 秒) より長く取る。ここで打ち切ってしまうと、諦めたのが
/// サーバなのかテストなのか区別できない。
const ESCAPE_DEADLINE: Duration = Duration::from_secs(30);

/// 制御ストリームの型。
const STREAM_CONTROL: u64 = 0x00;

/// GREASE のストリーム型 (`0x1f * 5 + 0x21`)。
const STREAM_GREASE: u64 = 0x1f * 5 + 0x21;

/// QPACK エンコーダストリームの型 (RFC 9204 §4.2)。
const STREAM_QPACK_ENCODER: u64 = 0x02;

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

/// QPACK デコーダストリームの型 (RFC 9204 §4.2)。
const STREAM_QPACK_DECODER: u64 = 0x03;

/// フィールドセクションを解けなかった (RFC 9204 §6)。
const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;

/// デコーダストリームの命令を解釈できなかった (RFC 9204 §6)。
const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;

/// 本クレートが符号化には使わない静的テーブル索引 (`user-agent`)。
///
/// 受け手は Appendix A の全 99 件を読めなければならない。使わない項目でも
/// 名前を引いて通常フィールドとして扱う。
const UNUSED_STATIC_INDEX: u64 = 95;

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

    // 本クレートが符号化に使わない索引。読めなければならない。
    write_prefixed_integer(&mut block, 0b1100_0000, 6, UNUSED_STATIC_INDEX);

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

/// HTTP Datagram を通知しない制御ストリーム。
///
/// draft-ietf-webtrans-http3 §3.1 は両端に `H3_DATAGRAM` を要求するので、サーバは
/// `H3_SETTINGS_ERROR` で断る。**断るだけでなく接続を閉じることを見る試験に使う。**
fn build_control_stream_without_datagrams() -> Vec<u8> {
    let mut settings = Vec::new();
    write_var_int(&mut settings, SETTING_ENABLE_WEBTRANSPORT);
    write_var_int(&mut settings, 1);

    let mut stream = Vec::new();
    write_var_int(&mut stream, STREAM_CONTROL);
    stream.extend(build_frame(FRAME_SETTINGS, &settings));
    stream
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
    build_control_stream_declaring(&[])
}

/// ブラウザの SETTINGS の後ろに `extra` を足した制御ストリームを組み立てる。
///
/// ブラウザが**出さない**設定を足したいときに使う。フロー制御の設定
/// (draft-ietf-webtrans-http3-16 §5.5) がそれで、実測した Chromium は出さない。
fn build_control_stream_declaring(extra: &[(u64, u64)]) -> Vec<u8> {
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
    for (identifier, value) in extra {
        write_var_int(&mut settings, *identifier);
        write_var_int(&mut settings, *value);
    }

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

        // 本体と同じく ring に固定する。新しい rustls では非推奨 (本体の
        // `build_crypto_provider` を参照)。
        #[allow(deprecated)]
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
    _encoder: quinn::SendStream,
    _connect_send: quinn::SendStream,
    _connect_recv: quinn::RecvStream,
}

/// ブラウザ相当の手順で拡張 CONNECT まで進める。
async fn perform_browser_handshake(
    connection: quinn::Connection,
    authority: &str,
    path: &str,
) -> BrowserConnection {
    perform_browser_handshake_after(connection, authority, path, &[]).await
}

/// CONNECT ストリームの HEADERS の前に `preamble` を書いてから拡張 CONNECT を送る。
async fn perform_browser_handshake_after(
    connection: quinn::Connection,
    authority: &str,
    path: &str,
    preamble: &[u8],
) -> BrowserConnection {
    perform_handshake_with(connection, authority, path, preamble, &build_control_stream()).await
}

/// 制御ストリームの中身を指定して拡張 CONNECT まで進める。
async fn perform_handshake_with(
    connection: quinn::Connection,
    authority: &str,
    path: &str,
    preamble: &[u8],
    control_stream: &[u8],
) -> BrowserConnection {
    // GREASE の単方向ストリームを先に開く。受け手は無視しなければならない。
    let mut greased = connection.open_uni().await.expect("can open");
    let mut header = Vec::new();
    write_var_int(&mut header, STREAM_GREASE);
    header.extend(b"ignore me");
    greased.write_all(&header).await.expect("can write");

    let mut control = connection.open_uni().await.expect("can open");
    control.write_all(control_stream).await.expect("can write");

    // 実測した Chromium 156 は、容量 0 を通知した相手にも QPACK エンコーダ
    // ストリームで「容量を 0 にする」命令 (0x20) を 1 バイト送ってくる。
    // RFC 9204 §4.3.1 で誤りになるのは上限を超える容量だけなので、通さなければ
    // ならない。これを弾いてブラウザの拡張 CONNECT がすべて落ちたことがある。
    let mut encoder = connection.open_uni().await.expect("can open");
    let mut encoder_bytes = Vec::new();
    write_var_int(&mut encoder_bytes, STREAM_QPACK_ENCODER);
    encoder_bytes.push(0x20);
    encoder.write_all(&encoder_bytes).await.expect("can write");

    let (mut send, mut receive) = connection.open_bi().await.expect("can open");
    let block = build_browser_field_section(authority, path);
    let mut request = preamble.to_vec();
    request.extend(build_frame(FRAME_HEADERS, &block));
    send.write_all(&request).await.expect("can write");

    let (frame_type, payload) = read_frame(&mut receive).await.expect("a response arrives");
    assert_eq!(frame_type, FRAME_HEADERS);

    BrowserConnection {
        connection,
        status: read_status(&payload),
        _greased: greased,
        _control: control,
        _encoder: encoder,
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
async fn closes_the_quic_connection_of_a_peer_it_refuses_to_initialise() {
    // **断るだけでは足りない。接続も閉じること。**
    //
    // 初期化は制御ストリームの見張りと引き取り役を起こし、どちらも接続の複製を
    // 握る。quinn ではストリームも接続の生存に数えるので、断った時点でこちらの
    // ハンドルを落としても、それらが残るかぎり接続は閉じない。生存確認を入れて
    // いるぶんアイドルタイムアウトも効かず、**接続とタスク 2 つが恒久的に残る。**
    // 送るのは数十バイトの SETTINGS だけで、無認証。並べたぶんだけ積み上がる。
    let fixture = Fixture::start();

    // 握手そのものがサーバの受け入れを回さないと進まないので、並行に走らせる。
    let connecting = async {
        let connection = fixture.connect_raw().await;
        let mut control = connection.open_uni().await.expect("can open");
        control.write_all(&build_control_stream_without_datagrams()).await.expect("can write");
        (connection, control)
    };
    let accepting = async {
        tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("the setup finishes within the deadline")
            .expect("the endpoint is still open")
    };
    let ((connection, _control), outcome) = tokio::join!(connecting, accepting);

    // 初期化はエラーとして返る。待ち受けは続く。
    assert!(outcome.is_err(), "a peer without H3_DATAGRAM must not be initialised");

    let closed = tokio::time::timeout(DEADLINE, connection.closed())
        .await
        .expect("the server closes the connection within the deadline");
    assert!(
        matches!(
            &closed,
            quinn::ConnectionError::ApplicationClosed(frame)
                if frame.error_code.into_inner() == H3_SETTINGS_ERROR
        ),
        "expected H3_SETTINGS_ERROR, got {closed:?}"
    );
}

#[tokio::test]
async fn closes_the_quic_connection_of_a_peer_that_never_finishes_the_handshake() {
    // **このテストは 10 秒かかる。** 初期化が自力で諦めるのを実際に待つため。
    //
    // ストリームを 1 本開いて型も書かず、制御ストリームも開かない。型を待つ
    // ところに期限は置かない (開いたまま黙るのは正当) ので、諦めるのは初期化
    // 全体の `SETUP_DEADLINE`。**そこは cancel なので後始末を書く場所がない。**
    //
    // この経路は放っておいても quinn が最後のハンドルで閉じる。ただし符号は 0 で、
    // 相手には「なぜ閉じたか」が伝わらない。ここで固定するのは、諦めたときに
    // **自分の意思で** `H3_MISSING_SETTINGS` を出すこと。閉じる責任を quinn の
    // 既定に預けたままにすると、接続の複製を握るタスクが 1 つ増えた時点で
    // 閉じなくなる (`closes_the_quic_connection_of_a_peer_it_refuses_to_initialise`
    // がまさにそれだった)。
    let fixture = Fixture::start();

    let connecting = async {
        let connection = fixture.connect_raw().await;
        // 型を書かずに開くだけ。落とすとリセットが飛んで待ちが解けるので保つ。
        let silent = connection.open_uni().await.expect("can open");
        (connection, silent)
    };
    let accepting = async {
        tokio::time::timeout(ESCAPE_DEADLINE, fixture.server.accept())
            .await
            .expect("the setup gives up on its own")
            .expect("the endpoint is still open")
    };
    let ((connection, _silent), outcome) = tokio::join!(connecting, accepting);

    assert!(outcome.is_err(), "a peer that never sends settings must not be initialised");

    let closed = tokio::time::timeout(DEADLINE, connection.closed())
        .await
        .expect("the server closes the connection after giving up");
    assert!(
        matches!(
            &closed,
            quinn::ConnectionError::ApplicationClosed(frame)
                if frame.error_code.into_inner() == H3_MISSING_SETTINGS
        ),
        "expected H3_MISSING_SETTINGS, got {closed:?}"
    );
}

#[tokio::test]
async fn tears_the_connection_down_when_a_request_stream_carries_a_forbidden_frame() {
    // RFC 9114 は「そのストリームで受け取ってはならないフレーム」をいずれも
    // `H3_FRAME_UNEXPECTED` の接続エラーと定める。DATA は HEADERS より前に
    // 来てはならず (§4.1)、SETTINGS と GOAWAY は制御ストリームにしか載らず
    // (§7.2.4、§7.2.6)、PING は HTTP/3 で予約されている (§7.2.8)。
    //
    // **要求ストリームの型は `read_frame` を通らない。** 双方向ストリームの
    // 振り分けは WebTransport の信号値かどうかを見るために先頭の可変長整数を
    // 自分で読むので、`read_frame` に置いた判定がここだけ効かない。黙って
    // 手放すと、HTTP/2 のフレームをそのまま流す壊れた相手や中継を通すことになる。
    for forbidden in [FRAME_DATA, FRAME_SETTINGS, FRAME_PING, FRAME_GOAWAY] {
        let fixture = Fixture::start();
        let authority = format!("localhost:{}", fixture.address.port());

        let connecting = async {
            let connection = fixture.connect_raw().await;
            let browser = perform_browser_handshake(connection, &authority, "/echo").await;
            assert_eq!(browser.status, 200);

            let (mut send, receive) = browser.connection.open_bi().await.expect("can open");
            send.write_all(&build_frame(forbidden, &[])).await.expect("can write");
            // ストリームを落とすとリセットが飛び、サーバが型を読む前に読み取りが
            // 失敗しうる。判定に辿り着かせるため、握ったままにする。
            (browser, send, receive)
        };
        let accepting = accept_session(&fixture.server);
        let ((browser, _send, _receive), _session) = tokio::join!(connecting, accepting);

        let closed = tokio::time::timeout(DEADLINE, browser.connection.closed())
            .await
            .expect("the server closes the connection within the deadline");
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(frame)
                    if frame.error_code.into_inner() == H3_FRAME_UNEXPECTED
            ),
            "{forbidden:#x} must close the connection with H3_FRAME_UNEXPECTED, got {closed:?}"
        );
    }
}

#[tokio::test]
async fn keeps_the_connection_when_a_request_stream_starts_with_a_greased_frame() {
    // 弾きすぎないこと。RFC 9114 §9 は知らないフレーム型を無視してよいと述べる。
    // 上の試験と対で、判定が「禁止された型だけ」に効いていることを押さえる。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        assert_eq!(browser.status, 200);

        let (mut send, receive) = browser.connection.open_bi().await.expect("can open");
        send.write_all(&build_frame(FRAME_GREASE, b"greased")).await.expect("can write");
        (browser, send, receive)
    };
    let accepting = accept_session(&fixture.server);
    let ((browser, _send, _receive), session) = tokio::join!(connecting, accepting);

    // GREASE は読み飛ばされ、サーバは続く HEADERS を待つ。接続は残る。
    let still_open = tokio::time::timeout(Duration::from_secs(1), browser.connection.closed()).await;
    assert!(still_open.is_err(), "a greased frame type must not close the connection");
    assert!(session.is_ready(), "the session already on this connection survives");
}

#[tokio::test]
async fn accepts_a_request_whose_headers_follow_greased_frames() {
    // 上の試験は「落とさない」ことだけを見ている。GREASE を手放すだけでも通るので、
    // その先の HEADERS まで読んで要求として受け入れることをここで押さえる。
    // RFC 9114 §9 は知らないフレーム型を無視することを求める。先頭が GREASE という
    // だけで要求を落とすと、GREASE を送る相手のセッションが 1 本も張れない。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let mut preamble = build_frame(FRAME_GREASE, b"greased");
        // 長さ 0 の GREASE も続ける。中身が無くても次のフレームへ進むこと。
        preamble.extend(build_frame(FRAME_GREASE + 0x1f, &[]));
        perform_browser_handshake_after(connection, &authority, "/echo", &preamble).await
    };
    let accepting = accept_session(&fixture.server);
    let (browser, session) = tokio::join!(connecting, accepting);

    assert_eq!(browser.status, 200, "the request behind the grease is accepted");
    assert!(session.is_ready());
}

/// WebTransport の単方向ストリーム型 (draft-ietf-webtrans-http3-16 §4.3)。
const STREAM_WEBTRANSPORT_UNIDIRECTIONAL: u64 = 0x54;

/// 保留の上限を超えたストリームを閉じる符号 (同 §9.5、§4.6)。
const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;

/// 終わったセッション宛のストリームを閉じる符号 (同 §9.5)。
const WT_SESSION_GONE: u64 = 0x170d_7b68;

/// サーバが未登録のセッション宛に保留するストリームの数。
///
/// 本体の `MAX_PENDING_STREAMS` と同じ値。上限そのものを確かめる試験なので、
/// 本体の定数を参照せず値で書く。
const PENDING_STREAM_LIMIT: usize = 32;

/// 指定したセッション宛の WebTransport 単方向ストリームを開き、見出しを書く。
///
/// 閉じない。FIN を送ると、相手が読み終えた時点で `stopped` が符号なしで解ける。
async fn open_web_transport_stream(connection: &quinn::Connection, session_id: u64) -> quinn::SendStream {
    let mut stream = connection.open_uni().await.expect("can open");
    let mut header = Vec::new();
    write_var_int(&mut header, STREAM_WEBTRANSPORT_UNIDIRECTIONAL);
    write_var_int(&mut header, session_id);
    stream.write_all(&header).await.expect("can write");
    stream
}

#[tokio::test]
async fn rejects_streams_beyond_the_pending_limit_with_their_own_code() {
    // draft-ietf-webtrans-http3-16 §4.6: 保留の上限を超えたら "a stream MUST be
    // closed by sending a RESET_STREAM and/or STOP_SENDING with the
    // WT_BUFFERED_STREAM_REJECTED error code." 黙って落とすと、相手からは
    // 受け取られたのか捨てられたのか区別がつかない。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        perform_browser_handshake(connection, &authority, "/echo").await
    };
    let accepting = accept_session(&fixture.server);
    let (browser, _session) = tokio::join!(connecting, accepting);

    // 誰も開いていないセッション (ストリーム ID 4000) 宛に、上限より 1 本多く送る。
    let (codes, mut stopped) = tokio::sync::mpsc::unbounded_channel();
    for _ in 0..=PENDING_STREAM_LIMIT {
        let stream = open_web_transport_stream(&browser.connection, 4000).await;
        let codes = codes.clone();
        tokio::spawn(async move {
            if let Ok(Some(code)) = stream.stopped().await {
                let _ = codes.send(code.into_inner());
            }
        });
    }

    let code = tokio::time::timeout(DEADLINE, stopped.recv())
        .await
        .expect("the overflowing stream is closed within the deadline")
        .expect("a code arrives");
    assert_eq!(code, WT_BUFFERED_STREAM_REJECTED);
}

#[tokio::test]
async fn closes_streams_for_a_session_that_has_ended() {
    // 終わったセッションは二度と登録されない。そこ宛に後から届いたストリームを
    // 保留に積むと、接続が終わるまで保留の枠を塞ぎ、ほかのセッションの正当な
    // 先着分が溢れる。`WT_SESSION_GONE` で閉じる。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        perform_browser_handshake(connection, &authority, "/echo").await
    };
    let accepting = accept_session(&fixture.server);
    let (mut browser, session) = tokio::join!(connecting, accepting);
    let session_id: u64 = browser._connect_send.id().into();

    // CONNECT ストリームを閉じればセッションは終わる (draft §6)。
    browser._connect_send.finish().expect("can finish");
    let deadline = std::time::Instant::now() + DEADLINE;
    while session.peek_connection().count_sessions() > 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(session.peek_connection().count_sessions(), 0, "the session has ended");

    let stream = open_web_transport_stream(&browser.connection, session_id).await;
    let code = tokio::time::timeout(DEADLINE, stream.stopped())
        .await
        .expect("the stream is closed within the deadline")
        .expect("the connection is still open");
    assert_eq!(code.map(quinn::VarInt::into_inner), Some(WT_SESSION_GONE));
}

#[tokio::test]
async fn closes_streams_for_a_session_the_server_rejected() {
    // 断ったセッションは 1 度も登録されない。クライアントは CONNECT の直後から
    // そのセッション宛のストリームを開いてよい (draft §4.2) ので、断った後に
    // 届いたものを保留に積むと、接続が終わるまで枠を塞ぐ。`WT_SESSION_GONE` で閉じる。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        perform_browser_handshake(connection, &authority, "/elsewhere").await
    };
    let rejecting = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let incoming = tokio::time::timeout(DEADLINE, connection.accept_session())
            .await
            .expect("a request arrives within the deadline")
            .expect("valid request");
        incoming.reject(404).await.expect("can reject")
    };
    let (browser, _connection) = tokio::join!(connecting, rejecting);
    assert_eq!(browser.status, 404);
    let session_id: u64 = browser._connect_send.id().into();

    let stream = open_web_transport_stream(&browser.connection, session_id).await;
    let code = tokio::time::timeout(DEADLINE, stream.stopped())
        .await
        .expect("the stream is closed within the deadline")
        .expect("the connection is still open");
    assert_eq!(code.map(quinn::VarInt::into_inner), Some(WT_SESSION_GONE));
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
        Some(apus::presentation::connections::SERVER_GOAWAY_MAXIMUM),
        "the first goaway is the maximum, per RFC 9114 section 5.2"
    );
}

/// `SETTINGS_WT_INITIAL_MAX_DATA` (draft-ietf-webtrans-http3-16 §9.2 "Value: 0x2b61")。
const SETTING_WT_INITIAL_MAX_DATA: u64 = 0x2b61;

/// 2 本目の拡張 CONNECT を送り、サーバがどう断ったかを返す。
///
/// 応答を書いたなら `Ok(状態コード)`、応答なしでリセットしたなら `Err(符号)`。
/// 断り方を取り違えていないかまで見るため、どちらかに決め打ちしない。
async fn request_one_more_session(
    connection: &quinn::Connection,
    authority: &str,
) -> (Result<u16, u64>, quinn::SendStream, quinn::RecvStream) {
    let (mut send, mut receive) = connection.open_bi().await.expect("can open");
    let block = build_browser_field_section(authority, "/echo");
    send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");

    let outcome = match tokio::time::timeout(DEADLINE, read_frame(&mut receive))
        .await
        .expect("the server answers within the deadline")
    {
        Ok((frame_type, payload)) => {
            assert_eq!(frame_type, FRAME_HEADERS);
            Ok(read_status(&payload))
        }
        Err(apus::Error::ReadExact(quinn::ReadExactError::ReadError(
            quinn::ReadError::Reset(code),
        ))) => Err(code.into_inner()),
        Err(other) => panic!("expected a response or a reset, got {other:?}"),
    };
    (outcome, send, receive)
}

/// 1 本目を受け入れたサーバが、同じ接続の 2 本目をどう断るかを見る。
///
/// 2 本目を断るのは `accept_session` の中で、応用側には渡らない。呼んだまま
/// 待たせておく。
async fn refuse_a_second_session(
    max_sessions: u64,
    control_stream: Vec<u8>,
) -> Result<u16, u64> {
    let fixture = Fixture::start_with_limit(max_sessions);
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser =
            perform_handshake_with(connection, &authority, "/echo", &[], &control_stream).await;
        assert_eq!(browser.status, 200, "the first session is accepted");
        let (outcome, _send, _receive) =
            request_one_more_session(&browser.connection, &authority).await;
        (browser, outcome)
    };
    let serving = async {
        let session = accept_session(&fixture.server).await;
        let listening = session.peek_connection().clone();
        drop(tokio::spawn(async move { listening.accept_session().await }));
        session
    };
    let ((browser, outcome), session) = tokio::join!(connecting, serving);

    assert!(session.is_ready(), "refusing the second must not disturb the first");
    assert_eq!(browser.connection.close_reason(), None, "the connection stays open");
    assert_eq!(session.peek_connection().count_sessions(), 1);
    outcome
}

#[tokio::test]
async fn resets_a_second_session_when_the_client_does_not_declare_flow_control() {
    // draft-ietf-webtrans-http3-16 §5.1: フロー制御が有効でないのに 2 本目を受けたら
    // "MUST reset the excessive CONNECT streams with a H3_REQUEST_REJECTED status"。
    // 実測した Chromium は `SETTINGS_WT_INITIAL_*` を出さないので、ブラウザ相手は
    // 常にこちら。通知した上限 (4) に空きがあっても 1 本まで。
    let outcome = refuse_a_second_session(4, build_control_stream()).await;
    assert_eq!(outcome, Err(H3_REQUEST_REJECTED), "the second session must be reset, not answered");
}

#[tokio::test]
async fn refuses_a_session_beyond_the_limit_it_advertised() {
    // 上限を通知しておきながら守らないと、相手がこちらの確保量を決められる。
    // セッション 1 本ごとに受信キューを 3 本抱えるので、放っておくと際限がない。
    //
    // フロー制御を宣言したクライアントでなければ、上の試験の規則が先に効く。
    // 宣言させたうえで、通知した数 (1) を超えたら 429 (§5.2) で断ることを見る。
    let control = build_control_stream_declaring(&[(SETTING_WT_INITIAL_MAX_DATA, 65_536)]);
    let outcome = refuse_a_second_session(1, control).await;
    assert_eq!(outcome, Ok(429), "the second session must be refused, not accepted");
}

#[tokio::test]
async fn refuses_a_request_whose_path_is_not_an_absolute_path() {
    // http・https の URI の経路要素は必ず `/` で始まる (RFC 9110 §4.2.1)。通すと、
    // `:path` で振り分ける応用へ「経路に見えて経路でない」値がそのまま渡る。
    // `../secret` を `/echo` と同じ扱いにしてしまう応用は珍しくない。
    //
    // **断るのはそのストリームだけ。** 接続ごと落とすと、同じ接続に載っている
    // 他のセッションが巻き添えになる。
    for hostile in ["../secret", "echo", "https://evil.example/echo"] {
        let fixture = Fixture::start();
        let authority = format!("localhost:{}", fixture.address.port());

        let connecting = async {
            let connection = fixture.connect_raw().await;
            let browser = perform_browser_handshake(connection, &authority, "/echo").await;
            assert_eq!(browser.status, 200);
            let (status, _send, _receive) =
                request_another_session(&browser.connection, &authority, hostile).await;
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
            // 断るのは `accept_session` の中。応用側には渡らない。
            let listening = connection.clone();
            drop(tokio::spawn(async move { listening.accept_session().await }));
            session
        };
        let ((browser, status), session) = tokio::join!(connecting, serving);

        assert_eq!(status, 400, "{hostile:?} must be refused on its own stream");
        assert!(session.is_ready(), "the session already on this connection survives");
        assert_eq!(browser.connection.close_reason(), None, "the connection stays open");
    }
}

#[tokio::test]
async fn refuses_a_request_whose_authority_is_not_a_bare_host() {
    // `:authority` は応用が仮想ホストの振り分けと 421 の判断に使う値。`:path` と
    // 同じで、**振り分けの材料は形を確かめてから渡す。**
    //
    // userinfo は RFC 9114 §4.3.1 が http・https について禁じている。`/`・`?`・`#`
    // と空白は RFC 3986 §3.2 の権限要素にそもそも現れない。通すと、許した名前を
    // 末尾一致や前方一致で見る応用が `localhost@evil.example` を `evil.example`
    // 向けとして、`evil.example/localhost` を `localhost` 向けとして扱いうる。
    //
    // **断るのはそのストリームだけ。** 接続ごと落とすと、同じ接続に載っている
    // 他のセッションが巻き添えになる。
    for hostile in [
        "localhost@evil.example",
        "evil.example/localhost",
        "localhost/../evil.example",
        "localhost?x=1",
        "localhost#fragment",
        "localhost evil.example",
    ] {
        let fixture = Fixture::start();
        let authority = format!("localhost:{}", fixture.address.port());

        let connecting = async {
            let connection = fixture.connect_raw().await;
            let browser = perform_browser_handshake(connection, &authority, "/echo").await;
            assert_eq!(browser.status, 200);
            let (status, _send, _receive) =
                request_another_session(&browser.connection, hostile, "/echo").await;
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
            // 断るのは `accept_session` の中。応用側には渡らない。
            let listening = connection.clone();
            drop(tokio::spawn(async move { listening.accept_session().await }));
            session
        };
        let ((browser, status), session) = tokio::join!(connecting, serving);

        assert_eq!(status, 400, "{hostile:?} must be refused on its own stream");
        assert!(session.is_ready(), "the session already on this connection survives");
        assert_eq!(browser.connection.close_reason(), None, "the connection stays open");
    }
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

/// 前置整数に続く文字列リテラルを読む。値と、読んだバイト数を返す。
///
/// `huffman_bit` は前置バイトのうち H ビットの位置。名前リテラルは 0x08、値は 0x80。
fn read_string_literal(bytes: &[u8], prefix_bits: u32, huffman_bit: u8) -> (String, usize) {
    let (len, header) = read_prefixed_integer(bytes, prefix_bits);
    let end = header + len as usize;
    let raw = &bytes[header..end];
    let decoded = if bytes[0] & huffman_bit == 0 {
        raw.to_vec()
    } else {
        let mut decoded = Vec::new();
        huffman_codes::decode(raw, &mut decoded).expect("valid huffman");
        decoded
    };
    (String::from_utf8(decoded).expect("utf8"), end)
}

/// 200 応答のブロックから、`:status` の後ろに並ぶ名前リテラルの行を読む。
fn read_fields_after_status(block: &[u8]) -> Vec<(String, String)> {
    assert_eq!(read_status(block), 200);
    // 前置部 2 バイトと、索引 25 の 1 バイト。
    let mut rest = &block[3..];
    let mut fields = Vec::new();
    while !rest.is_empty() {
        assert_eq!(rest[0] & 0b1110_0000, 0b0010_0000, "a literal name");
        let (name, consumed) = read_string_literal(rest, 3, 0x08);
        rest = &rest[consumed..];
        let (value, consumed) = read_string_literal(rest, 7, 0x80);
        rest = &rest[consumed..];
        fields.push((name, value));
    }
    fields
}

#[tokio::test]
async fn answers_a_protocol_offer_with_the_selected_protocol() {
    // draft-ietf-webtrans-http3-16 §3.3。提示は Structured Field の List で、
    // 選んだものは String の Item として `wt-protocol` に載る。応答はこちらで解く。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let mut control = connection.open_uni().await.expect("can open");
        control.write_all(&build_control_stream()).await.expect("can write");

        let mut block = build_browser_field_section(&authority, "/echo");
        write_huffman_literal(&mut block, 0b0010_1000, 3, "wt-available-protocols");
        write_huffman_literal(&mut block, 0x80, 7, r#""chat/2";q=1, "chat/1""#);
        let (mut send, mut receive) = connection.open_bi().await.expect("can open");
        send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");

        let (frame_type, payload) = read_frame(&mut receive).await.expect("a response arrives");
        assert_eq!(frame_type, FRAME_HEADERS);
        (payload, connection, control, send, receive)
    };
    let accepting = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let incoming = tokio::time::timeout(DEADLINE, connection.accept_session())
            .await
            .expect("a request arrives within the deadline")
            .expect("valid extended CONNECT");
        let offered = incoming.peek_request().available_protocols.clone();
        (offered, incoming.accept_with_protocol("chat/1").await.expect("can accept"))
    };
    let ((payload, _connection, _control, _send, _receive), (offered, session)) =
        tokio::join!(connecting, accepting);

    // パラメータは読み捨てて、並びは優先順のまま。
    assert_eq!(offered, ["chat/2", "chat/1"]);
    assert_eq!(session.peek_protocol(), Some("chat/1"));
    assert_eq!(
        read_fields_after_status(&payload),
        [("wt-protocol".to_string(), r#""chat/1""#.to_string())]
    );
}

#[tokio::test]
async fn resets_a_request_the_application_neither_accepts_nor_rejects() {
    // 応用が `IncomingSession` を accept も reject もせずに捨てたら、CONNECT
    // ストリームは H3_REQUEST_REJECTED でリセットする。暗黙の FIN だと、
    // クライアントには応答の無いまま終わった要求にしか見えない。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let requesting = async {
        let connection = fixture.connect_raw().await;
        let mut control = connection.open_uni().await.expect("can open");
        control.write_all(&build_control_stream()).await.expect("can write");
        let (mut send, mut receive) = connection.open_bi().await.expect("can open");
        let block = build_browser_field_section(&authority, "/echo");
        send.write_all(&build_frame(FRAME_HEADERS, &block)).await.expect("can write");
        let mut scratch = [0u8; 64];
        let outcome = tokio::time::timeout(DEADLINE, receive.read(&mut scratch))
            .await
            .expect("the request is answered within the deadline");
        (outcome.map(|read| read.is_some()), connection, control, send)
    };
    let dropping = async {
        let connection = tokio::time::timeout(DEADLINE, fixture.server.accept())
            .await
            .expect("a connection arrives within the deadline")
            .expect("the endpoint is still open")
            .expect("http/3 setup succeeds");
        let incoming = tokio::time::timeout(DEADLINE, connection.accept_session())
            .await
            .expect("a request arrives within the deadline")
            .expect("valid request");
        drop(incoming);
        connection
    };
    let ((outcome, _connection, _control, _send), _server_connection) =
        tokio::join!(requesting, dropping);
    assert!(
        matches!(outcome, Err(quinn::ReadError::Reset(code)) if code.into_inner() == H3_REQUEST_REJECTED),
        "unexpected outcome: {outcome:?}"
    );
}

/// 最初のセッションを受け入れ、その後に来る要求も読み続ける。
///
/// 2 本目以降の要求は `accept_session` の中で読まれるので、呼び続ける者が
/// いないと判定まで辿り着かない。
async fn accept_session_and_keep_listening(server: &WebTransportServer) -> Session {
    let connection = tokio::time::timeout(DEADLINE, server.accept())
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
    let listening = connection.clone();
    drop(tokio::spawn(async move { listening.accept_session().await }));
    session
}

/// 確立済みの接続に、`block` を HEADERS に載せた要求を 1 本足す。
async fn send_request_block(
    connection: &quinn::Connection,
    block: &[u8],
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, receive) = connection.open_bi().await.expect("can open");
    send.write_all(&build_frame(FRAME_HEADERS, block)).await.expect("can write");
    (send, receive)
}

#[tokio::test]
async fn tears_the_connection_down_when_a_request_references_a_table_entry_that_cannot_exist() {
    // RFC 9204 はどれも `QPACK_DECOMPRESSION_FAILED` の接続エラーと定める (MUST)。
    // 容量 0 を通知しているので、相手の符号化器が壊れている印。
    let blocks: [(&str, Vec<u8>); 4] = [
        // §3.1: 静的テーブルは 0〜98。索引参照 `11` + 6 ビット前置 (63 + 36 = 99)。
        ("static index 99", vec![0x00, 0x00, 0b1111_1111, 36]),
        // §2.2.3: `1` + T=0 は動的テーブル参照。Required Insert Count 0 では範囲外。
        ("dynamic reference", vec![0x00, 0x00, 0b1000_0000]),
        // 同: `0001` は Base より後ろの動的テーブル参照。
        ("post-base reference", vec![0x00, 0x00, 0b0001_0000]),
        // §4.5.1.1: 容量 0 なら Required Insert Count は 0 しかありえない。
        ("required insert count", vec![0x01, 0x00, 0b1100_0000 | 15]),
    ];
    for (label, block) in blocks {
        let fixture = Fixture::start();
        let authority = format!("localhost:{}", fixture.address.port());

        let connecting = async {
            let connection = fixture.connect_raw().await;
            let browser = perform_browser_handshake(connection, &authority, "/echo").await;
            assert_eq!(browser.status, 200);
            let streams = send_request_block(&browser.connection, &block).await;
            (browser, streams)
        };
        let accepting = accept_session_and_keep_listening(&fixture.server);
        let ((browser, _streams), _session) = tokio::join!(connecting, accepting);

        let closed = tokio::time::timeout(DEADLINE, browser.connection.closed())
            .await
            .expect("the server closes the connection within the deadline");
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(frame)
                    if frame.error_code.into_inner() == QPACK_DECOMPRESSION_FAILED
            ),
            "{label} must close the connection with QPACK_DECOMPRESSION_FAILED, got {closed:?}"
        );
    }
}

#[tokio::test]
async fn resets_only_the_request_whose_field_section_cannot_be_decoded() {
    // 解けなかっただけなら、そのストリームだけの誤り (RFC 9204 §7.4)。静的テーブル
    // だけなら状態を共有しないので、同じ接続の他のセッションを巻き込まない。
    let blocks: [(&str, Vec<u8>); 3] = [
        // 名前参照 (`:authority`) + H=1、中身は 0 埋め。1 で埋まっていない詰め物
        // (RFC 7541 §5.2)。
        ("malformed huffman", vec![0x00, 0x00, 0b0101_0000, 0x83, 0x00, 0x00, 0x00]),
        // 値の長さが 5 と申告されているのに 1 バイトで終わる。
        ("truncated literal", vec![0x00, 0x00, 0b0101_0000, 0x05, b'x']),
        // 前置整数の続きが尽きない。
        ("overflowing integer", [&[0x00u8, 0x00, 0xff][..], &[0xff; 10]].concat()),
    ];
    for (label, block) in blocks {
        let fixture = Fixture::start();
        let authority = format!("localhost:{}", fixture.address.port());

        let connecting = async {
            let connection = fixture.connect_raw().await;
            let browser = perform_browser_handshake(connection, &authority, "/echo").await;
            assert_eq!(browser.status, 200);
            let (send, mut receive) = send_request_block(&browser.connection, &block).await;
            let mut scratch = [0u8; 16];
            let read = tokio::time::timeout(DEADLINE, receive.read(&mut scratch))
                .await
                .expect("the server answers within the deadline");
            (browser, send, read)
        };
        let accepting = accept_session_and_keep_listening(&fixture.server);
        let ((browser, _send, read), session) = tokio::join!(connecting, accepting);

        assert!(
            matches!(&read, Err(quinn::ReadError::Reset(code)) if code.into_inner() == QPACK_DECOMPRESSION_FAILED),
            "{label} must reset the request with QPACK_DECOMPRESSION_FAILED, got {read:?}"
        );
        assert_eq!(browser.connection.close_reason(), None, "{label}: the connection stays open");
        assert!(session.is_ready(), "{label}: the session already on this connection survives");
    }
}

#[tokio::test]
async fn tears_the_connection_down_when_the_decoder_stream_carries_what_only_a_dynamic_table_explains() {
    // こちらは動的テーブルに何も入れず、Required Insert Count 0 でしか送らない。
    // Section Acknowledgment (§4.4.1) と Insert Count Increment (§4.4.3) はどちらも
    // `QPACK_DECODER_STREAM_ERROR` の接続エラー (MUST)。
    for (label, instruction) in [("section acknowledgment", 0b1000_0000u8), ("insert count increment", 0x01)] {
        let fixture = Fixture::start();
        let authority = format!("localhost:{}", fixture.address.port());

        let connecting = async {
            let connection = fixture.connect_raw().await;
            let browser = perform_browser_handshake(connection, &authority, "/echo").await;
            assert_eq!(browser.status, 200);
            let mut decoder = browser.connection.open_uni().await.expect("can open");
            let mut bytes = Vec::new();
            write_var_int(&mut bytes, STREAM_QPACK_DECODER);
            bytes.push(instruction);
            decoder.write_all(&bytes).await.expect("can write");
            (browser, decoder)
        };
        let accepting = accept_session(&fixture.server);
        let ((browser, _decoder), _session) = tokio::join!(connecting, accepting);

        let closed = tokio::time::timeout(DEADLINE, browser.connection.closed())
            .await
            .expect("the server closes the connection within the deadline");
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(frame)
                    if frame.error_code.into_inner() == QPACK_DECODER_STREAM_ERROR
            ),
            "{label} must close the connection with QPACK_DECODER_STREAM_ERROR, got {closed:?}"
        );
    }
}

#[tokio::test]
async fn keeps_the_connection_when_the_decoder_stream_cancels_a_stream() {
    // 弾きすぎないこと。Stream Cancellation は相手が要求を捨てれば正当に届く
    // (§4.4.2)。ストリーム ID は 6 ビット前置整数で続きのバイトを伴い、書き込みを
    // 分けて読み取りの切れ目をまたがせる。
    let fixture = Fixture::start();
    let authority = format!("localhost:{}", fixture.address.port());

    let connecting = async {
        let connection = fixture.connect_raw().await;
        let browser = perform_browser_handshake(connection, &authority, "/echo").await;
        assert_eq!(browser.status, 200);
        let mut decoder = browser.connection.open_uni().await.expect("can open");
        let mut bytes = Vec::new();
        write_var_int(&mut bytes, STREAM_QPACK_DECODER);
        // ストリーム 0 を取り消し、続いて 63 + 0x80 の 2 バイトで 191 を取り消す。
        bytes.extend([0b0100_0000, 0b0111_1111]);
        decoder.write_all(&bytes).await.expect("can write");
        tokio::time::sleep(Duration::from_millis(50)).await;
        decoder.write_all(&[0x80]).await.expect("can write");
        tokio::time::sleep(Duration::from_millis(50)).await;
        decoder.write_all(&[0x01]).await.expect("can write");
        (browser, decoder)
    };
    let accepting = accept_session(&fixture.server);
    let ((browser, _decoder), session) = tokio::join!(connecting, accepting);

    let still_open = tokio::time::timeout(Duration::from_secs(1), browser.connection.closed()).await;
    assert!(still_open.is_err(), "a stream cancellation must not close the connection");
    assert!(session.is_ready(), "the session already on this connection survives");
}
