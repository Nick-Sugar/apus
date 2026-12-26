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
use apus::infrastructure::codecs::buffers::Writer;
use apus::infrastructure::codecs::http3_frames::{
    Http3Frame, encode_http3_frame, encode_settings, frame_types, settings, stream_types,
};
use apus::infrastructure::codecs::qpack::{
    encode_indexed_field, encode_literal_field, encode_named_field, encode_section_prefix,
    static_indexes,
};
use apus::infrastructure::http3::readers::{read_frame, read_var_int};
use apus::infrastructure::transports::{ALPN_H3, build_tls_config};
use apus::{Error, SessionConfig, WebTransportClient};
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
    ///
    /// カプセルは DATA フレームに載せ (RFC 9297 §3.1)、終了カプセルを 2 つの
    /// DATA フレームに割り、間に知らない型のフレームを挟む。
    BuriesTheCloseUnderUnknownCapsules,
    /// 制御ストリームに、読み取り上限 (1 MiB) より大きな知らない型のフレームを書く。
    /// RFC 9114 §9 は無視することを求める。接続を落としてはならない。
    SendsAHugeGreaseFrameOnTheControlStream,
    /// 応答の HEADERS より前に DATA を書く。要求ストリームの違反で、
    /// RFC 9114 §4.1 は `H3_FRAME_UNEXPECTED` の接続エラー。
    SendsDataBeforeTheResponse,
    /// CONNECT ストリームの応答の後ろに SETTINGS を書く。要求ストリームに
    /// 載ってはならない型なので、RFC 9114 §7.2.4 は `H3_FRAME_UNEXPECTED`。
    SendsSettingsOnTheConnectStream,
    /// 単方向ストリームを 1 本も開かせない。握手だけ済ませて黙る。
    ///
    /// クライアントは制御ストリームを開けないので、`open_uni` の時点で止まる。
    /// 読み取りにだけ期限を置いても、その手前なので効かない。
    GrantsNoStreamCredit,
    /// 単方向は通すが、双方向ストリームを 1 本も開かせない。
    ///
    /// **[`Behaviour::GrantsNoStreamCredit`] では届かない場所を突く。** 単方向の
    /// 枠を出すと HTTP/3 の初期化は成立するので、初期化ごと囲った期限を通過する。
    /// その先の `open_bi` で止まると、CONNECT の応答に置いた期限は「ストリームが
    /// 手に入った後」なので 1 度も効かない。
    GrantsNoBidirectionalCredit,
    /// GOAWAY の識別子を狭めてから広げる。RFC 9114 §5.2 は `H3_ID_ERROR`。
    RaisesTheGoawayIdentifier,
    /// 同じ制御ストリームに 2 つ目の SETTINGS を書く。同 §7.2.4 は
    /// `H3_FRAME_UNEXPECTED`。
    SendsASecondSettings,
    /// 制御ストリームで DATA フレームを送る。同 §7.2.1 は `H3_FRAME_UNEXPECTED`。
    SendsDataOnTheControlStream,
    /// 2 本目の制御ストリームを開く。同 §6.2.1 は `H3_STREAM_CREATION_ERROR`。
    OpensASecondControlStream,
    /// 2 本目の QPACK エンコーダストリームを開く。RFC 9204 §4.2 は
    /// `H3_STREAM_CREATION_ERROR`。
    OpensASecondQpackEncoderStream,
    /// 制御ストリームに PING (HTTP/2 の遺物) を書く。RFC 9114 §7.2.8 は
    /// `H3_FRAME_UNEXPECTED`。
    ///
    /// 判定は `read_frame` にあるが、**読み手が失敗を捨てていると素通りする。**
    SendsAReservedFrameOnTheControlStream,
    /// 制御ストリームを閉じる。同 §6.2.1 は `H3_CLOSED_CRITICAL_STREAM`。
    ///
    /// 黙って見張りを降りると、以後この接続の GOAWAY を誰も見なくなる。
    ClosesTheControlStream,
    /// QPACK エンコーダストリームを閉じる。RFC 9204 §4.2 も同じ符号を定める。
    ClosesTheQpackEncoderStream,
    /// プッシュストリームを開く。RFC 9114 §6.2.2 と §4.6。
    ///
    /// 本クレートは `MAX_PUSH_ID` を 1 度も送らないので、許したプッシュ数は 0。
    OpensAPushStream,
    /// QPACK エンコーダストリームで、通知した上限 (0) を超える容量を設定する。
    /// RFC 9204 §4.3.1 は `QPACK_ENCODER_STREAM_ERROR` の接続エラー。
    SendsAnEncoderInstruction,
    /// 最終応答の前に、GREASE フレームと `:status: 103` の中間応答を書く。
    ///
    /// RFC 9114 §9 は知らないフレームの無視を、§4.1 は最終応答の前の中間応答を
    /// 認める。どちらかで諦めると、確立できたセッションを取り落とす。
    PrecedesTheResponseWithGreaseAndAnInterimResponse,
    /// 200 に、クライアントが提示していないアプリケーションプロトコルを載せる。
    ///
    /// draft-ietf-webtrans-http3-16 §3.3 はクライアントに `WT_ALPN_ERROR` で閉じる
    /// ことを求める。CONNECT ストリームのリセット符号を報告する。
    SelectsAProtocolNobodyOffered,
    /// 受け入れるセッション数を 8 と通知するが、フロー制御の設定は出さない。
    ///
    /// draft-ietf-webtrans-http3-16 §5.1 はこの相手に 2 本目を開くことを禁じる。
    /// 通知した数に空きがあっても関係ない。
    AdvertisesSessionsWithoutFlowControl,
    /// フロー制御を宣言し、初期値と同じ `WT_MAX_DATA` を送る。増えていないので
    /// 同 §5.6.4 は `WT_FLOW_CONTROL_ERROR` でセッションを閉じることを求める。
    RepeatsTheInitialMaxData,
    /// セッション全体で [`INITIAL_DATA_GRANT`] バイトだけ許し、届いたのを確かめて
    /// から `WT_MAX_DATA` で倍に広げる。
    GrantsDataInTwoSteps,
}

/// `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` (draft-ietf-webtrans-http3-16 §9.2 "Value: 0x2b65")。
const SETTING_WT_INITIAL_MAX_STREAMS_BIDI: u64 = 0x2b65;

/// `SETTINGS_WT_INITIAL_MAX_DATA` (同 §9.2 "Value: 0x2b61")。
const SETTING_WT_INITIAL_MAX_DATA: u64 = 0x2b61;

/// `WT_MAX_DATA` カプセル (同 §5.6.4 "type=0x190B4D3D")。
const CAPSULE_WT_MAX_DATA: u64 = 0x190B_4D3D;

/// `WT_FLOW_CONTROL_ERROR` (同 §9.5 "Value: 0x045d4487")。
const WT_FLOW_CONTROL_ERROR: u64 = 0x045d_4487;

/// `GrantsDataInTwoSteps` が最初に許すバイト数。可変長整数 1 バイトに収まる値。
const INITIAL_DATA_GRANT: u64 = 16;

/// 許した量の外が届かないことを確かめるのに待つ時間。
const QUIET_PERIOD: Duration = Duration::from_millis(300);

/// クライアントが提示しない値。`SelectsAProtocolNobodyOffered` が返す。
///
/// Structured Field の String として手で書く。本体の符号化器を通さない。
const UNOFFERED_PROTOCOL_ITEM: &str = r#""echo/9""#;

/// `WT_ALPN_ERROR` (draft-ietf-webtrans-http3-16 §9.5 "Value: 0x0817b3dd")。
const WT_ALPN_ERROR: u64 = 0x0817_b3dd;

/// 相手が違反したときに畳むことを確かめる振る舞い。
///
/// どれも「そのストリームだけ手放す」では足りず、接続エラーと定められている。
const VIOLATIONS: [(Behaviour, u64); 11] = [
    (Behaviour::SendsAnEncoderInstruction, 0x0201),
    (Behaviour::SendsSettingsOnTheConnectStream, 0x0105),
    (Behaviour::RaisesTheGoawayIdentifier, 0x0108),
    (Behaviour::SendsASecondSettings, 0x0105),
    (Behaviour::SendsDataOnTheControlStream, 0x0105),
    (Behaviour::SendsAReservedFrameOnTheControlStream, 0x0105),
    (Behaviour::OpensASecondControlStream, 0x0103),
    (Behaviour::OpensASecondQpackEncoderStream, 0x0103),
    (Behaviour::OpensAPushStream, 0x0103),
    (Behaviour::ClosesTheControlStream, 0x0104),
    (Behaviour::ClosesTheQpackEncoderStream, 0x0104),
];

/// HTTP/2 の PING。HTTP/3 では予約されている (RFC 9114 §7.2.8)。
const FRAME_PING: u64 = 0x06;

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
    /// クライアントが接続を畳んだときのアプリケーション符号。
    ///
    /// 「畳んだこと」だけを見ると、読み取り失敗でも通ってしまう。符号まで見て、
    /// 意図した違反として落としたことを確かめる。
    closes: tokio::sync::mpsc::UnboundedReceiver<u64>,
    reports: tokio::sync::mpsc::UnboundedSender<u64>,
}

impl TestServer {
    /// `localhost` 向けの自己署名証明書でサーバを立てる。
    fn start(behaviour: Behaviour) -> Self {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_string()]).expect("can generate");
        let certificate = cert.der().clone();
        let private_key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());

        // 本体と同じく ring に固定する。新しい rustls では非推奨 (本体の
        // `build_crypto_provider` を参照)。
        #[allow(deprecated)]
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
        // 0 本にすると、相手は制御ストリームを開けないまま待たされる。
        let uni_streams = u32::from(behaviour != Behaviour::GrantsNoStreamCredit) * 64;
        transport.max_concurrent_uni_streams(uni_streams.into());
        // 双方向を 0 本にすると、初期化は通るのに CONNECT ストリームだけ開けない。
        let bidi_streams = u32::from(behaviour != Behaviour::GrantsNoBidirectionalCredit) * 64;
        transport.max_concurrent_bidi_streams(bidi_streams.into());
        config.transport_config(Arc::new(transport));

        let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
        let endpoint = quinn::Endpoint::server(config, bind).expect("can bind");
        let (reports, closes) = tokio::sync::mpsc::unbounded_channel();
        let server = Self { endpoint, certificate, closes, reports };
        server.spawn_accept_loop(behaviour);
        server
    }

    /// 接続を受けて WebTransport のセッションを 1 つ張るところまで面倒を見る。
    fn spawn_accept_loop(&self, behaviour: Behaviour) {
        let endpoint = self.endpoint.clone();
        let reports = self.reports.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                tokio::spawn(serve_connection(connection, behaviour, reports.clone()));
            }
        });
    }

    /// クライアントが接続を畳むのを待ち、そのアプリケーション符号を返す。
    async fn read_close_code(&mut self) -> u64 {
        tokio::time::timeout(DEADLINE, self.closes.recv())
            .await
            .expect("the client tears the connection down on its own")
            .expect("the connection task reports the code")
    }

    /// サーバが報告した値を受け取る。
    async fn read_report(&mut self) -> u64 {
        tokio::time::timeout(DEADLINE, self.closes.recv())
            .await
            .expect("the server reports within the deadline")
            .expect("the connection task reports a value")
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
async fn serve_connection(
    connection: quinn::Connection,
    behaviour: Behaviour,
    reports: tokio::sync::mpsc::UnboundedSender<u64>,
) {
    if behaviour == Behaviour::GrantsNoStreamCredit {
        // 何も読まず、何も返さず、接続だけ保つ。生存確認が入っているので
        // アイドルタイムアウトでも切れない。
        connection.closed().await;
        return;
    }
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
        // クライアントはここで諦めるはず。**諦めるだけでなく接続を閉じること**を
        // 見たいので、こちらからは閉じずに符号を待つ。
        report_close(&connection, &reports).await;
        return;
    }

    if behaviour == Behaviour::GrantsNoBidirectionalCredit {
        // 双方向の枠を 1 本も出さないので、`accept_bi` には何も来ない。制御
        // ストリームは開いたまま保ち、クライアントが自力で諦めるのを待つ。
        let held = control_send;
        report_close(&connection, &reports).await;
        drop(held);
        return;
    }

    // 拡張 CONNECT を受けて応答する。
    let (mut send, mut receive) = connection.accept_bi().await.expect("connect stream");
    let (frame_type, _) = read_frame(&mut receive).await.expect("headers frame");
    assert_eq!(frame_type, frame_types::HEADERS);

    if behaviour == Behaviour::SendsDataBeforeTheResponse {
        send.write_all(&build_frame(frame_types::DATA, b"early")).await.expect("can write");
        report_close(&connection, &reports).await;
        drop(control_send);
        return;
    }
    if behaviour == Behaviour::SendsAHugeGreaseFrameOnTheControlStream {
        let mut frame = build_frame(GREASE_FRAME, &[]);
        // 長さだけ大きく申告し直して、中身を流し込む。
        frame.truncate(frame.len() - 1);
        let mut buffer = [0u8; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(HUGE_GREASE_LEN as u64).expect("room");
        frame.extend_from_slice(writer.peek_written());
        control_send.write_all(&frame).await.expect("can write");
        control_send.write_all(&vec![0x5a; HUGE_GREASE_LEN]).await.expect("can write");
    }
    if behaviour == Behaviour::RejectsConnect {
        send.write_all(&build_rejected_response()).await.expect("can write");
        let _ = send.finish();
        // ここで戻ると `connection` が落ちて接続ごと切れる。クライアントが応答を
        // 読み終える前に切れると、拒否ではなく接続断として見えてしまう。
        connection.closed().await;
        return;
    }
    if behaviour == Behaviour::PrecedesTheResponseWithGreaseAndAnInterimResponse {
        let mut preamble = build_frame(GREASE_FRAME, b"skip me");
        preamble.extend(build_status_response("103"));
        send.write_all(&preamble).await.expect("can write");
    }
    if behaviour == Behaviour::SelectsAProtocolNobodyOffered {
        send.write_all(&build_ok_response_selecting(UNOFFERED_PROTOCOL_ITEM))
            .await
            .expect("can write");
        report_connect_reset(&mut receive, &reports).await;
        // 接続はクライアントに閉じさせる。ここで落とすと符号が届く前に切れうる。
        let held = control_send;
        connection.closed().await;
        drop(held);
        return;
    }
    send.write_all(&build_ok_response()).await.expect("can write");

    if behaviour == Behaviour::RepeatsTheInitialMaxData {
        let repeated = build_capsule(CAPSULE_WT_MAX_DATA, &[INITIAL_DATA_GRANT as u8]);
        send.write_all(&build_frame(frame_types::DATA, &repeated)).await.expect("can write");
        report_connect_reset(&mut receive, &reports).await;
        // 接続はクライアントに残させる。畳むのはセッションだけのはず。
        let held = control_send;
        connection.closed().await;
        drop(held);
        return;
    }
    if behaviour == Behaviour::GrantsDataInTwoSteps {
        let held = control_send;
        grant_data_in_two_steps(&connection, &mut send, &reports).await;
        connection.closed().await;
        drop(held);
        return;
    }
    if behaviour == Behaviour::SendsGoAway {
        // 制御ストリームの SETTINGS の後ろに GOAWAY を続ける。
        control_send.write_all(&build_goaway(0)).await.expect("can write");
    }
    if VIOLATIONS.iter().any(|(candidate, _)| *candidate == behaviour) {
        provoke_and_watch(behaviour, &connection, &mut control_send, &mut send, &reports).await;
        return;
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

/// 違反を起こしてから、クライアントが接続を畳むのを待つ。
///
/// セッションが立った**後**に崩す。初期化の途中で崩すと、確立できなかったのと
/// 区別がつかない。
async fn provoke_and_watch(
    behaviour: Behaviour,
    connection: &quinn::Connection,
    control_send: &mut quinn::SendStream,
    connect_send: &mut quinn::SendStream,
    reports: &tokio::sync::mpsc::UnboundedSender<u64>,
) {
    // 開いたストリームは畳まれるまで保つ。落とすと `RESET_STREAM` が飛び、
    // クライアントが型を読む前に届くと理由が変わって試験が揺れる。
    let mut held = Vec::new();
    match behaviour {
        Behaviour::RaisesTheGoawayIdentifier => {
            // 狭める向きは正当。そのあと広げるのが RFC 9114 §5.2 の違反。
            control_send.write_all(&build_goaway(8)).await.expect("can write");
            control_send.write_all(&build_goaway(64)).await.expect("can write");
        }
        Behaviour::SendsASecondSettings => {
            let frame = build_settings_frame(Behaviour::Echoes);
            control_send.write_all(&frame).await.expect("can write");
        }
        Behaviour::SendsDataOnTheControlStream => {
            let mut buffer = [0u8; 32];
            let mut writer = Writer::new(&mut buffer);
            encode_http3_frame(&Http3Frame::Data { payload: b"nope" }, &mut writer).expect("room");
            control_send.write_all(writer.peek_written()).await.expect("can write");
        }
        Behaviour::OpensASecondControlStream => {
            // 中身は正当な SETTINGS にする。型だけで弾かれることを見たい。
            let header = build_server_settings(Behaviour::Echoes);
            held.push(open_typed_stream(connection, &header).await);
        }
        Behaviour::OpensASecondQpackEncoderStream => {
            let header = build_stream_header(stream_types::QPACK_ENCODER);
            held.push(open_typed_stream(connection, &header).await);
            held.push(open_typed_stream(connection, &header).await);
        }
        Behaviour::SendsAReservedFrameOnTheControlStream => {
            // 型 0x06 (PING) と長さ 0。フレームとしては読めるが、HTTP/3 では
            // 受け取ってはならない型。
            let mut frame = Vec::new();
            let mut buffer = [0u8; 8];
            let mut writer = Writer::new(&mut buffer);
            writer.write_var_int_from(FRAME_PING).expect("room");
            writer.write_var_int_from(0).expect("room");
            frame.extend_from_slice(writer.peek_written());
            control_send.write_all(&frame).await.expect("can write");
        }
        Behaviour::ClosesTheControlStream => {
            // 重要ストリームを閉じる。開いたままにしておくのが仕様の要求。
            control_send.finish().expect("can finish");
        }
        Behaviour::ClosesTheQpackEncoderStream => {
            let header = build_stream_header(stream_types::QPACK_ENCODER);
            let mut stream = open_typed_stream(connection, &header).await;
            stream.finish().expect("can finish");
            held.push(stream);
        }
        Behaviour::OpensAPushStream => {
            let header = build_stream_header(stream_types::PUSH);
            held.push(open_typed_stream(connection, &header).await);
        }
        Behaviour::SendsAnEncoderInstruction => {
            // Set Dynamic Table Capacity (`001` + 5 ビット前置整数) で容量 1。
            // 通知した上限 0 を超えるので RFC 9204 §4.3.1 の接続エラー。
            // 容量 0 (`0x20`) は超えないので通す — 実測した Chromium が送る。
            let mut header = build_stream_header(stream_types::QPACK_ENCODER);
            header.push(0b0010_0001);
            held.push(open_typed_stream(connection, &header).await);
        }
        Behaviour::SendsSettingsOnTheConnectStream => {
            let frame = build_frame(frame_types::SETTINGS, &[]);
            connect_send.write_all(&frame).await.expect("can write");
        }
        _ => return,
    }
    report_close(connection, reports).await;
    drop(held);
}

/// 許した量だけが届くのを確かめてから、窓を倍に広げて残りを受け取る。
///
/// 届いた本体のバイト数を 2 回報告する。広げる前と、広げて読み切った後。許した量の
/// 外が先に届いたら、1 回目に `u64::MAX` を報告する。
async fn grant_data_in_two_steps(
    connection: &quinn::Connection,
    connect_send: &mut quinn::SendStream,
    reports: &tokio::sync::mpsc::UnboundedSender<u64>,
) {
    let (_send, mut receive) = connection.accept_bi().await.expect("a stream");
    // 見出し (信号値とセッション ID) は数えない (draft-ietf-webtrans-http3-16 §5.4)。
    assert_eq!(read_var_int(&mut receive).await.expect("signal"), 0x41);
    read_var_int(&mut receive).await.expect("session id");

    let mut granted = vec![0u8; INITIAL_DATA_GRANT as usize];
    receive.read_exact(&mut granted).await.expect("the granted bytes arrive");
    let mut beyond = [0u8; 1];
    let early = tokio::time::timeout(QUIET_PERIOD, receive.read(&mut beyond)).await;
    let _ = reports.send(if early.is_err() { INITIAL_DATA_GRANT } else { u64::MAX });

    let raised = build_capsule(CAPSULE_WT_MAX_DATA, &[(INITIAL_DATA_GRANT * 2) as u8]);
    connect_send.write_all(&build_frame(frame_types::DATA, &raised)).await.expect("can write");
    let rest = receive.read_to_end(1024).await.expect("the rest arrives");
    let _ = reports.send(INITIAL_DATA_GRANT + rest.len() as u64);
}

/// 単方向ストリームを開いて見出しを書く。戻り値は畳まれるまで保つこと。
async fn open_typed_stream(connection: &quinn::Connection, header: &[u8]) -> quinn::SendStream {
    let mut stream = connection.open_uni().await.expect("can open");
    stream.write_all(header).await.expect("can write");
    stream
}

/// ストリーム型だけを書いた見出しを組み立てる。
fn build_stream_header(stream_type: u64) -> Vec<u8> {
    let mut buffer = [0u8; 8];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(stream_type).expect("room");
    writer.peek_written().to_vec()
}

/// クライアントが接続を畳むのを待ち、その符号を報告する。
async fn report_close(
    connection: &quinn::Connection,
    reports: &tokio::sync::mpsc::UnboundedSender<u64>,
) {
    let code = match connection.closed().await {
        quinn::ConnectionError::ApplicationClosed(frame) => frame.error_code.into_inner(),
        // 期待した形で閉じていない。符号を取り違えないよう別の値で返す。
        _ => u64::MAX,
    };
    let _ = reports.send(code);
}

/// 知らないカプセルで挟んだ終了カプセルを、DATA フレームに載せて組み立てる。
///
/// 前後に読み飛ばすべきものを置き、終了カプセルがその先でも読めることを見る。
/// カプセルは DATA フレームの中身を繋いだ「データストリーム」に載る
/// (RFC 9297 §3.1) ので、終了カプセルを 2 つの DATA に割り、間に知らない型の
/// フレームを挟む。生のバイト列をカプセルとして解く実装はここで落ちる。
fn build_buried_close() -> Vec<u8> {
    let mut capsules = Vec::new();
    capsules.extend(build_capsule(GREASE_CAPSULE, &vec![0xa5; GREASE_CAPSULE_LEN]));
    capsules.extend(build_capsule(GREASE_CAPSULE, &[]));

    let mut close_value = 9u32.to_be_bytes().to_vec();
    close_value.extend_from_slice(b"buried");
    capsules.extend(build_capsule(0x2843, &close_value));

    // 終了カプセルの途中 (理由の文字列の中) で割る。
    let split = capsules.len() - 3;
    let mut stream = build_frame(frame_types::DATA, &capsules[..split]);
    stream.extend(build_frame(GREASE_FRAME, b"skip me"));
    stream.extend(build_frame(frame_types::DATA, &capsules[split..]));
    stream
}

/// 知らないフレーム型 (GREASE, `0x1f * 3 + 0x21`)。
const GREASE_FRAME: u64 = 0x1f * 3 + 0x21;

/// 制御ストリームに流す知らないフレームの大きさ。読み取り上限 (1 MiB) を超える。
const HUGE_GREASE_LEN: usize = 2 * 1024 * 1024;

/// フレームを 1 つ組み立てる (型、長さ、中身)。
fn build_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut buffer = [0u8; 16];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(frame_type).expect("room");
    writer.write_var_int_from(payload.len() as u64).expect("room");
    let mut frame = writer.peek_written().to_vec();
    frame.extend_from_slice(payload);
    frame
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
    let mut buffer = [0u8; 16];
    let mut writer = Writer::new(&mut buffer);
    writer.write_var_int_from(stream_types::CONTROL).expect("room");

    let mut stream = writer.peek_written().to_vec();
    stream.extend(build_settings_frame(behaviour));
    stream
}

/// SETTINGS フレームだけを組み立てる。見出しは付けない。
///
/// 2 つ目の SETTINGS を同じ制御ストリームへ書くのに要る。見出し付きのものを
/// 使い回すと、ストリーム型がフレーム型として読まれて理由が変わる。
fn build_settings_frame(behaviour: Behaviour) -> Vec<u8> {
    let entries: Vec<(u64, u64)> = match behaviour {
        Behaviour::WithholdsSupport => vec![(settings::MAX_FIELD_SECTION_SIZE, 65_536)],
        Behaviour::AdvertisesSessionsWithoutFlowControl => vec![
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::H3_DATAGRAM, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 8),
        ],
        Behaviour::RepeatsTheInitialMaxData | Behaviour::GrantsDataInTwoSteps => vec![
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::H3_DATAGRAM, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 1),
            (SETTING_WT_INITIAL_MAX_STREAMS_BIDI, 1),
            (SETTING_WT_INITIAL_MAX_DATA, INITIAL_DATA_GRANT),
        ],
        _ => vec![
            (settings::ENABLE_CONNECT_PROTOCOL, 1),
            (settings::H3_DATAGRAM, 1),
            (settings::WEBTRANSPORT_MAX_SESSIONS, 1),
        ],
    };

    let mut payload = [0u8; 64];
    let mut payload_writer = Writer::new(&mut payload);
    encode_settings(&entries, &mut payload_writer).expect("room");
    let payload_len = payload_writer.to_position();

    let mut buffer = [0u8; 128];
    let mut writer = Writer::new(&mut buffer);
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

/// `:status: 200` と `wt-protocol` を載せた HEADERS フレームを組み立てる。
fn build_ok_response_selecting(item: &str) -> Vec<u8> {
    let mut block = [0u8; 48];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer).expect("room");
    encode_indexed_field(static_indexes::STATUS_200, &mut block_writer).expect("room");
    encode_literal_field("wt-protocol", item, &mut block_writer).expect("room");
    let block_len = block_writer.to_position();
    build_headers_frame(&block[..block_len])
}

/// CONNECT ストリームがリセットされるまで読み、その符号を報告する。
async fn report_connect_reset(
    receive: &mut quinn::RecvStream,
    reports: &tokio::sync::mpsc::UnboundedSender<u64>,
) {
    let mut scratch = [0u8; 256];
    loop {
        match receive.read(&mut scratch).await {
            Ok(Some(_)) => continue,
            Err(quinn::ReadError::Reset(code)) => {
                let _ = reports.send(code.into_inner());
                return;
            }
            other => panic!("expected the client to reset the connect stream, got {other:?}"),
        }
    }
}

/// `:status: 404` の HEADERS フレームを組み立てる。
fn build_rejected_response() -> Vec<u8> {
    build_status_response("404")
}

/// `:status` だけの HEADERS フレームを、名前参照と値リテラルで組み立てる。
fn build_status_response(status: &str) -> Vec<u8> {
    let mut block = [0u8; 32];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer).expect("room");
    encode_named_field(static_indexes::STATUS_200, status, &mut block_writer).expect("room");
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
async fn connect_to(server: &TestServer) -> apus::Session {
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
async fn closes_the_quic_connection_when_the_handshake_does_not_finish() {
    // **諦めるだけでは足りない。接続も閉じること。**
    //
    // 初期化は制御ストリームの見張りと引き取り役を起こし、どちらも接続の複製を
    // 握る。quinn ではストリームも接続の生存に数えるので、諦めた時点でこちらの
    // ハンドルを落としても、それらが残るかぎり接続は閉じない。生存確認を入れて
    // いるぶんアイドルタイムアウトも効かず、**接続とタスクが恒久的に残る。**
    //
    // 相手から見えるのは「閉じたかどうか」だけなので、そこを見る。符号まで
    // 確かめるのは、こちらの判断 (`H3_SETTINGS_ERROR`) で閉じたことを押さえるため。
    let mut server = TestServer::start(Behaviour::WithholdsSupport);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");

    let result = tokio::time::timeout(DEADLINE, client.connect(server.to_address(), &config))
        .await
        .expect("gives up within the deadline");
    assert!(matches!(result, Err(Error::WebTransportUnsupported)));

    // 0x0100 は `H3_NO_ERROR`。相手は仕様に反していない — WebTransport を扱わない
    // だけなので、違反の符号を着せずに「用が済んだ」として閉じる (RFC 9114 §8.1)。
    assert_eq!(server.read_close_code().await, 0x0100);
}

/// 初期化が自力で諦めるのを待つ上限。
///
/// `SETTINGS_DEADLINE` (10 秒) より長く取る。ここで打ち切ってしまうと、諦めたのが
/// クライアントなのかテストなのか区別できない。
const ESCAPE_DEADLINE: Duration = Duration::from_secs(30);

/// 相手が過大な負荷を生みかねない振る舞いを見せた (RFC 9114 §8.1)。
///
/// 枠を開けないままこちらに待ちを握らせ続けるのがそれ。仕様違反ではないので、
/// 違反の符号は着せない。
const H3_EXCESSIVE_LOAD: u64 = 0x0107;

#[tokio::test]
async fn gives_up_on_a_server_that_never_grants_stream_credit() {
    // **このテストは 10 秒かかる。** 初期化が自力で諦めるのを実際に待つため。
    //
    // 期限を読み取りにだけ置くと、ここが永久に返らない。制御ストリームを開く
    // `open_uni` は、相手が単方向ストリームを 0 本と通知していれば待つ。相手が
    // 決める待ちなので、読み取りより手前で止められる。生存確認を入れているぶん
    // アイドルタイムアウトでも解けず、無認証・送信バイトほぼゼロで成立する。
    let server = TestServer::start(Behaviour::GrantsNoStreamCredit);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");

    let result =
        tokio::time::timeout(ESCAPE_DEADLINE, client.connect(server.to_address(), &config))
            .await
            .expect("the client gives up on its own, not because the test did");
    assert!(result.is_err(), "a server that grants no credit must not hold the client");
}

#[tokio::test]
async fn gives_up_on_a_server_that_never_grants_bidirectional_credit() {
    // **このテストは 10 秒かかる。** `open_session` が自力で諦めるのを実際に待つため。
    //
    // 上の試験では届かない。あちらは単方向の枠を止めるので、初期化ごと囲った
    // `SETTINGS_DEADLINE` が拾う。ここは単方向だけ通す — HTTP/3 の確立までは
    // 素通りし、CONNECT ストリームを開く `open_bi` で止まる。応答に置いた
    // `RESPONSE_DEADLINE` は「ストリームが手に入った後」に効くので 1 度も通らず、
    // 生存確認を入れているぶんアイドルタイムアウトでも解けない。
    let mut server = TestServer::start(Behaviour::GrantsNoBidirectionalCredit);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");

    let result =
        tokio::time::timeout(ESCAPE_DEADLINE, client.connect(server.to_address(), &config))
            .await
            .expect("the client gives up on its own, not because the test did");
    assert!(
        matches!(result, Err(Error::Http3(code)) if code.to_u64() == H3_EXCESSIVE_LOAD),
        "a server that grants no bidirectional credit must not hold the client: {result:?}"
    );

    // 諦めるだけでなく QUIC 接続も畳むこと。残すと、初期化を終えた接続とその
    // 駆動役が誰にも使われないまま残る。
    assert_eq!(server.read_close_code().await, 0);
}

#[tokio::test]
async fn tears_the_connection_down_when_the_server_violates_the_control_stream() {
    // どれも仕様が**接続エラー**と定めるもの。そのストリームだけ手放して通信を
    // 続けると、仕様が「接続を落とせ」と定める形を黙って通す。符号まで見るのは、
    // 「閉じたこと」だけなら読み取り失敗でも成り立ってしまうため。
    //
    // 崩すのはセッションが立った後。初期化の途中で崩すと、確立できなかったのと
    // 区別がつかない。
    for (behaviour, expected) in VIOLATIONS {
        let mut server = TestServer::start(behaviour);
        let client = server.open_client();
        let authority = format!("localhost:{}", server.to_address().port());
        let config = SessionConfig::new(&authority, "/echo");

        let session = tokio::time::timeout(DEADLINE, client.connect(server.to_address(), &config))
            .await
            .expect("the session establishes before anything is broken")
            .expect("the server answers the extended CONNECT with 200");

        assert_eq!(
            server.read_close_code().await,
            expected,
            "{behaviour:?} must close the connection with {expected:#x}"
        );
        drop(session);
    }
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
            Err(Error::Http3(apus::domain::errors::Http3ErrorCode::ConnectError))
        ),
        "expected the 404 to surface as a connect error, got {result:?}"
    );
}

#[tokio::test]
async fn closes_the_session_when_the_server_selects_a_protocol_it_was_not_offered() {
    // draft-ietf-webtrans-http3-16 §3.3: "the client MUST close the WebTransport
    // session with a WT_ALPN_ERROR error code"。応用の符号ではないので、終了
    // カプセルではなく CONNECT ストリームのリセットに載る。
    let mut server = TestServer::start(Behaviour::SelectsAProtocolNobodyOffered);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");
    // 接続は握っておく。`connect` で失敗すると最後のハンドルが落ち、リセットより
    // 先に CONNECTION_CLOSE が出て符号を確かめられない。
    let connecting = client.connect_shared(server.to_address(), &config);
    let connection = tokio::time::timeout(DEADLINE, connecting)
        .await
        .expect("handshake completes within the deadline")
        .expect("http/3 setup succeeds");

    let opening = connection.open_session_with_protocols("/echo", None, &["echo/1", "echo/2"]);
    let result = tokio::time::timeout(DEADLINE, opening)
        .await
        .expect("gives up within the deadline");
    assert!(
        matches!(result, Err(Error::Http3(apus::domain::errors::Http3ErrorCode::AlpnError))),
        "expected the stray selection to surface as WT_ALPN_ERROR, got {result:?}"
    );
    assert_eq!(server.read_close_code().await, WT_ALPN_ERROR);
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

#[tokio::test]
async fn establishes_a_session_past_grease_and_an_interim_response() {
    // RFC 9114 §9 は知らないフレームの無視を、§4.1 は最終応答の前に 1 つ以上の
    // 中間応答 (1xx) を許す。最初のフレームを HEADERS と決め打ちにすると GREASE で、
    // 最初の `:status` を最終応答と決め打ちにすると 103 で、確立できたはずの
    // セッションを「断られた」と読む。
    let server = TestServer::start(Behaviour::PrecedesTheResponseWithGreaseAndAnInterimResponse);
    let session = connect_to(&server).await;
    assert!(session.is_ready(), "the final 200 establishes the session");
}

#[tokio::test]
async fn ignores_a_huge_unknown_frame_on_the_control_stream() {
    // RFC 9114 §9: 知らない型は長さを問わず無視する。上限つきで溜める読み方だと、
    // 違反していない接続を H3_FRAME_ERROR で落としてしまう。
    let server = TestServer::start(Behaviour::SendsAHugeGreaseFrameOnTheControlStream);
    let session = connect_to(&server).await;

    // GREASE を読み捨て終える頃まで待ってから、まだ使えることを確かめる。
    let (mut send, mut receive) = session.open_bi().await.expect("can open");
    send.write_all(b"still here").await.expect("can write");
    send.finish().expect("can finish");
    let echoed = tokio::time::timeout(DEADLINE, receive.read_to_end(1024))
        .await
        .expect("the echo arrives within the deadline")
        .expect("the connection survived the unknown frame");
    // テストサーバは見出し (信号値とセッション ID) ごと折り返す。
    assert!(echoed.ends_with(b"still here"), "unexpected echo: {echoed:?}");
}

#[tokio::test]
async fn tears_the_connection_down_when_data_precedes_the_response() {
    let mut server = TestServer::start(Behaviour::SendsDataBeforeTheResponse);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");

    // 接続は手元に握っておく。最後のハンドルが落ちて符号 0 で閉じると、
    // 違反として畳んだ符号が見えなくなる。
    let connection = tokio::time::timeout(DEADLINE, client.connect_shared(server.to_address(), &config))
        .await
        .expect("http/3 setup completes within the deadline")
        .expect("http/3 setup succeeds");
    let outcome = tokio::time::timeout(DEADLINE, connection.open_session("/echo", None))
        .await
        .expect("the client gives up within the deadline");
    assert!(outcome.is_err(), "a DATA frame before the response must not establish a session");
    // H3_FRAME_UNEXPECTED = 0x0105。
    assert_eq!(server.read_close_code().await, 0x0105);
}

#[tokio::test]
async fn opens_only_one_session_on_a_server_that_does_not_declare_flow_control() {
    // draft-ietf-webtrans-http3-16 §5.1: "If flow control is not enabled, clients MUST
    // NOT attempt to establish more than one simultaneous WebTransport session."
    // 相手が通知したセッション数 (8) に空きがあっても、2 本目は送らずに断る。
    let server = TestServer::start(Behaviour::AdvertisesSessionsWithoutFlowControl);
    let client = server.open_client();
    let authority = format!("localhost:{}", server.to_address().port());
    let config = SessionConfig::new(&authority, "/echo");
    let connection = tokio::time::timeout(DEADLINE, client.connect_shared(server.to_address(), &config))
        .await
        .expect("handshake completes within the deadline")
        .expect("http/3 setup succeeds");
    assert_eq!(connection.to_capabilities().max_sessions, 8, "the count alone would allow more");

    let first = tokio::time::timeout(DEADLINE, connection.open_session("/echo", None))
        .await
        .expect("the first session establishes within the deadline")
        .expect("the first session fits");
    let second = connection.open_session("/echo", None).await;
    assert!(
        matches!(second, Err(Error::WouldExceedSessionLimit)),
        "expected the second session to be refused locally, got {second:?}"
    );
    assert!(first.is_ready(), "refusing the second must not disturb the first");
}

#[tokio::test]
async fn closes_the_session_when_the_server_does_not_raise_the_data_limit() {
    // 同 §5.6.4: 増えない `WT_MAX_DATA` を受けたら "MUST close the WebTransport
    // session with a WT_FLOW_CONTROL_ERROR error code"。初期値と同じ値も増えていない。
    // 応用の符号ではないので、CONNECT ストリームのリセットで伝わること。
    let mut server = TestServer::start(Behaviour::RepeatsTheInitialMaxData);
    let session = connect_to(&server).await;

    assert_eq!(server.read_report().await, WT_FLOW_CONTROL_ERROR);
    tokio::time::timeout(DEADLINE, session.wait_closed())
        .await
        .expect("the session ends within the deadline")
        .expect("the end is reported");
    assert_eq!(session.to_state(), apus::domain::entities::SessionState::Failed);
    // 畳むのはセッションだけ。接続は残す。
    assert_eq!(session.peek_connection().peek_quinn().close_reason(), None);
}

#[tokio::test]
async fn waits_for_the_server_to_raise_the_session_data_limit() {
    // 同 §5.6.4: "The sum of the lengths of Stream Body data sent on all streams
    // associated with this session MUST NOT exceed the Maximum Data value"。
    // 許された量で止まり、`WT_MAX_DATA` で広がったら残りを送ること。見出しは
    // 数えない (§5.4) ので、許された 16 バイトはまるごと本体に使える。
    let mut server = TestServer::start(Behaviour::GrantsDataInTwoSteps);
    let session = connect_to(&server).await;

    let (mut send, receive) = session.open_bi().await.expect("the server allows one stream");
    let writing = tokio::spawn(async move {
        send.write_all(&[0x5a; 2 * INITIAL_DATA_GRANT as usize]).await.expect("can write");
        send.finish().expect("can finish");
        send
    });

    assert_eq!(server.read_report().await, INITIAL_DATA_GRANT, "only the granted bytes arrive");
    assert_eq!(server.read_report().await, 2 * INITIAL_DATA_GRANT, "the rest follows the raise");
    let _send = tokio::time::timeout(DEADLINE, writing)
        .await
        .expect("the write completes once the limit is raised")
        .expect("the writer does not panic");
    drop(receive);
}
