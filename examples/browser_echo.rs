//! ブラウザから繋ぐためのエコーサーバ。`sample/` の Next.js と対で使う。
//!
//! ```bash
//! cargo run --example browser_echo
//! ```
//!
//! # 証明書の抜け道
//!
//! ブラウザは信頼していない証明書のサーバへは繋がない。ローカルで試すたびに
//! 認証局を仕立てるのは重いので、WebTransport には指紋を直接渡す道がある。
//! `new WebTransport(url, { serverCertificateHashes: [...] })` に SHA-256 を
//! 渡すと、その 1 枚に限って名前も信頼鎖も検証せずに繋ぐ。
//!
//! 代わりに証明書のほうへ条件が付く。Chromium はどちらも満たさない証明書を
//! 黙って拒む (コンソールにも詳しい理由は出ない)。
//!
//! - **鍵は ECDSA P-256。** rcgen の既定がこれなので何もしなくてよい。
//! - **有効期間は 14 日以内。** rcgen の既定は 2000 年以上ある。必ず縮める。
//!
//! 起動すると指紋を [`MANIFEST_PATH`] へ書く。Next.js 側はそれを読むので、
//! 値を手で貼り付ける必要はない。

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustport::{
    IncomingSession, RecvStream, SendStream, Session, WebTransportConnection, WebTransportServer,
};
use std::error::Error;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// 待ち受けるアドレス。ループバックだけ。
const ADDRESS: &str = "127.0.0.1:4433";

/// ブラウザに見せる接続先。
///
/// **`localhost` は使わない。** 多くの環境で `localhost` は `::1` に先に解決され、
/// ブラウザはそちらへ繋ぎに行く。IPv4 だけに束縛したサーバには届かず、
/// 何も記録が残らないまま `ERR_CONNECTION_RESET` になる。原因が見えない類の
/// 失敗なので、[`ADDRESS`] と同じ表記を渡して曖昧さを消す。
const AUTHORITY: &str = "127.0.0.1:4433";

/// 受け入れる経路。これ以外は 404 で断る。
const PATH: &str = "/echo";

/// 接続を許すオリジン。ポートを除いた形で**完全一致**させる。
///
/// **照合しないと任意のページから繋がれる。** WebTransport にプリフライトは無く、
/// 同一オリジンポリシーも掛からないので、悪意あるページが利用者のブラウザを
/// 踏み台にできる。
///
/// 前方一致で書かない。`"https://example.com"` を接頭辞で照合すると
/// `https://example.com.evil.com` が通る。ここは開発サーバのポートが起動ごとに
/// 変わるだけなので、ポートを外してから丸ごと比べる。
const ALLOWED_ORIGINS: [&str; 2] = ["http://localhost", "http://127.0.0.1"];

/// 指紋の書き出し先。Next.js の `public/` に置くと `/certificate.json` で取れる。
///
/// クレートの位置から組み立てる。相対パスにすると起動したディレクトリで
/// 書き先が変わり、`sample/` の中から動かしたときに黙って別の場所へ落ちる。
const MANIFEST_PATH: &str = "sample/public/certificate.json";

/// 証明書の有効日数。ブラウザの上限は 14 日。時計のずれのぶん余裕を取る。
const VALIDITY_DAYS: i64 = 13;

/// 1 本のストリームから読み切る上限。
///
/// 相手が長さを決める確保なので上限が要る。サンプルは 1 MiB の往復まで試すので、
/// その 4 倍を取ってある。
const MAX_STREAM_LEN: usize = 4 * 1024 * 1024;

/// サーバから開くストリームに載せる挨拶。
///
/// エコーだけでは、こちらから双方向ストリームを開く経路が 1 度も動かない。
const GREETING: &[u8] = b"hello from the server";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (certificate, private_key) = issue_credentials()?;
    let fingerprint = measure_fingerprint(&certificate);
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join(MANIFEST_PATH);
    write_manifest(&manifest, &fingerprint)?;

    let address: SocketAddr = ADDRESS.parse()?;
    let server = WebTransportServer::bind(address, vec![certificate], private_key)?;
    announce(&fingerprint, &manifest);

    while let Some(connection) = server.accept().await {
        match connection {
            Ok(connection) => drop(tokio::spawn(serve_connection(connection))),
            Err(error) => eprintln!("http/3 setup failed: {error}"),
        }
    }
    Ok(())
}

/// 自己署名証明書と秘密鍵を作る。
fn issue_credentials() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), Box<dyn Error>>
{
    let key_pair = KeyPair::generate()?;
    let certificate = build_certificate_params()?.self_signed(&key_pair)?;
    let private_key = PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    Ok((certificate.der().clone(), private_key))
}

/// 証明書の内容を組み立てる。
///
/// ここの主目的は有効期間を縮めること。既定のままだとブラウザが指紋を
/// 受け付けない。
fn build_certificate_params() -> Result<CertificateParams, Box<dyn Error>> {
    let names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let mut params = CertificateParams::new(names)?;
    let now = OffsetDateTime::now_utc();
    // 相手の時計が少し進んでいても「まだ有効でない」にならないよう手前から。
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(VALIDITY_DAYS);
    Ok(params)
}

/// 証明書の SHA-256 を 16 進で返す。
fn measure_fingerprint(certificate: &CertificateDer<'_>) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate.as_ref());
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// ブラウザ側が読む JSON を書き出す。
///
/// 指紋を手で貼り付ける手間をなくすためだけの仕掛けで、プロトコルとは関係ない。
fn write_manifest(path: &Path, fingerprint: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = format!(
        "{{\n  \"url\": \"https://{AUTHORITY}{PATH}\",\n  \"fingerprint\": \"{fingerprint}\"\n}}\n"
    );
    std::fs::write(path, body)
}

/// 起動したことと次の手順を表示する。
fn announce(fingerprint: &str, manifest: &Path) {
    println!("listening   https://{AUTHORITY}{PATH}");
    println!("sha-256     {fingerprint}");
    println!("wrote       {}", manifest.display());
    println!();
    println!("別の端末で:");
    println!("  cd sample");
    println!("  npm run dev");
}

/// 1 本の接続に載るセッションを受け続ける。
async fn serve_connection(connection: WebTransportConnection) {
    let peer = connection.to_peer_address();
    println!("connected    {peer}");
    loop {
        match connection.accept_session().await {
            Ok(incoming) => route_request(incoming).await,
            // 理由を出す。捨てると、拒否も切断も読み取り失敗も同じに見える。
            Err(error) => {
                println!("disconnected {peer}: {error}");
                return;
            }
        }
    }
}

/// 届いた拡張 CONNECT を経路で振り分ける。
///
/// 誰を通すかはライブラリではなく応用側が決める。ここでは 1 経路だけ開ける。
async fn route_request(incoming: IncomingSession) {
    let request = incoming.peek_request();
    println!("connect      {} {}", request.path, request.origin.as_deref().unwrap_or("-"));
    if request.path != PATH {
        let _ = incoming.reject(404).await;
        return;
    }
    // `:authority` も相手が名乗った値でしかない。本クレートは SNI とも証明書とも
    // 突き合わせないので、仮想ホストで分けるなら応用側で確かめる。
    if request.authority != AUTHORITY {
        println!("refused      authority {:?}", request.authority);
        let _ = incoming.reject(421).await;
        return;
    }
    if !accepts_origin(request.origin.as_deref()) {
        println!("refused      origin {:?}", request.origin);
        let _ = incoming.reject(403).await;
        return;
    }
    match incoming.accept().await {
        Ok(session) => drop(tokio::spawn(serve_session(Arc::new(session)))),
        Err(error) => eprintln!("accept failed: {error}"),
    }
}

/// 名乗ってきたオリジンを許すかどうかを決める。
///
/// `origin` が無い相手はブラウザではない。この例はブラウザ相手なので断る。
/// ブラウザ以外も受けるサーバなら、ここは方針次第で変わる。
fn accepts_origin(origin: Option<&str>) -> bool {
    let Some(origin) = origin else {
        return false;
    };
    ALLOWED_ORIGINS.contains(&strip_port(origin))
}

/// オリジンから末尾のポートを外す。
///
/// オリジンの直列形は `scheme://host` か `scheme://host:port`。末尾のコロンから
/// 後ろが数字のときだけ落とす。`http://localhost` の `//` のコロンを取り違えない。
fn strip_port(origin: &str) -> &str {
    let Some((head, tail)) = origin.rsplit_once(':') else {
        return origin;
    };
    if tail.is_empty() || !tail.bytes().all(|digit| digit.is_ascii_digit()) {
        return origin;
    }
    head
}

/// 1 つのセッションで 3 つの経路を並行にエコーする。
///
/// 3 つを別のタスクにできるのは、受信口の錠が経路ごとに分かれているため。
/// 1 つにまとまっていると、データグラム待ちがストリームの受け取りを止める。
async fn serve_session(session: Arc<Session>) {
    drop(tokio::spawn(greet_over_a_new_stream(Arc::clone(&session))));
    let datagrams = tokio::spawn(echo_datagrams(Arc::clone(&session)));
    let bidirectional = tokio::spawn(echo_bidirectional_streams(Arc::clone(&session)));
    let unidirectional = tokio::spawn(echo_unidirectional_streams(Arc::clone(&session)));
    let _ = tokio::join!(datagrams, bidirectional, unidirectional);

    // 共有したままでも閉じられる。相手が先に閉じていれば何も書かずに戻る。
    let _ = session.close(0, "done").await;
    println!("session ended  {:?}", session.to_close_info().map(|info| info.code));
}

/// セッションが立った直後に、サーバ側から双方向ストリームを 1 本開く。
///
/// ブラウザの `incomingBidirectionalStreams` に流れる。折り返すだけでは
/// この向きが動かないので、挨拶を 1 本送って確かめられるようにする。
async fn greet_over_a_new_stream(session: Arc<Session>) {
    // 終了予告も 1 度出しておく。相手はそのまま使い続けてよい。接続全体を畳む
    // GOAWAY と違い、ブラウザのセッションを壊さないことを確かめる口。
    let _ = session.send_drain().await;
    let Ok((mut send, mut receive)) = session.open_bi().await else {
        return;
    };
    if send.write_all(GREETING).await.is_ok() {
        let _ = send.finish();
    }
    // 受信側を先に落とすと STOP_SENDING が飛ぶ。相手が閉じるまで持つ。
    let _ = receive.read_to_end(MAX_STREAM_LEN).await;
}

/// データグラムをそのまま返す。
async fn echo_datagrams(session: Arc<Session>) {
    while let Ok(payload) = session.read_datagram().await {
        if session.send_datagram(&payload).is_err() {
            return;
        }
    }
}

/// 双方向ストリームを受け取り続ける。
async fn echo_bidirectional_streams(session: Arc<Session>) {
    while let Ok((send, receive)) = session.accept_bi().await {
        drop(tokio::spawn(echo_on_same_stream(send, receive)));
    }
}

/// 読み切った内容を同じストリームへ書き戻す。
async fn echo_on_same_stream(mut send: SendStream, mut receive: RecvStream) {
    let Ok(body) = receive.read_to_end(MAX_STREAM_LEN).await else {
        return;
    };
    if send.write_all(&body).await.is_ok() {
        let _ = send.finish();
    }
}

/// 単方向ストリームを受け取り続ける。
async fn echo_unidirectional_streams(session: Arc<Session>) {
    while let Ok(receive) = session.accept_uni().await {
        drop(tokio::spawn(reply_on_a_new_stream(Arc::clone(&session), receive)));
    }
}

/// 単方向は返す口がないので、こちらから開いた単方向ストリームで返す。
async fn reply_on_a_new_stream(session: Arc<Session>, mut receive: RecvStream) {
    let Ok(body) = receive.read_to_end(MAX_STREAM_LEN).await else {
        return;
    };
    let Ok(mut send) = session.open_uni().await else {
        return;
    };
    if send.write_all(&body).await.is_ok() {
        let _ = send.finish();
    }
}
