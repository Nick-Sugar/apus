//! 相手側のサンプルから繋ぐ見本サーバ。`sample/` の各言語と対で使う。
//!
//! **apus 本体には含めない。** 本体は WebTransport を提供するライブラリに留め、
//! 見本の応用処理 (エコー、チャット、証明書の書き出し) はこの別 crate に置く。
//!
//! ブラウザ (`sample/nextjs/`) も、そうでないクライアント (`sample/csharp/`) も
//! ここへ繋ぐ。**サーバは 1 つに保つこと。** 言語ごとにサーバを分けると、
//! 相互運用で出た違いが「サンプルの差」に見えて追えなくなる。
//!
//! ```bash
//! cargo run --manifest-path sample/server/Cargo.toml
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
use apus::{
    IncomingSession, RecvStream, SendStream, Session, WebTransportConnection, WebTransportServer,
};
use std::error::Error;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Semaphore, broadcast};

/// 待ち受けるアドレス。ループバックだけ。
const ADDRESS: &str = "127.0.0.1:4433";

/// ブラウザに見せる接続先。
///
/// **`localhost` は使わない。** 多くの環境で `localhost` は `::1` に先に解決され、
/// ブラウザはそちらへ繋ぎに行く。IPv4 だけに束縛したサーバには届かず、
/// 何も記録が残らないまま `ERR_CONNECTION_RESET` になる。原因が見えない類の
/// 失敗なので、[`ADDRESS`] と同じ表記を渡して曖昧さを消す。
const AUTHORITY: &str = "127.0.0.1:4433";

/// 受け入れる経路。これと [`CHAT_PATH`] 以外は 404 で断る。
const PATH: &str = "/echo";

/// チャットの経路。届いた発言を、この経路に繋いでいる全セッションへ配る。
///
/// サーバを分けずに経路を足す。理由はモジュールの説明にあるとおり。
const CHAT_PATH: &str = "/chat";

/// 発言 1 つの上限。相手が長さを決める確保なので上限が要る。
const MAX_CHAT_MESSAGE_LEN: usize = 4 * 1024;

/// 配り切れていない発言を抱える数。
///
/// 読まない相手のぶんだけ溜まり続けないよう有界にする。溢れたら、遅れた
/// 相手には古いものから落ちる (`RecvError::Lagged`)。他の相手は待たされない。
const CHAT_BACKLOG: usize = 64;

/// 1 セッションが部屋へ流せる発言の間隔。毎秒 20 件まで。
///
/// 絞らないと、1 人が流し続けるだけで全員の [`CHAT_BACKLOG`] を押し流せる。
const CHAT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// こちらからストリームを開いて書き切るまでの期限。
///
/// **`open_uni` は相手が枠を出すまで待つ。** 枠を出さない相手には永久に返らず、
/// その間に抱えた本文 (エコーなら最大 [`MAX_STREAM_LEN`]) も手放せない。
/// ライブラリは応用のストリームに期限を置かないので、ここで置く。
const WRITE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// チャットの部屋。発言の中身は解釈せず、受け取ったバイト列をそのまま配る。
type ChatRoom = broadcast::Sender<Arc<[u8]>>;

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
/// **他の言語のサンプルもここを読む。** ブラウザに配る必要があるのは Next.js だけ
/// だが、書き先を 2 つに増やすと、片方が古い指紋を掴んだときに理由の見えない
/// 接続失敗になる。1 か所に置いて全員がそこを読む。
///
/// この crate の位置から組み立てる。相対パスにすると起動したディレクトリで
/// 書き先が変わり、別の場所から動かしたときに黙って別の場所へ落ちる。
const MANIFEST_PATH: &str = "../nextjs/public/certificate.json";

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

/// 同時に抱える接続数の上限。
///
/// **ライブラリは確立済みの接続の総数を数えない。** 数えるのは初期化中の接続と
/// 1 接続あたりのセッションだけで、初期化を終えた接続は
/// [`WebTransportServer::accept`] から応用へ渡り、以後の寿命は応用が握る。相手は
/// 握手を繰り返すだけで接続を積み上げられ、生存確認を入れているぶんアイドル
/// タイムアウトでも落ちない。**絞らないという選択肢は無い**ので、例でも絞る。
/// 判定だけ書いて使わない例を置かないのは `origin` と同じ理由。
///
/// 適切な数は置き場所と機材で変わるのでライブラリは決め打ちにしない。ここは
/// ループバックの見本なので小さく取る。
const MAX_CONNECTIONS: usize = 64;

/// 抱えきれない接続を畳むときの符号 (RFC 9114 §8.1)。
///
/// `H3_EXCESSIVE_LOAD` は「相手が過大な負荷を生みかねない振る舞いを見せた」。
/// 数が多すぎるだけで相手は仕様に反していないので、違反の符号は着せない。
const H3_EXCESSIVE_LOAD: u32 = 0x0107;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (certificate, private_key) = issue_credentials()?;
    let fingerprint = measure_fingerprint(&certificate);
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join(MANIFEST_PATH);
    write_manifest(&manifest, &fingerprint)?;

    let address: SocketAddr = ADDRESS.parse()?;
    let server = WebTransportServer::bind(address, vec![certificate], private_key)?;
    announce(&fingerprint, &manifest);

    // 枠は所有物で持つ。接続を捌くタスクが終われば戻る。
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let room: ChatRoom = broadcast::channel(CHAT_BACKLOG).0;
    while let Some(connection) = server.accept().await {
        let connection = match connection {
            Ok(connection) => connection,
            // 初期化に失敗した接続で待ち受けを終わらせない。
            Err(error) => {
                eprintln!("http/3 setup failed: {error}");
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            println!("refused      {} (too many connections)", connection.to_peer_address());
            connection.close(H3_EXCESSIVE_LOAD, b"too many connections");
            continue;
        };
        let room = room.clone();
        drop(tokio::spawn(async move {
            let _permit = permit;
            serve_connection(connection, room).await;
        }));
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
    println!("別の端末で、繋ぎたい言語のサンプルを 1 つ:");
    println!("  npm --prefix sample/nextjs run dev");
    println!("  dotnet run --project sample/csharp");
}

/// 1 本の接続に載るセッションを受け続ける。
async fn serve_connection(connection: WebTransportConnection, room: ChatRoom) {
    let peer = connection.to_peer_address();
    println!("connected    {peer}");
    loop {
        match connection.accept_session().await {
            Ok(incoming) => route_request(incoming, &room).await,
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
/// 誰を通すかはライブラリではなく応用側が決める。ここではエコーとチャットの
/// 2 経路だけ開ける。
async fn route_request(incoming: IncomingSession, room: &ChatRoom) {
    let request = incoming.peek_request();
    // **相手が決めた値をそのまま記録に流さない。** 制御文字はライブラリが弾いて
    // いるが、双方向の上書き文字 (U+202E など) は正当な UTF-8 なので通る。素の
    // `{}` で出すと、端末やログ閲覧器の上で行の残りが逆順に描かれ、経路や
    // オリジンを別物に見せかけられる。`{:?}` は非 ASCII を退避表現にするので、
    // 記録に残るのは受け取ったバイト列そのものになる。
    println!(
        "connect      {:?} {:?}",
        request.path,
        request.origin.as_deref().unwrap_or("-")
    );
    let chat = request.path == CHAT_PATH;
    if request.path != PATH && !chat {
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
        Ok(session) if chat => drop(tokio::spawn(serve_chat(Arc::new(session), room.clone()))),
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
    let _ = write_on_a_new_stream(&session, &body).await;
}

/// 単方向ストリームを 1 本開いて書き切る。[`WRITE_DEADLINE`] を過ぎたら諦める。
async fn write_on_a_new_stream(session: &Session, body: &[u8]) -> bool {
    let write = async {
        let mut send = session.open_uni().await?;
        send.write_all(body).await?;
        send.finish()
    };
    matches!(tokio::time::timeout(WRITE_DEADLINE, write).await, Ok(Ok(())))
}

/// チャットの 1 セッション。単方向ストリーム 1 本に発言 1 つを載せて受け取り、部屋へ流す。
///
/// データグラムを使わないのは、発言が落ちると困るから。ストリームなら FIN が
/// 発言の区切りになるので、長さの前置も要らない。
async fn serve_chat(session: Arc<Session>, room: ChatRoom) {
    // 受け取る前に購読しておく。自分の発言も自分へ返り、届いたことの確認になる。
    let relay = tokio::spawn(relay_chat(Arc::clone(&session), room.subscribe()));
    // **発言の順序は保証しない。** ライブラリは届いた単方向ストリームの見出しを
    // 並行に読んで振り分けるので、`accept_uni` に出てくる順が相手の開いた順とは
    // 限らない。ここで 1 本ずつ読んでも、その順を守るだけで送信順には戻らない。
    // 順序が要るなら発言に通し番号を載せて受け手で並べ直す。見本ではやらない。
    let mut pace = tokio::time::interval(CHAT_INTERVAL);
    // 黙っていた後にまとめて流せないよう、取りこぼした刻みは取り返さない。
    pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while let Ok(mut receive) = session.accept_uni().await {
        let Ok(message) = receive.read_to_end(MAX_CHAT_MESSAGE_LEN).await else {
            continue;
        };
        pace.tick().await;
        // 失敗するのは購読者が 1 人もいないときだけ。配る相手がいないので捨ててよい。
        let _ = room.send(message.into());
    }
    // セッションが終われば配る先も無い。抱えた購読を手放す。
    relay.abort();
    let _ = session.close(0, "done").await;
}

/// 部屋に流れた発言を、こちらから開いた単方向ストリームで 1 つずつ送る。
///
/// 1 件の失敗では止めない。その発言を落として次へ進む。止めてしまうと、
/// セッションは開いたままなのに以後何も届かなくなる。止めるのはセッションが
/// 終わったときだけ。
async fn relay_chat(session: Arc<Session>, mut inbox: broadcast::Receiver<Arc<[u8]>>) {
    loop {
        let message = match inbox.recv().await {
            Ok(message) => message,
            Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => return,
        };
        if !write_on_a_new_stream(&session, &message).await && !session.is_ready() {
            return;
        }
    }
}
