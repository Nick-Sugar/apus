# rustport

WebTransport (HTTP/3 over QUIC) のクライアントとサーバ。QUIC は
[quinn](https://github.com/quinn-rs/quinn)、TLS と証明書検証は
[rustls](https://github.com/rustls/rustls) に委ね、本クレートはその上の層を担う。

```toml
[dependencies]
rustport = "0.2"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

---

## 責務の分担

| 層 | 担当 |
|----|------|
| QUIC トランスポート、損失回復、輻輳制御、パケット保護 | quinn |
| TLS 1.3、X.509 の検証、暗号プリミティブ | rustls |
| HTTP/3 フレーム、QPACK、Capsule Protocol | 本クレート |
| WebTransport のセッション・ストリーム・データグラム | 本クレート |

quinn は HTTP/3 を持たない。QUIC トランスポートまでで止まるので、その上は自前で
積む必要がある。ここが本クレートの担当範囲。

### 準拠仕様

| 仕様 | 内容 |
|------|------|
| RFC 9114 | HTTP/3 |
| RFC 9204 | QPACK (静的テーブルのみ) |
| RFC 9220 | HTTP/3 の拡張 CONNECT |
| RFC 9297 | HTTP Datagrams と Capsule Protocol |
| draft-ietf-webtrans-http3 | WebTransport over HTTP/3 |
| W3C WebTransport | ブラウザ API のセマンティクス |

---

## 使い方

### クライアント

```rust
use rustport::{SessionConfig, WebTransportClient};

#[tokio::main]
async fn main() -> rustport::Result<()> {
    let client = WebTransportClient::open()?;
    let address = "203.0.113.10:4433".parse().expect("valid address");

    let session = client
        .connect(address, &SessionConfig::new("example.com:4433", "/echo"))
        .await?;

    // データグラム
    session.send_datagram(b"hello")?;
    let reply = session.read_datagram().await?;

    // 双方向ストリーム
    let (mut send, mut receive) = session.open_bi().await?;
    send.write_all(b"stream body").await?;
    send.finish()?;
    let body = receive.read_to_end(64 * 1024).await?;

    session.close(0, "done").await?;
    Ok(())
}
```

### サーバ

```rust
use rustport::WebTransportServer;

#[tokio::main]
async fn main() -> rustport::Result<()> {
    let address = "0.0.0.0:4433".parse().expect("valid address");
    let server = WebTransportServer::bind(address, certificate_chain, private_key)?;

    while let Some(connection) = server.accept().await {
        // 初期化に失敗した接続で待ち受けを終わらせない。
        let Ok(connection) = connection else { continue };
        tokio::spawn(async move {
            // 1 本の接続に複数のセッションが載る。
            while let Ok(incoming) = connection.accept_session().await {
                // 受け入れる前に `:path` や `origin` を見て判断できる。
                // 誰を通すかはライブラリが決めることではない。
                if incoming.peek_request().path != "/echo" {
                    let _ = incoming.reject(404).await;
                    continue;
                }
                // origin の照合は省けない。下の節を参照。
                if incoming.peek_request().origin.as_deref() != Some("https://app.example.com") {
                    let _ = incoming.reject(403).await;
                    continue;
                }
                let Ok(session) = incoming.accept().await else { continue };
                tokio::spawn(async move {
                    while let Ok(payload) = session.read_datagram().await {
                        let _ = session.send_datagram(&payload);
                    }
                });
            }
        });
    }
    Ok(())
}
```

`IncomingSession` は `accept` か `reject` のどちらかを必ず呼ぶこと。どちらも
呼ばずに捨てると、クライアントは応答を待ったままアイドルタイムアウトを迎える。

### origin の照合は省けない

WebTransport にプリフライトは無く、同一オリジンポリシーも掛からない。ブラウザは
利用者の資格情報を載せたまま、**どのページからでも**このサーバへ繋げる。照合しない
かぎり、悪意あるページが利用者のブラウザを踏み台にできる (CSRF と同じ形)。

```rust
const ALLOWED: &str = "https://app.example.com";

if incoming.peek_request().origin.as_deref() != Some(ALLOWED) {
    let _ = incoming.reject(403).await;
    continue;
}
```

誰を通すかはライブラリが決めることではないので既定では素通しになる。決めるのは
呼び出し側だが、**決めないという選択肢は無い**。`origin` が [`None`] なのは
ブラウザ以外のクライアントで、それを許すかどうかも方針として決めること。

### 1 接続に複数セッション

同じ QUIC 接続の上に何本でもセッションを載せられる。TLS ハンドシェイクも輻輳
ウィンドウも共有できるので、セッションごとに接続を張り直すより有利。

```rust
let connection = client.connect_shared(address, &config).await?;
let chat = connection.open_session("/chat", None).await?;
let telemetry = connection.open_session("/telemetry", None).await?;
```

受信は接続側でまとめて引き受け、宛先セッションへ配る。各セッションが直接 quinn を
読むと、他のセッション宛を取りこぼすため。

### セッションは共有できる

`Session` の操作はすべて共有参照で足りる。データグラムとストリームを別のタスクで
並行に扱うには `Arc<Session>` に入れることになるので、そこから閉じられないと
終了カプセルを送る道が実質ふさがる。

```rust
let session = Arc::new(session);

let reading = tokio::spawn({
    let session = Arc::clone(&session);
    async move { while let Ok(payload) = session.read_datagram().await { /* ... */ } }
});

// 受信を待たせたままでも閉じられる。
session.close(0, "done").await?;
```

閉じると受信キューも畳まれるので、待っているタスクは `Error::Closed` で戻る。
相手から閉じられた場合も同じで、`wait_closed` を呼んでいなくても状態は終了を映す。
二重に閉じてもカプセルは 1 度しか出ない。

### 段階的に終わる

畳む単位が 2 つある。**取り違えるとブラウザのセッションが落ちる。**

| したいこと | 使うもの | 効く範囲 |
|------------|----------|----------|
| このセッションを終わらせたい | `Session::send_drain` | セッション 1 本 |
| この接続で新しいセッションを受けたくない | `WebTransportConnection::send_goaway` | 接続全体 |

```rust
// 1 本だけ畳む。相手はそのまま使い続けてよい。
session.send_drain().await?;
// 相手側では
if session.is_draining() { /* 片付けてから close */ }
```

```rust
// 接続ごと畳む。以後の CONNECT は H3_REQUEST_REJECTED で流す。
connection.send_goaway().await?;
// 手持ちのセッションが終わるのを待ってから
connection.close(0, b"bye");
```

**ブラウザ相手に GOAWAY を使うと、既存のセッションも巻き添えになる。** 仕様上は
「新しいセッションを開くな」でしかない (draft-ietf-webtrans-http3 §5) が、実測した
Chromium 141 では受け取った直後に双方向ストリームを開けなくなり、セッションごと
落ちた。1 本だけ畳みたいなら予告を使うこと。draft も同じ使い分けを勧めている。

GOAWAY の識別子は RFC 9114 §5.2 が段階的終了に勧める最大値を出す。実ストリームの
ID を名指しすると、WebTransport では相手のデータ用ストリームと ID 空間を取り合う。
「新しく開くな」は識別子の大小ではなく GOAWAY を受け取ったこと自体が伝える。
クライアントが出すのはプッシュ ID で、本クレートはプッシュを扱わないので 0。

何度呼んでもよい。識別子は決して増えない — 増やすのは `H3_ID_ERROR` にあたる
違反で、相手は接続ごと落としてよい。受け取る側は `peek_goaway` で見え、以後
`open_session` は `Error::Closed` を返す。

### 型の層

| 型 | 単位 | 役割 |
|----|------|------|
| `WebTransportClient` / `WebTransportServer` | プロセス | UDP ソケットと TLS 設定 |
| `WebTransportConnection` | QUIC 接続 | HTTP/3 の初期化と受信の振り分け |
| `Session` | WebTransport セッション | ストリームとデータグラム |

名前解決は呼び出し側が行う。`address` は接続先の IP とポート、`SessionConfig` の
`authority` は SNI と証明書照合に使うホスト名。分けてあるのは、どの A レコードへ
繋ぐかを呼び出し側が選べるようにするため。

### 信頼点を差し替える

既定では Mozilla のルート証明書 (`webpki-roots`) を信頼する。OS の証明書ストアや
独自 CA を使いたい場合は rustls の設定を自分で組む。

```rust
let mut roots = rustls::RootCertStore::empty();
roots.add(my_certificate)?;

let tls = rustport::infrastructure::transports::build_tls_config(roots)?;
let client = WebTransportClient::with_tls(tls)?;
```

---

## アーキテクチャ

```
presentation    公開 API。W3C WebTransport のセマンティクスを Rust 型で表現する。
     ↓
application     ユースケース。送るべきバイト列を組み立てる。I/O は持たない。
     ↓
domain          純粋なドメイン。セッションの状態遷移だけ。
     ↑
infrastructure  ワイヤフォーマットのコーデックと、quinn / rustls との境界。
```

```
src/
├── domain/
│   ├── values/            SessionId, StreamId, VarInt
│   ├── entities/          セッションの状態機械と台帳
│   └── errors.rs          quinn / rustls のエラーを source() で辿れるよう包む
├── application/
│   └── use_cases/         SETTINGS 交渉、拡張 CONNECT、データグラムの封入
├── infrastructure/
│   ├── codecs/            HTTP/3 フレーム、QPACK、ハフマン、Capsule (ゼロコピー)
│   ├── http3/             HTTP/3 の駆動と、接続ごとの受信の振り分け
│   └── transports/        rustls 設定と QUIC 接続の確立
└── presentation/          Client / Server, Connection, Session, Stream
```

依存の向きは常に `domain` へ向かう。`domain` は quinn も rustls も知らないため、
ソケットを開かずにセッションの状態遷移を試験できる。

### 設計方針

- **ゼロコピー復号。** HTTP/3 フレーム、QPACK のフィールド行、カプセルはいずれも
  入力バッファを借用する。
- **バッファは呼び出し側が用意する。** コーデックは渡されたスライスの中で完結する。
- **相手が長さを決める確保には上限を置く。** フレームは 1 MiB、CONNECT ストリームの
  読み切りは 4 KiB。上限がないと、申告だけでこちらのメモリを消費させられる。
- **関数は動詞から始める。** `decode_frame`, `write_datagram_payload`,
  `measure_datagram_capacity`。Rust の変換接頭辞 (`from_` / `to_` / `into_` / `as_`)
  は `From` / `Into` トレイトの規約なので例外。
- **モジュール名は複数形。** `var_ints`, `capsules`, `open_sessions`。

---

## いま動くもの / まだ動かないもの

### 動くもの

クライアントとサーバの両方。セッションの確立、データグラム、双方向・単方向
ストリーム (両方向)、拒否、終了カプセル、生存確認。

QPACK のハフマン符号にも対応済み。ブラウザが送る形 (値も名前もハフマン、GREASE
混じり) の拡張 CONNECT をサーバが読めることを結合テストで確認している。

複数セッションの多重化、GOAWAY の送受信、解釈しないストリームの破棄にも対応済み。

**実際の Chrome から繋がる。** [sample/](sample/) の Next.js ページで、データグラム・
双方向ストリーム・単方向ストリームの 3 経路すべてを確認している。

### 意図的に実装していないもの

**QPACK の動的テーブル。** `QPACK_MAX_TABLE_CAPACITY: 0` と
`QPACK_BLOCKED_STREAMS: 0` を明示的に通知するので、相手も使えない
(RFC 9204 §3.2.2)。これは仕様準拠の構成であり、相互運用の制限ではない。

動かさない理由は費用対効果。動的テーブルの価値は、同じヘッダが多数のリクエストで
繰り返されるときにそれを償却することにある。WebTransport では拡張 CONNECT の
ヘッダはセッションにつき 1 回しか送らないので、償却する相手がいない。一方で実装は
Required Insert Count と Base の符号化、ブロックされたストリームの扱いを含み、
誤るとヘッダが黙って壊れる。得るものと釣り合わない。

ヘッダは静的テーブル参照とハフマンで十分に縮む。

### 既定のタイムアウト

quinn の既定はアイドルタイムアウト 30 秒・生存確認なしで、無通信のセッションは
30 秒で切れる。WebTransport は張りっぱなしが普通なので、本クレートは生存確認を
10 秒間隔で有効にしている。変えたい場合は `with_tls_and_transport` /
`bind_with_tls_and_transport` に `quinn::TransportConfig` を渡す。

---

## テスト

```bash
cargo test
```

215 テスト (単体 169 + 結合 42 + doc 4)。結合テストは 3 系統ある。

`cargo audit` を [.github/workflows/audit.yml](.github/workflows/audit.yml) で
週次と push のたびに回す。依存を更新していなくても勧告のほうが後から出るので、
push のときだけでは動きの止まった時期に気づけない。

**[tests/web_transport_sessions.rs](tests/web_transport_sessions.rs)** — クライアントを
**手書きの quinn サーバ**と突き合わせる。HTTP/3 のフレーム組み立てをクライアントと
別経路で書いてあるので、仕様の取り違えが両側で相殺されない。拒否経路も確認する。

- SETTINGS に WebTransport を出さないサーバ
- 拡張 CONNECT を 404 で拒否するサーバ
- 信頼していない証明書を出すサーバ
- GOAWAY を送るサーバ (以後セッションを開かないこと)
- 知らない型の単方向ストリームを開くサーバ (`STOP_SENDING` で手放すこと)

**[tests/client_server_sessions.rs](tests/client_server_sessions.rs)** — 本クレートの
サーバと本クレートのクライアントを突き合わせる。片方だけでは見えない対称性を見る。

- サーバが開いたストリームをクライアントが受け取れるか (逆も)
- 拒否がクライアント側で `ConnectError` として見えるか
- 生存確認が実際に接続を保つか (アイドル 1 秒設定で 2.5 秒放置)
- 1 接続に 3 本のセッションを載せ、それぞれ独立に動くか
- あるセッション宛のデータグラムとストリームが別のセッションに漏れないか
- 相手が通知したセッション数の上限を超えないか
- **相手が去ったときに受信が終わるか。** セッションを閉じられた場合と、接続ごと
  消えた場合の両方。終わらないと、応用が書く受信ループがセッションごとに残る
- **`Arc<Session>` から閉じられるか。** 受信を待たせたまま別のタスクから閉じ、
  待っていた側も畳まれること。二重に閉じてもカプセルが 1 度しか出ないこと
- **GOAWAY の後に新しいセッションを開けないか。** 何度送っても識別子が増えないこと、
  クライアント側は 0 (プッシュ ID) を出すこと
- **終了予告がセッションを終わらせないこと。** 予告のあとも通信でき、その後の
  終了カプセルもきちんと読めること

**[tests/browser_shaped_requests.rs](tests/browser_shaped_requests.rs)** — **手書きの
ブラウザ相当クライアント**を本クレートのサーバにぶつける。自前クライアントが選ばない
符号化を投げるのが狙い。SETTINGS と符号化は Chromium 141 の実測を写してある。

- 値も名前もハフマン符号化した拡張 CONNECT
- `origin` を静的テーブルの索引 90 で送る (リテラルではない)
- 本クレートが名前を知らない静的索引を混ぜる (読み飛ばせること)
- ブラウザが出さない設定を**出さない** (`ENABLE_CONNECT_PROTOCOL` など)
- GREASE の SETTINGS 識別子と単方向ストリーム型
- 通知した上限を無視してセッションを開く (サーバが 429 で断ること)
- GOAWAY の後に要求を出す (`H3_REQUEST_REJECTED` で流されること)

### 本物のブラウザで確かめる

手書きの相当品は、こちらの思い込みをそのまま写してしまう。[sample/](sample/) に
Next.js のページがあり、実際の Chrome から繋いで 3 経路すべての折り返しを確認できる。

```bash
cargo run --example browser_echo
```

```bash
npm --prefix sample run dev
```

データグラム・双方向・単方向の往復、1 MiB の往復、サーバ発ストリーム、拒否される
経路、切断まで押せる。これを通すまでに不具合が 5 つ出た。いずれも自前同士では
表に出ない。内訳と、ブラウザからは確かめられないことは
[sample/README.md](sample/README.md) にある。

### ハフマン符号表の検証

RFC 7541 Appendix B の 257 エントリは手で写すと必ず間違う。表には符号長と符号の
両方を持たせ、**符号長だけから正典的ハフマンの手順で符号を導出し、全 257 件が
表の符号と一致すること**をテストで固定してある。これは記号と符号長の入れ替わりも
検出する。Kraft 等式は符号が完全かしか見ないので、それだけでは足りない。

加えて RFC 7541 Appendix C の 4 つのベクタを符号化・復号の両方向で確認し、
§5.2 の 3 つの拒否条件 (8 ビット以上のパディング、全 1 でないパディング、
EOS の出現) もそれぞれ試験している。

```bash
cargo clippy --all-targets
```

警告ゼロ。

---

## ドキュメント

```bash
cargo doc --no-deps --open
```

内部の作りまで見るなら `--document-private-items` を足す。DDD の層ごとにモジュール
説明を置いてあるので、`domain` から読むと状態遷移が追いやすい。

診断の設定は [Cargo.toml](Cargo.toml) の `[lints.rustdoc]` にまとめてある。
**リンク切れと壊れたコード例は `deny`。** 項目の名前を変えたときに説明文の参照が
取り残されると、そこでビルドが落ちる。警告のままにすると出力を見ない限り気づけず、
公開されたドキュメントの中でだけリンクが死ぬ。

説明文の中のコード例は `cargo test --doc` の対象。`no_run` は「型は合うが実行は
しない」の意味で、ソケットを開く例に付けている。コンパイルは通るので、API を
変えれば例も一緒に落ちる。

`master` への push で [.github/workflows/docs.yml](.github/workflows/docs.yml) が
生成して GitHub Pages へ公開する。使う前にリポジトリの Settings → Pages → Source を
"GitHub Actions" にすること。既定の "Deploy from a branch" のままだと、成果物は
公開されず、失敗もしない。

---

## ライセンス

MIT または Apache-2.0 のデュアルライセンス。
