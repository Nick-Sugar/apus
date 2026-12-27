# apus

WebTransport (HTTP/3 over QUIC) のクライアントとサーバ。QUIC は
[quinn](https://github.com/quinn-rs/quinn)、TLS と証明書検証は
[rustls](https://github.com/rustls/rustls) に委ね、本クレートはその上の層を担う。

```toml
[dependencies]
apus = "0.2"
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
| draft-ietf-webtrans-http3-17 | WebTransport over HTTP/3 (Internet-Draft) |
| W3C WebTransport | ブラウザ API のセマンティクス |

---

## 使い方

### クライアント

```rust
use apus::{SessionConfig, WebTransportClient};

#[tokio::main]
async fn main() -> apus::Result<()> {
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
use apus::WebTransportServer;

#[tokio::main]
async fn main() -> apus::Result<()> {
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

`:authority` も同じ。本クレートは SNI とも証明書とも突き合わせないので、
仮想ホストで振り分けるなら自分の名前の一覧と照合すること。照合しないと、
1 つの証明書で受けている別のホスト向けの経路へ入り込める。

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

**載せられるのは、相手がセッション単位のフロー制御を宣言したときだけ。**
draft-ietf-webtrans-http3-16 §5.1 は、フロー制御が無効なら 2 本目を開くことも
受けることも禁じる。本クレートは常に `SETTINGS_WT_INITIAL_*` を出して宣言するので、
自前のクライアントとサーバの間では載せられる。宣言しない相手 (実測した Chromium
141・156 がそう) とは 1 本まで — クライアントは 2 本目を送らずに
`Error::WouldExceedSessionLimit` で失敗し、サーバは 2 本目の CONNECT を
`H3_REQUEST_REJECTED` でリセットする。

フロー制御が有効なら、セッションごとに本数とデータ量の上限が掛かる
(`WT_MAX_STREAMS` / `WT_MAX_DATA`)。`open_bi` / `open_uni` / `write_all` は枠が
空くまで待ち (背圧なので期限は置かない)、読んだぶんだけ相手の枠を広げる。
上限を破った相手のセッションは `WT_FLOW_CONTROL_ERROR` で閉じる。

### アプリケーションプロトコルの交渉

draft-ietf-webtrans-http3-16 §3.3 の `WT-Available-Protocols` / `WT-Protocol`。
クライアントが優先順に提示し、サーバが 1 つ選ぶ。

```rust
// クライアント
let config = SessionConfig::new("example.com:4433", "/chat").with_protocols(&["chat/2", "chat/1"]);
let session = client.connect(address, &config).await?;
assert!(session.peek_protocol().is_some());

// サーバ
let offered = &incoming.peek_request().available_protocols;
if offered.iter().any(|protocol| protocol == "chat/2") {
    let session = incoming.accept_with_protocol("chat/2").await?;
}
```

- 提示したのに選ばれなかった (欠落・読めない・一覧の外) クライアントは、CONNECT
  ストリームを `WT_ALPN_ERROR` (0x0817b3dd) でリセットして `Http3ErrorCode::AlpnError`
  を返す。提示したことを「交渉を必要とする」と見なしている。
- サーバは一覧に無い値を選べない。`accept_with_protocol` は何も書かずに失敗する。
- 提示が String 以外を含むなど Structured Field として読めなければ、仕様どおり
  フィールドごと無視し、`available_protocols` は空になる。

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

畳む単位が 2 つある。効く範囲が違う。

| したいこと | 使うもの | 効く範囲 |
|------------|----------|----------|
| このセッションだけ終わらせたい | `Session::send_drain` | セッション 1 本 |
| 接続全体を畳みたい | `WebTransportConnection::send_goaway` | 接続全体 |

**`WT_DRAIN_SESSION`** (draft-ietf-webtrans-http3-16 §4.7) はそのセッション 1 本に
しか効かない。同じ接続の他のセッションには何も起きない。

```rust
session.send_drain().await?;
// 相手側では
if session.is_draining() { /* 新しく増やすのをやめ、片付けてから close */ }
```

**`GOAWAY`** (RFC 9114 §5.2) は HTTP/3 接続全体の段階的終了。相手はこの接続で
新しい WebTransport セッションを開けなくなり、同じ相手と新しく張るには別の
HTTP/3 接続を開かなければならない (draft §4.7)。既にあるセッションへは
「接続の終了が始まった」という通知にもなる。

```rust
connection.send_goaway().await?;   // 1 段階目: 新しい要求を作るな
// 飛んでいる途中のものが届くのを待ってから
connection.send_goaway().await?;   // 2 段階目: 実際に処理する範囲
connection.close(0, b"bye");
```

RFC 9114 §5.2 の手順どおり、1 回目は取りうる最大値 (サーバ 2^62-4) を出す。
これは「新しい要求を作るな」とだけ伝える段で、2 回目で実際の範囲を通知する。
識別子は決して増えない — 増やすのは `H3_ID_ERROR` にあたる違反。クライアントが
出すのはプッシュ ID で、本クレートはプッシュを 1 つも受け取らないので 0 で確定。

通知した範囲より後の要求は応答を書かず `H3_REQUEST_REJECTED` で流す。RFC 9114
§4.1.1 の「拒否された要求は送らなかったものとして扱え、後で再試行できる」に
のせるため。受け取る側は `peek_goaway` で見え、以後 `open_session` は
`Error::Closed` を返す。

#### 仕様と実測を分ける

draft §4.7 は、GOAWAY でも `WT_DRAIN_SESSION` でも、その後に既にあるセッションを
**使い続けてよい (MAY)** としている。新しい WebTransport ストリームを開いてよいし、
データグラムを送ってよい。**MAY なので、続けないことも仕様の範囲内。**

実測した Chromium 141 は続けなかった。サーバから GOAWAY を送った直後、ブラウザは
双方向ストリームを開けなくなり、既にあるセッションごと終了した。識別子を最大値に
しても同じだったので、**識別子の値が原因ではない**。

したがって、1 本だけ畳むつもりで GOAWAY を使うと相手次第で結果が変わる。
1 本なら `send_drain` を使うこと。`sample/server/src/main.rs` は毎回予告を送っていて、
その状態で 7 経路すべてが通る。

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

let tls = apus::infrastructure::transports::build_tls_config(roots)?;
let client = WebTransportClient::with_tls(tls)?;
```

---

## アーキテクチャ

```
presentation    公開 API。W3C WebTransport のセマンティクスを Rust 型で表現する。
     ↓
application     ユースケース。送るべきバイト列を組み立てる。I/O は持たない。
     ↓          バイト列の形は infrastructure のコーデックを直接呼んで作る。
infrastructure  ワイヤフォーマットのコーデックと、quinn / rustls との境界。
     ↓
domain          セッションの状態遷移、フロー制御の勘定、値、エラー型。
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

DDD の層の分け方だけを借りている。`domain` は他の層を参照しない。状態遷移と
フロー制御 (`entities/`・`values/`) は quinn も rustls も知らないため、ソケットを
開かずに試験できる。例外は `errors.rs` で、元の原因を辿れるよう両者のエラーを包む。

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

複数セッションの多重化とセッション単位のフロー制御 (draft-16 §5)、GOAWAY の送受信、
解釈しないストリームの破棄、アプリケーションプロトコルの交渉にも対応済み。

**実際の Chrome から繋がる。** [sample/nextjs/](sample/nextjs/) の Next.js ページで、
データグラム・双方向ストリーム・単方向ストリームの 3 経路すべてを確認している。

**ブラウザ以外からも繋がる。** [sample/csharp/](sample/csharp/) の .NET クライアント
から、同じサーバへ同じ経路を通している (データグラムを除く)。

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

235 テスト (単体 185 + 結合 46 + doc 4)。結合テストは 3 系統ある。

WebTransport over HTTP/3 はまだ Internet-Draft なので、参照した版を明記している。
節番号も規範語も版で動くため、単に「draft」とは書かない。

### どの版に追従しているか

**ワイヤに出す SETTINGS は、実際のブラウザが読む版に合わせてある。** draft-17 とは
一致しない。一致させると今日のブラウザと通信できなくなる。

| 出しているもの | 由来 | draft-17 では |
|----------------|------|---------------|
| `ENABLE_WEBTRANSPORT` 0x2b603742 | draft-02 §3.1 | 別名の `SETTINGS_WT_ENABLED` 0x20b8933b (§9.2。-16 では 0x2c7cf000) |
| `WEBTRANSPORT_MAX_SESSIONS` 0xc671706a | -07〜-13 頃 | **無い。** §5.2 は 429 と `H3_REQUEST_REJECTED` で絞る |
| `WT_INITIAL_MAX_STREAMS_UNI` / `_BIDI` / `WT_INITIAL_MAX_DATA` 0x2b64 / 0x2b65 / 0x2b61 | draft-16 §5.5 | 同じ。ブラウザは出さないので、ブラウザ相手ではフロー制御は無効 |

実測した Chromium 141 が送るのは `ENABLE_WEBTRANSPORT` だけ。`SETTINGS_WT_ENABLED`
も `WEBTRANSPORT_MAX_SESSIONS` も送ってこない。なお本クレートのサーバは上限超過を
フロー制御が有効なら 429、無効なら `H3_REQUEST_REJECTED` で断るので、draft-16 §5.1・
§5.2 が求めるところは満たしている。

終了まわり (終了カプセル、終了予告、GOAWAY との関係) は draft-16 §6 / §4.7 と
一致している。カプセルの名前は -16 で `WT_CLOSE_SESSION` / `WT_DRAIN_SESSION` に
変わったが、値は同じ。公開名は改名だけのためには変えていない。

```bash
cargo audit
```

[.github/workflows/audit.yml](.github/workflows/audit.yml) が週次と push のたびに
回す。依存を更新していなくても勧告のほうが後から出るので、push のときだけでは
動きの止まった時期に気づけない。

**見るのは本クレートの依存グラフだけ。** CI/CD は本クレートの試験・ビルド・公開に
絞ってあり、[sample/nextjs/](sample/nextjs/) の npm 依存は見ていない。**そちらは
手で回すこと。**

```bash
npm --prefix sample/nextjs audit
```

`Cargo.lock` と違って `package-lock.json` は追跡してあるので、解決結果が固定
されている。勧告が出ても版を上げる誰かがいないと直らず、`next` は実際に認証迂回の
CVE を出したことがある系統。[.github/dependabot.yml](.github/dependabot.yml) にも
npm は入れていない — **検出する側から外した以上、更新だけ置かない。** 戻すなら
両方に足す。

### 抱えている勧告

**RUSTSEC-2026-0009** (`time` 0.3.45、スタック枯渇による DoS、修正は 0.3.47)。

**公開されるクレートには入らない。** `cargo tree -e no-dev -i time` は空で、経路は
dev-dependency だけ — 結合テストとサンプルの自己署名証明書を作る rcgen と、
[sample/server/src/main.rs](sample/server/src/main.rs) が証明書の有効期間を切るのに
使う直接の dev 依存。どちらも相手由来の入力を `time` に渡さない。

解決版が rustc 1.88 を要求するのに対し、このクレートの `rust-version` は 1.87 なので
いまは選べない。[.cargo/audit.toml](.cargo/audit.toml) に**外す条件つきで**記録して
ある。常に赤い CI は読まれなくなり、次の勧告を見落とすため。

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
- **GOAWAY の後に新しいセッションを開けないか。** 1 回目が最大値、2 回目で実際の
  範囲に絞られること、以後も増えないこと、クライアント側は 0 を出すこと
- **終了予告がセッションを終わらせないこと。** 予告のあとも通信でき、その後の
  終了カプセルもきちんと読めること
- **知らないカプセルを読み飛ばせるか。** 読み取り上限より大きい値のものを前後に
  挟んでも、その先の終了カプセルが読めること

**[tests/browser_shaped_requests.rs](tests/browser_shaped_requests.rs)** — **手書きの
ブラウザ相当クライアント**を本クレートのサーバにぶつける。自前クライアントが選ばない
符号化を投げるのが狙い。SETTINGS と符号化は Chromium 141 の実測を写してある。

- 値も名前もハフマン符号化した拡張 CONNECT
- `origin` を静的テーブルの索引 90 で送る (リテラルではない)
- 本クレートが符号化には使わない静的索引を混ぜる (読めること)
- ブラウザが出さない設定を**出さない** (`ENABLE_CONNECT_PROTOCOL` など)
- GREASE の SETTINGS 識別子と単方向ストリーム型
- 通知した上限を無視してセッションを開く (サーバが 429 で断ること)
- GOAWAY の後に要求を出す (`H3_REQUEST_REJECTED` で流されること)

### 別の実装で確かめる

手書きの相当品は、こちらの思い込みをそのまま写してしまう。[sample/](sample/) に
言語ごとの見本があり、どれも同じサーバに繋ぐ。

```bash
cargo run --manifest-path sample/server/Cargo.toml
```

**ブラウザ。** [sample/nextjs/](sample/nextjs/) の Next.js ページ。相手は Chromium で、
QUIC から WebTransport まで全部が独立実装。

```bash
npm --prefix sample/nextjs run dev
```

データグラム・双方向・単方向の往復、1 MiB の往復、サーバ発ストリーム、拒否される
経路、切断まで押せる。これを通すまでに不具合が 5 つ出た。いずれも自前同士では
表に出ない。内訳と、ブラウザからは確かめられないことは
[sample/nextjs/README.md](sample/nextjs/README.md) にある。

**ブラウザ以外。** [sample/csharp/](sample/csharp/) の .NET クライアント。QUIC と TLS
だけ msquic を借り、HTTP/3 から上は見本の中で組む。

```bash
dotnet run --project sample/csharp
```

ブラウザが出せない形の要求を出せる代わりに、**データグラムの経路は試せない** —
.NET の `System.Net.Quic` に QUIC データグラムの API が無い。承知の上で
`H3_DATAGRAM: 1` を出しているので、厳密にはあのクライアントは仕様を満たしていない
(RFC 9297 §2.1.1)。理由は [sample/csharp/README.md](sample/csharp/README.md) にある。

**トランスポートの相互運用はここでしか見ていない。** 結合テストは quinn 対 quinn、
ブラウザは Chromium、C# は msquic。3 つ目の QUIC 実装が入るのは C# だけ。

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

**公開するドキュメントは [docs.rs](https://docs.rs/apus) が作る。** crates.io へ
出せば自動で組まれるので、こちらから GitHub Pages へ出す workflow は置いていない。

代わりに、`[lints.rustdoc]` が実際に効くのは
[.github/workflows/ci.yml](.github/workflows/ci.yml) の `cargo doc` だけになった。
**docs.rs で落ちてもその版は取り消せない**ので、PR の時点で落とす。

---

## ライセンス

MIT または Apache-2.0 のデュアルライセンス。
