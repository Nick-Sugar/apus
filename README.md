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

    let mut session = client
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

    while let Some(incoming) = server.accept().await {
        let incoming = incoming?;

        // 受け入れる前に `:path` や `origin` を見て判断できる。
        // 誰を通すかはライブラリが決めることではない。
        if incoming.peek_request().path != "/echo" {
            incoming.reject_and_close(404).await?;
            continue;
        }

        let session = incoming.accept().await?;
        tokio::spawn(async move {
            while let Ok(payload) = session.read_datagram().await {
                let _ = session.send_datagram(&payload);
            }
        });
    }
    Ok(())
}
```

`IncomingSession` は `accept` か `reject` のどちらかを必ず呼ぶこと。どちらも
呼ばずに捨てると、クライアントは応答を待ったままアイドルタイムアウトを迎える。

`reject` は QUIC 接続を戻り値として返す。quinn は最後の `Connection` ハンドルが
落ちた時点で接続を閉じるので、これを捨てるとクライアントが応答を読む前に切れ、
拒否ではなく通信障害として見える。接続ごと終わらせてよければ `reject_and_close`
を使う。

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
│   ├── codecs/            HTTP/3 フレーム、QPACK、Capsule (すべてゼロコピー)
│   ├── http3/             quinn のストリーム上で HTTP/3 を駆動する
│   └── transports/        rustls 設定と QUIC 接続の確立
└── presentation/          WebTransportClient, Session, SendStream, RecvStream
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

### まだ動かないもの

- **QPACK の動的テーブル。** `QPACK_MAX_TABLE_CAPACITY` を通知しないので既定の 0 に
  なり、相手も使えない (RFC 9204 §3.2.2)。ヘッダは静的テーブル参照とハフマンだけで
  圧縮される。
- **複数セッションの多重化。** 1 接続 1 セッション。ドメイン層に
  `SessionRegistry` はあるが、presentation 層がまだ使っていない。
- **解釈しないストリームの解放。** `Session::accept_uni` は WebTransport 以外の
  単方向ストリームを保持し続ける。落とすと `STOP_SENDING` が飛んで相手が接続を
  切るための措置だが、解放もされない。
- **GOAWAY。** 相手の制御ストリームは SETTINGS を読んだ後は読まない。サーバが
  GOAWAY を送っても気づかない。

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

175 テスト (単体 151 + 結合 22 + doc 2)。結合テストは 3 系統ある。

**[tests/web_transport_sessions.rs](tests/web_transport_sessions.rs)** — クライアントを
**手書きの quinn サーバ**と突き合わせる。HTTP/3 のフレーム組み立てをクライアントと
別経路で書いてあるので、仕様の取り違えが両側で相殺されない。拒否経路も確認する。

- SETTINGS に WebTransport を出さないサーバ
- 拡張 CONNECT を 404 で拒否するサーバ
- 信頼していない証明書を出すサーバ

**[tests/client_server_sessions.rs](tests/client_server_sessions.rs)** — 本クレートの
サーバと本クレートのクライアントを突き合わせる。片方だけでは見えない対称性を見る。

- サーバが開いたストリームをクライアントが受け取れるか (逆も)
- 拒否がクライアント側で `ConnectError` として見えるか
- 生存確認が実際に接続を保つか (アイドル 1 秒設定で 2.5 秒放置)

**[tests/browser_shaped_requests.rs](tests/browser_shaped_requests.rs)** — **手書きの
ブラウザ相当クライアント**を本クレートのサーバにぶつける。自前クライアントが選ばない
符号化を投げるのが狙い。

- 値も名前もハフマン符号化した拡張 CONNECT
- GREASE の SETTINGS 識別子と単方向ストリーム型
- 本クレートが解釈しないヘッダ (`user-agent` など)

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

## ライセンス

MIT または Apache-2.0 のデュアルライセンス。
