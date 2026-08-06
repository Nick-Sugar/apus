# rustport

WebTransport (HTTP/3 over QUIC) のクライアント。QUIC は [quinn](https://github.com/quinn-rs/quinn)、
TLS と証明書検証は [rustls](https://github.com/rustls/rustls) に委ね、本クレートは
その上の層を担う。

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

セッションの確立、データグラム、双方向・単方向ストリーム、終了カプセル。
本物の quinn サーバに対する結合テストで全経路を確認している。

### まだ動かないもの

- **サーバ側。** 現状はクライアントのみ。quinn の `Endpoint::server` の上に同じ層を
  積めば動くが、まだ書いていない。
- **QPACK の動的テーブルとハフマン復号。** 送信は静的テーブル参照とリテラルのみ、
  受信はハフマン符号化された文字列を [`CodecError::UnsupportedHuffman`] で拒否する。
  応答の `:status` は通常静的テーブル参照で来るため実用上は動くが、任意のヘッダを
  読むには足りない。
- **複数セッションの多重化。** 1 接続 1 セッション。ドメイン層に
  `SessionRegistry` はあるが、presentation 層がまだ使っていない。
- **サーバから開かれたストリームの取りこぼし。** `Session::accept_uni` は
  WebTransport 以外の単方向ストリームを保持し続ける。QPACK ストリームを解釈しない
  ための措置だが、解放されない。

---

## テスト

```bash
cargo test
```

126 テスト (単体 117 + 結合 8 + doc 1)。

結合テストは自己署名証明書を持つ本物の quinn サーバをループバックに立て、TLS
ハンドシェイクから終了カプセルまでを通す。サーバ側の HTTP/3 フレーム組み立ては
クライアントと別経路で書いてある。同じコードを使うと「自分の解釈どうしで辻褄が
合っているだけ」になり、仕様の取り違えを検出できないため。

拒否経路も個別に確認している。

- SETTINGS に WebTransport を出さないサーバ
- 拡張 CONNECT を 404 で拒否するサーバ
- 信頼していない証明書を出すサーバ

```bash
cargo clippy --all-targets
```

警告ゼロ。

---

## ライセンス

MIT または Apache-2.0 のデュアルライセンス。
