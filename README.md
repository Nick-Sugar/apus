# rustport

依存ライブラリゼロの WebTransport (HTTP/3 over QUIC) 実装。トランスポートは
`std::net::UdpSocket` だけを使う。

```toml
[dependencies]
rustport = "0.1"
```

`Cargo.toml` の `[dependencies]` は空。`unsafe` も使わない (`unsafe_code = "forbid"`)。

---

## 準拠仕様

| 仕様 | 内容 | 実装状況 |
|------|------|----------|
| RFC 8446 | TLS 1.3 | 鍵スケジュール・ハンドシェイクメッセージ・クライアント |
| RFC 9000 | QUIC トランスポート | ワイヤフォーマット・状態機械・フロー制御 |
| RFC 9001 | QUIC で使用する TLS | パケット保護・鍵導出・ヘッダ保護 |
| RFC 9002 | 損失検知と輻輳制御 | RTT 推定・PTO・NewReno |
| RFC 9114 | HTTP/3 | フレーム・ストリーム型・SETTINGS |
| RFC 9204 | QPACK | 静的テーブル参照とリテラル (動的テーブルなし) |
| RFC 9220 | HTTP/3 の拡張 CONNECT | `:protocol` 疑似ヘッダ |
| RFC 9221 | QUIC DATAGRAM 拡張 | DATAGRAM フレーム |
| RFC 9297 | HTTP Datagrams と Capsule Protocol | カプセル・クォータストリーム ID |
| draft-ietf-webtrans-http3 | WebTransport over HTTP/3 | セッション・ストリーム多重化・終了 |
| W3C WebTransport | ブラウザ API のセマンティクス | `Session` の API 形状 |

---

## いま動くもの / まだ動かないもの

### 動くもの

- **TLS 1.3 クライアントハンドシェイク** — ClientHello から 1-RTT 鍵の導出まで。
  鍵スケジュールは RFC 8448 の固定値と一致、握手全体は独立実装のサーバ側と
  同じ秘密に到達することを結合テストで確認済み。
- **QUIC パケット保護の全経路** — 鍵導出、AEAD、ヘッダ保護、パケット番号の切り詰めと復元。
  RFC 9001 Appendix A のテストベクタ (Initial 秘密、鍵、IV、ヘッダ保護マスク、
  Retry 完全性タグ) と一致することを確認済み。
- **暗号プリミティブ** — SHA-256、HMAC、HKDF、AES-128/256、AES-GCM、GHASH、
  ChaCha20、Poly1305、ChaCha20-Poly1305、X25519。すべて RFC のテストベクタで検証済み。
- **ワイヤフォーマット** — QUIC の全フレーム、パケットヘッダ、トランスポートパラメータ、
  HTTP/3 フレーム、QPACK、カプセル。符号化・復号とも。
- **WebTransport のセマンティクス** — 拡張 CONNECT の組み立て、SETTINGS 交渉、
  データグラム、ストリーム多重化、セッション終了。
- **UDP 送受信** — `std::net::UdpSocket` 越しの実パケット送受信。

### まだ動かないもの

- **証明書と署名の検証**。ハンドシェイクは
  [`ServerVerifier`](src/infrastructure/tls/verifiers.rs) を通して検証を委ねるが、
  その実装がまだない。必要なのは X.509 の DER パースと、ECDSA P-256 / RSA-PSS /
  Ed25519 の署名検証。**これがない状態で公開ネットワークのサーバへ接続してはならない。**
  ローカルのテストサーバ向けに `dangerous-no-verification` フィーチャで
  無検証の実装を有効にできる (既定では無効)。
- **サーバ側のハンドシェイク**。署名生成が未実装のため。
- **HelloRetryRequest**。X25519 しか提示しないため通常は送られてこないが、
  受け取った場合はエラーになる。
- **QPACK のハフマン復号**。送信は常に非ハフマン (仕様上許される)。受信側は静的テーブル
  参照と非ハフマンリテラルのみ読める。応答の `:status` は通常静的テーブル参照で来るため
  実用上は動くが、任意のヘッダを読むには足りない。
- **0-RTT、経路移行、ステートレスリセット、サーバプッシュ**。

### セキュリティ上の注意

暗号プリミティブは依存ゼロの要件を満たすために自前実装している。**第三者による監査を
受けていない**。定数時間性を保証しているのは AEAD のタグ比較のみ。本番環境の対外通信に
そのまま用いないこと。

Windows では OS の CSPRNG を呼ぶのに `unsafe` が要るため、
[`infrastructure::entropies::SystemEntropy`](src/infrastructure/entropies.rs) は
`RandomState` ベースのフォールバックを使う。本番では `EntropySource` を自前実装して
`BCryptGenRandom` を呼ぶこと。

---

## アーキテクチャ

```
presentation    公開 API。W3C WebTransport のセマンティクスを Rust 型で表現する。
     ↓
application     ユースケース。ポート (trait) 越しに I/O を駆動する。
     ↓
domain          純粋なドメイン。I/O もアロケーションも持たない。
     ↑
infrastructure  ポートの実装。std::net、暗号、ワイヤフォーマットのコーデック。
```

依存の向きは常に `domain` へ向かう。`domain` は他のどのレイヤも参照しない。

```
src/
├── domain/                      I/O を持たない純粋なドメイン
│   ├── values/                  値オブジェクト (VarInt, ConnectionId, StreamId, ...)
│   ├── entities/                状態機械 (Connection, Stream, Session) と台帳
│   ├── services/                フロー制御・輻輳制御・RTT 推定
│   └── errors.rs                すべて Copy。Box<dyn Error> を使わない
├── application/
│   ├── ports/                   clocks / entropies / sockets / handshakes
│   └── use_cases/               1 モジュール 1 ユースケース
├── infrastructure/
│   ├── codecs/                  ゼロコピーのワイヤフォーマット
│   ├── crypto/                  自前実装の暗号プリミティブ
│   ├── tls/                     TLS 1.3 (鍵スケジュール・メッセージ・クライアント)
│   ├── sockets/                 std::net::UdpSocket アダプタ
│   ├── clocks.rs                std::time::Instant アダプタ
│   └── entropies.rs             OS エントロピーアダプタ
└── presentation/                Endpoint と Session
```

---

## 設計方針

### メモリ

- **ゼロコピー復号**。フレーム・ヘッダ・カプセルは入力バッファを借用する
  (`Frame<'a>`, `AckFrame<'a>` など)。ACK レンジも展開せず、必要時に走査する。
- **ヒープを使わない**。コネクション ID・鍵・ノンス・IV は固定長配列。ストリーム台帳は
  ハッシュマップではなくソート済み `Vec` の二分探索 (WebTransport の典型的な同時
  ストリーム数では連続領域の方がメモリもキャッシュも有利)。
- **バッファは呼び出し側が用意する**。符号化も暗号化も渡されたスライスの中で完結する。
- `Endpoint` の送信バッファは 1350 バイトの固定長インライン配列。
- リリースプロファイルは `opt-level = "z"`, `lto = true`, `codegen-units = 1`。

### 命名

- 関数は `snake_case` で **動詞から始める**。
  - 例: `decode_frame`, `write_datagram_payload`, `measure_encoded_len`, `verify_tags`
  - Rust の標準変換接頭辞 (`from_` / `to_` / `into_` / `as_`) は例外として維持する。
    `From` / `Into` / `AsRef` トレイトの規約であり、外すと API が読みにくくなるため。
- モジュール (フィーチャ) 名は **複数形** を基本にする。
  - 例: `var_ints`, `connection_ids`, `packets`, `frames`, `capsules`, `open_sessions`

### 分割の目安

以下に当てはまったら関数を割る。

- 関数名に `and` が複数入る
- ネストが 3 段を超える
- 50 行を大きく超える
- 複数の異なる副作用を直接扱う
- 関数名だけでは目的を説明できない

例: `decode_frame` は型 ID で分岐するだけで、各フレームの本体は
`decode_ack` / `decode_stream` / `decode_new_connection_id` などに分かれている。

---

## 使い方

### QUIC パケットを保護して送る

```rust
use rustport::domain::values::connection_ids::ConnectionId;
use rustport::infrastructure::codecs::frames::Frame;
use rustport::infrastructure::crypto::aeads::AeadAlgorithm;
use rustport::infrastructure::crypto::packet_keys::{PacketKeys, derive_initial_secrets};
use rustport::infrastructure::sockets::UdpDatagramSocket;
use rustport::presentation::Endpoint;

let secrets = derive_initial_secrets(&[0x83, 0x94, 0xc8, 0xf0])?;
let send_keys = PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client)?;
let receive_keys = PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.server)?;

let socket = UdpDatagramSocket::bind("0.0.0.0:0".parse()?)?;
let mut endpoint = Endpoint::new(
    socket,
    "127.0.0.1:4433".parse()?,
    ConnectionId::try_from_slice(&[1, 2, 3, 4])?,
    ConnectionId::try_from_slice(&[5, 6, 7, 8])?,
    send_keys,
    receive_keys,
);

// Initial パケットは自動で 1200 バイトまでパディングされる。
endpoint.send_initial(&[Frame::Crypto { offset: 0, data: b"client hello" }], &[])?;
```

### WebTransport セッションを組み立てる

```rust
use rustport::domain::values::stream_ids::StreamId;
use rustport::infrastructure::codecs::buffers::Writer;
use rustport::{Session, SessionConfig};

let config = SessionConfig::new("example.com:4433", "/echo")
    .with_origin("https://example.com");

// 制御ストリームへ送る SETTINGS
let mut buffer = [0u8; 128];
let mut writer = Writer::new(&mut buffer);
Session::write_settings(&config, &mut writer)?;

// CONNECT ストリームへ送る拡張 CONNECT
let mut request = [0u8; 512];
let mut writer = Writer::new(&mut request);
Session::write_connect(&config, &mut writer)?;

// 応答を受け取ってセッション確立
let mut session = Session::begin(StreamId::try_from_u64(0)?, peer_capabilities, 65_535)?;
session.record_response(response_block)?;

// データグラムを送る
let mut datagram = [0u8; 1200];
let len = session.write_datagram(b"hello", &mut datagram)?;
```

完全な流れは [`tests/web_transport_sessions.rs`](tests/web_transport_sessions.rs) を参照。
ループバック上で SETTINGS 交換 → 拡張 CONNECT → データグラム → セッション終了までを
実際のワイヤフォーマットでたどる。

### TLS 1.3 ハンドシェイクを回す

```rust
use rustport::application::ports::handshakes::{CryptoHandshake, EncryptionLevel};
use rustport::infrastructure::entropies::SystemEntropy;
use rustport::infrastructure::tls::{ClientConfig, ClientHandshake};

// ServerVerifier は自分で実装する。何を信頼するかはアプリケーションの判断。
let mut entropy = SystemEntropy::open();
let config = ClientConfig::new_for_http3("example.com");
let mut handshake = ClientHandshake::start(&config, my_verifier, &mut entropy)?;

// ClientHello を CRYPTO フレームに載せて Initial パケットで送る。
let mut buffer = [0u8; 2048];
let len = handshake.write_handshake_data(EncryptionLevel::Initial, &mut buffer)?;

// 受信した CRYPTO データを渡すと、使えるようになった鍵が返る。
let progress = handshake.read_handshake_data(EncryptionLevel::Initial, server_crypto)?;
if let Some((level, secrets)) = progress.secrets {
    let keys = PacketKeys::derive(secrets.algorithm, &secrets.local)?;
    // endpoint.adopt_keys(...) で差し替える
}
```

[`tests/tls_handshakes.rs`](tests/tls_handshakes.rs) にサーバ側を含む完全な 1 往復がある。

---

## テスト

```bash
cargo test
```

344 テスト (単体 338 + 結合 6)。うち RFC のテストベクタと突き合わせているもの:

| 対象 | 出典 |
|------|------|
| SHA-256 | FIPS 180-4 |
| HMAC-SHA256 | RFC 4231 |
| HKDF | RFC 5869 |
| AES-128 / AES-256 | FIPS 197 Appendix C |
| AES-GCM / GHASH | NIST GCM 仕様のテストケース |
| ChaCha20 | RFC 8439 §2.3.2, §2.4.2 |
| Poly1305 | RFC 8439 §2.5.2, Appendix A.3 |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2 |
| X25519 | RFC 7748 §5.2, §6.1 |
| 可変長整数 | RFC 9000 Appendix A.1 |
| パケット番号の復元 | RFC 9000 Appendix A.3 |
| QUIC Initial 秘密・鍵・IV・ヘッダ保護鍵 | RFC 9001 Appendix A.1 |
| ヘッダ保護マスクの適用 | RFC 9001 Appendix A.2 |
| Retry 完全性タグ | RFC 9001 Appendix A.4 |
| TLS 1.3 Early Secret と derived | RFC 8448 §3 |
| HelloRetryRequest の random | RFC 8446 §4.1.3 |

TLS ハンドシェイク全体は、テスト内に独立実装したサーバ側と突き合わせる。両者が
同じ握手秘密・アプリケーション秘密に到達し、互いの Finished を検証できることを
確認している。自前の符号化器と復号器を往復させるだけでは、仕様の解釈が一貫して
間違っていても通ってしまうため。

```bash
cargo clippy --all-targets --all-features
```

警告ゼロ。

---

## ライセンス

MIT または Apache-2.0 のデュアルライセンス。
