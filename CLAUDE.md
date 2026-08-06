# CLAUDE.md

`rustport` — 依存ゼロの WebTransport (HTTP/3 over QUIC) 実装。

## 絶対に守る制約

1. **依存クレートを追加しない。** `Cargo.toml` の `[dependencies]` は空に保つ。
   トランスポートは `std::net::UdpSocket` のみ。
2. **`unsafe` を書かない。** `Cargo.toml` で `unsafe_code = "forbid"` を指定している。
3. **依存の向きは `domain` へ。** `domain` は他のどのレイヤも参照しない。
   `infrastructure` は `application` を参照しない (ポートの trait 定義を除く)。

## 命名規約

- 関数は `snake_case` で **動詞から始める**: `decode_frame`, `measure_encoded_len`,
  `verify_tags`, `write_datagram_payload`。
- 例外: Rust の標準変換接頭辞 `from_` / `to_` / `into_` / `as_` は維持する
  (`From` / `Into` / `AsRef` トレイトの規約)。
- モジュール名は **複数形**: `var_ints`, `packets`, `frames`, `open_sessions`。

## 関数を分割する目安

- 関数名に `and` が複数入る
- ネストが 3 段を超える
- 50 行を大きく超える
- 複数の異なる副作用を直接扱う
- 関数名だけでは目的を説明できない

## メモリ方針

- 復号はゼロコピー。`Frame<'a>` のように入力バッファを借用する。
- 固定長データ (コネクション ID、鍵、ノンス) は配列。`Vec` を使わない。
- 集合はソート済み `Vec` + 二分探索 (`StreamRegistry`, `SessionRegistry`)。
  ハッシュマップは使わない。
- I/O バッファは呼び出し側が用意する。ライブラリ内で確保しない。

## レイヤの責務

| ディレクトリ | 責務 | 依存してよいもの |
|--------------|------|------------------|
| `domain/` | プロトコルの意味・状態遷移・計算 | `core`, `alloc` 相当のみ |
| `application/ports/` | 外界に要求する能力の trait 宣言 | `domain` |
| `application/use_cases/` | ドメインを組み合わせたユースケース | `domain`, `ports`, `infrastructure::codecs`, `infrastructure::crypto` |
| `infrastructure/` | ポートの実装、ワイヤフォーマット、暗号、TLS | `domain`, `std` |
| `presentation/` | 公開 API | すべて |

## テストの書き方

- テスト関数名も動詞始まりの `snake_case`。何を検証しているかを文で表す:
  `rejects_a_second_fin_at_a_different_offset`,
  `matches_the_rfc_9001_client_initial_keys`。
- 暗号とワイヤフォーマットは **必ず RFC のテストベクタと突き合わせる**。
  自前実装同士のラウンドトリップだけでは相互運用性を保証できない。
- 各モジュール末尾の `#[cfg(test)] mod tests` に置く。結合テストのみ `tests/`。

## 現在の実装状況

完了:
- 暗号プリミティブ一式 (RFC ベクタ検証済み)
- QUIC / HTTP/3 / QPACK / Capsule の全ワイヤフォーマット
- QUIC パケット保護の送受信全経路
- ドメインの状態機械とフロー制御・輻輳制御
- WebTransport のセッション・データグラム・ストリーム多重化
- TLS 1.3 クライアントハンドシェイク (鍵スケジュール・メッセージ・状態機械)

未完了 (優先度順):
1. **証明書と署名の検証** — `infrastructure/tls/verifiers.rs` の `ServerVerifier`
   を実装する。必要なのは X.509 の DER パース、名前照合、有効期限確認、チェーン構築と、
   ECDSA P-256 / RSA-PSS / Ed25519 の署名検証。**これがないと中間者攻撃を検出できない。**
   署名検証には P-256 の体演算と点演算、RSA には多倍長のべき剰余が要る。
2. **サーバ側ハンドシェイク** — 署名生成が前提なので 1 の後。
3. **QPACK のハフマン復号** — RFC 7541 Appendix B の符号表が要る。
   現状は `CodecError::UnsupportedHuffman` を返す。
4. **ストリームの再組み立てバッファ** — 順序が入れ替わった STREAM フレームの結合。
5. HelloRetryRequest、0-RTT、経路移行、ステートレスリセット。

## よく使うコマンド

```bash
cargo test
```

```bash
cargo clippy --all-targets
```

```bash
cargo build --release
```
