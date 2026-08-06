# CLAUDE.md

`rustport` — quinn と rustls の上に載せる WebTransport (HTTP/3 over QUIC) クライアント。

## 責務の境界

自前で書くのは **quinn より上だけ**。

| 層 | 担当 | 触らない |
|----|------|----------|
| QUIC トランスポート、損失回復、輻輳制御、パケット保護 | quinn | ✓ |
| TLS 1.3、X.509 検証、暗号プリミティブ | rustls | ✓ |
| HTTP/3、QPACK、Capsule、WebTransport | 本クレート | |

QUIC のパケットやフレーム、TLS の鍵スケジュール、証明書の DER を自前で書き始めたら
それは境界を越えている。quinn か rustls に同じものがあるはず。

## 絶対に守る制約

1. **`unsafe` を書かない。** `Cargo.toml` で `unsafe_code = "forbid"` を指定している。
2. **依存の向きは `domain` へ。** `domain` は quinn も rustls も知らない。
   知らないままにしておくことで、ソケットなしで状態遷移を試験できる。
3. **rustls の機能フラグを quinn と揃える。** どちらも `ring` のみ。食い違うと
   プロセス既定の暗号プロバイダが決まらず、実行時まで問題が出ない。

## 命名規約

- 関数は `snake_case` で **動詞から始める**: `decode_frame`, `write_datagram_payload`,
  `measure_datagram_capacity`。
- 例外: Rust の標準変換接頭辞 `from_` / `to_` / `into_` / `as_` は維持する
  (`From` / `Into` / `AsRef` トレイトの規約)。
- モジュール名は **複数形**: `var_ints`, `capsules`, `open_sessions`。

## 関数を分割する目安

- 関数名に `and` が複数入る
- ネストが 3 段を超える
- 50 行を大きく超える
- 複数の異なる副作用を直接扱う
- 関数名だけでは目的を説明できない

## メモリ方針

- 復号はゼロコピー。`Http3Frame<'a>` のように入力バッファを借用する。
- **相手が長さを決める確保には必ず上限を置く。** フレームは `MAX_FRAME_LEN` (1 MiB)、
  CONNECT ストリームは `MAX_CLOSE_CAPSULE_LEN` (4 KiB)。上限がないと、申告した
  だけでこちらのメモリを消費させられる。
- I/O バッファは呼び出し側が用意する。コーデック内で確保しない。

## テストの書き方

- テスト関数名も動詞始まりの `snake_case`。何を検証しているかを文で表す。
- **プロトコル定数は仕様書か IANA レジストリで確認する。** 記憶で書かない。
  実際に HTTP/3 のエラーコードを 3 つ取り違えていた (`H3_SETTINGS_ERROR` は
  0x0109 で 0x0108 ではない)。値をテストで固定してある。
- **大きな表は要約を通すと壊れる。** RFC 7541 Appendix B の 257 行を Web 取得で
  読ませたら、重複と欠落が混じった。表を入れるときは、**その表自身の中に冗長性を
  持たせて検証できる形**にする。ハフマン表は符号長と符号の両方を持ち、長さから
  符号を導出して照合している。片方だけでは入れ替わりを検出できない。
- 結合テストのサーバ側は quinn を直接叩いて書く。クライアントと同じコードを
  使うと、仕様の取り違えが両側で相殺されて検出できない。
- 各モジュール末尾の `#[cfg(test)] mod tests` に置く。結合テストのみ `tests/`。

## 環境の落とし穴

- **PowerShell で `.rs` を書き換えない。** PS 5.1 の `Get-Content` / `Set-Content` は
  既定が ANSI で、日本語コメントを含むファイルを壊す。編集は Edit / Write ツールで
  行う。
- quinn の `Endpoint` は tokio ランタイムの中でしか作れない。エンドポイントを開く
  テストは `#[tokio::test]` にする。

## 現在の実装状況

完了:
- HTTP/3 フレーム、QPACK (静的テーブル)、Capsule のコーデック
- quinn 上の HTTP/3 駆動 (制御ストリーム、SETTINGS 交渉、拡張 CONNECT)
- WebTransport セッション、データグラム、双方向・単方向ストリーム、終了カプセル
- クライアントとサーバの両方
- 手書き quinn サーバとの結合テスト、および自前クライアント × 自前サーバの結合テスト

- QPACK のハフマン符号 (符号化・復号とも)、ブラウザ形状のリクエストの受理

未完了 (優先度順):
1. **1 接続で複数セッション** — `SessionRegistry` はドメイン層にあるが未配線。
2. **解釈しないストリームの解放** — `Session::accept_uni` が WebTransport 以外の
   単方向ストリームを溜め続ける。
3. **GOAWAY** — 相手の制御ストリームを SETTINGS 以降読んでいない。
4. **QPACK の動的テーブル** — 現状は容量 0 を通知して使わせない。圧縮率の問題で、
   相互運用の問題ではない。

## quinn を使うときの落とし穴

- **`quinn::Connection` は最後のハンドルが落ちた時点で接続を閉じる。** セッションや
  リクエストを表す型が接続を所有している場合、それを捨てると相手から見て通信障害に
  なる。`IncomingSession::reject` が接続を戻り値で返すのはこのため。
- **既定値をそのまま使わない。** アイドルタイムアウト 30 秒・生存確認なし・
  相手が開けるストリーム 0 本。WebTransport にはどれも合わない。
  `build_transport_config` で上書きしている。
- **応答を書いてすぐ接続を閉じない。** 書き込みが飛ぶ前に CONNECTION_CLOSE が
  届くことがある。閉じる前に相手が読み終えるのを待つ。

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
