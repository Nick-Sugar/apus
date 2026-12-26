# CLAUDE.md

`apus` — quinn と rustls の上に載せる WebTransport (HTTP/3 over QUIC) クライアント。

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

### 復号器は生成した入力で叩く (#21)

相手が送るバイト列を解く関数 (フレーム、カプセル、QPACK、ハフマン、Structured
Fields、拡張 CONNECT) は、決め打ちの例だけでは足りない。2 段で叩いている。

- **性質テスト (proptest)。** 各モジュールの `mod tests` の末尾。「任意の入力で
  panic しない」「読めたら 1 つ以上進む」「符号化して戻せば元に戻る」。
  `cargo test` に入るので CI で毎回回る。
- **fuzz (cargo-fuzz、nightly)。** `fuzz/` の別 crate。同じ関数を、カバレッジを
  頼りに入力を育てながら長く回す。`docker/ci.sh` が 1 ターゲット 30 秒、
  長く回すなら DinD の `dev` で
  `cargo +nightly fuzz run qpack -- -max_total_time=600`。

**復号器を足したら両方に足す。** 往復の性質は「符号化器が書けるものは復号器が
読める」ことしか言わない。両方が同じ誤解をしていれば通るので、仕様との照合は
相変わらず決め打ちの例と手書きの相手の仕事。

### 独立実装と繋ぐ (`interop/`)

結合テストの相手は apus 自身か手書きの quinn で、どちらも本クレートと同じ読み方を
写しうる。`interop/` は HTTP/3 から上を独立に書いた **wtransport** と両方向で繋ぐ。
双方向・単方向ストリーム、データグラム、終了カプセルの符号と理由を見る。
`docker/ci.sh` が回す。

- **別 crate にしてある。** wtransport は Rust 1.88 以上で、本体の最低版 (1.87) より
  新しいので dev-dependency にできない。fuzz と同じく空の `[workspace]` で外す。
- **リセット符号は突き合わせない。** wtransport 0.7.2 は draft §4.4 の写像をせず
  生の値を渡す。合わなくてもどちらの正しさも言えない。
- wtransport の `close` は QUIC 接続ごと閉じる (終了カプセルを送らない)。終了カプセルを
  突き合わせられるのは apus → wtransport の向きだけ。
- wtransport の手元を IPv4 で開いたら URL も IP で書く。`localhost` は `::1` が先に
  引けて `InvalidRemoteAddress` になる。

## 測ってから直す (`bench/`)

`bench/` は同じ負荷を apus と素の quinn (apus の TLS と transport 設定で組む) に
かけて並べる。差が本クレートの層の重さ。DinD の `dev` で release で回す。

```bash
cd bench && cargo run --release -- 3
```

`BENCH_SIDE=apus` で片方だけ、`BENCH_WORKLOAD=small` (`bulk`・`datagram`) で 1 つの
負荷だけにできる。CPU の使い道を分けて見るなら `sh bench/scripts/profile.sh small`。
user と sys を両側で並べ、apus 側の user を暗号・錠・quinn-proto・apus などに束ねる。
`dev` は perf_event_paranoid=2 でカーネルの標本が取れないので、システムコールの
重さは sys で見る。

2026-12 時点 (ループバック、24 コア):

| 負荷 | quinn | apus |
|------|-------|------|
| 1 本で 256 MiB | 約 815 MiB/s | 約 775 MiB/s (95%) |
| 1 KiB 往復の短いストリーム 2 万本 (64 並行) | 約 6 万本/s | 約 3.4 万本/s (約 60%) |
| 1000 バイトのデータグラム送信 | 約 55 万通/s | 約 52 万通/s (約 95%) |

**短いストリームの差は 1 本ごとの手数の積み重ね**で、特定の 1 箇所ではない。
相手側の見出しの読み取り (`classify_bidirectional`、可変長整数を quinn から 3 回に
分けて読む) が約 6%、セッションの終わりの見張りが約 3%、見出しの書き込みと
枠の予約が約 2% ずつ。プロファイルの最大は quinn の接続状態の錠の取り合いで、
こちらが quinn を 1 回多く呼ぶたびに効く。

### 1 接続は 1 コアで頭打ち。quinn の作りで、apus からは動かせない

quinn 0.11 (`quinn/src/connection.rs` の `ConnectionDriver::poll`) は、接続ごとに
駆動タスクを 1 つ持ち、**接続状態の錠を握ったまま**受信の復号 (`handle_event`)、
送信の組み立てと暗号化 (`poll_transmit`)、ソケットへの送信 (`try_send`、
`sendmsg`) まで済ませる。応用のタスクは別のコアで動けるが、読み書きのたびに
同じ錠を取るので、プロファイルの錠の取り合いはここで起きる。仕様の制約ではない
(RFC 9000 はスレッドを決めない) — パケット番号・輻輳窓・ACK の表を共有する以上、
分けると錠の費用が処理と同じ桁になり、送る順序が崩れると相手が損失と誤判定する
(RFC 9002 の 3 パケット閾値)。

2026-12 の `profile.sh` (ループバック、両端が同じプロセス):

| 負荷 | sys / 全体 | 暗号 / user | 錠 / user | apus / user |
|------|-----------|-------------|-----------|-------------|
| bulk | 約 48% | 約 16% | 約 7% | 約 1% |
| small | 約 50% | 約 4% | 約 13% | 約 7% |

- **暗号を別コアへ出しても bulk で最大 8% 程度。** 重いのはカーネルの UDP の道
  (sys)。quinn は GSO を既に使っている。
- 上流も把握している: quinn-rs/quinn #730 (送信を接続から直接)、#914 (駆動役間の
  受け渡し)、#1576 (エンドポイント内の水平分割)。**どれも quinn の層の仕事。**
  apus で真似る (QUIC を自前で書く、quinn を fork する) のは責務の境界を越える。
- 伸ばすなら接続を分ける。apus 側で効くのは quinn を呼ぶ回数を減らすことだけ。

試して効かなかったもの (繰り返さない):

- **終わりの待ちを読み書きの後に登録する。** 往復では読み取りがほぼ必ず待ちに
  入るので登録は避けられず、差は誤差だった。
- 見出しを 1 回で読むには読みすぎたぶんを要求ストリームの解析へ渡す仕組みが要る。
  守りの判定を重ねた経路に手を入れて最大 2〜3% なので見送った。

### 1,000 人から受けて全員へ毎秒 120 回配る (`bench/scripts/fanout.sh`)

`sh bench/scripts/fanout.sh <人数> <毎秒の回数> <1 回に 1 人へ送る通数> <1 通の長さ>`。
1 人 1 接続 1 ソケット、上りは 1 人 32 バイトを同じ回数。サーバと負荷役は別プロセスで、
コアを分けて固定する (i9-12900KS、WSL2、ループバック、各 12 論理コア)。2026-12:

| 条件 | サーバ CPU | 下りの到達 | 上りの到達 | 遅延 p50 / p99 |
|------|-----------|-----------|-----------|----------------|
| 1,000 人、1000 B × 1、1 ポート | 4〜5 コア | 約 100% | 93〜98% | 2〜3 / 9〜139 ms |
| 同、8 ポート (`FANOUT_PORTS=8`) | 約 4 コア | 100% | 100% | 2〜3 / 7〜11 ms |
| 1,000 人、1000 B × 2、4 ポート | 6.3 コア | 100% | 99.9% | 3.5 / 8 ms |
| 1,000 人、1000 B × 4、4 ポート | 7.6 コア | 送信が溜まる | | 8 / 2,851 ms (破綻) |
| 2,000 人、1000 B × 1、4 ポート | 9.6 コア | 約 100% | 98.9% | 14 / 41 ms |

- **上りが落ちるのは OS の UDP 受信バッファ溢れ** (`/proc/net/snmp` の `RcvbufErrors`)。
  quinn の受信役はソケットごとに 1 つ。`WebTransportServer` を複数ポートで立てれば増える。
- 揺れが大きい (4 ポートの 3 回のうち 2 回は p99 が 171 ms と 2,521 ms、原因は未特定)。
  1 回の数字で判断しない。
- **全員の入力をそのまま全員へ転送しない。** 1,000 × 1,000 × 120 = 毎秒 1.2 億通になる。
  1 回ぶんを 1 通にまとめて配る。

### 実際の Chromium と繋ぐ (`e2e/`)

手書きのブラウザ相当品は自分の思い込みを写す (「ブラウザ相互運用」)。`e2e/` は
本物の Chromium (Playwright の公式イメージ) を DinD の上で動かし、見本サーバ
(`sample/server`) と繋ぐ。確かめるのは、確立、サーバが開くストリーム、データグラム、
双方向・単方向の折り返し、3 MiB の往復、断られる経路、2 ページ間のチャット、
ブラウザが閉じたときの終了符号 (42) がサーバに届くこと。`docker/ci.sh` に入っている。

```bash
docker compose -f docker/compose.yml exec dev sh e2e/run.sh
```

- **`dind` にも `/work` と `/cache/target` を繋いである。** `docker run -v` のパスは
  `dind` の中で解かれるので、`dev` と同じ場所に無いと入れ子のコンテナへ渡せない。
- `--network host` は `dind` の名前空間。ホストのポートには触れない。
- ページは `http://localhost:8080` から配る。WebTransport は安全な文脈が要り、
  localhost はその扱い。オリジンは見本サーバの許可に当たる。
- 2026-12 時点で Chromium 161 (Playwright 1.66.1) で全部通る。版は `run.sh` の
  `PLAYWRIGHT` で上げる。

## 環境の落とし穴

- **PowerShell でソースを書き換えない。** PS 5.1 の `Get-Content` / `Set-Content` は
  既定が ANSI で、日本語コメントを含むファイルを壊す。`.rs` も `.cs` も `.md` も
  同じ。編集は Edit / Write ツールで行う。
- quinn の `Endpoint` は tokio ランタイムの中でしか作れない。エンドポイントを開く
  テストは `#[tokio::test]` にする。

## 現在の実装状況

完了:
- HTTP/3 フレーム、QPACK (静的テーブル)、Capsule のコーデック
- quinn 上の HTTP/3 駆動 (制御ストリーム、SETTINGS 交渉、拡張 CONNECT)
- WebTransport セッション、データグラム、双方向・単方向ストリーム、終了カプセル
- クライアントとサーバの両方
- 手書き quinn サーバとの結合テスト、および自前クライアント × 自前サーバの結合テスト

- QPACK のハフマン符号 (符号化・復号とも)、静的テーブル全 99 件の復号、
  ブラウザ形状のリクエストの受理
- 1 接続に複数セッション、GOAWAY の送受信、`WT_DRAIN_SESSION`、
  解釈しないストリームとカプセルの読み飛ばし
- ストリーム終了符号の写像 (draft-16 §4.4)、セッション終了時の `WT_SESSION_GONE`
  (§6)、保留溢れの `WT_BUFFERED_STREAM_REJECTED` (§4.6)、サブプロトコル交渉 (§3.3)
- セッション単位のフロー制御 (draft-16 §5、#12)。下の「セッション単位のフロー制御」。
  実測した Chromium (141・156) は `SETTINGS_WT_INITIAL_*` を出さないので、ブラウザ
  相手では無効で 1 接続 1 セッション。ブラウザとの往復は `e2e/` が確かめている。

未実装 (issue あり):
- **RESET_STREAM_AT (§4.4、#13)。** QUIC フレームなので quinn 待ち。

意図的に実装しないもの:
- **QPACK の動的テーブル (送受信とも)** — 下の「QPACK は静的テーブルだけで準拠する」。

## QPACK は静的テーブルだけで準拠する

**動的テーブルは送る側も受ける側も実装しない。** `SETTINGS_QPACK_MAX_TABLE_CAPACITY`
と `SETTINGS_QPACK_BLOCKED_STREAMS` はどちらも 0 で明示して通知し、変えない。
RFC 9204 が認める構成で (§3.2.3: 容量 0 の相手へは挿入も命令も送ってはならない)、
相互運用の制限ではない。理由:

- **償却する相手がいない。** 動的テーブルは同じヘッダを繰り返し送るときに効く。
  WebTransport の CONNECT はセッションにつき 1 回で、ブラウザは 1 接続 1 セッション
  (フロー制御を出さないため、§5.1)。
- **受ける側だけ入れても 1 回目は縮まない。** blocked streams 0 では、相手は
  こちらが受け取りを確認した項目しか参照できない (§2.1.2)。CONNECT は確認より先に
  送られるので、相手の挿入はエンコーダストリームのバイトが増えるだけになる。
- **相手が送るバイト列を解く経路が 1 つ増え、しかも状態を持つ。** エンコーダ命令、
  容量と追い出しの勘定、Required Insert Count と Base、デコーダストリームへの応答。
  誤ると**ヘッダが黙って別物に化ける**うえ、状態を共有するので誤りの単位が
  ストリームから接続へ広がる。静的テーブルだけなら各セクションは自己完結する。
- **圧縮の推測攻撃 (§7.1) の余地を持たない。** 共有の圧縮文脈が無ければ、
  長さから秘密を探る手口 (CRIME の類) は成り立たない。

**ただし静的テーブルは全 99 件を読む。** 符号化に使うのは一部でよいが、受け手は
Appendix A のどの索引も解けなければならず、静的テーブルは SETTINGS で絞れない。
以前は 41 件だけ持ち、知らない索引を名前のない項目として読み飛ばしていた —
これは動的テーブルとは別の準拠違反だった。表は RFC の XML 版から機械的に起こし、
テキスト版と突き合わせ、位置と索引の一致を `const`、表全体を指紋のテストで固定してある
(`qpack.rs` の `STATIC_TABLE`)。**手で写さない。**

### 誤りの単位は RFC 9204 が決めている

| 何が起きたか | 単位と符号 | 根拠 |
|------|------|------|
| 存在しない静的索引 (99 以上) | 接続、`QPACK_DECOMPRESSION_FAILED` (0x0200) | §3.1 |
| 動的テーブルの参照 (T=0、後置ベースの 2 形式) | 同上 | §2.2.3 |
| 0 でない Required Insert Count | 同上 | §4.5.1.1 |
| 途中で尽きた、整数が大きすぎる、ハフマンが壊れている、Base が負 | その要求ストリームだけ、同じ符号でリセット | §7.4、§4.5.1.2、RFC 7541 §5.2 |
| 名前・値の形 (tchar、前後の空白、疑似ヘッダの規則) | HTTP のメッセージの誤り。サーバは 400 で断る | RFC 9114 §4.1.2 |
| エンコーダストリームに `0x20` 以外 | 接続、`QPACK_ENCODER_STREAM_ERROR` (0x0201) | §4.3 |
| デコーダストリームの Section Acknowledgment・Insert Count Increment | 接続、`QPACK_DECODER_STREAM_ERROR` (0x0202) | §4.4.1、§4.4.3 |

- 復号器は `CodecError::QpackInvalidReference` (接続) と `QpackDecompression`
  (ストリーム) を分けて返す。どちらの役でも `settle_qpack_failure`
  (`presentation/connections.rs`) が単位を決める。
- **デコーダストリームの Stream Cancellation は通す** (§4.4.2)。相手が要求を
  捨てれば正当に届く。以前はデコーダストリームを丸ごと読み捨てていて、
  来てはならない 2 つも通していた。判定は `DecoderInstructionInspector` で、
  読み取りの切れ目をまたぐ前置整数を組み立てる。
- 解けなかっただけの要求に 400 を書かない。読めていない要求に状態コードで
  答えると、何を断ったのかが曖昧になる。
- `tests/browser_shaped_requests.rs` の `tears_the_connection_down_when_a_request_references_*`、
  `resets_only_the_request_whose_field_section_cannot_be_decoded`、
  `*_decoder_stream_*` が手書きの相手で符号まで確かめている。

## セッション単位のフロー制御

draft-16 §5。勘定は `domain/entities/flow_controls.rs` (quinn を知らない)、
配線は `presentation/sessions.rs` の `SessionCore` と `streams.rs`。

- **有効になるのは両端が `SETTINGS_WT_INITIAL_*` のどれかを 0 以外で出したときだけ**
  (§5.1)。本クレートは常に出す (`LOCAL_FLOW_LIMITS`、QUIC の窓と同時ストリーム数の
  半分)。だから有効かどうかは相手しだい — `PeerCapabilities::enables_flow_control`。
- **無効なら 1 接続 1 セッション** (§5.1 の MUST)。クライアントは 2 本目を送らずに
  `WouldExceedSessionLimit`、サーバは 2 本目を応答なしで `H3_REQUEST_REJECTED`
  リセット (429 ではない)。数えるのは読めた拡張 CONNECT だけで、読めない要求は
  従来どおり 400。無効のあいだは相手のフロー制御カプセルを無視する (MUST)。
- **違反はセッションだけを畳む。** `WT_FLOW_CONTROL_ERROR` (0x045d4487) は HTTP/3 の
  符号なので、終了カプセルではなく CONNECT ストリームのリセットで伝える
  (`WT_ALPN_ERROR` と同じ)。接続エラーにはしない。禁止カプセル
  (`WT_MAX_STREAM_DATA`・`WT_STREAM_DATA_BLOCKED`、§5.4) の「セッションエラー」も、
  符号が定められていないので同じ符号で畳む。
- **更新 (`WT_MAX_*`) を書くのは CONNECT ストリームの見張り役だけ。** 読み手と
  手放したストリームは `wake` で起こすだけ。書き手を 1 つにしないと、並んだ更新が
  逆順で出て「増えない MAX」になり、相手にセッションを落とされる。`Drop` からは
  書けないので、この形でないと手放したストリームの枠を戻せない。
- **送る側の待ち (`open_bi`・`open_uni`・`write_all`) に期限を置かない。** 背圧そのもの。
- **数えるのは応用が触った時点。** 受け取った本数は `accept_*`、データは読んだ時点。
  届いてから触るまでの超過は見えないが、その間に握られる量は QUIC の窓が抑える。
- **読み切らずに手放したストリームは `UNREAD_BOUND` (既定の 1 本あたりの窓) を
  戻す。** リセットされたストリームの最終サイズは相手の勘定に入る (§5.4) が quinn は
  公開しない。戻さないと相手の窓が減り続けて止まる。戻しすぎは違反にならない。
- `WT_DATA_BLOCKED` / `WT_STREAMS_BLOCKED` は送らない (SHOULD だが必須ではない、
  §5.6.3・§5.6.5)。受けたら値の範囲だけ見る。
- 比べる「前の値」には SETTINGS の初期値も含める。初期値と同じ `WT_MAX_DATA` は
  増えていないので違反。

## 受信の振り分け

`quinn::Connection` の `read_datagram` / `accept_uni` / `accept_bi` は接続に 1 つ
しかない。複数セッションが同じ接続を共有する以上、セッションが直接呼んではならない。
呼ぶと、あるセッションが読んだ他セッション宛が失われる。

受信口は `infrastructure/http3/dispatchers.rs` の駆動役 1 つに集約し、
クォータストリーム ID で宛先へ配る。新しい受信経路を足すときはここに足すこと。

- 未登録セッション宛のストリームは上限つきで保留する (サーバは CONNECT を
  受け入れる前にストリームが届きうる)。
- 未登録セッション宛のデータグラムは捨てる (到達保証がないので保留に意味がない)。
- 知らない単方向ストリーム型は `STOP_SENDING` で手放す。溜めると相手に資源を握られる。
- 制御ストリームは SETTINGS の後も読み続ける。GOAWAY はそこに来る。

## 畳む単位を取り違えない

参照する版を明記すること。WebTransport over HTTP/3 はまだ Internet-Draft で、
節番号も規範語も版で動く。**現在参照しているのは draft-ietf-webtrans-http3-17**
(2026-11-02、WG Last Call)。-16 からの差で本クレートに効いたのは §4.3 だけ —
始端以外の `WT_STREAM` (0x41) が `H3_FRAME_ERROR` から `H3_FRAME_UNEXPECTED` に
変わり、要求・制御ストリームの禁止表に入れた。0-RTT まわり (§3.2) は 0-RTT を
使わないので該当しない。フロー制御の「初期値と比べる」(§5.6.2、§5.6.4) は
-17 で明文化されたが、既にそう実装していた。

ただし**ワイヤに出す SETTINGS は -16 に合わせていない。** 合わせると今日の
ブラウザと通信できなくなる。-16 は `SETTINGS_WT_ENABLED` (0x2c7cf000、-17 では
0x20b8933b) を登録し、
`WEBTRANSPORT_MAX_SESSIONS` (0xc671706a) を落として §5.2 の 429 方式に移したが、
実測した Chromium 141 が送るのは draft-02 の `ENABLE_WEBTRANSPORT` (0x2b603742)
だけ。**仕様の最新版と、相手が実装している版は別物**として扱うこと。
終了まわり (§6) と GOAWAY との関係 (§4.7) は -16 と一致している。

- `Session::send_drain` — `WT_DRAIN_SESSION` (0x78ae)、同 §4.7。そのセッション
  1 本だけ。他のセッションには何も起きない。
- `WebTransportConnection::send_goaway` — HTTP/3 接続全体、RFC 9114 §5.2。
  相手はこの接続で新しいセッションを開けなくなり、別の接続を開くしかない
  (draft §4.7)。既存のセッションへは接続終了の開始通知にもなる。

**「GOAWAY は新しいセッションを受けないための API」とだけ説明しない。** 接続全体の
終了手続きであって、既存のセッションにも通知が及ぶ。

### 仕様と実測を混ぜない

draft §4.7 は、GOAWAY でも `WT_DRAIN_SESSION` でも、その後にセッションを
**使い続けてよい (MAY)** と述べる。ストリームを開いてよいし、データグラムを
送ってよい。**MAY なので、続けないことも仕様の範囲内。**

実測した Chromium 141 は続けず、GOAWAY の直後にセッションごと終了した。
識別子を最大値にしても同じだったので、識別子の値が原因ではない。
これは相互運用の観測であって仕様違反ではない。書き分けること。

## GOAWAY の向きと値

- サーバが出すのはクライアント開始の双方向ストリーム ID。クライアントが出すのは
  プッシュ ID。本クレートはプッシュを 1 つも受け取らないので 0 で確定。
- **2 段階で送る** (RFC 9114 §5.2)。1 回目は取りうる最大値 (サーバ 2^62-4) で
  「新しい要求を作るな」とだけ伝え、飛んでいる途中のものが届くのを待ってから、
  2 回目で実際に処理する範囲を通知する。最大値を使う根拠はここにある。
- 識別子を**増やしてはならない**。増やすと `H3_ID_ERROR` で接続ごと落とされる。
- 通知した範囲より後の要求は応答を書かず、`H3_REQUEST_REJECTED` で流す。
  RFC 9114 §4.1.1 が「拒否された要求は送らなかったものとして扱え、後で再試行
  できる」と述べており、その意味に載せるため。応答を書くと処理したことになる。

## CONNECT ストリームはカプセルごとに読む

**カプセルは DATA フレームの中に載る。** RFC 9297 §3.1: "In HTTP/2 and HTTP/3, the
data stream of a given HTTP request consists of all bytes sent in DATA frames with
the corresponding stream ID." 書くときは `frame_capsule` で DATA に包み、読むときは
`DataStreamReader` が DATA の中身だけを繋いで渡す (カプセルは DATA を跨いでよい)。
**素のまま HEADERS の後ろへ書いていた時期がある。** 自前同士の結合テストは両側が
同じ誤りで相殺して通り、実際の Chromium とは終了符号も終了予告も届いていなかった
(ブラウザが 42 で閉じてもサーバには 0 と見えた)。手書きの相手は DATA に包み、
終了カプセルを 2 つの DATA に割って間に GREASE を挟む形で試している。

RFC 9297 §3.2 が 2 つ要求している。

- **知らない型は黙って捨て、読み飛ばして次を解く (MUST)。** 長さが大きいことを
  理由に打ち切ってはならない。読み捨てるだけなら確保は一定で済むので、ここに
  上限を置く理由もない。終了カプセルだけは 1 つのまとまりとして解くので溜めるが、
  4 KiB を超える申告は終了カプセルとして不正。
- **値を丸ごと溜めるのは避ける (SHOULD)。** 下位層のフロー制御を食い潰し、
  窓を使い切ると行き詰まる恐れがある。

加えて、読み切ってから解くと終了予告が届いた時点では分からない。セッションが
終わるまで持ち越しになり、「まだ使えるうちに知らせる」という予告の意味が消える。

## ブラウザ相互運用

**QPACK エンコーダストリームの `0x20` を弾かない。** 実測した Chromium 156 は、
容量 0 を通知した相手にも「容量を 0 にする」命令 (`0x20`) を 1 バイト送ってくる。
RFC 9204 §3.2.3 は送るなと求めるが、受け手を接続エラーにするのは §4.3.1 の
「上限を超える容量」だけ。厳しくしすぎて、ブラウザの拡張 CONNECT がすべて
「Opening handshake failed」になったことがある。手書きのブラウザ相当品
(`perform_browser_handshake_after`) も `0x20` を送る。

**設定の向きを取り違えない。** `ENABLE_CONNECT_PROTOCOL` は**サーバが出す**もので、
RFC 8441 §3 は「サーバが受け取っても効果はない」と述べる。ブラウザは送ってこない。
サーバ側でこれを要求していて、実際のブラウザを SETTINGS の時点で弾いていた。

**WebTransport の可否は 2 通りで通知する。** 仕様は `ENABLE_WEBTRANSPORT` (可否、
0x2b603742) から `WEBTRANSPORT_MAX_SESSIONS` (数、0xc671706a) へ移ったが、
ブラウザはまだ古いほうしか読まない。新しいほうだけを出すと `ERR_METHOD_NOT_SUPPORTED`
で打ち切られる。読むときは両方受け、可否だけなら 1 本と見なす。

**QPACK の静的索引はどれでも来る。** ブラウザは `origin` を索引 90 で送り、
`sec-fetch-*` の類も索引で来る。表は全 99 件を持つ (上の「QPACK は静的テーブル
だけで準拠する」)。

**手書きのブラウザ相当品は自分の思い込みを写す。** 上の 3 つはどれも
`tests/browser_shaped_requests.rs` を通っていた。自分で書いた「ブラウザらしさ」が
実装と同じ誤解に基づいていたため。`sample/nextjs/` から実際の Chrome で
確かめること。結合テストの中身は実測に合わせて更新してある。

## 本体はライブラリだけ。見本の処理は `sample/` に置く

apus は WebTransport を提供するライブラリに留める。エコーやチャットのような
**応用の処理は本体 (`src/`、`examples/`、`Cargo.toml` の依存) に入れない。**
見本のサーバは `sample/server/` の別 crate で、apus をパスで参照する。
`[workspace]` を空で持たせて本体のワークスペースから外してあるので、本体の
`cargo test`・`cargo package`・`cargo audit` は見本の依存を解決しない。

- 見本のために本体へ API を足したくなったら、それはライブラリとして要るかで決める。
  見本でしか使わないなら見本の側で書く。
- 見本の都合の依存 (`time`、`ring` など) は `sample/server/Cargo.toml` へ。

## 見本は言語ごとに分ける。サーバは 1 つに保つ

`sample/` の下は言語ごとのディレクトリ (`nextjs/`、`csharp/`) と、両者が繋ぐ
`server/`。
**`voicechat/` は例外で、相互運用の確認ではなく応用の見本** (Discord 風の
ボイス・ビデオ・テキスト、SQLite、Docker 一式)。自分のサーバとページを持ち、下の
決まりは当てない。確かめるのは `sh sample/voicechat/e2e/run.sh` (DinD の `dev`、
Chromium 2 枚)。`docker/ci.sh` には入れていない — 見本は CI で見ない。
**`broadcast/` も同じ扱いの応用の見本** (OBS のプラグイン → 中継 → ブラウザ)。確かめるのは
`sh sample/broadcast/e2e/run.sh` (本物の OBS と Chromium)。`plugin/` は libobs に繋がるので、
そこだけ `unsafe` を使い、ライセンスも GPL。**本体へ持ち込まない。** OBS の版で参照の
持ち方が違う (出力が符号化器の参照を取るのは 30.0 より後) ので、参照は自分で持つ。
相互運用の見本の繋ぎ先はどれも
`sample/server/src/main.rs` 1 つで、証明書の指紋の書き先も
`sample/nextjs/public/certificate.json` 1 か所。**サーバや書き先を言語ごとに増やさ
ない** — 相互運用で出た差が「見本の差」に見えて追えなくなるし、片方が古い指紋を
掴むと理由の見えない接続失敗になる。

**確かめられる範囲は相手で変わる。表は `sample/README.md` にある。**

- **ブラウザ (`nextjs/`)** — QUIC から WebTransport まで全部が独立実装。代わりに
  ブラウザの形しか出せず、`serverCertificateHashes` を使うと接続の再利用が W3C
  WebTransport で禁じられるので多重化も踏めない。
- **.NET (`csharp/`)** — QUIC と TLS だけ msquic を借り、HTTP/3 から上は見本の中。
  **上の層は本クレートと同じ思い込みを写しうる**ので、ブラウザの代わりにはならない。
  価値は 2 つ。ブラウザが出せない形の要求を出せることと、**quinn とも Chromium とも
  違う 3 つ目の QUIC 実装**が入ること。結合テストは quinn 対 quinn なので、
  トランスポート層の相互運用はここでしか見ていない。

**.NET には QUIC データグラムの API が無い** (`System.Net.Quic`、.NET 8・9 とも)。
draft-ietf-webtrans-http3 §3.1 は両端に `H3_DATAGRAM` を要求するので、見本は出して
いるが `max_datagram_frame_size` は出ておらず、RFC 9297 §2.1.1 に反する。**承知の上で
通してあることを `sample/csharp/README.md` に書いてある。黙って通さない。**

**ハフマン表を写さない。** `sample/csharp` は RFC 7541 Appendix B の 257 件のうち
数字 10 件しか持たず、それ以外が来たら例外にする。本体の表は符号長から符号を導出して
照合する仕掛けを持つが、写しにはそれが無いので、壊れていても気づけない。要る範囲は
`:status` の 3 桁だけ。**`0`・`1`・`2` が 5 ビットで残る 7 文字は 6 ビット** —
「数字は全部 5 ビット」ではない。

## 相手に決めさせない

**確保は申告値でなく受信量に追従させる。** `vec![0u8; length]` を置いてから
`read_exact` を待つと、確保する量を相手が決める。数バイト送って上限いっぱいを
掴ませ、あとは黙っていられる。上限があっても握らせ続けられること自体は変わらない。
`read_exactly` のように刻んで読み、届いたぶんだけ伸ばす。

**期限は向きを問わない。** サーバ側だけに置いても足りない。クライアントも、
制御ストリームを開かない相手 (`SETTINGS_DEADLINE`) や、CONNECT に応答しない相手
(`RESPONSE_DEADLINE`) に永久に待たされる。生存確認を入れているのでアイドル
タイムアウトでは解けない。

**上限も向きを問わない。** `MAX_FIELD_SECTION_SIZE` として通知しているのは
`MAX_CONNECT_BLOCK_LEN` (16 KiB) で、同じ設定は要求にも応答にも掛かる。それなのに
応答側 (`read_response_status`) だけがフレーム共通の 1 MiB を許していた。**通知した
数字が片方でしか効かない形を残さない。** 用途ごとに絞るための
`read_frame_within` / `read_frame_body_within` があるので、`read_frame` を素で
呼ぶ前に「ここに 1 MiB が要るか」を考えること。

**ただしストリームの型を待つところには置かない。** 開いたまま黙っているのは
正当で、相手は後から書いてよい。期限で `STOP_SENDING` を返すと正当なストリームを
潰す。実測した Chromium 141 は、期限を 10 秒にすると約 10 秒後、3 秒にすると約
3 秒後に接続ごと落ちた。居座る数は QUIC の同時ストリーム上限で既に頭打ちで、
そこが本来の防波堤。**「無期限の待ちを全部潰す」を機械的に当てない。**

**上限を置いただけでは足りない。上限そのものが枯渇の対象になる。** 送信元を
詐称した Initial を並べれば、実在しないアドレス相手の握手で
`MAX_CONCURRENT_SETUPS` を埋められる。QUIC の Retry (RFC 9000 §8.1.2) が防ぐ機構で、
quinn は方針を応用に委ねている。**常時は掛けない** — 1 往復ぶん全接続が遅くなる。
空きが `RETRY_THRESHOLD` を切ったときだけ掛ける。

**未検証のアドレスへは何も返さない。** 溢れたときに `refuse()` を返すと、詐称した
相手が任意の宛先へこちらからパケットを送らせられる。`ignore()` を使う。

**受け入れの入口で待たない。** `WebTransportServer::accept` が HTTP/3 の初期化を
その場で待つと、握手だけ済ませて制御ストリームを開かない相手 1 本で待ち受け全体が
止まる。無認証・送信バイトほぼゼロで成立し、生存確認を入れているぶんアイドル
タイムアウトでも切れない。初期化は接続ごとに別タスクへ逃がし、期限を付ける。

**要求 1 つの失敗で接続を落とさない。** 読めない拡張 CONNECT はそのストリームだけ
400 で断り、繰り返しは続ける。接続ごと落とすと、`GET /` を 1 本投げるだけで
同じ接続に載っている他のセッションまで巻き添えになる。**例外は RFC が接続エラーと
定める QPACK の参照の誤りだけ** (「QPACK は静的テーブルだけで準拠する」の表)。

**相手が待たせられる場所には期限を置く。** `src` に無期限の待ちを残さない。
初期化 (`SETUP_DEADLINE`)、拡張 CONNECT の読み取り (`REQUEST_DEADLINE`) が該当する。

**待たされるのは読み取りだけではない。** 期限を読む側にだけ置いて済ませたくなるが、
相手が決める待ちは他に 2 つある。

- **書き込み。** QUIC のフロー制御は受け手が窓を決める。`initial_max_stream_data_*`
  を 0 で通知したまま広げない相手には `write_all` が永久に返らない。本クレートが
  決めた制御データ (SETTINGS、CONNECT とその応答、GOAWAY、カプセル、ストリーム
  見出し) は `write_all_within_deadline` を通す。**応用のデータは通さない** —
  あちらでフロー制御に従って止まるのは背圧そのもので、期限で切ると、ゆっくり読む
  正当な相手への送信が失敗する。
- **ストリームを開くところ。** `open_uni` は相手が通知した本数が尽きていれば待つ。
  0 本と通知されると制御ストリームすら開けない。だから期限は
  `read_peer_settings` ではなく `initialise` 全体に掛ける。

**方向ごとに数える。単方向を塞いだ相手を止めても、双方向は別の枠。** 初期化を
囲った期限は単方向 (`open_uni`) しか拾わない。`initial_max_streams_bidi` だけを 0 に
した相手は HTTP/3 の確立まで素通りし、`open_session` の `open_bi` で止まる。
**そこで止まると `RESPONSE_DEADLINE` を置いた意味が消える** — 応答しないサーバに
握らせないための期限を、その 1 つ手前で回避できてしまう。`open_bi` にも
`CONNECT_STREAM_DEADLINE` を掛ける。符号は `H3_EXCESSIVE_LOAD` — 枠を出さないのは
仕様違反ではないので、`write_all_within_deadline` と同じ理由づけに載せる。
**「期限を置いた」は、同じ待ちの別経路が残っていると成り立たない。**

`Session::open_bi` / `open_uni` には置かない。あちらは応用がストリームを開く口で、
枠が空くまで待つのは背圧そのもの。応用のデータを `write_all_within_deadline` に
通さないのと同じ線引きで、待ちを嫌う応用は自分で `timeout` を掛ける。

効き方は置き場所で変わる。`accept_session` の中で 400 を書くところが止まると、
その接続は以後どのセッションも受けられず、待っているタスクが接続の複製を握るので
`ConnectionState::drop` も走らず QUIC 接続ごと残る。錠の内側 (GOAWAY、終了カプセル)
で止まると、以後その口を使う呼び出しがすべて止まる。`close` は状態を先に進めるので、
2 度目が成功を返しながら相手には何も届かない。
`tests/web_transport_sessions.rs` の `gives_up_on_a_server_that_never_grants_stream_credit`
と `gives_up_on_a_server_that_never_grants_bidirectional_credit` で固定してある
(どちらも実際に諦めるのを待つので 10 秒かかる)。後者は単方向の枠だけ出すので、
前者を通す実装でも落ちる。

**期限で打ち切ったストリームを使い回さない。** 期限を置いたら、そこで終わりではない。
`write_all_within_deadline` は**途中まで書けた状態で返りうる**ので、同じストリームへ
次を書くと、切れたフレームの尻に次のフレームが継ぎ足されたバイト列が相手に届く。
長さ前置のストリームでこれが起きると、相手は以後の境界をすべて取り違える。
**しかも「2 度呼ぶ」のはどちらも正規の手順。**

- **制御ストリーム。** GOAWAY は 2 段階で送ると RFC 9114 §5.2 が定めている。1 回目が
  途中で切れた状態で 2 回目を書くと、ワイヤ上では識別子が壊れて見え、`H3_ID_ERROR`
  で落とされうる。リセットも終了もできない (§6.2.1) ので、`ConnectionState`
  に印 (`control_broken`) を立てて以後の `send_goaway` を断る。
- **CONNECT ストリーム。** `send_drain` のあとに `close` を呼ぶ順序は普通にある。
  こちらはリセットしてよい — CONNECT ストリームのリセットはそのまま
  「セッションを打ち切った」を意味する (draft §6)。`write_capsule_or_reset` が
  `H3_REQUEST_CANCELLED` でリセットし、`send_drain` は状態も終端へ倒す。倒さないと
  `is_ready` が「まだ使える」と言い続ける。

**溢れたときに捨てるのは新しいほう。** `push_bounded` が古いほうを捨てると、
上限ぶん送りつけるだけで先に届いた正当な保留分を押し出せる。

**データグラムのキューは有界。** 応用が読まない間、相手は送るだけでメモリを
伸ばせる。quinn の受信バッファは有界だが、駆動役が吸い出して積むので効かない。
`try_send` で溢れたら捨てる。到達保証がないので捨ててよい。
**量は接続ごとのバイト数で数える** (`MAX_QUEUED_DATAGRAM_BYTES`、quinn 自身の受信
バッファと同じ 1.25 MB)。件数 (`MAX_QUEUED_DATAGRAMS`) は小さいものを並べられたときの
歯止めにすぎない。セッションごとの件数だけで絞ると、小さすぎれば吸い出したぶん
quinn 単体より取りこぼし (64 通で約 83%、quinn は約 97%)、大きくすれば 16 セッションぶん
掛け算になる。予算は `QueuedDatagram` が落ちるときに戻る — 読まれても、セッションごと
消えても。

**決定と書き込みを同じ錠の中に置く。** `send_goaway` は識別子の決定・記録・
書き込みを制御ストリームの錠の内側で行う。決定を外に出すと、同時に呼ばれたとき
「後から計算したほうが先に書く」順序が起き、ワイヤ上で識別子が増えうる。
増やすのは `H3_ID_ERROR` で、相手は接続ごと落としてよい。

**上限は取り出した時点で数える。** 台帳への登録は応用が `accept` を呼ぶまで
起きない。台帳だけを見ると、受け入れる前に何本も取り出して越えられる。予約と
判定は `fetch_update` で 1 つにする。分けると並行呼び出しぶん越えられる。

**登録は所有物で戻す。** 失敗経路ごとに `unregister` を書くと、`?` を 1 つ
足した時点で漏れる。実際に `send_connect_request` と `write_connect_response` の
2 箇所で漏れ、セッション枠が恒久的に失われていた。`SessionRegistration` が
落ちれば戻る形にしてある。

**状態を進める前に検証する。** `close` は理由の長さを確かめてから状態を進める。
逆にすると、符号化に失敗したとき状態だけ「終了処理中」に進んでカプセルは出ず、
2 度目の `close` が成功を返す。呼び出し側は畳んだつもり、相手には何も届かない。

**断りが受け入れに読めてはならない。** `IncomingSession::reject` は 2xx を通さない
(`verify_refusal_status`)。2xx は確立を意味するので、断るつもりで渡されると
**こちらは台帳に載せていないのにクライアントだけがセッションが立ったと考える。**
状態コードを変数で組み立てる応用では起こる取り違えなので、ライブラリ側で閉じる。
書かずに失敗させるのが安全側 — `IncomingSession` が落ちれば CONNECT ストリームは
リセットされ、クライアントは `RESPONSE_DEADLINE` を待たずに失敗を知る。
内部で使う `SESSION_LIMIT_STATUS` (429) と `BAD_REQUEST_STATUS` (400) も
`const assert` で 2xx から外してある。

## 受け口は駆動役より先に用意する

`accept_requests` を済ませる前に `drive` を回すと、最初の拡張 CONNECT を
受け取って捨てうる。クライアントは制御ストリームの直後に CONNECT を書いてよいので、
この隙間は実際に踏まれる。SETTINGS の読み取りを速くしたときに表面化した。

## HTTP/2 の遺物は黙って通さない

HTTP/2 で定義されて HTTP/3 に対応するものが無いものは、設定にもフレームにもある。
どちらも「受け取ったら接続エラー」で、無視してはならない。黙って通すと、HTTP/2 の
ものをそのまま流す壊れた相手や中継を受け入れることになる。

- 設定 0x02、0x03、0x04、0x05 → `H3_SETTINGS_ERROR` (RFC 9114 §7.2.4.1)。
  `RESERVED_SETTINGS`。
- フレーム型 0x02、0x06、0x08、0x09 (PRIORITY、PING、WINDOW_UPDATE、CONTINUATION)
  → `H3_FRAME_UNEXPECTED` (同 §7.2.8)。`RESERVED_FRAME_TYPES`。

**フレーム側を `Http3Frame::Unknown` にしない。** あれは §9 の「知らないフレームは
無視してよい」の印なので、無視してはならない型をそこへ入れると呼び出し側は正しく
扱いようがない。判定は `readers::read_frame` にも置く。読む場所が 3 つあって、
うち制御ストリームだけが「型を見て要らないものは読み飛ばす」形なので、呼び出し側に
任せるとそこが漏れる。

**要求ストリームは `read_frame` を通らない。** 双方向ストリームの振り分け
(`classify_bidirectional`) は WebTransport の信号値かどうかを見るために先頭の
可変長整数を自分で読むので、`read_frame` に集めた判定がそこだけ効かない。実際に
漏れていて、PING (0x06) を 1 本投げるだけで判定を素通りできた。同じ表を
`dispatchers::inspect_request_frame` にも当てる。**「1 箇所に集めた」は、その
1 箇所を通らない経路があると成り立たない。**

**書く側にも当てる。** `encode_settings` は `RESERVED_SETTINGS` を、
`encode_http3_frame` は `RESERVED_FRAME_TYPES` を書けない。読む側だけを厳しくすると、
自分が送ったもので相手に落とされる形が残る。`Http3Frame::Unknown` は公開型なので、
GREASE を通す利用者が受け取った型を転記する使い方もありうる。表は
`codecs/http3_frames.rs` に 2 つ並べて置く。片方だけ見ていると HTTP/2 の残りが通る。

## 接続エラーと定められたものは接続ごと畳む

仕様が「接続エラーとして扱わなければならない」と定める形を、そのストリーム 1 本を
手放すだけで済ませない。**上限や席の管理で資源が枯れないことは、仕様が接続を落とす
よう定めていることを変えない。** 手放すだけだと、違反した相手と通信を続ける。

`dispatchers.rs` に 12 ある (QPACK のフィールドセクションの分は「QPACK は静的
テーブルだけで準拠する」の表)。制御ストリーム側は
`tests/web_transport_sessions.rs` の
`tears_the_connection_down_when_the_server_violates_the_control_stream` が、
要求ストリームの 1 つは `tests/browser_shaped_requests.rs` の
`tears_the_connection_down_when_a_request_stream_carries_a_forbidden_frame` が、
手書きの相手で実際に符号まで確かめている。

| 違反 | 符号 | 根拠 |
|------|------|------|
| 制御ストリームの 2 本目 | `H3_STREAM_CREATION_ERROR` | RFC 9114 §6.2.1 |
| QPACK エンコーダ／デコーダの 2 本目 | 同上 | RFC 9204 §4.2 |
| プッシュストリーム | 同上 | RFC 9114 §6.2.2、§4.6 |
| 制御ストリームの 2 つ目の SETTINGS | `H3_FRAME_UNEXPECTED` | RFC 9114 §7.2.4 |
| 制御ストリームの DATA・HEADERS・PUSH_PROMISE | 同上 | 同 §7.2.1、§7.2.2、§7.2.5 |
| 制御ストリームの予約フレーム型 (PRIORITY・PING・WINDOW_UPDATE・CONTINUATION) | 同上 | 同 §7.2.8 |
| 要求ストリームの DATA・CANCEL_PUSH・SETTINGS・PUSH_PROMISE・GOAWAY・MAX_PUSH_ID | 同上 | 同 §4.1、§7.2.3〜§7.2.7 |
| 制御ストリームのフレームが壊れている | `H3_FRAME_ERROR` | 同 §7.1 |
| 制御ストリーム・QPACK ストリームが閉じられた | `H3_CLOSED_CRITICAL_STREAM` | 同 §6.2.1、RFC 9204 §4.2 |
| GOAWAY の識別子が増えた | `H3_ID_ERROR` | RFC 9114 §5.2 |
| QPACK エンコーダストリームに `0x20` (容量 0) 以外が届いた | `QPACK_ENCODER_STREAM_ERROR` (0x0201) | RFC 9204 §4.3 |
| QPACK デコーダストリームに Section Acknowledgment か Insert Count Increment | `QPACK_DECODER_STREAM_ERROR` (0x0202) | RFC 9204 §4.4.1、§4.4.3 |

- 判定は `inspect_control_frame` と `inspect_request_frame` にまとめ、接続がなくても
  試験できる形にしてある。実際に閉じるのは `close_connection`。
- **重要ストリームの読み取り失敗を黙って抜けない。** `drain_control_stream` を
  `while let Ok(..)` で書くと、`read_frame` が返した違反 (予約フレーム型は
  `H3_FRAME_UNEXPECTED`) がそこで消える。**判定を 1 箇所に集めても、呼び出し側が
  戻り値を捨てれば成り立たない。** 実際に漏れていて、PING (0x06) を制御ストリームへ
  1 本書くだけで素通りできた。理由の写しは `to_control_stream_error` にまとめてある。
- **終端も違反のうち。** 制御ストリームと QPACK ストリームは閉じてはならないので、
  読み終わり (FIN・リセット) も接続エラー。抜けるだけだと、以後この接続の GOAWAY を
  誰も見なくなる。
- **`close_connection` は既に閉じている接続に触れない。** 重要ストリームの見張りは、
  相手の違反でも接続の正常終了でも同じ読み取り失敗で終わる。先に決まった符号
  (`SetupGuard` の理由や `ConnectionState::drop` の 0) を後片付けの符号で
  上書きしない。
- **プッシュストリーム (型 0x01) はどちらの役でも違反。** サーバは受け取ってはならず
  (§6.2.2)、クライアントも `MAX_PUSH_ID` を 1 度も送らないので許した数は 0 (§4.6)。
  役割で分ける理由がないので分けない (要求ストリームの `PUSH_PROMISE` と同じ)。
  `STOP_SENDING` で 1 本手放すだけでは、仕様が接続を落とすよう定めている形を通す。
- **`FRAMES_FORBIDDEN_ON_CONTROL` に SETTINGS を入れない。** 1 本目は確立時に
  読み終えているので、`drain_control_stream` へ届く SETTINGS は必ず 2 つ目。
  理由が別なので判定も別に書く。
- **`FRAMES_FORBIDDEN_ON_REQUEST` は制御ストリーム側の裏返し。** HEADERS だけが
  入れ替わり、DATA と PUSH_PROMISE はどちらでも禁止。`const` の試験でその関係を
  固定してある。
- **要求ストリームの判定は要求を待っている側だけに当てる。** サーバは要求を待つので
  接続エラー。クライアントは要求を待たない — HTTP/3 でサーバが開いてよい双方向
  ストリームは WebTransport のものだけ (draft §4.2) なので、それ以外はそのストリーム
  だけ手放す。役割で判定が変わるのはここだけで、受け口 (`Routes::requests`) の有無で
  分けている。**役割を引数で持ち回らない。**
- **GOAWAY を「記録せず捨てる」で済ませない。** 捨てると、一度「開くな」と言われた
  範囲を後から緩めようとする相手をそのまま通す。
- 制御ストリームに載ってよい型 (`CANCEL_PUSH`、`MAX_PUSH_ID`) と GREASE は通す。
  弾きすぎると §9 に反するし、GREASE を送る相手で落ちる。要求ストリーム側でも
  GREASE は通す (`keeps_the_connection_when_a_request_stream_starts_with_a_greased_frame`)。

**プッシュ関連のフレームは接続エラーにしない (意図的)。** 制御ストリームの
`CANCEL_PUSH` と `MAX_PUSH_ID` は、厳密には役割ごとに接続エラーと定められている
(§7.2.3、§7.2.7)。それでも通しているのは、本クレートがプッシュを 1 つも解釈せず、
無視することが安全側だから。判定を役割依存にすると、`MAX_PUSH_ID` を出す実装で
落ちる余地が増える。要求ストリームの `PUSH_PROMISE` だけは、どちらの役でも違反に
なる (`MAX_PUSH_ID` を送らないので許した数は 0) ので弾く。

**可否を表す設定は 0 と 1 以外を通さない。** `value == 1` で済ませると、2 以上が
「無効」として黙って通る。安全側に倒れるので害が無いように見えるが、`H3_DATAGRAM`
(RFC 9297 §2.1.1) と `ENABLE_WEBTRANSPORT` (draft-ietf-webtrans-http3-02 §3.1) は
どちらも `H3_SETTINGS_ERROR` で接続を終了することを求めている。
`ENABLE_CONNECT_PROTOCOL` は RFC 8441 §3 が値を 0 か 1 に限る一方で受け手の
振る舞いを書いていないが、同じ形なので同じ扱いにする。**ブラウザ相互運用は壊れない**
— 同節が「サーバが受け取っても効果はない」と述べるとおり、ブラウザは送ってこない。
判定は `read_flag`。

## ヘッダは受け取る前に形を確かめる

RFC 9114 の 6 つ。違反はいずれも `H3_MESSAGE_ERROR` (§4.1.2)。

- 疑似ヘッダは 1 つずつ (§4.3.1)。**後勝ちで上書きしない。** `:path` を 2 つ
  載せられると、最初の出現を見る中継や記録層とこちらの判断が食い違う。
  `origin` も同じ理由で 1 つに限る。**応答の `:status` も同じ** (`find_status`)。
  最初だけ見て残りを読み飛ばすと、`:status: 200` の後ろに拒否を載せた応答で、
  こちらだけがセッションを確立したと考える。
- 疑似ヘッダは通常フィールドより前 (§4.3.4)。
- フィールド名は `tchar` だけ (RFC 9110 §5.6.2)。大文字は §4.2.2 が禁じる。
  「制御文字でなければよい」では緩く、空白や `(),/;<=>?@[\]{}"` が通る。
  先頭の `:` だけは疑似ヘッダの印として別扱い。
- フィールド値は前後に空白を持てない (RFC 9110 §5.5 の ABNF)。同節は解析側に
  「評価の前に取り除く」ことを求めるが、**本クレートは取り除かず弾く。**
  §4.1.2 は空白を明示していないので要求より厳しい。取り除く実装と取り除かない
  実装で同じバイト列の意味が変わり、`origin` の照合と中継で判断が割れるため。
- 定義されていない疑似ヘッダを受け取らない (§4.3.3)。
- **`:scheme` を欠いた要求を通さない** (§4.3.1)。値は `https` に限る — WebTransport
  の URI は https でしか組み立てられない。保持はしないが、回数と中身は見る。
  無くても通していると、`:scheme` を要求する中継が弾く要求をこちらだけが受け入れる。
- **`:path` は `/` から始まる** (§4.3.1、RFC 9110 §4.2.1)。http・https の URI の
  経路要素は必ず絶対経路。**振り分けの材料は形を確かめてから渡す** — ここを通すと、
  `:path` で経路を決める応用へ `../secret` や `https://evil.example/echo` のような
  「経路に見えて経路でない」値がそのまま届く。`//x` は空の segment を含む正当な
  絶対経路なので通す。弾きすぎると正当な要求を落とす。正規化までは面倒を見ないので、
  `ConnectRequest::path` の説明に「使う前に正規化と照合を済ませること」と書いてある。
- **`:authority` は素の権限要素** (§4.3.1、RFC 3986 §3.2)。`:path` と同じ理由 —
  こちらも応用が仮想ホストの振り分けと 421 の判断に使う値なので、**振り分けの材料は
  形を確かめてから渡す。** `@` は §4.3.1 が http・https について禁じる userinfo の
  区切りで、`/`・`?`・`#` は権限要素を終わらせる。空白は URI に含まれない
  (値の前後だけは `accepts_field_value` が既に見ている)。通すと、許した名前を
  末尾一致で見る応用が `good.example@evil.example` を、前方一致で見る応用が
  `good.example/../evil.example` を通す。**照合そのものはしない** — 持っている名前と
  突き合わせるのは応用の仕事で、`ConnectRequest::authority` にそう書いてある。
  判定は `verify_authority`。

**この 2 つは書く側にも当てる。** `write_connect_request` が `verify_authority` と
`verify_path` を**同じ関数で**通す。読む側だけを厳しくすると、自分が送った要求を
自分のサーバが 400 で断る形が残るうえ、応用が渡す値は相手から受けた値の転記で
ありうるので、中継を書く利用者がこちらから「権限に見えて権限でない」値を送り出す
側になる。判定を 2 つ書くと必ずずれるので、関数を共有すること。

**静的テーブルの疑似ヘッダは 1 つも落とさない。** 落とすとその索引で送られた
ものが上の判定を素通りする。表は全 99 件を持つので満たしているが、RFC 9204
Appendix A で疑似ヘッダなのは 0、1、15〜28、63〜71 の 25 件で、件数を
`const assert` でも固定してある。

### 判定は要求と応答の両方に当てる

上の 4 つは**要求側にしか無かった。** 応答側 (`find_status`) は `:status` を
拾うだけで、並び順も未定義の疑似ヘッダも値の中身も見ていなかった。応答だけ緩いと、
厳密に解く中継とこちらで同じバイト列の意味が変わる。いまは `find_status` も
並び順 (§4.3.4) を見て、`:status` 以外の疑似ヘッダを弾く (§4.3.3)。

**値の規則はコーデックに置く。名前だけ閉じても漏れる。** 名前は
`accepts_field_name` が `decode_field_line` で閉じていたのに、値は
`connect_requests.rs` にあった。**値を見ない読み手が 1 つできた時点で漏れる**
という形で、実際に応答側がそうなっていた。`accepts_field_value` を
`qpack.rs` に置き、`decode_field_line` が全経路で通す。`FieldLine` は公開 API
なので、これで中継を書く利用者にも同じ穴が渡っていた。

**書く側にも当てる。** `encode_string` と `encode_literal_field` は、読む側で弾く
値と名前を書けない。応用が渡す `:path` や `origin` は相手から受けた値の転記で
ありうるので、制御文字の載った値をこちらから送り出せる形にしない。

**敵の入力を符号化器で組み立てない。** 通してしまう形を符号化器で作ると、符号化器を
厳しくした時点でその組み合わせを表現するテストが黙って消える。実際、値の検査を
書く側にも入れたときに `build_section` が組めなくなった。テストの不正なフィールド
セクションは前置整数から手で書く (`build_raw_section` / `push_prefixed_integer`)。
相手も符号化器を使わない。

## origin は必ず照合する

WebTransport にプリフライトは無く、同一オリジンポリシーも掛からない。ブラウザは
利用者の資格情報を載せたまま、どのページからでも繋げる。サーバが `origin` を
照合しないかぎり、悪意あるページが利用者のブラウザを踏み台にできる (CSRF と同じ形)。

誰を通すかはライブラリが決めない。ただし**照合しない選択肢は無い**ので、
`ConnectRequest::origin` の説明・`lib.rs` の例・`sample/server/src/main.rs` の
すべてで照合する形を示すこと。判定だけ書いて使わない例を置かない。

**例は前方一致で書かない。** 写して `"https://example.com"` に差し替えた瞬間、
`https://example.com.evil.com` が通る。ポートが可変なら外してから完全一致で比べる。
照合は `ConnectRequest::matches_origin` に置いてある (#17)。例も見本もこれを使い、
自前の比較を書かない。

## quinn を使うときの落とし穴

- **`quinn::Connection` は最後のハンドルが落ちた時点で接続を閉じる。** セッションや
  リクエストを表す型が接続を所有している場合、それを捨てると相手から見て通信障害に
  なる。`IncomingSession::reject` が接続を戻り値で返すのはこのため。
- **既定値をそのまま使わない。** アイドルタイムアウト 30 秒・生存確認なし・
  相手が開けるストリーム 100 本ずつ。WebTransport にはどれも合わない。
  `build_transport_config` で上書きしている。
- **受信側の確保量は 3 つの数字の積で決まる。1 つでも既定に任せると上限が
  意味を失う。** 本数 (`max_concurrent_*_streams`)、1 本あたりの窓
  (`stream_receive_window`)、接続全体の窓 (`receive_window`)。quinn は最後を
  既定で `VarInt::MAX` にしていて、実質上限が無い。本数だけ絞っても
  128 × 1.25 MB = **1 接続あたり 160 MB** が残り、それを**無認証で**、HTTP/3 の
  初期化を済ませただけの相手 1 本ごとに握らせられる。応用が読まないかぎり
  解放されず、生存確認を入れているのでアイドルタイムアウトでも解けない。
  `DEFAULT_RECEIVE_WINDOW` を 1 本あたりの 8 倍 (10 MB) に置いて閉じてある。
  比は quinn 自身が送信側 (`send_window`) に既定で置いているものと同じ。
  **代償は承知の上** — 接続全体の窓を有限にすると、応用が読まないストリームで
  窓を埋めた相手は制御ストリームにも書けなくなる。それは背圧そのもの。
  `tests/client_server_sessions.rs` の
  `carries_more_than_the_receive_windows_hold_at_once` が、窓を跨ぐ転送
  (4 本 × 3 MiB) で詰まらないことを固定してある。
- **確立済みの接続の総数は数えない (意図的)。** 数えるのは初期化中の接続
  (`MAX_CONCURRENT_SETUPS`) と 1 接続あたりのセッションだけ。初期化を終えた接続は
  `WebTransportServer::accept` から応用へ渡り、以後の寿命は応用が握る。適切な数が
  置き場所と機材で変わるのでライブラリは決め打ちにしない。ただし**絞らないという
  選択肢は無い**ので、`sample/server/src/main.rs` が `Semaphore` で絞る形を示す。
  判定だけ書いて使わない例を置かないのは `origin` と同じ理由。
- **応答を書いてすぐ接続を閉じない。** 書き込みが飛ぶ前に CONNECTION_CLOSE が
  届くことがある。閉じる前に相手が読み終えるのを待つ。
- **受信を回す駆動役が接続の複製を握っている。** 利用側のハンドルを全部落としても
  それだけでは閉じない。生存確認を入れているぶんアイドルタイムアウトも効かず、
  誰も使わない接続とタスクが残る。`ConnectionState::drop` で明示的に閉じている。
- **`ConnectionState` が立つ前の失敗にも同じ穴がある。** `Dispatcher::adopt` は
  制御ストリームの見張りと引き取り役を起こし、どちらも接続の複製を握る。その後で
  `verify_client_capabilities` / `verify_client_side` が断ると `ConnectionState` は
  作られないので `drop` も無い。**接続とタスク 2 つが恒久的に残る。** 実際に
  漏れていて、`H3_DATAGRAM` を載せない SETTINGS を数十バイト送るだけ、無認証で
  成立した。`SetupGuard` が所有物として閉じる形にしてある。
  - 失敗経路ごとに `close` を書かないこと。`?` を 1 つ足した時点で漏れる。
  - **期限による打ち切りは cancel なので、後始末を書く場所そのものが無い。**
    外側の `SETUP_DEADLINE` は初期化の未来を捨てるだけ。`Drop` 以外に手はない。
  - 符号は理由から写す。対応していないだけの相手 (`WebTransportUnsupported`) に
    違反の符号を着せない。あれは `H3_NO_ERROR` (RFC 9114 §8.1)。
  - **quinn の「最後のハンドルで閉じる」に預けない。** ストリームだけを握る
    タスクが残る経路では実際に閉じるが、符号は 0 で理由が伝わらないうえ、接続の
    複製を握るタスクが 1 つ増えた時点で閉じなくなる。上の漏れがまさにそれ。
  - `tests/browser_shaped_requests.rs` の `closes_the_quic_connection_of_a_peer_*`
    と `tests/web_transport_sessions.rs` の
    `closes_the_quic_connection_when_the_handshake_does_not_finish` で固定してある。

## セッションの操作は `&self` で揃える

`Session` は `Arc` に入れて複数のタスクから使うのが普通の形。受信の 3 経路を
並行に扱うにはそうするしかない。そこで `&mut self` の関数を作ると、**普通に
書いた時点で呼べなくなる**。終了カプセルを送る口は `close` しかないので、
`&mut self` にすると畳む手段が実質消える。

状態機械と CONNECT ストリームの送信側は内側で錠を持つ。判定と遷移は 1 つの錠の
中で済ませること。分けると、同時に閉じられたときにカプセルを 2 度書く。

## 終わりを検出する

**相手が去ったことは、待っている側が自力で気づけない。** 受信キューの送り口が
落ちて初めて `read_datagram` / `accept_bi` / `accept_uni` が返る。落ちる筋道は 2 つ。

- セッションの終わり: CONNECT ストリームが閉じること (draft-ietf-webtrans-http3 §5)。
  これを見張る役を `Session::assemble` で 1 つ起こし、終端で状態機械を進めてから
  台帳から外す。応用が `wait_closed` を呼ぶかどうかに依存させてはならない。
- 自分から閉じたとき: `close` も台帳から外す。相手からのときだけ畳むと、
  自分で閉じた側にだけ待ち続けるタスクが残る。
- 接続の終わり: quinn の接続が閉じること。上の落とし穴を参照。

どちらも落ちないと、応用が書く `while let Ok(..)` がセッションごとに永久に残る。
台帳にも残るので、通知した上限がやがて埋まり、新規を一切受けられなくなる。
`tests/client_server_sessions.rs` の `ends_the_receive_paths_*` で固定してある。

## ドキュメント

診断の設定は `Cargo.toml` の `[lints]` に集めてある。`lib.rs` に属性で書かない。

- **`rustdoc::broken_intra_doc_links` は `deny`。** 項目の名前を変えたら、それを指す
  `[`Foo`]` も直す。直さないとドキュメントの生成が落ちる。実際に、消えた
  `StreamRegistry` への参照が残っていた。
- `#[cfg(test)]` の項目へはリンクできない。テスト名を挙げるときは
  `[`...`]` ではなく素のコード span で書く。
- モジュール内の相対リンクは、そのモジュールのスコープで解決される。
  `[`x::Y::z`]: super::x::Y::z` の参照定義は、`[`x`]` の分とは別に要る。
- 説明文のコード例は `cargo test --doc` で走る。ソケットを開く例は `no_run`。
  コンパイルは通るので、API を変えれば例も落ちる。

## CI

**CI/CD で見るのは本クレートの試験・ビルド・公開だけ。** `.github/workflows` に
5 つあり、役割が分かれているので、どれか 1 つでは足りない。

**普段は DinD で回す。GitHub では手動でしか動かない。** 私的リポジトリの実行時間を
使い切らないよう、ci・audit・fuzz・interop の起動は `workflow_dispatch` だけにした。
同じ手順を `docker/ci.sh` が 1 本で回す (fuzz は 1 ターゲット `FUZZ_SECONDS` 秒、
既定 30、0 で飛ばす)。**push の前に通すこと** — GitHub はもう勝手に止めてくれない。
`release.yml` だけは tag で動く (公開の直前に必ず回すため)。

```bash
docker compose -f docker/compose.yml exec dev sh docker/ci.sh
```

| workflow | 回すもの | いつ |
|----------|----------|------|
| `ci.yml` | `cargo clippy -D warnings`、`cargo test --all-targets`、`cargo test --doc`、`cargo doc` (`-D warnings`)、release ビルド、`cargo package --no-verify` | 手動 (`ci.sh`) |
| `audit.yml` | `cargo audit --deny warnings` | 手動 (`ci.sh`) |
| `release.yml` | 版の照合、`cargo test`、`cargo publish` | `v*` の tag |
| `fuzz.yml` | `cargo fuzz run` (5 ターゲット、nightly) | 手動 (`ci.sh` は短く回す) |
| `interop.yml` | `interop/` の clippy と wtransport との相互接続テスト | 手動 (`ci.sh`) |

- **`ci.yml` が無いと、仕様違反を固定した結合テストが 1 度も回らない。** 実際に
  無かった。回らないテストは防波堤にならない。
- `permissions` は既定に頼らず各 workflow で絞る。どれも `contents: read`。
- **見本 (`sample/`) は CI で見ない。** C# のビルドも `npm audit` も外してある。
  相互運用は手で回す (`sample/README.md`)。`sample/nextjs` の依存だけは
  `package-lock.json` を追跡しているぶん放置すると古びるので、**手で
  `npm audit` を回すこと。** 戻すなら検出 (`audit.yml`) と更新 (`dependabot.yml`)
  を対で足す。
- **`sample/`・`fuzz/`・`interop/`・`bench/`・`e2e/`・`docker/` は公開するクレートにも詰めない。** `Cargo.toml` の `exclude` で外し、
  `ci.yml` の `cargo package --no-verify` が中身を見ている。組み直しは省いてよい
  — 詰めたものが組めるかは `cargo publish` が上げる前に必ず見る。
- **action は commit で固定する。** `@v4` はタグ、`dtolnay/rust-toolchain@stable` に
  至ってはブランチで、どちらも作者が動かせる。動かされた先のコードは workflow の
  権限とチェックアウトした作業ツリーをそのまま握る。**版で書くと、上流が乗っ取られた
  時点でこちらのビルドが乗っ取られる。** 参照の横に `# v4` のように版をコメントで
  残しておくと、何を指しているかは読んで分かる。
  - `dtolnay/rust-toolchain` は**参照名からツールチェーンを決める。** commit で
    固定したら `toolchain: stable` を明示すること。省くと何も入らない。
  - **固定と自動更新は対で使う。** 固定したまま放置すると、今度は上流が直した
    脆弱性が来なくなる。`.github/dependabot.yml` が週次で更新の PR を上げる。
- **依存を更新していなくても勧告は後から出る。** GitHub の週次を止めたので、
  **手を入れない時期も `ci.sh` (audit を含む) をときどき回すこと。**
- **dependabot に入れるのは github-actions だけ。** cargo を入れないのは
  `Cargo.lock` を追跡していないため — `audit.yml` が毎回その場で解決するので、
  勧告が出れば版を上げる PR を待たずに最新の互換版が選ばれる。npm と nuget を
  入れないのは、**検出する側 (`audit.yml`) から見本を外したから。検出と更新は
  対で置く。**
- **公開は取り消せない。** crates.io は同じ版を上書きさせず、yank しても既に
  取得した相手のロックファイルからは消えない。`release.yml` は上げる前に
  tag と `Cargo.toml` の版を照合し、試験を通す。**`ci.yml` は tag への push を
  見ていない** ので、tag 側でもう 1 度回すのは重複ではない。
  - **`cargo publish` に `--no-verify` を渡さない。** 素のままなら詰めた中身を
    組み直してから上げるので、`exclude` の書き損ないで欠けていれば何も上がらない。
  - ドキュメントを公開する workflow は置いていない。crates.io へ出せば docs.rs が
    作る。**代わりに `[lints.rustdoc]` が効く場所は `ci.yml` だけ**になったので、
    そこの `cargo doc` を外さないこと。
- **勧告を黙らせるなら、外す条件も書く。** `.cargo/audit.toml` の `ignore` は
  「放っておく」ためではない。いま入っている `RUSTSEC-2026-0009` (`time`) は
  `cargo tree -e no-dev -i time` が空 — 公開されるクレートには入らず、経路は
  dev-dependency の `rcgen` だけ。外す条件 (`rust-version` を 1.88 へ)
  も同じ場所に書いてある。**条件を書けないものは黙らせない。**
- `cargo fmt --check` は入れていない。既存の整形と `rustfmt` の既定が合わないので、
  入れるなら先に一括整形が要る。診断の設定は `Cargo.toml` の `[lints]` にある。

## よく使うコマンド

**検証と開発は DinD の中で回す。** `docker/compose.yml` の `dev` が作業場所で、
Rust の stable・nightly・cargo-fuzz・cargo-audit・perf と docker CLI を持つ。docker CLI は隣の `dind`
(入れ子のデーモン) を指すので、検証で立てるコンテナはホストのデーモンに載らない。
ビルド成果物は名前付きボリューム (`/cache/target`) に置き、Windows 側の `target/`
と混ぜない。Windows では動かない fuzz もここで回る。

```bash
docker compose -f docker/compose.yml up -d --build
```

```bash
docker compose -f docker/compose.yml exec dev cargo test
```

- `dind` は TLS つき (2376)。証明書はデーモンが作り、`docker-certs` ボリュームで
  `dev` にだけ渡す。証明書が `docker` 宛てなので、別名 `docker` で繋ぐ。
  **TLS なしの 2375 に戻さない** — Docker が非推奨にしていて、次の版で起動しなくなる。
- `docker/` も公開するクレートには詰めない (`Cargo.toml` の `exclude`)。

以下のコマンドは `dev` の中で打つ。

```bash
cargo test
```

```bash
cargo clippy --all-targets
```

```bash
cargo doc --no-deps --open
```

```bash
cargo build --release
```

見本を回すときは、まずサーバを立ててから片方を繋ぐ。

```bash
cargo run --manifest-path sample/server/Cargo.toml
```

```bash
npm --prefix sample/nextjs run dev
```

```bash
dotnet run --project sample/csharp
```
