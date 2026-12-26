# sample/csharp

.NET のコンソールアプリから、本クレートで書いたサーバへ繋ぐ見本。
**ブラウザではないクライアント**がどう見えるかを確かめるためのもの。

---

## 動かす

端末を 2 つ使う。まずリポジトリの根で:

```bash
cargo run --manifest-path sample/server/Cargo.toml
```

次に別の端末で:

```bash
dotnet run --project sample/csharp
```

経路ごとに 1 行ずつ出る。全部通れば終了コードは 0、1 つでも落ちれば 1。

```
target         https://127.0.0.1:4433/echo
sha-256        f05bde5ca481d27d6024a4f526f1ef7e438f82bec51e6c4c2884029449aaf7c9
settings       extended-connect=True h3-datagram=True max-sessions=16
session        established (id 0)
               セッション 0: WT_DRAIN_SESSION (終了予告)
server stream  "hello from the server"
bidirectional  "hello from c#" (一致)
unidirectional "hello from c#" (一致)
large payload  1048576 バイト (一致)
close capsule  sent WT_CLOSE_SESSION
               セッション 0: CONNECT ストリームが閉じた
rejected path  /nope → :status 404

すべて通った
```

### 要るもの

.NET 9 SDK だけ。**NuGet パッケージは 1 つも参照していない。**

QUIC は .NET 本体の `System.Net.Quic` (中身は msquic)。動くのは

- Windows 11 / Windows Server 2022 以降 (Schannel の TLS 1.3 が要る)
- `libmsquic` を入れた Linux
- macOS

起動時に `QuicConnection.IsSupported` を見て、駄目なら理由を出して終わる。

---

## .NET で満たせないところ

**`System.Net.Quic` に QUIC データグラムの API が無い。** .NET 8 でも 9 でも
`QuicConnection` に送受信の口が無く、msquic 側にはあるのに .NET が公開していない。
そのため

- **データグラムの経路が試せない。** ブラウザ側にある `exchangeDatagram` に
  対応するものが書けない。
- **`H3_DATAGRAM: 1` を出しているのに裏付けが無い。**
  draft-ietf-webtrans-http3 §3.1 が両端に要求するので出さないとサーバに断られるが、
  QUIC の `max_datagram_frame_size` トランスポートパラメータは出ていない。
  RFC 9297 §2.1.1 はこれを禁じている。

つまり**この見本は厳密には仕様を満たしていない。** 承知の上で通してあるが、
本気で使う .NET クライアントを書くなら msquic を直に叩くしかない。
書いた場所は [Http3/Connections.cs](Http3/Connections.cs) の
`BuildControlStreamHead`。

サーバ側の実装が悪いわけではない。draft がそう要求している。

---

## 構成

| ファイル | 役割 |
|----------|------|
| [Program.cs](Program.cs) | 手順の組み立てと表示 |
| [Echoes.cs](Echoes.cs) | 経路ごとの往復。`../nextjs/app/echoes.ts` と同じ並び |
| [Manifests.cs](Manifests.cs) | 接続先と証明書の指紋を読む |
| [Http3/Connections.cs](Http3/Connections.cs) | QUIC 接続、制御ストリーム、SETTINGS、受信の振り分け |
| [Http3/ConnectRequests.cs](Http3/ConnectRequests.cs) | 拡張 CONNECT の組み立て |
| [Http3/Sessions.cs](Http3/Sessions.cs) | セッションの操作とカプセルの読み取り |
| [Http3/ErrorCodes.cs](Http3/ErrorCodes.cs) | HTTP/3 のエラーコード |
| [Codecs/](Codecs/) | 可変長整数、フレーム、QPACK、カプセル、上限つきの読み取り |

**カプセルは DATA フレームに包む。** RFC 9297 §3.1 は HTTP/3 の要求のデータを
「DATA フレームの中身の連結」と定める。CONNECT ストリームに生のカプセルを書くと
サーバはフレームとして読む。送るときはカプセル 1 つを DATA フレーム 1 つに包み、
読むときは [Codecs/DataStreams.cs](Codecs/DataStreams.cs) が DATA の中身だけを
1 本のバイト列として渡す (カプセルはフレームを跨いでよい)。トレーラと知らない型は
読み捨て、要求ストリームに載ってはならない型 (SETTINGS・GOAWAY など) は失敗にする。

ワイヤの上で何が起きるかは `Echoes.cs` だけ読めば分かる。

---

## 借りているものと自分で書いたもの

| 層 | 誰が |
|----|------|
| QUIC、損失回復、輻輳制御、パケット保護 | msquic (`System.Net.Quic`) |
| TLS 1.3、鍵スケジュール | Schannel か OpenSSL (msquic 経由) |
| HTTP/3、QPACK、Capsule、WebTransport | **この見本の中** |

**上の層は本クレートと同じ思い込みを写しうる。** 同じ人間が同じ仕様書を読んで
書いたので、取り違えがあれば両側に等しく入る。ブラウザ相手 (`../nextjs/`) が
要るのはそのため。

**下の層は違う。** 結合テストは quinn 対 quinn で、ブラウザは Chromium の QUIC。
msquic はどちらとも別の実装なので、トランスポート層の相互運用はここでしか
確かめられない。1 MiB の往復を入れてあるのは、フロー制御の食い違いが出るのが
そこだから。

---

## ハフマンは数字しか解かない

[Codecs/HuffmanDigits.cs](Codecs/HuffmanDigits.cs) は RFC 7541 Appendix B の
257 件のうち 10 件しか持たない。数字以外が来たら例外にする。

**表を写さないのが理由。** 本体の `src/infrastructure/codecs/huffman_codes.rs` は
符号長と符号の両方を持ち、長さから符号を導出して全 257 件を照合している。同じ
検証の仕掛けを持たない写しをここに置くと、壊れていても気づけない。

必要な範囲は 1 つだけ。サーバが応答に載せるのは `:status` だけで、200 は静的索引
25 で 1 バイト。それ以外は名前だけ索引を参照して 3 桁をリテラルで書き、**短くなる
ときだけ**ハフマンにする。`0`・`1`・`2` が 5 ビット、残る 7 文字が 6 ビットなので、
3 桁が 2 バイトに収まるのは 421 のような値だけ。**「数字は全部 5 ビット」ではない。**

送るほうはハフマンを使わない。長さで負けるだけで、読めない相手はいない。

---

## `origin` を載せている

ブラウザ以外のクライアントに `origin` の義務は無い。それでも載せているのは、繋ぐ先の
`sample/server/src/main.rs` が**ブラウザ相手の見本として `origin` の無い相手を 403 で
断る**ため。

**サーバが照合していることの確認にもなる。** [Program.cs](Program.cs) の `Origin` を
別の値に変えれば 403 が返る。WebTransport にプリフライトは無く同一オリジンポリシーも
掛からないので、サーバが照合しないかぎり悪意あるページが利用者のブラウザを踏み台に
できる。

---

## 書いていて踏んだところ

**`MaxInboundBidirectionalStreams` と `MaxInboundUnidirectionalStreams` の既定は 0。**
明示しないと、サーバは制御ストリームすら開けない。**方向ごとに別枠**なので片方だけ
では足りない。

**受信口は接続に 1 つしかない。** `AcceptInboundStreamAsync` をセッションから直接
呼ぶと、あるセッションが読んだ他セッション宛が失われる。駆動役を 1 つ立てて、
ストリームの見出しに載るセッション ID で配る。見出しを読むところで止まるので、
受け取りの繰り返しからは外す — ここで待つと、1 本黙っている相手が以後の配り分けを
止める。

**受け口は応答より先に用意する。** サーバはセッションを受け入れた直後から
ストリームを開いてよいので、200 を読んでから台帳に載せると挨拶を取り逃す。

**確保は申告値ではなく受信量に追従させる。** `new byte[declared]` を置いてから読むと、
確保する量を相手が決める。[Codecs/Buffers.cs](Codecs/Buffers.cs) は刻んで読み、
届いたぶんだけ伸ばす。

**期限は相手が待たせられるところ全部に置く。** SETTINGS の交換、拡張 CONNECT の
応答、経路ごとの往復。生存確認が入っているのでアイドルタイムアウトでは解けない。

---

## 確かめられないこと

**データグラム。** 上のとおり。

**1 接続に複数セッション。** 見本が 1 本しか開かない。ライブラリ側は
`tests/client_server_sessions.rs` が 3 本で確かめている。

**サーバとして振る舞うこと。** これはクライアントだけ。本クレートのクライアントを
他実装のサーバに当てる試験は、いまどこにも無い。
