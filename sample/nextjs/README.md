# sample/nextjs

ブラウザの WebTransport から、本クレートで書いたサーバへ繋ぐサンプル。

結合テストは両側とも自分で書いたコードなので、仕様の取り違えがあっても両側で
相殺されて見えない。ここだけは相手が**本物のブラウザ**になる。実際、これを
通すまでに 3 つの相互運用不具合が見つかった (末尾)。

ブラウザ以外から繋ぐ見本は [../csharp/](../csharp/)。同じサーバに繋ぐ。
どちらで何が確かめられるかは [../README.md](../README.md) の表にある。

---

## 動かす

端末を 2 つ使う。まずリポジトリの根で:

```bash
cargo run --manifest-path sample/server/Cargo.toml
```

自己署名証明書を作り、その SHA-256 を `sample/nextjs/public/certificate.json` へ
書き出して待ち受ける。次に別の端末で:

```bash
npm --prefix sample/nextjs run dev
```

出てきた URL を Chrome か Edge で開き、「接続」を押す。データグラム・双方向
ストリーム・単方向ストリームの 3 つが折り返せば通っている。

Firefox でも動くはずだが、確認したのは Chromium 系のみ。

---

## 証明書の抜け道

ブラウザは信頼していない証明書のサーバへは繋がない。試すたびに認証局を仕立てる
のは重いので、WebTransport には指紋を直接渡す道がある。

```ts
new WebTransport(url, {
  serverCertificateHashes: [{ algorithm: "sha-256", value: bytes }],
});
```

この 1 枚に限って、信頼鎖も名前も検証せずに繋ぐ。代わりに証明書の側へ条件が付く。

| 条件 | 理由 |
|------|------|
| 鍵は ECDSA P-256 | rcgen の既定なので何もしなくてよい |
| 有効期間は 14 日以内 | rcgen の既定は 2000 年以上ある。必ず縮める |

満たさないと**接続だけが静かに失敗する**。コンソールにも詳しい理由は出ない。
[sample/server/src/main.rs](../server/src/main.rs) で 13 日に切り詰めている。

### 接続先に `localhost` を使わない

多くの環境で `localhost` は `::1` に先に解決される。IPv4 だけに束縛したサーバ
には届かず、サーバ側に記録が何も残らないまま `ERR_CONNECTION_RESET` になる。
原因の見えない類の失敗なので、サンプルは `127.0.0.1` を渡して曖昧さを消している。

---

## 構成

| ファイル | 役割 |
|----------|------|
| [app/echoes.ts](app/echoes.ts) | WebTransport の呼び出し。React から独立 |
| [app/echo-console.tsx](app/echo-console.tsx) | 画面と状態 |
| [app/page.tsx](app/page.tsx) | 説明文と組み立て |
| [app/chat/chats.ts](app/chat/chats.ts) | チャットのワイヤ上の約束。React から独立 |
| [app/chat/chat-room.tsx](app/chat/chat-room.tsx) | チャットの画面。`/chat` で開く (タブを 2 つ開いて試す) |

ワイヤの上で何が起きるかは `echoes.ts` だけ読めば分かる。3 経路の折り返し方が
それぞれ違う。単方向だけは返す口がないので、サーバが別のストリームを開き返す。

---

## これで見つかった不具合

いずれも自前クライアント同士では表に出ない。相手がブラウザでないと、こちらの
思い込みが両側に等しく入るため。

**1. サーバが `SETTINGS_ENABLE_CONNECT_PROTOCOL` をクライアントに要求していた。**
これはサーバが出す設定で、RFC 8441 §3 は「サーバが受け取っても効果はない」と
述べている。ブラウザは送ってこないので、実際のブラウザは SETTINGS の時点で
`H3_SETTINGS_ERROR` を食らっていた。

**2. WebTransport の可否を新しい設定でしか通知していなかった。**
仕様は改訂で `SETTINGS_ENABLE_WEBTRANSPORT` (可否) から
`SETTINGS_WEBTRANSPORT_MAX_SESSIONS` (数) へ移ったが、ブラウザはまだ古いほうしか
読まない。新しいほうだけを出すと、CONNECT を送る前に「非対応」と判断されて
`ERR_METHOD_NOT_SUPPORTED` で打ち切られる。両方出すのが唯一通る道。

**3. QPACK の静的テーブルで知らない索引を誤りにしていた。**
ブラウザは `origin` を索引 90 で送る。表は先頭 31 件しか持っていなかったので、
拡張 CONNECT がまるごと読めなかった。QPACK の表現は自己完結しているので、
名前を知らなくても読み飛ばせる。いまは知らない索引を誤りにしない。

**4. 相手が去っても受信が終わらなかった。**
セッションを閉じられても、接続ごと消えても、`read_datagram` などが待ち続けた。
応用が書く `while let Ok(..)` がセッションごとに永久に残り、台帳にも残るので、
通知したセッション数の上限がやがて埋まって新規を一切受けられなくなる。
CONNECT ストリームを見張る役を立て、終端で台帳から外すようにした。接続側は
最後のハンドルが落ちた時点で閉じる。ブラウザの「切断」で見つかった。

**5. 拒否の応答が相手に届かないことがあった。**
`IncomingSession::reject` が接続を返さなくなっていて、拒否したあとに最後の
ハンドルが落ちると、クライアントは 4xx を読む前に通信障害を見た。設計としては
返すのが正しく (CLAUDE.md にもそう書いてある)、実装だけが離れていた。

不具合ではないが、設計の問題も 2 つ出た。どちらも「エコーサーバを普通に書く」
だけで踏むもの。

セッションの受信 3 経路が 1 つの錠を共有していて、データグラムを待つ間ストリームを
受け取れなかった。両方を並行に扱うのは普通なので、経路ごとに錠を分けた。

`close` と `wait_closed` が `&mut self` を取っていて、`Arc<Session>` から呼べなかった。
3 経路を並行に扱うには `Arc` に入れるしかないので、**終了カプセルを送る道が実質
ふさがっていた**。すべての操作を共有参照で足りるようにした。

---

## ブラウザでは確かめられないこと

**1 接続に複数セッション。** `serverCertificateHashes` を使うと接続の再利用が
仕様で禁じられる (W3C WebTransport)。`new WebTransport` ごとに別の QUIC 接続に
なるので、多重化はブラウザからは踏めない。
[tests/client_server_sessions.rs](../../tests/client_server_sessions.rs) が 3 本で
確かめている。

**セッション数の上限。** 同じ理由でブラウザからは 2 本目を開けない。
[tests/browser_shaped_requests.rs](../../tests/browser_shaped_requests.rs) の
手書きクライアントが上限超えに 429 が返ることを確かめている。

**GOAWAY を送った後もセッションが動くこと。** 確かめられないのではなく、
**確かめた結果このブラウザでは動かなかった**。

draft-ietf-webtrans-http3-16 §4.7 は、GOAWAY の後に既にあるセッションを
使い続けてよい (MAY) としている。MAY なので、続けないことも仕様の範囲内。
実測した Chromium 141 は続けず、GOAWAY の直後にセッションごと終了した。
識別子を RFC 9114 §5.2 の最大値にしても同じだったので、識別子の値が原因ではない。

1 本だけ畳みたいときは `Session::send_drain` (`WT_DRAIN_SESSION`) を使う。
サンプルサーバはこれを毎回送っていて、その状態で 7 経路すべてが通る。

GOAWAY 自体の送受信は
[tests/client_server_sessions.rs](../../tests/client_server_sessions.rs) と
[tests/browser_shaped_requests.rs](../../tests/browser_shaped_requests.rs) で確認している。
