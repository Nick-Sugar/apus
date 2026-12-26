# voicechat

apus で組んだ Discord 風のチャット。**ボイス・ビデオ・テキストを WebTransport の
セッション 1 本で運ぶ。** サーバ (ギルド)、テキストチャンネル、ボイスチャンネルがあり、
発言とサーバ・チャンネルは SQLite に残る。

相互運用を確かめる見本 (`sample/server`、`nextjs`、`csharp`) とは別物で、
こちらは「apus の上に応用を書くとこうなる」の見本。

## 動かす

リポジトリの根で:

```bash
docker compose -f sample/voicechat/compose.yml up --build
```

Chrome か Edge で <http://localhost:8080> を開き、名前を入れて入る。別のウィンドウ
(シークレットウィンドウでもよい) でもう 1 人入れば、テキストとボイスを試せる。
ボイスチャンネル (🔊) を押すとマイクとカメラを求められる。

- 使うポートは UDP 4433 (WebTransport) と TCP 8080 (ページ)。どちらもループバックにだけ出す。
  8080 が他で埋まっていたら `VOICECHAT_WEB_PORT=8081` のように変える
  (PowerShell なら `$env:VOICECHAT_WEB_PORT=8081` してから `up`)。
- 発言は名前付きボリューム `voicechat_data` に残る。消すなら `docker compose -f sample/voicechat/compose.yml down -v`。
- 証明書は起動ごとに作り直し、指紋を `certificate.json` で配る (`serverCertificateHashes`)。
  サーバを立て直したらページも読み込み直す。

Docker を使わないなら、サーバを `cargo run --manifest-path sample/voicechat/server/Cargo.toml`
で立て、`sample/voicechat/web/` を何かの静的サーバ (例: `python -m http.server 8080 -d sample/voicechat/web`)
で配る。

## 作り

| もの | 運び方 | 理由 |
|------|--------|------|
| 発言、チャンネル作成、ボイスの出入り | 制御ストリーム (ページが最初に開く双方向ストリーム)。4 バイトの長さ + JSON | 落ちてはならない |
| 音声 | Opus 20 ms を 1 データグラム | 遅れた音は要らない。再送しないほうがよい |
| 映像 | VP8 1 フレームを単方向ストリーム 1 本 | キーフレームはデータグラムに収まらない。FIN が区切り |

- **サーバは中継するだけ** (SFU の形)。復号も混ぜ合わせもせず、同じボイスチャンネルの
  他の人へそのまま配る。送り手の ID はサーバが書き込み、ページに名乗らせない。
- 符号化と復号はページの WebCodecs、マイクとカメラの取り出しは
  `MediaStreamTrackProcessor`。**Chromium 系 (Chrome・Edge) だけで動く。**
- 映像は 2 秒ごとと、誰かが入ってきたときにキーフレームを出す。送りきれない
  フレームは落とし、次のキーフレームで追いつく。

| ファイル | 中身 |
|----------|------|
| `server/src/main.rs` | 証明書、待ち受け、経路・`:authority`・`origin` の照合 |
| `server/src/hub.rs` | 繋いでいる人、ボイスチャンネルの顔ぶれ、音声と映像の中継 |
| `server/src/protocol.rs` | 制御ストリームの形、名前と発言の検査、メディアの見出し |
| `server/src/store.rs` | SQLite (サーバ・チャンネル・発言) |
| `web/app.js` | 画面、WebCodecs、WebTransport |

## 確かめ方

DinD の `dev` で、偽のカメラとマイクを付けた Chromium を 2 枚立てて回す。

```bash
docker compose -f docker/compose.yml exec dev sh sample/voicechat/e2e/run.sh
```

テキストの往復、発言に混ぜたタグが実行されないこと、チャンネル作成の配信、音声と
映像の双方向、退出、サーバを立て直した後に発言とチャンネルが残っていることを見る。

## 見本なので省いたもの

- **認証が無い。** 名前は名乗った値をそのまま使う。誰でもサーバとチャンネルを作れる
  (サーバ 32、チャンネルは 1 サーバ 32 まで)。
- ゆらぎの吸収は最小限で、音声は届いた順に隙間なく並べるだけ。エコーキャンセルは
  ブラウザ任せ。
- 1 ボイスチャンネル 8 人まで。中継は人数の 2 乗で増える。
- 画面共有、既読、編集・削除、通知は無い。
