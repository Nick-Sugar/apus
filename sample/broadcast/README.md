# broadcast — OBS から WebTransport で配信し、ブラウザへ配る

```
OBS + プラグイン ──WebTransport──► 中継 ──WebTransport──► ブラウザ (何人でも)
   (apus クライアント)          (apus サーバ)            (WebCodecs)
```

apus の応用の見本。本体には含めない。OBS のプラグイン (`plugin/`)、中継 (`server/`)、
視聴ページ (`web/`) の 3 つからなる。

## 動かす

どれもリポジトリの根で。要るのは Docker と OBS 30 以上。

1. 中継とページを立てる。

   ```bash
   docker compose -f sample/broadcast/compose.yml up --build
   ```

2. **OBS を閉じて**、プラグインを入れる (Windows。最初の 1 回だけ)。DLL は Docker の中で
   組むので、Rust も OBS の開発用ファイルも要らない。

   ```powershell
   powershell -ExecutionPolicy Bypass -File sample\broadcast\install.ps1
   ```

3. OBS を開き、**ツール → apus WebTransport: 配信を開始**。
4. Chrome か Edge で <http://localhost:8090> を開く。何枚開いてもよい。

- OBS の「配信開始」ボタンとは別物で、同時に使える。
- 中継を立て直しても OBS とページは自分で繋ぎ直す。鍵と証明書も読み直す。
- うまくいかないときは OBS の **ヘルプ → ログファイル** で `[apus-broadcast]` を探す。
- 使うポートは UDP 4434 と TCP 8090。どちらもループバックにだけ出す。8090 が埋まって
  いたら `BROADCAST_WEB_PORT` で変える。
- 外すときは `install.ps1 -Uninstall`。

設定は `%APPDATA%\obs-studio\plugin_config\apus-broadcast\config.json`。次に配信を
始めたときから効く。

| 項目 | 既定 | 意味 |
|------|------|------|
| `connection` | `install.ps1` が書く | 中継が書く `private/publish.json` の場所 |
| `video_encoder` | `obs_x264` | OBS の H.264 符号化器の ID。NVIDIA なら `obs_nvenc_h264_tex` |
| `video_bitrate` | 6000 | kbps |
| `audio_bitrate` | 160 | kbps |

## 作り

- **映像は「区切り」ごとに単方向ストリーム 1 本。** 区切りはキーフレームから次の
  キーフレームの手前まで (1 秒)。中では順序が保たれ、損失の影響は区切りをまたがない。
- **音声はデータグラム。** Opus 20 ms を 1 通ずつ。遅れて届いた音は要らない。
- **中継は中身を見ない。** 受けたフレームを 1 度だけ確保し、全員へ同じものを書く。
  復号も変換もしないので、人数で増えるのは送信だけ。
- **途中から見る人には、いまの区切りを頭から渡す。** 次のキーフレームを待たずに映る。
- **遅い人は最新へ飛ばす。** 次の区切りが始まって 0.5 秒たっても前を送り終えなければ
  リセットして捨てる。遅れが溜まらず、他の人にも影響しない。
- 配るのは人数ぶんのユニキャスト。WebTransport は 1 対 1 の接続なので、IP マルチキャスト
  には載らない。
- **配信には鍵が要る。** 中継が起動ごとに作って `private/publish.json` に書く。このファイルは
  追跡せず、`web` にも渡さない。`/publish` は `origin` を持つ要求 (ブラウザ) を断る。
- 後から来た配信者が前の配信者を追い出す。回線が切れた OBS が、前の接続の
  タイムアウトを待たずに戻れる。

## 取り決め

数はすべてビッグエンディアン。

| どこ | 形 |
|------|------|
| `/publish` 双方向 (1 本目) | 鍵 → FIN。合っていれば 1 バイト返る |
| `/publish` 単方向 (区切り) | 番号 u64、フレームの並び |
| `/watch` 単方向 (状態) | `0`、以後 1 バイトずつ (1 = 配信中、0 = 止まっている) |
| `/watch` 単方向 (区切り) | `1`、番号 u64、フレームの並び |
| フレーム | 長さ u32、時刻 u64 (µs)、H.264 (Annex B)。区切りの先頭はキーフレームで、SPS と PPS を含む |
| データグラム | 時刻 u64 (µs)、Opus のパケット |

## 確かめる

DinD の `dev` で。本物の OBS (Ubuntu の 30.0.2) を画面なしで動かし、Chromium で見る。

```bash
docker compose -f docker/compose.yml exec dev sh sample/broadcast/e2e/run.sh
```

## 入れていないもの

- 認証つきの視聴、複数の配信、録画、画質の切り替え。
- 別の PC からの視聴。ページを HTTPS で配り、ポートを外へ出し、`BROADCAST_AUTHORITY` と
  証明書の名前、`ALLOWED_ORIGINS` を変える必要がある。
- H.264 以外の映像と、HDR。
- OBS が異常終了したとき、すぐに配信終了と出すこと。アイドルタイムアウト (30 秒) を待つ。

## ライセンス

`plugin/` だけは GPL-3.0-or-later。libobs (GPL-2.0-or-later) に繋がるため。
