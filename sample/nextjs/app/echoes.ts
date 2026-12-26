/**
 * ブラウザ側の WebTransport 呼び出し。
 *
 * React から切り離してあるので、ここだけ読めばワイヤの上で何が起きるか分かる。
 * 3 つの経路 (データグラム、双方向ストリーム、単方向ストリーム) はそれぞれ
 * 折り返し方が違う。単方向だけは返す口がないので、サーバが別のストリームを
 * 開き返す。
 */

/** `cargo run --manifest-path sample/server/Cargo.toml` が書き出す接続情報。 */
export type Manifest = {
  url: string;
  fingerprint: string;
};

/** 接続先と証明書の指紋を読む。 */
export async function readManifest(): Promise<Manifest> {
  const response = await fetch("/certificate.json", { cache: "no-store" });
  if (!response.ok) {
    throw new Error(
      "public/certificate.json がない。先に cargo run --manifest-path sample/server/Cargo.toml を動かすこと",
    );
  }
  return (await response.json()) as Manifest;
}

/**
 * SHA-256 の指紋を 16 進で表したときの長さ。
 */
const SHA256_HEX_LENGTH = 64;

/**
 * 16 進の文字列をバイト列にする。
 *
 * 戻り値を `Uint8Array<ArrayBuffer>` と明示する。裸の `Uint8Array` は
 * `SharedArrayBuffer` 由来かもしれない型になり、`BufferSource` として
 * 受け取ってもらえない。
 *
 * **形を確かめてから解く。** `Number.parseInt` は 16 進として読めない部分を
 * `NaN` にし、`Uint8Array` への代入は `NaN` を 0 に丸める。壊れた指紋が黙って
 * 別の指紋になるので、`serverCertificateHashes` に渡る値としては通せない。
 * 照合には失敗する (安全側に倒れる) が、理由の分からない接続失敗になる。
 */
export function decodeHex(hex: string): Uint8Array<ArrayBuffer> {
  if (hex.length !== SHA256_HEX_LENGTH) {
    throw new Error(
      `sha-256 の指紋は 16 進 ${SHA256_HEX_LENGTH} 文字。受け取ったのは ${hex.length} 文字`,
    );
  }
  if (!/^[0-9a-f]+$/i.test(hex)) {
    throw new Error("指紋に 16 進でない文字が混じっている");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

/**
 * セッションを開く。
 *
 * `serverCertificateHashes` を渡すと、その 1 枚に限って信頼鎖も名前も検証せずに
 * 繋ぐ。ローカルの自己署名証明書で試せるのはこの抜け道があるから。
 * 代わりに証明書の側に条件が付く (ECDSA P-256、有効期間 14 日以内)。
 */
export async function openSession(manifest: Manifest): Promise<WebTransport> {
  const transport = new WebTransport(manifest.url, {
    serverCertificateHashes: [
      { algorithm: "sha-256", value: decodeHex(manifest.fingerprint) },
    ],
  });
  await transport.ready;
  return transport;
}

/**
 * データグラムを 1 通送り、返ってきた 1 通を読む。
 *
 * 到達も順序も保証されない。落ちたときにここで待ち続けるのは、そういうもの
 * だと分かるようにするため。
 */
export async function exchangeDatagram(
  transport: WebTransport,
  text: string,
): Promise<string> {
  const writer = transport.datagrams.writable.getWriter();
  await writer.write(new TextEncoder().encode(text));
  writer.releaseLock();

  const reader = transport.datagrams.readable.getReader();
  try {
    const { value, done } = await reader.read();
    if (done || value === undefined) {
      throw new Error("データグラムの受け口が閉じた");
    }
    return new TextDecoder().decode(value as Uint8Array);
  } finally {
    reader.releaseLock();
  }
}

/** 双方向ストリームを開いて書き、同じストリームから読む。 */
export async function exchangeOnBidirectionalStream(
  transport: WebTransport,
  text: string,
): Promise<string> {
  const stream = await transport.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  await writer.write(new TextEncoder().encode(text));
  // サーバは読み切ってから返すので、FIN を立てないと返事が来ない。
  await writer.close();
  return readToEnd(stream.readable);
}

/**
 * 単方向ストリームで送り、サーバが開き返す単方向ストリームで受け取る。
 *
 * 受け口を先に取るのは、書き終えてから取りに行くと、その間に届いたものを
 * 取り逃す余地を作らないため。
 */
export async function exchangeOnUnidirectionalStream(
  transport: WebTransport,
  text: string,
): Promise<string> {
  const incoming = transport.incomingUnidirectionalStreams.getReader();
  try {
    const writable = await transport.createUnidirectionalStream();
    const writer = writable.getWriter();
    await writer.write(new TextEncoder().encode(text));
    await writer.close();

    const { value, done } = await incoming.read();
    if (done || value === undefined) {
      throw new Error("サーバがストリームを開き返さなかった");
    }
    return readToEnd(value as ReadableStream);
  } finally {
    incoming.releaseLock();
  }
}

/**
 * サーバが開いた双方向ストリームを 1 本受け取って読む。
 *
 * こちらから開く経路とは別の道。エコーでは動かないので、サーバは
 * セッションが立った直後に挨拶を 1 本送ってくる。
 */
export async function readServerStream(transport: WebTransport): Promise<string> {
  const incoming = transport.incomingBidirectionalStreams.getReader();
  try {
    const { value, done } = await incoming.read();
    if (done || value === undefined) {
      throw new Error("サーバがストリームを開かなかった");
    }
    return readToEnd((value as WebTransportBidirectionalStream).readable);
  } finally {
    incoming.releaseLock();
  }
}

/**
 * 大きなペイロードを双方向ストリームで往復させ、戻ったバイト数を返す。
 *
 * 1 通に収まらない量を流して、フロー制御と再組み立てを通す。短い文字列の
 * 往復では、この経路は 1 度も試されない。
 */
export async function exchangeLargePayload(
  transport: WebTransport,
  size: number,
): Promise<number> {
  const stream = await transport.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  const chunk = new Uint8Array(64 * 1024).fill(0x61);
  let sent = 0;
  while (sent < size) {
    await writer.write(chunk.subarray(0, Math.min(chunk.length, size - sent)));
    sent += Math.min(chunk.length, size - sent);
  }
  await writer.close();
  return countToEnd(stream.readable);
}

/**
 * 受け付けていない経路へ繋ぎ、断られたかどうかを返す。
 *
 * サーバは拡張 CONNECT に 404 を返す。断ったあとも QUIC 接続は残るはずだが、
 * ブラウザ側からはセッションが開かなかったことしか見えない。
 */
export async function probeRejectedPath(
  manifest: Manifest,
  path: string,
): Promise<boolean> {
  const url = new URL(manifest.url);
  url.pathname = path;
  const transport = new WebTransport(url.toString(), {
    serverCertificateHashes: [
      { algorithm: "sha-256", value: decodeHex(manifest.fingerprint) },
    ],
  });
  try {
    await transport.ready;
  } catch {
    return true;
  }
  // 開いてしまったら後始末をしてから失敗を伝える。
  transport.close();
  return false;
}

/** ストリームを終わりまで読み、バイト数だけ数える。 */
async function countToEnd(stream: ReadableStream): Promise<number> {
  const reader = stream.getReader();
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        return total;
      }
      total += (value as Uint8Array).byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}

/** ストリームを終わりまで読んで文字列にする。 */
export async function readToEnd(stream: ReadableStream): Promise<string> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let text = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      // 分割された多バイト文字を跨いで復号する。
      text += decoder.decode(value as Uint8Array, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}
