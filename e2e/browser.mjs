// 実際の Chromium から見本サーバへ WebTransport で繋ぎ、経路ごとに確かめる。
//
// `inside.sh` が Playwright のコンテナの中で動かす。ページは `http://localhost:8080`
// から配る。WebTransport は安全な文脈でしか使えず、localhost はその扱いになる。
// オリジンは `http://localhost:8080` で、見本サーバの許可 (`http://localhost`、
// ポートは問わない) に当たる。
//
// 確かめるもの:
// - セッションの確立 (拡張 CONNECT、SETTINGS、QPACK をブラウザの実装で通す)
// - サーバが開いた双方向ストリーム (挨拶)
// - データグラム、双方向・単方向ストリームの折り返し
// - 受信窓を跨ぐ 3 MiB の往復
// - 受け付けない経路が断られること
// - 2 つのページのあいだのチャット
// - ブラウザが閉じたときの終了符号がサーバに届くこと

import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { chromium } from "playwright";

const [manifestPath, serverLogPath] = process.argv.slice(2);
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const PAGE_PORT = 8080;
const CLOSE_CODE = 42;

const page = createServer((_, response) => {
  response.writeHead(200, { "content-type": "text/html" });
  response.end("<!doctype html><title>apus e2e</title>");
});
await new Promise((resolve) => page.listen(PAGE_PORT, "127.0.0.1", resolve));

const browser = await chromium.launch();
const failures = [];

/** 1 つの確認を走らせ、結果を 1 行で出す。失敗しても残りは続ける。 */
async function check(name, run) {
  try {
    const detail = await run();
    console.log(`ok    ${name}${detail === undefined ? "" : `  (${detail})`}`);
  } catch (error) {
    failures.push(name);
    console.log(`FAIL  ${name}: ${error?.message ?? error}`);
  }
}

/** 新しいページを開き、`manifest` を渡せる状態にする。 */
async function openPage() {
  const tab = await browser.newPage();
  await tab.goto(`http://localhost:${PAGE_PORT}/`);
  await tab.evaluate(installHelpers);
  return tab;
}

/** ページの中に置く道具。`evaluate` に渡すので、外の変数は使えない。 */
function installHelpers() {
  const hex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
  window.connect = async (manifest, path) => {
    const url = new URL(manifest.url);
    url.pathname = path;
    const transport = new WebTransport(url.toString(), {
      serverCertificateHashes: [{ algorithm: "sha-256", value: hex(manifest.fingerprint) }],
    });
    await transport.ready;
    return transport;
  };
  window.readAll = async (readable) => {
    const chunks = [];
    for await (const chunk of readable) chunks.push(chunk);
    return new Uint8Array(await new Blob(chunks).arrayBuffer());
  };
  window.text = (bytes) => new TextDecoder().decode(bytes);
  window.withDeadline = (promise, milliseconds, what) =>
    Promise.race([
      promise,
      new Promise((_, reject) => setTimeout(() => reject(new Error(`${what} timed out`)), milliseconds)),
    ]);
}

const echo = await openPage();
console.log(`chromium ${browser.version()}`);

await check("opens a session", () =>
  echo.evaluate(async (manifest) => {
    window.session = await window.connect(manifest, "/echo");
  }, manifest),
);

await check("reads the stream the server opens", () =>
  echo.evaluate(async () => {
    const incoming = window.session.incomingBidirectionalStreams.getReader();
    const { value } = await window.withDeadline(incoming.read(), 5000, "greeting");
    incoming.releaseLock();
    const greeting = window.text(await window.readAll(value.readable));
    if (greeting !== "hello from the server") throw new Error(`got ${greeting}`);
    return greeting;
  }),
);

await check("echoes a datagram", () =>
  echo.evaluate(async () => {
    // 到達保証が無いので、届くまで数回送る。
    const reader = window.session.datagrams.readable.getReader();
    const writer = window.session.datagrams.writable.getWriter();
    try {
      for (let attempt = 1; attempt <= 5; attempt += 1) {
        await writer.write(new TextEncoder().encode("ping"));
        try {
          const { value } = await window.withDeadline(reader.read(), 1000, "datagram");
          const echoed = window.text(value);
          if (echoed !== "ping") throw new Error(`got ${echoed}`);
          return `attempt ${attempt}`;
        } catch (error) {
          if (attempt === 5) throw error;
        }
      }
    } finally {
      reader.releaseLock();
      writer.releaseLock();
    }
  }),
);

await check("echoes on a bidirectional stream", () =>
  echo.evaluate(async () => {
    const stream = await window.session.createBidirectionalStream();
    const writer = stream.writable.getWriter();
    await writer.write(new TextEncoder().encode("hello"));
    await writer.close();
    const echoed = window.text(await window.withDeadline(window.readAll(stream.readable), 5000, "echo"));
    if (echoed !== "hello") throw new Error(`got ${echoed}`);
  }),
);

await check("echoes over unidirectional streams", () =>
  echo.evaluate(async () => {
    const incoming = window.session.incomingUnidirectionalStreams.getReader();
    const writable = await window.session.createUnidirectionalStream();
    const writer = writable.getWriter();
    await writer.write(new TextEncoder().encode("one way"));
    await writer.close();
    const { value } = await window.withDeadline(incoming.read(), 5000, "reply stream");
    incoming.releaseLock();
    const echoed = window.text(await window.readAll(value));
    if (echoed !== "one way") throw new Error(`got ${echoed}`);
  }),
);

await check("round-trips 3 MiB on one stream", () =>
  echo.evaluate(async () => {
    const size = 3 * 1024 * 1024;
    const stream = await window.session.createBidirectionalStream();
    const writer = stream.writable.getWriter();
    const chunk = new Uint8Array(64 * 1024).fill(0x61);
    const reading = window.readAll(stream.readable);
    for (let sent = 0; sent < size; sent += chunk.length) await writer.write(chunk);
    await writer.close();
    const echoed = await window.withDeadline(reading, 20000, "3 MiB");
    if (echoed.length !== size || echoed.some((byte) => byte !== 0x61)) {
      throw new Error(`got ${echoed.length} bytes back`);
    }
    return `${echoed.length} bytes`;
  }),
);

await check("is refused on a path the server does not serve", () =>
  echo.evaluate(async (manifest) => {
    try {
      const transport = await window.connect(manifest, "/nowhere");
      transport.close();
    } catch {
      return "refused";
    }
    throw new Error("the session opened");
  }, manifest),
);

await check("chats between two pages", async () => {
  const other = await openPage();
  try {
    const receiving = other.evaluate(async (manifest) => {
      const transport = await window.connect(manifest, "/chat");
      window.chatReady = true;
      const incoming = transport.incomingUnidirectionalStreams.getReader();
      for (;;) {
        const { value } = await window.withDeadline(incoming.read(), 10000, "chat message");
        const message = JSON.parse(window.text(await window.readAll(value)));
        if (message.name === "alice") return message.text;
      }
    }, manifest);
    await other.waitForFunction(() => window.chatReady === true);
    await echo.evaluate(async (manifest) => {
      const transport = await window.connect(manifest, "/chat");
      const writable = await transport.createUnidirectionalStream();
      const writer = writable.getWriter();
      await writer.write(new TextEncoder().encode(JSON.stringify({ name: "alice", text: "hi bob" })));
      await writer.close();
    }, manifest);
    const received = await receiving;
    if (received !== "hi bob") throw new Error(`got ${received}`);
    return received;
  } finally {
    await other.close();
  }
});

await check(`carries the close code ${CLOSE_CODE} to the server`, async () => {
  await echo.evaluate(async (code) => {
    window.session.close({ closeCode: code, reason: "bye" });
    await window.withDeadline(window.session.closed, 5000, "closed");
  }, CLOSE_CODE);
  // サーバは終わったセッションの符号を 1 行書く。
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    if (readFileSync(serverLogPath, "utf8").includes(`session ended  Some(${CLOSE_CODE})`)) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("the server never logged the code");
});

await browser.close();
page.close();
if (failures.length > 0) {
  console.log(`\n${failures.length} failed: ${failures.join(", ")}`);
  process.exit(1);
}
console.log("\nall passed");
