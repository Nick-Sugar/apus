// voicechat を 2 枚 (と後から 1 枚) の Chromium で確かめる。`run.sh` が呼ぶ。
//
//   node check.mjs live <token>     テキスト、チャンネル作成、音声と映像の往復
//   node check.mjs persist <token>  サーバを立て直した後も残っているか
//
// カメラとマイクは Chromium の偽物 (色の動く絵とビープ音)。

import { createRequire } from "node:module";
const require = createRequire(`${process.cwd()}/`);
const { chromium } = require("playwright");

const [phase, token] = process.argv.slice(2);
const BASE = "http://127.0.0.1:8080/";
const browser = await chromium.launch({
  args: ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream", "--autoplay-policy=no-user-gesture-required"],
});
console.log(`chromium ${browser.version()}  phase ${phase}`);
const failures = [];

async function check(name, run) {
  try {
    const detail = await run();
    console.log(`ok    ${name}${detail === undefined ? "" : `  (${detail})`}`);
  } catch (error) {
    failures.push(name);
    console.log(`FAIL  ${name}: ${error?.message ?? error}`);
  }
}

async function login(name) {
  const page = await (await browser.newContext()).newPage();
  page.on("console", (message) => {
    if (["error", "warning"].includes(message.type())) console.log(`  [${name}] ${message.text()}`);
  });
  page.on("pageerror", (error) => console.log(`  [${name}] ${error.message}`));
  await page.goto(BASE);
  await page.fill("#name", name);
  await page.click("#login button");
  await page.waitForFunction(() => window.voicechat.state.me !== null, null, { timeout: 15000 });
  return page;
}

const seesText = (page, text) =>
  page.waitForFunction((text) => document.querySelector("#messages").textContent.includes(text), text, { timeout: 10000 });

if (phase === "live") {
  const alice = await login("alice");
  const bob = await login("bob");

  await check("a message reaches the other page", async () => {
    await alice.fill("#body", token);
    await alice.press("#body", "Enter");
    await seesText(bob, token);
  });

  await check("markup in a message stays text", async () => {
    const markup = `<img src=x onerror="window.pwned=1">${token}`;
    await bob.fill("#body", markup);
    await bob.press("#body", "Enter");
    await seesText(alice, markup);
    if (await alice.evaluate(() => window.pwned)) throw new Error("the markup ran");
  });

  await check("a new channel shows up for everyone", async () => {
    alice.once("dialog", (dialog) => dialog.accept("random"));
    await alice.click("#add-text");
    await bob.waitForSelector('[data-channel-name="random"]', { timeout: 10000 });
  });

  await check("audio and video flow both ways in a voice channel", async () => {
    await alice.click('[data-channel-name="Lounge"]');
    await bob.click('[data-channel-name="Lounge"]');
    const flowing = () => window.voicechat.stats.audioFrames > 50 && window.voicechat.stats.videoFrames > 15;
    await Promise.all([alice, bob].map((page) => page.waitForFunction(flowing, null, { timeout: 30000 })));
    const [a, b] = await Promise.all([alice, bob].map((page) => page.evaluate(() => window.voicechat.stats)));
    return `alice heard ${a.audioFrames} / saw ${a.videoFrames}, bob heard ${b.audioFrames} / saw ${b.videoFrames}`;
  });

  await check("leaving the voice channel removes the tile on the other side", async () => {
    await alice.click("#leave-voice");
    await bob.waitForFunction(
      () => !document.querySelector('#stage [data-peer]:not([data-peer="local"])'),
      null,
      { timeout: 10000 },
    );
  });
} else {
  await check("messages and channels survive a server restart", async () => {
    const carol = await login("carol");
    await seesText(carol, token);
    await carol.waitForSelector('[data-channel-name="random"]', { timeout: 10000 });
  });
}

await browser.close();
if (failures.length) {
  console.log(`${failures.length} failed`);
  process.exit(1);
}
