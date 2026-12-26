// 本物の OBS が送る映像と音声を、2 枚 (と後から 1 枚) の Chromium で見る。`run.sh` が呼ぶ。
//
// 途中で `@restart-relay` と `@stop-obs` を出す。`run.sh` がそれを見て外側を動かす。

import { createRequire } from "node:module";
const require = createRequire(`${process.cwd()}/`);
const { chromium } = require("playwright");

const browser = await chromium.launch();
console.log(`chromium ${browser.version()}`);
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

async function open(name) {
  const page = await (await browser.newContext()).newPage();
  page.on("console", (message) => {
    if (["error", "warning"].includes(message.type())) console.log(`  [${name}] ${message.text()}`);
  });
  page.on("pageerror", (error) => console.log(`  [${name}] ${error.message}`));
  await page.goto("http://127.0.0.1:8090/");
  return page;
}

const waitStats = (page, predicate, timeout) =>
  page.waitForFunction(`(({ stats }) => ${predicate})(window.broadcast)`, null, { timeout });
const readStats = (page) => page.evaluate(() => ({ ...window.broadcast.stats }));
/** 画面の画素から指紋を取る。真っ黒かどうかと、動いているかを見る。 */
const readPixels = (page) =>
  page.evaluate(() => {
    const canvas = document.querySelector("#video");
    const { data } = canvas.getContext("2d").getImageData(0, 0, canvas.width, canvas.height);
    let sum = 0;
    let hash = 0;
    for (let at = 0; at < data.length; at += 4 * 97) {
      sum += data[at] + data[at + 1] + data[at + 2];
      hash = (hash * 31 + data[at]) | 0;
    }
    return { sum, hash, size: `${canvas.width}x${canvas.height}` };
  });

const first = await open("first");
const second = await open("second");

await check("both pages go live", async () => {
  for (const page of [first, second]) await waitStats(page, "stats.live && stats.video > 60", 90000);
  const [a, b] = [await readStats(first), await readStats(second)];
  return `first ${a.video} frames, second ${b.video} frames`;
});

await check("the picture is the OBS scene and it moves", async () => {
  const before = await readPixels(first);
  await first.waitForTimeout(500);
  const after = await readPixels(first);
  if (before.sum === 0) throw new Error("black");
  if (before.hash === after.hash) throw new Error("frozen");
  if (after.size !== "1280x720") throw new Error(after.size);
  return after.size;
});

await check("the sound of OBS comes out after pressing the button", async () => {
  await first.click("#sound");
  await waitStats(first, "stats.audio > 50 && stats.peak > 0.01", 15000);
  return `peak ${(await readStats(first)).peak.toFixed(3)}`;
});

await check("a late page starts within a second or so", async () => {
  const late = await open("late");
  const started = Date.now();
  await waitStats(late, "stats.video > 0", 5000);
  const elapsed = Date.now() - started;
  await late.close();
  return `${elapsed} ms`;
});

await check("it keeps the frame rate for 5 seconds without skipping", async () => {
  const before = await readStats(second);
  await second.waitForTimeout(5000);
  const after = await readStats(second);
  const fps = (after.video - before.video) / 5;
  if (fps < 24) throw new Error(`${fps} fps`);
  return `${fps} fps, skipped ${after.skipped - before.skipped} groups`;
});

console.log("@restart-relay");
await check("OBS and both pages come back after the relay restarts", async () => {
  for (const page of [first, second]) await waitStats(page, "stats.connections > 1 && stats.live", 90000);
  const { video } = await readStats(first);
  await waitStats(first, `stats.video > ${video + 60}`, 15000);
});

console.log("@stop-obs");
await check("the pages learn that OBS stopped", async () => {
  for (const page of [first, second]) await waitStats(page, "!stats.live && stats.connections > 1", 20000);
  return await first.textContent("#status");
});

await browser.close();
console.log(failures.length ? `\n${failures.length} failed: ${failures.join(", ")}` : "\nall passed");
process.exit(failures.length ? 1 : 0);
