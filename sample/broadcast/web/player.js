// 中継から映像 (H.264) と音声 (Opus) を受けて再生する。取り決めは ../README.md。

/** 届いてから出すまでに溜める時間 (ms)。揺らぎを吸う。 */
const BUFFER_MS = 120;
/** 次の区切りが届いてから、いまの区切りの残りを待つ時間 (ms)。 */
const GROUP_GRACE_MS = 200;
/** 復号したまま抱えるフレーム数。抱えすぎると復号器が止まる。 */
const MAX_PENDING_FRAMES = 16;
const MAX_FRAME_LEN = 4 * 1024 * 1024;
const KIND_STATUS = 0;

const $ = (id) => document.getElementById(id);
const context = $("video").getContext("2d", { alpha: false });
const stats = { live: false, video: 0, audio: 0, groups: 0, skipped: 0, connections: 0, peak: 0, bytes: 0 };
window.broadcast = { stats };

// ---- 時刻 ---------------------------------------------------------------

/**
 * 配信側の時刻を手元の時刻へ写す。
 *
 * いちばん早く届いたものを基準にする。途中参加では区切りの頭からまとめて届くので、
 * 最初の 1 枚を基準にすると、そのぶんずっと遅れて再生してしまう。
 * 5 秒ごとに測り直し、両端の時計のずれに付いていく。
 */
class Timeline {
  best = Infinity;
  previous = Infinity;
  since = 0;

  observe(timestamp) {
    const now = performance.now();
    const offset = now - timestamp / 1000;
    // 配信が始め直された (時刻が 0 に戻った)。
    if (offset > this.offset + 3000) this.best = this.previous = Infinity;
    if (now - this.since > 5000) {
      this.previous = this.best;
      this.best = Infinity;
      this.since = now;
    }
    this.best = Math.min(this.best, offset);
  }

  get offset() {
    return Math.min(this.best, this.previous);
  }

  /** 出すべき時刻 (performance.now() の軸)。 */
  measureDue(timestamp) {
    return timestamp / 1000 + this.offset + BUFFER_MS;
  }
}

let timeline = new Timeline();

// ---- 映像 ---------------------------------------------------------------

let pending = [];
let videoDecoder = null;

function configureVideo(keyframe) {
  const codec = readCodec(keyframe);
  if (videoDecoder?.state === "configured" && videoDecoder.codec === codec) return;
  if (videoDecoder && videoDecoder.state !== "closed") videoDecoder.close();
  videoDecoder = new VideoDecoder({
    output: (frame) => {
      stats.video += 1;
      pending.push(frame);
      while (pending.length > MAX_PENDING_FRAMES) pending.shift().close();
    },
    // 次のキーフレームで作り直す。
    error: (error) => console.warn("video decoder", error),
  });
  // description を渡さなければ Annex B として読む。
  videoDecoder.configure({ codec, optimizeForLatency: true });
  videoDecoder.codec = codec;
}

/** SPS (NAL 種別 7) の先頭 3 バイトが、そのままコーデック文字列になる。 */
function readCodec(data) {
  for (let at = 0; at + 6 < data.length; at += 1) {
    if (data[at] === 0 && data[at + 1] === 0 && data[at + 2] === 1 && (data[at + 3] & 0x1f) === 7) {
      const profile = data.subarray(at + 4, at + 7);
      return `avc1.${[...profile].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
    }
  }
  throw new Error("keyframe has no SPS");
}

function drawVideo() {
  requestAnimationFrame(drawVideo);
  const now = performance.now();
  let due = null;
  while (pending.length && timeline.measureDue(pending[0].timestamp) <= now) {
    due?.close();
    due = pending.shift();
  }
  if (!due) return;
  const { canvas } = context;
  if (canvas.width !== due.displayWidth || canvas.height !== due.displayHeight) {
    canvas.width = due.displayWidth;
    canvas.height = due.displayHeight;
  }
  context.drawImage(due, 0, 0);
  due.close();
}

// ---- 音声 ---------------------------------------------------------------

const audioContext = new AudioContext({ sampleRate: 48000, latencyHint: "interactive" });
const gain = audioContext.createGain();
const meter = audioContext.createAnalyser();
gain.connect(meter).connect(audioContext.destination);
let audioDecoder = null;
let nextAudioTime = 0;

function decodeAudio(packet) {
  if (audioDecoder?.state !== "configured") {
    audioDecoder = new AudioDecoder({
      output: playAudio,
      error: (error) => console.warn("audio decoder", error),
    });
    audioDecoder.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: 2 });
  }
  const timestamp = readTimestamp(packet, 0);
  timeline.observe(timestamp);
  audioDecoder.decode(new EncodedAudioChunk({ type: "key", timestamp, data: packet.subarray(8) }));
}

function playAudio(data) {
  stats.audio += 1;
  if (audioContext.state === "running") {
    const target = audioContext.currentTime + (timeline.measureDue(data.timestamp) - performance.now()) / 1000;
    // 前の音に隙間なく継ぐ。ずれが耳に分かるほど開いたときだけ合わせ直す。
    if (Math.abs(target - nextAudioTime) > 0.08) nextAudioTime = target;
    if (nextAudioTime >= audioContext.currentTime) {
      const buffer = audioContext.createBuffer(data.numberOfChannels, data.numberOfFrames, data.sampleRate);
      for (let channel = 0; channel < data.numberOfChannels; channel += 1) {
        data.copyTo(buffer.getChannelData(channel), { planeIndex: channel, format: "f32-planar" });
      }
      const source = new AudioBufferSourceNode(audioContext, { buffer });
      source.connect(gain);
      source.start(nextAudioTime);
    }
    nextAudioTime += data.numberOfFrames / data.sampleRate;
  }
  data.close();
}

// ---- 受信 ---------------------------------------------------------------

function readTimestamp(bytes, at) {
  return Number(new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(at));
}

/** ストリームから決まった長さを読む。終わっていれば null。 */
class ByteReader {
  chunks = [];
  length = 0;

  constructor(stream) {
    this.reader = stream.getReader();
  }

  async read(length) {
    while (this.length < length) {
      const { value, done } = await this.reader.read();
      if (done) return null;
      this.chunks.push(value);
      this.length += value.length;
      stats.bytes += value.length;
    }
    const result = new Uint8Array(length);
    let filled = 0;
    while (filled < length) {
      const chunk = this.chunks[0];
      const part = chunk.subarray(0, length - filled);
      result.set(part, filled);
      filled += part.length;
      if (part.length === chunk.length) this.chunks.shift();
      else this.chunks[0] = chunk.subarray(part.length);
    }
    this.length -= length;
    return result;
  }
}

/** 区切りを番号順に復号へ渡す。次が来ているのに終わらない区切りは見切る。 */
class GroupPlayer {
  groups = [];
  wake = null;
  last = -1;

  add(sequence, reader) {
    if (sequence <= this.last) {
      reader.reader.cancel().catch(() => {});
      return;
    }
    this.groups.push({ sequence, reader });
    this.groups.sort((a, b) => a.sequence - b.sequence);
    this.wake?.();
  }

  async run(signal) {
    while (!signal.aborted) {
      if (!this.groups.length) {
        await new Promise((resolve) => { this.wake = resolve; });
        continue;
      }
      const group = this.groups[0];
      this.last = group.sequence;
      let abandoned = false;
      const successor = this.waitSuccessor(group).then(() => { abandoned = true; });
      await Promise.race([this.play(group.reader, () => abandoned), successor]);
      if (abandoned) stats.skipped += 1;
      abandoned = true;
      group.reader.reader.cancel().catch(() => {});
      this.groups.splice(this.groups.indexOf(group), 1);
    }
  }

  async waitSuccessor(group) {
    while (this.groups[0] === group && this.groups.length < 2) {
      await new Promise((resolve) => { this.wake = resolve; });
    }
    await new Promise((resolve) => setTimeout(resolve, GROUP_GRACE_MS));
  }

  async play(reader, isAbandoned) {
    stats.groups += 1;
    try {
      for (let isKey = true; ; isKey = false) {
        const header = await reader.read(12);
        if (!header) return;
        const length = new DataView(header.buffer).getUint32(0);
        if (length > MAX_FRAME_LEN) throw new Error("frame is too large");
        const data = await reader.read(length);
        if (!data || isAbandoned()) return;
        const timestamp = readTimestamp(header, 4);
        timeline.observe(timestamp);
        if (isKey) configureVideo(data);
        // 復号に失敗した区切りの残りは捨てる。
        if (videoDecoder.state !== "configured") return;
        videoDecoder.decode(new EncodedVideoChunk({ type: isKey ? "key" : "delta", timestamp, data }));
      }
    } catch (error) {
      // 中継が古い区切りをリセットした。次の区切りへ進む。
      console.debug("group ended", error);
    }
  }
}

async function readStatus(reader) {
  for (let state; (state = await reader.read(1)); ) {
    stats.live = state[0] === 1;
    $("live").hidden = !stats.live;
    $("status").textContent = stats.live ? "" : "配信はまだ始まっていません";
  }
}

async function acceptStream(stream, player) {
  const reader = new ByteReader(stream);
  const kind = await reader.read(1);
  if (!kind) return;
  if (kind[0] === KIND_STATUS) {
    await readStatus(reader);
    return;
  }
  const sequence = await reader.read(8);
  if (sequence) player.add(Number(new DataView(sequence.buffer).getBigUint64(0)), reader);
}

async function forEach(stream, handle) {
  const reader = stream.getReader();
  for (let next; !(next = await reader.read()).done; ) handle(next.value);
}

async function watch() {
  // 証明書は中継の起動ごとに変わるので、繋ぐたびに読み直す。
  const { url, fingerprint } = await (await fetch("watch.json", { cache: "no-store" })).json();
  const value = Uint8Array.from(fingerprint.match(/../g), (hex) => parseInt(hex, 16));
  const transport = new WebTransport(url, { serverCertificateHashes: [{ algorithm: "sha-256", value }] });
  // 失敗は `ready` で受ける。`closed` は未処理の拒否にしない。
  transport.closed.catch(() => {});
  await transport.ready;
  stats.connections += 1;
  timeline = new Timeline();

  const player = new GroupPlayer();
  const stop = new AbortController();
  player.run(stop.signal);
  const streams = forEach(transport.incomingUnidirectionalStreams, (stream) => {
    acceptStream(stream, player).catch(() => {});
  });
  const datagrams = forEach(transport.datagrams.readable, decodeAudio);
  try {
    await Promise.race([transport.closed, streams, datagrams]);
  } finally {
    streams.catch(() => {});
    datagrams.catch(() => {});
    transport.close();
    stop.abort();
    player.wake?.();
  }
}

async function keepWatching() {
  for (;;) {
    try {
      await watch();
    } catch (error) {
      console.warn("disconnected", error);
    }
    stats.live = false;
    $("live").hidden = true;
    $("status").textContent = "中継に繋ぎ直しています";
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}

// ---- 画面 ---------------------------------------------------------------

$("sound").onclick = async () => {
  // 音を出せるのは、利用者が押した後だけ。
  if (audioContext.state === "running") await audioContext.suspend();
  else await audioContext.resume();
};
// よく見るページでは、押さなくても鳴り始めることがある。表示は実際の状態に合わせる。
audioContext.onstatechange = () => {
  const on = audioContext.state === "running";
  $("sound").textContent = on ? "音を消す" : "音を出す";
  $("sound").setAttribute("aria-pressed", String(on));
};
$("volume").oninput = () => { gain.gain.value = Number($("volume").value); };
$("fullscreen").onclick = () => $("screen").requestFullscreen();

let before = { ...stats };
setInterval(() => {
  const samples = new Float32Array(meter.fftSize);
  meter.getFloatTimeDomainData(samples);
  stats.peak = Math.max(...samples.map(Math.abs));
  const { width, height } = context.canvas;
  const kbps = Math.round(((stats.bytes - before.bytes) * 8) / 1000);
  $("stats").textContent = stats.live ? `${width}×${height}  ${stats.video - before.video} fps  ${kbps} kbps` : "";
  before = { ...stats };
}, 1000);

if ("WebTransport" in window && "VideoDecoder" in window && "AudioDecoder" in window) {
  drawVideo();
  keepWatching();
} else {
  $("status").textContent = "このブラウザは WebTransport か WebCodecs に対応していません。Chrome か Edge で開いてください";
}
