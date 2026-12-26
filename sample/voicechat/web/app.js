// apus voicechat のページ。サーバとは WebTransport のセッション 1 本だけで話す。
//
// - 制御ストリーム (最初に開く双方向ストリーム): 4 バイトの長さ + JSON。
// - 音声: Opus 1 フレームをデータグラム 1 つ。
// - 映像: VP8 1 フレームを単方向ストリーム 1 本。
//
// 音声と映像の見出しは 14 バイト (`server/src/protocol.rs` に表がある)。
// 符号化と復号は WebCodecs、マイクとカメラの取り出しは MediaStreamTrackProcessor
// (Chromium 系だけにある) を使う。

const HEADER = 14;
const KIND_AUDIO = 1;
const KIND_VIDEO = 2;
/** キーフレームの間隔 (フレーム数)。途中から入った人はここまで待つ。 */
const KEYFRAME_EVERY = 30;
/** 送り切れていない映像ストリームの数。超えたら落としてキーフレームで追いつく。 */
const MAX_VIDEO_IN_FLIGHT = 4;
const AUDIO = { channelCount: 1, echoCancellation: true, noiseSuppression: true };
const VIDEO = { width: 320, height: 240, frameRate: 15 };

const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const state = {
  me: null,
  guilds: [],
  guildId: null,
  textChannelId: null,
  /** ボイスチャンネル ID → [{ id, name }] */
  voice: new Map(),
  myVoice: null,
  unread: new Set(),
  speaking: new Set(),
};
/** 受け取って復号できた数。e2e が見る。 */
const stats = { audioFrames: 0, videoFrames: 0, sentAudio: 0, sentVideo: 0 };
window.voicechat = { state, stats };

let transport = null;
let control = null;
let datagrams = null;

// ---- 接続と制御ストリーム -------------------------------------------------

async function connect(name) {
  const manifest = await (await fetch("certificate.json", { cache: "no-store" })).json();
  const hash = Uint8Array.from(manifest.fingerprint.match(/../g), (pair) => parseInt(pair, 16));
  transport = new WebTransport(manifest.url, {
    serverCertificateHashes: [{ algorithm: "sha-256", value: hash }],
  });
  await transport.ready;
  const stream = await transport.createBidirectionalStream();
  control = stream.writable.getWriter();
  datagrams = transport.datagrams.writable.getWriter();
  await send({ t: "hello", name });
  readControl(stream.readable);
  readDatagrams();
  readVideoStreams();
  transport.closed.finally(() => toast("切断されました。再読み込みしてください。"));
}

function send(request) {
  const json = encoder.encode(JSON.stringify(request));
  const frame = new Uint8Array(4 + json.length);
  new DataView(frame.buffer).setUint32(0, json.length);
  frame.set(json, 4);
  return control.write(frame);
}

async function readControl(readable) {
  let buffer = new Uint8Array(0);
  for await (const chunk of readable) {
    const joined = new Uint8Array(buffer.length + chunk.length);
    joined.set(buffer);
    joined.set(chunk, buffer.length);
    buffer = joined;
    while (buffer.length >= 4) {
      const length = new DataView(buffer.buffer, buffer.byteOffset).getUint32(0);
      if (buffer.length < 4 + length) break;
      handle(JSON.parse(decoder.decode(buffer.subarray(4, 4 + length))));
      buffer = buffer.slice(4 + length);
    }
  }
}

function handle(event) {
  switch (event.t) {
    case "welcome":
      state.me = { id: event.you, name: event.name };
      state.guilds = event.guilds;
      for (const voice of event.voice) state.voice.set(voice.channel, voice.members);
      $("login").hidden = true;
      $("app").hidden = false;
      selectGuild(state.guilds[0]?.id);
      break;
    case "guild":
      state.guilds.push(event.guild);
      render();
      break;
    case "channel":
      state.guilds.find((guild) => guild.id === event.channel.guild)?.channels.push(event.channel);
      render();
      break;
    case "history":
      if (event.channel === state.textChannelId) renderMessages(event.messages);
      break;
    case "message":
      if (event.message.channel === state.textChannelId) appendMessage(event.message);
      else state.unread.add(event.message.channel);
      render();
      break;
    case "voice":
      onVoiceState(event.channel, event.members);
      break;
    case "error":
      toast(event.message);
      break;
  }
}

// ---- 画面 ---------------------------------------------------------------

function findChannel(id) {
  for (const guild of state.guilds) {
    const channel = guild.channels.find((channel) => channel.id === id);
    if (channel) return channel;
  }
  return null;
}

function selectGuild(id) {
  state.guildId = id;
  const guild = state.guilds.find((guild) => guild.id === id);
  const text = guild?.channels.find((channel) => channel.kind === "text");
  if (text) selectTextChannel(text.id);
  else render();
}

function selectTextChannel(id) {
  state.textChannelId = id;
  state.unread.delete(id);
  $("messages").replaceChildren();
  send({ t: "history", channel: id });
  render();
}

function element(tag, properties = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, properties);
  node.append(...children);
  return node;
}

function render() {
  const guild = state.guilds.find((guild) => guild.id === state.guildId);
  $("guilds").replaceChildren(
    ...state.guilds.map((each) => {
      const button = element("button", { title: each.name, textContent: each.name.slice(0, 2) });
      button.setAttribute("aria-current", String(each.id === state.guildId));
      button.onclick = () => selectGuild(each.id);
      return button;
    }),
    element("button", { className: "add", title: "サーバを作る", textContent: "+", id: "add-guild", onclick: createGuild }),
  );
  $("guild-name").textContent = guild?.name ?? "";
  $("channels").replaceChildren(...(guild ? renderChannels(guild) : []));
  const text = findChannel(state.textChannelId);
  $("channel-title").textContent = text ? `# ${text.name}` : "";
  $("body").placeholder = text ? `#${text.name} へメッセージを送信` : "";
  $("me").textContent = state.me?.name ?? "";
  const voice = findChannel(state.myVoice);
  $("voice-panel").hidden = !voice;
  $("stage").hidden = !voice;
  $("voice-status").textContent = voice ? `音声接続中: ${voice.name}` : "";
}

function renderChannels(guild) {
  const nodes = [];
  for (const kind of ["text", "voice"]) {
    const add = element("button", { title: "チャンネルを作る", textContent: "+", id: `add-${kind}` });
    add.onclick = () => createChannel(guild.id, kind);
    nodes.push(element("div", { className: "category" }, kind === "text" ? "テキストチャンネル" : "ボイスチャンネル", add));
    for (const channel of guild.channels.filter((channel) => channel.kind === kind)) {
      const button = element("button", { className: "channel" }, kind === "text" ? "#" : "🔊", channel.name);
      button.dataset.channelName = channel.name;
      button.classList.toggle("unread", state.unread.has(channel.id));
      const current = kind === "text" ? state.textChannelId : state.myVoice;
      button.setAttribute("aria-current", String(channel.id === current));
      button.onclick = () => (kind === "text" ? selectTextChannel(channel.id) : joinVoice(channel.id));
      nodes.push(button);
      if (kind === "voice") {
        const members = state.voice.get(channel.id) ?? [];
        nodes.push(
          element(
            "ul",
            { className: "voice-members" },
            ...members.map((member) =>
              element("li", { className: state.speaking.has(member.id) ? "speaking" : "", textContent: member.name }),
            ),
          ),
        );
      }
    }
  }
  return nodes;
}

function renderMessages(messages) {
  $("messages").replaceChildren(...messages.map(renderMessage));
  scrollToEnd();
}

function appendMessage(message) {
  $("messages").append(renderMessage(message));
  scrollToEnd();
}

function renderMessage(message) {
  const at = new Date(message.at);
  return element(
    "li",
    { className: "message" },
    element("span", { className: "author", textContent: message.author }),
    element("time", { dateTime: at.toISOString(), textContent: at.toLocaleTimeString() }),
    element("div", { className: "body", textContent: message.body }),
  );
}

function scrollToEnd() {
  const list = $("messages");
  list.scrollTop = list.scrollHeight;
}

function createGuild() {
  const name = prompt("サーバの名前");
  if (name?.trim()) send({ t: "create_guild", name });
}

function createChannel(guild, kind) {
  const name = prompt(kind === "text" ? "テキストチャンネルの名前" : "ボイスチャンネルの名前");
  if (name?.trim()) send({ t: "create_channel", guild, name, kind });
}

let toastTimer = 0;
function toast(text) {
  const node = $("toast");
  node.textContent = text;
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (node.hidden = true), 4000);
}

// ---- ボイスチャンネル -------------------------------------------------------

const media = { stream: null, generation: 0, micOn: true, camOn: true, forceKey: false, inFlight: 0 };
/** 利用者 ID → 受け取り側の状態 (タイル、復号器、再生位置) */
const peers = new Map();
let audioContext = null;

async function joinVoice(channel) {
  if (state.myVoice === channel) return;
  // 再生はページへの操作の中で始めないとブラウザに止められる。
  audioContext ??= new AudioContext({ sampleRate: 48000 });
  await audioContext.resume();
  send({ t: "join_voice", channel });
}

function onVoiceState(channel, members) {
  if (members.length) state.voice.set(channel, members);
  else state.voice.delete(channel);
  const present = members.some((member) => member.id === state.me.id);
  if (present && state.myVoice !== channel) {
    state.myVoice = channel;
    startMedia();
  } else if (!present && state.myVoice === channel) {
    state.myVoice = null;
    stopMedia();
  }
  if (state.myVoice === channel) syncPeers(members);
  render();
}

async function startMedia() {
  const generation = ++media.generation;
  let stream = null;
  for (const constraints of [{ audio: AUDIO, video: VIDEO }, { audio: AUDIO }, { video: VIDEO }]) {
    try {
      stream = await navigator.mediaDevices.getUserMedia(constraints);
      break;
    } catch {
      // マイクかカメラが無い。持っているものだけで入る。
    }
  }
  if (generation !== media.generation) {
    stream?.getTracks().forEach((track) => track.stop());
    return;
  }
  media.stream = stream;
  if (!stream) return toast("マイクもカメラも使えません。聞くだけで参加します。");
  const tile = makeTile("local", `${state.me.name} (自分)`);
  const preview = element("video", { muted: true, autoplay: true, playsInline: true, srcObject: stream });
  tile.prepend(preview);
  const [audio] = stream.getAudioTracks();
  const [video] = stream.getVideoTracks();
  if (audio) pumpAudio(audio, generation);
  if (video) pumpVideo(video, generation);
}

function stopMedia() {
  media.generation++;
  media.stream?.getTracks().forEach((track) => track.stop());
  media.stream = null;
  $("stage").replaceChildren();
  for (const peer of peers.values()) closePeer(peer);
  peers.clear();
}

function makeTile(key, label) {
  const tile = element("div", { className: "tile" }, element("span", { className: "label", textContent: label }));
  tile.dataset.peer = key;
  $("stage").append(tile);
  return tile;
}

function syncPeers(members) {
  const others = members.filter((member) => member.id !== state.me.id);
  for (const [id, peer] of peers) {
    if (!others.some((member) => member.id === id)) {
      closePeer(peer);
      peers.delete(id);
    }
  }
  for (const member of others) {
    if (peers.has(member.id)) continue;
    ensurePeer(member.id, member.name);
    // 入ってきた人がすぐ映像を出せるよう、次のフレームをキーフレームにする。
    media.forceKey = true;
  }
}

function ensurePeer(id, name = "…") {
  let peer = peers.get(id);
  if (!peer) {
    const canvas = element("canvas", { width: 320, height: 240 });
    const tile = makeTile(String(id), name);
    tile.prepend(canvas);
    peer = { id, tile, canvas, audioDecoder: null, channels: 0, videoDecoder: null, lastVideo: -1, playAt: 0, quietUntil: 0 };
    peers.set(id, peer);
  }
  return peer;
}

function closePeer(peer) {
  for (const codec of [peer.audioDecoder, peer.videoDecoder]) {
    try {
      codec?.close();
    } catch {
      // 既に閉じている。
    }
  }
  peer.tile.remove();
}

// ---- 送る -----------------------------------------------------------------

function writeHeader(packet, kind, flags, timestamp) {
  const view = new DataView(packet.buffer);
  packet[0] = kind;
  packet[1] = flags;
  view.setUint32(2, 0); // 送り手はサーバが書く。
  view.setBigUint64(6, BigInt(Math.max(0, Math.round(timestamp))));
}

async function pumpAudio(track, generation) {
  const reader = new MediaStreamTrackProcessor({ track }).readable.getReader();
  let audioEncoder = null;
  for (;;) {
    const { value: data, done } = await reader.read().catch(() => ({ done: true }));
    if (done) break;
    if (generation !== media.generation) {
      data.close();
      break;
    }
    if (!audioEncoder) {
      const channels = data.numberOfChannels;
      audioEncoder = new AudioEncoder({
        output: (chunk) => sendAudio(chunk, channels),
        error: (error) => console.warn("audio encoder", error),
      });
      audioEncoder.configure({ codec: "opus", sampleRate: data.sampleRate, numberOfChannels: channels, bitrate: 32000 });
    }
    if (media.micOn && audioEncoder.state === "configured") audioEncoder.encode(data);
    data.close();
  }
  reader.cancel().catch(() => {});
  if (audioEncoder?.state === "configured") audioEncoder.close();
}

function sendAudio(chunk, channels) {
  const packet = new Uint8Array(HEADER + chunk.byteLength);
  writeHeader(packet, KIND_AUDIO, channels, chunk.timestamp);
  chunk.copyTo(packet.subarray(HEADER));
  datagrams.write(packet).catch(() => {});
  stats.sentAudio++;
}

async function pumpVideo(track, generation) {
  const reader = new MediaStreamTrackProcessor({ track }).readable.getReader();
  let videoEncoder = null;
  let count = 0;
  for (;;) {
    const { value: frame, done } = await reader.read().catch(() => ({ done: true }));
    if (done) break;
    if (generation !== media.generation) {
      frame.close();
      break;
    }
    if (!videoEncoder) {
      videoEncoder = new VideoEncoder({ output: sendVideo, error: (error) => console.warn("video encoder", error) });
      videoEncoder.configure({
        codec: "vp8",
        width: frame.displayWidth & ~1,
        height: frame.displayHeight & ~1,
        bitrate: 400_000,
        framerate: VIDEO.frameRate,
        latencyMode: "realtime",
      });
    }
    if (media.camOn && videoEncoder.state === "configured" && videoEncoder.encodeQueueSize < 3) {
      const keyFrame = media.forceKey || count % KEYFRAME_EVERY === 0;
      media.forceKey = false;
      videoEncoder.encode(frame, { keyFrame });
      count++;
    }
    frame.close();
  }
  reader.cancel().catch(() => {});
  if (videoEncoder?.state === "configured") videoEncoder.close();
}

function sendVideo(chunk) {
  if (media.inFlight >= MAX_VIDEO_IN_FLIGHT) {
    // 1 枚落とすと次のキーフレームまで崩れる。待たずにキーフレームを出す。
    media.forceKey = true;
    return;
  }
  const packet = new Uint8Array(HEADER + chunk.byteLength);
  writeHeader(packet, KIND_VIDEO, chunk.type === "key" ? 1 : 0, chunk.timestamp);
  chunk.copyTo(packet.subarray(HEADER));
  media.inFlight++;
  stats.sentVideo++;
  (async () => {
    const writer = (await transport.createUnidirectionalStream()).getWriter();
    await writer.write(packet);
    await writer.close();
  })()
    .catch(() => {})
    .finally(() => media.inFlight--);
}

// ---- 受け取る ---------------------------------------------------------------

async function readDatagrams() {
  const reader = transport.datagrams.readable.getReader();
  for (;;) {
    const { value, done } = await reader.read().catch(() => ({ done: true }));
    if (done) return;
    onMedia(value);
  }
}

async function readVideoStreams() {
  const reader = transport.incomingUnidirectionalStreams.getReader();
  for (;;) {
    const { value: stream, done } = await reader.read().catch(() => ({ done: true }));
    if (done) return;
    new Response(stream)
      .arrayBuffer()
      .then((buffer) => onMedia(new Uint8Array(buffer)))
      .catch(() => {});
  }
}

function onMedia(packet) {
  if (packet.length <= HEADER || state.myVoice === null) return;
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const sender = view.getUint32(2);
  if (sender === state.me.id) return;
  const timestamp = Number(view.getBigUint64(6));
  const data = packet.subarray(HEADER);
  const peer = ensurePeer(sender);
  if (packet[0] === KIND_AUDIO) decodeAudio(peer, packet[1] || 1, timestamp, data);
  else if (packet[0] === KIND_VIDEO) decodeVideo(peer, (packet[1] & 1) === 1, timestamp, data);
}

function decodeAudio(peer, channels, timestamp, data) {
  if (!peer.audioDecoder || peer.audioDecoder.state === "closed" || peer.channels !== channels) {
    peer.audioDecoder = new AudioDecoder({
      output: (audio) => play(peer, audio),
      error: () => (peer.audioDecoder = null),
    });
    peer.audioDecoder.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: channels });
    peer.channels = channels;
  }
  peer.audioDecoder.decode(new EncodedAudioChunk({ type: "key", timestamp, data }));
}

/** 届いた順に隙間なく並べて鳴らす。遅れすぎたら詰め直す (ゆらぎ吸収は最小限)。 */
function play(peer, audio) {
  const frames = audio.numberOfFrames;
  const buffer = audioContext.createBuffer(audio.numberOfChannels, frames, audio.sampleRate);
  let energy = 0;
  for (let channel = 0; channel < audio.numberOfChannels; channel++) {
    const plane = new Float32Array(frames);
    audio.copyTo(plane, { planeIndex: channel, format: "f32-planar" });
    buffer.copyToChannel(plane, channel);
    if (channel === 0) for (const sample of plane) energy += sample * sample;
  }
  audio.close();
  const source = audioContext.createBufferSource();
  source.buffer = buffer;
  source.connect(audioContext.destination);
  const now = audioContext.currentTime;
  if (peer.playAt < now + 0.02 || peer.playAt > now + 0.5) peer.playAt = now + 0.06;
  source.start(peer.playAt);
  peer.playAt += buffer.duration;
  stats.audioFrames++;
  markSpeaking(peer, Math.sqrt(energy / frames) > 0.02);
}

function markSpeaking(peer, loud) {
  const now = performance.now();
  if (loud) peer.quietUntil = now + 300;
  const speaking = now < peer.quietUntil;
  if (speaking === state.speaking.has(peer.id)) return;
  if (speaking) state.speaking.add(peer.id);
  else state.speaking.delete(peer.id);
  peer.tile.classList.toggle("speaking", speaking);
  render();
}

function decodeVideo(peer, key, timestamp, data) {
  // ストリームは並行に届くので順序が入れ替わりうる。古いものは捨てる。
  if (timestamp <= peer.lastVideo) return;
  if (!peer.videoDecoder || peer.videoDecoder.state === "closed") {
    if (!key) return;
    peer.videoDecoder = new VideoDecoder({
      output: (frame) => draw(peer, frame),
      error: () => (peer.videoDecoder = null),
    });
    peer.videoDecoder.configure({ codec: "vp8" });
  }
  peer.lastVideo = timestamp;
  peer.videoDecoder.decode(new EncodedVideoChunk({ type: key ? "key" : "delta", timestamp, data }));
}

function draw(peer, frame) {
  if (peer.canvas.width !== frame.displayWidth || peer.canvas.height !== frame.displayHeight) {
    peer.canvas.width = frame.displayWidth;
    peer.canvas.height = frame.displayHeight;
  }
  peer.canvas.getContext("2d").drawImage(frame, 0, 0);
  frame.close();
  stats.videoFrames++;
}

// ---- 操作 -----------------------------------------------------------------

$("name").value = localStorage.getItem("voicechat-name") ?? "";
$("login").onsubmit = async (event) => {
  event.preventDefault();
  const name = $("name").value.trim();
  localStorage.setItem("voicechat-name", name);
  $("login-error").textContent = "";
  try {
    await connect(name);
  } catch (error) {
    $("login-error").textContent = `繋げませんでした: ${error.message ?? error}`;
  }
};

$("composer").onsubmit = (event) => {
  event.preventDefault();
  const body = $("body").value;
  if (!body.trim() || state.textChannelId === null) return;
  send({ t: "say", channel: state.textChannelId, body });
  $("body").value = "";
};

$("leave-voice").onclick = () => send({ t: "leave_voice" });

$("toggle-mic").onclick = (event) => {
  media.micOn = !media.micOn;
  event.currentTarget.setAttribute("aria-pressed", String(media.micOn));
};

$("toggle-cam").onclick = (event) => {
  media.camOn = !media.camOn;
  media.forceKey = media.camOn;
  event.currentTarget.setAttribute("aria-pressed", String(media.camOn));
};
