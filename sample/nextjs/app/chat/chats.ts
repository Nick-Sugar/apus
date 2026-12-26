/**
 * チャットのワイヤ上の約束。React から切り離してある。
 *
 * 発言 1 つを単方向ストリーム 1 本で送る。サーバは中身を解釈せず、`/chat` に
 * 繋いでいる全員 (自分を含む) へ、サーバから開いた単方向ストリームで配り直す。
 * 中身は `{ name, text }` の JSON。
 */

import { type Manifest, openSession, readToEnd } from "../echoes";

/** 発言 1 つ。 */
export type ChatMessage = {
  name: string;
  text: string;
};

/** サーバが受け取る発言の上限 (`MAX_CHAT_MESSAGE_LEN`)。超えると黙って捨てられる。 */
export const MAX_MESSAGE_BYTES = 4 * 1024;

/** エコー用の接続情報から、チャットの経路へ繋ぐ。指紋は同じ証明書のもの。 */
export function openChat(manifest: Manifest): Promise<WebTransport> {
  const url = new URL(manifest.url);
  url.pathname = "/chat";
  return openSession({ ...manifest, url: url.toString() });
}

/** 発言を 1 本の単方向ストリームで送る。FIN が区切りになる。 */
export async function sendChatMessage(
  transport: WebTransport,
  message: ChatMessage,
): Promise<void> {
  const bytes = new TextEncoder().encode(JSON.stringify(message));
  // 送ってから捨てられるより、ここで止めたほうが理由が分かる。
  if (bytes.byteLength > MAX_MESSAGE_BYTES) {
    throw new Error(`発言が長すぎる (${bytes.byteLength} バイト、上限 ${MAX_MESSAGE_BYTES})`);
  }
  const writable = await transport.createUnidirectionalStream();
  const writer = writable.getWriter();
  await writer.write(bytes);
  await writer.close();
}

/**
 * サーバが配ってくる発言を、セッションが閉じるまで 1 つずつ渡す。
 *
 * 他人の発言は他人が決めた値なので、形を確かめてから渡す。合わないものは捨てる。
 */
export async function receiveChatMessages(
  transport: WebTransport,
  onMessage: (message: ChatMessage) => void,
): Promise<void> {
  const incoming = transport.incomingUnidirectionalStreams.getReader();
  try {
    for (;;) {
      const { value, done } = await incoming.read();
      if (done || value === undefined) {
        return;
      }
      let text: string;
      try {
        text = await readToEnd(value as ReadableStream);
      } catch {
        // 1 本が途中で切られても、残りの発言は読み続ける。終わるのはセッションが閉じたときだけ。
        continue;
      }
      const message = parseChatMessage(text);
      if (message !== null) {
        onMessage(message);
      }
    }
  } finally {
    incoming.releaseLock();
  }
}

/** JSON を発言として読む。形が合わなければ null。 */
export function parseChatMessage(text: string): ChatMessage | null {
  try {
    const value: unknown = JSON.parse(text);
    if (
      typeof value === "object" &&
      value !== null &&
      "name" in value &&
      "text" in value &&
      typeof value.name === "string" &&
      typeof value.text === "string"
    ) {
      return { name: value.name, text: value.text };
    }
  } catch {
    // 壊れた JSON も形の合わないものと同じく捨てる。
  }
  return null;
}
