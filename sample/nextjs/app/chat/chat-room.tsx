"use client";

import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import styles from "../page.module.css";
import { readManifest } from "../echoes";
import {
  type ChatMessage,
  openChat,
  receiveChatMessages,
  sendChatMessage,
} from "./chats";

type Status = "idle" | "connecting" | "ready" | "closed";

const STATUS_LABELS: Record<Status, string> = {
  idle: "未接続",
  connecting: "接続中",
  ready: "接続済み",
  closed: "切断",
};

/** 画面に出す 1 行の中身。発言か、接続まわりの知らせ。 */
type LineBody =
  | { kind: "message"; message: ChatMessage }
  | { kind: "note" | "error"; text: string };

type Line = LineBody & { id: number };

/** 画面に残す行数の上限。 */
const MAX_LINES = 500;

function describeError(error: unknown): string {
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

export default function ChatRoom() {
  const [lines, setLines] = useState<Line[]>([]);
  const [status, setStatus] = useState<Status>("idle");
  const [name, setName] = useState("");
  const [draft, setDraft] = useState("");
  const transport = useRef<WebTransport | null>(null);
  const counter = useRef(0);
  const unmounted = useRef(false);
  const log = useRef<HTMLOListElement | null>(null);

  const append = useCallback((line: LineBody) => {
    counter.current += 1;
    const id = counter.current;
    // 古い行から捨てる。開きっぱなしの画面で配られた発言が溜まり続けないように。
    setLines((previous) => [...previous, { ...line, id }].slice(-MAX_LINES));
  }, []);

  // 新しい発言が見えるよう、末尾へ送る。
  useEffect(() => {
    log.current?.scrollTo({ top: log.current.scrollHeight });
  }, [lines]);

  // 画面を離れたら閉じる。残すとサーバ側のセッションが相手を待ち続ける。
  // 接続中に離れると、ここを通った後で openChat が解決する。その分は connect が閉じる。
  useEffect(() => {
    unmounted.current = false;
    return () => {
      unmounted.current = true;
      transport.current?.close();
    };
  }, []);

  const connect = useCallback(async () => {
    setStatus("connecting");
    try {
      const session = await openChat(await readManifest());
      if (unmounted.current) {
        session.close();
        return;
      }
      transport.current = session;
      setStatus("ready");
      append({ kind: "note", text: "入室した" });
      receiveChatMessages(session, (message) => append({ kind: "message", message }))
        .catch(() => {
          // 閉じたときの理由は下の closed が拾う。
        });
      session.closed
        .then(() => append({ kind: "note", text: "サーバが閉じた" }))
        .catch((error: unknown) => append({ kind: "error", text: describeError(error) }))
        .finally(() => {
          transport.current = null;
          setStatus("closed");
        });
    } catch (error) {
      setStatus("idle");
      append({ kind: "error", text: describeError(error) });
    }
  }, [append]);

  const disconnect = useCallback(() => {
    transport.current?.close({ closeCode: 0, reason: "bye" });
  }, []);

  const send = useCallback(
    async (event: FormEvent) => {
      event.preventDefault();
      const session = transport.current;
      const text = draft.trim();
      if (session === null || text === "") {
        return;
      }
      try {
        // 画面には直接足さない。サーバから返ってきたもので届いたことを示す。
        await sendChatMessage(session, { name: name.trim() || "名無し", text });
        setDraft("");
      } catch (error) {
        append({ kind: "error", text: describeError(error) });
      }
    },
    [append, draft, name],
  );

  const connected = status === "ready";

  return (
    <section className={styles.console}>
      <header className={styles.bar}>
        <span className={`${styles.badge} ${styles[status]}`}>
          {STATUS_LABELS[status]}
        </span>
        <button
          type="button"
          onClick={connected ? disconnect : () => void connect()}
          disabled={status === "connecting"}
        >
          {connected ? "退室" : "入室"}
        </button>
      </header>

      <label className={styles.field}>
        名前
        <input value={name} placeholder="名無し" onChange={(event) => setName(event.target.value)} />
      </label>

      <ol className={styles.log} ref={log}>
        {lines.map((line) =>
          line.kind === "message" ? (
            <li key={line.id}>
              <span className={styles.sent}>{line.message.name}</span>: {line.message.text}
            </li>
          ) : (
            <li key={line.id} className={styles[line.kind]}>
              {line.text}
            </li>
          ),
        )}
      </ol>

      <form className={styles.routes} onSubmit={(event) => void send(event)}>
        <input
          className={styles.grow}
          value={draft}
          placeholder={connected ? "発言して Enter" : "先に入室すること"}
          onChange={(event) => setDraft(event.target.value)}
          disabled={!connected}
        />
        <button type="submit" disabled={!connected || draft.trim() === ""}>
          送信
        </button>
      </form>
    </section>
  );
}
