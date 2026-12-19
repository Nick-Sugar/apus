"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import styles from "./page.module.css";
import {
  exchangeDatagram,
  exchangeLargePayload,
  exchangeOnBidirectionalStream,
  exchangeOnUnidirectionalStream,
  openSession,
  probeRejectedPath,
  readManifest,
  readServerStream,
} from "./echoes";

/** 画面に出す 1 行。 */
type Entry = {
  id: number;
  tone: "sent" | "received" | "note" | "error";
  text: string;
};

/** 接続の状態。 */
type Status = "idle" | "connecting" | "ready" | "closed";

/** 送り方の 3 経路。WebTransport が持つ経路そのもの。 */
const ROUTES = [
  { label: "データグラム", exchange: exchangeDatagram },
  { label: "双方向ストリーム", exchange: exchangeOnBidirectionalStream },
  { label: "単方向ストリーム", exchange: exchangeOnUnidirectionalStream },
] as const;

/** 大きなペイロードの試験に使う量。1 通にも 1 フレームにも収まらない。 */
const LARGE_PAYLOAD_BYTES = 1024 * 1024;

/** サーバが受け付けない経路。404 で断られること。 */
const REJECTED_PATH = "/nope";

/** 状態の表示名。 */
const STATUS_LABELS: Record<Status, string> = {
  idle: "未接続",
  connecting: "接続中",
  ready: "接続済み",
  closed: "切断",
};

/** 例外を読める 1 行にする。 */
function describeError(error: unknown): string {
  if (
    typeof WebTransportError !== "undefined" &&
    error instanceof WebTransportError
  ) {
    return `${error.name}: ${error.message} (source=${error.source})`;
  }
  if (error instanceof Error) {
    return `${error.name}: ${error.message}`;
  }
  return String(error);
}

export default function EchoConsole() {
  const [entries, setEntries] = useState<Entry[]>([]);
  const [status, setStatus] = useState<Status>("idle");
  const [message, setMessage] = useState("hello from the browser");
  const transport = useRef<WebTransport | null>(null);
  const counter = useRef(0);

  const append = useCallback((tone: Entry["tone"], text: string) => {
    counter.current += 1;
    const id = counter.current;
    setEntries((previous) => [...previous, { id, tone, text }]);
  }, []);

  useEffect(() => {
    if (typeof WebTransport === "undefined") {
      append(
        "error",
        "このブラウザには WebTransport がない。Chrome か Edge で開くこと。",
      );
    }
  }, [append]);

  const watchClose = useCallback(
    (session: WebTransport) => {
      session.closed
        .then(() => {
          setStatus("closed");
          append("note", "サーバがセッションを閉じた");
        })
        .catch((error: unknown) => {
          setStatus("closed");
          append("error", describeError(error));
        });
    },
    [append],
  );

  const connect = useCallback(async () => {
    setStatus("connecting");
    try {
      const manifest = await readManifest();
      append("note", `接続先 ${manifest.url}`);
      append("note", `証明書 sha-256 ${manifest.fingerprint.slice(0, 16)}...`);
      const session = await openSession(manifest);
      transport.current = session;
      setStatus("ready");
      append("note", "セッション確立");
      watchClose(session);
    } catch (error) {
      setStatus("idle");
      append("error", describeError(error));
    }
  }, [append, watchClose]);

  const disconnect = useCallback(() => {
    transport.current?.close({ closeCode: 0, reason: "done" });
    transport.current = null;
    setStatus("closed");
    append("note", "こちらから閉じた");
  }, [append]);

  const send = useCallback(
    async (route: (typeof ROUTES)[number]) => {
      const session = transport.current;
      if (session === null) {
        append("error", "先に接続すること");
        return;
      }
      append("sent", `${route.label} → ${message}`);
      try {
        const echoed = await route.exchange(session, message);
        append("received", `${route.label} ← ${echoed}`);
      } catch (error) {
        append("error", describeError(error));
      }
    },
    [append, message],
  );

  const readGreeting = useCallback(async () => {
    const session = transport.current;
    if (session === null) {
      append("error", "先に接続すること");
      return;
    }
    try {
      append("received", `サーバ発ストリーム ← ${await readServerStream(session)}`);
    } catch (error) {
      append("error", describeError(error));
    }
  }, [append]);

  const sendLargePayload = useCallback(async () => {
    const session = transport.current;
    if (session === null) {
      append("error", "先に接続すること");
      return;
    }
    append("sent", `大きなデータ → ${LARGE_PAYLOAD_BYTES} バイト`);
    try {
      const echoed = await exchangeLargePayload(session, LARGE_PAYLOAD_BYTES);
      const verdict = echoed === LARGE_PAYLOAD_BYTES ? "一致" : "不一致";
      append(
        echoed === LARGE_PAYLOAD_BYTES ? "received" : "error",
        `大きなデータ ← ${echoed} バイト (${verdict})`,
      );
    } catch (error) {
      append("error", describeError(error));
    }
  }, [append]);

  const probeRejection = useCallback(async () => {
    append("sent", `拒否される経路 → ${REJECTED_PATH}`);
    try {
      const refused = await probeRejectedPath(await readManifest(), REJECTED_PATH);
      append(
        refused ? "received" : "error",
        refused
          ? `拒否される経路 ← 断られた (期待どおり)`
          : `拒否される経路 ← 受け入れられてしまった`,
      );
    } catch (error) {
      append("error", describeError(error));
    }
  }, [append]);

  const connected = status === "ready";

  return (
    <section className={styles.console}>
      <header className={styles.bar}>
        <span className={`${styles.badge} ${styles[status]}`}>
          {STATUS_LABELS[status]}
        </span>
        <button
          type="button"
          onClick={connected ? disconnect : connect}
          disabled={status === "connecting"}
        >
          {connected ? "切断" : "接続"}
        </button>
        <button type="button" onClick={() => setEntries([])}>
          消去
        </button>
      </header>

      <label className={styles.field}>
        送る文字列
        <input
          value={message}
          onChange={(event) => setMessage(event.target.value)}
        />
      </label>

      <div className={styles.routes}>
        {ROUTES.map((route) => (
          <button
            key={route.label}
            type="button"
            onClick={() => void send(route)}
            disabled={!connected}
          >
            {route.label}
          </button>
        ))}
      </div>

      <div className={styles.routes}>
        <button type="button" onClick={() => void readGreeting()} disabled={!connected}>
          サーバ発ストリーム
        </button>
        <button type="button" onClick={() => void sendLargePayload()} disabled={!connected}>
          1 MiB 往復
        </button>
        <button type="button" onClick={() => void probeRejection()}>
          拒否される経路
        </button>
      </div>

      <ol className={styles.log}>
        {entries.map((entry) => (
          <li key={entry.id} className={styles[entry.tone]}>
            {entry.text}
          </li>
        ))}
      </ol>
    </section>
  );
}
