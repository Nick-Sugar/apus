import Link from "next/link";
import ChatRoom from "./chat-room";
import styles from "../page.module.css";

export default function Chat() {
  return (
    <main className={styles.page}>
      <h1>apus でチャット</h1>
      <p className={styles.lead}>
        エコーと同じサーバの <code>/chat</code> に繋ぐ。発言は単方向ストリーム 1 本ずつで送り、
        サーバが繋いでいる全員へ配り直す。タブを 2 つ開いて試すこと。
      </p>
      <p>
        <Link href="/">エコーの画面へ戻る</Link>
      </p>
      <ChatRoom />
    </main>
  );
}
