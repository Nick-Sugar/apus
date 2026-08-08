import EchoConsole from "./echo-console";
import styles from "./page.module.css";

export default function Home() {
  return (
    <main className={styles.page}>
      <h1>rustport のエコーサーバに繋ぐ</h1>
      <p className={styles.lead}>
        ブラウザの WebTransport から、Rust
        で書いたサーバへデータグラムとストリームを送る。
        自前クライアントを介さずに繋ぐので、仕様の取り違えが両側で相殺されない。
      </p>

      <ol className={styles.steps}>
        <li>
          リポジトリの根で <code>cargo run --example browser_echo</code>
        </li>
        <li>この画面で「接続」を押す</li>
        <li>3 つの経路それぞれで折り返しが返れば通っている</li>
      </ol>

      <EchoConsole />
    </main>
  );
}
