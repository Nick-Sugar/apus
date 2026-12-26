import type { NextConfig } from "next";

/**
 * 応答に付ける安全側の見出し。
 *
 * この画面はエコーサーバから返ってきた文字列をそのまま並べる。React が escape
 * するので中身が markup として解釈されることはないが、見出しは escape とは別の
 * 層の話で、置いておく理由のほうが多い。
 *
 * - `X-Content-Type-Options: nosniff` — `/certificate.json` のような静的ファイルを
 *   ブラウザが中身から推測して別の型として扱うのを止める。
 * - `X-Frame-Options: DENY` — この画面を別のページの iframe に入れさせない。
 *   接続ボタンと送信ボタンしかない画面なので、被せて押させる形 (clickjacking) を
 *   閉じておく。
 * - `Referrer-Policy: no-referrer` — 外部へ遷移したときに、開いていた経路を渡さない。
 *
 * CSP は入れていない。`next dev` が差し込む script を通すには nonce の受け渡しが
 * 要り、この見本の目的 (WebTransport がブラウザから通ることを確かめる) に対して
 * 壊れる余地のほうが大きい。**入れるなら本番の構成で組み立てること。**
 */
const SECURITY_HEADERS = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
];

const nextConfig: NextConfig = {
  async headers() {
    return [{ source: "/:path*", headers: SECURITY_HEADERS }];
  },
};

export default nextConfig;
