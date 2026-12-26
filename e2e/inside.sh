#!/bin/sh
# `run.sh` が Playwright のコンテナの中で動かす。単独では呼ばない。
set -eu
manifest=/work/sample/nextjs/public/certificate.json
log=/tmp/server.log

# 古い指紋を掴まないよう、サーバが書き直すまで待つ。
rm -f "$manifest"
(cd /work/sample/server && exec /cache/target/debug/apus-sample-server >"$log" 2>&1) &
server=$!

mkdir -p /tmp/e2e
cp /work/e2e/browser.mjs /tmp/e2e/
cd /tmp/e2e
npm install --silent --no-audit --no-fund --no-save "playwright@$1" >/dev/null

waited=0
until [ -s "$manifest" ]; do
    waited=$((waited + 1))
    [ "$waited" -le 100 ] || { echo "the server never wrote $manifest"; cat "$log"; exit 1; }
    sleep 0.1
done

status=0
node browser.mjs "$manifest" "$log" || status=$?
kill "$server" 2>/dev/null || true
printf '\n--- server log\n'
cat "$log"
exit "$status"
