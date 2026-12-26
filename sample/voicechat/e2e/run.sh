#!/bin/sh
# 2 枚の Chromium (偽のカメラとマイク) で voicechat を確かめる。DinD の `dev` で:
#
#   sh sample/voicechat/e2e/run.sh
#
# compose で組んで立て、テキスト・チャンネル作成・音声・映像を見たあと、
# サーバのコンテナを立て直して SQLite に残っていることを見る。
set -eu
PLAYWRIGHT=1.66.1
cd "$(dirname "$0")/.."
token="hello-$(date +%s)"

docker compose up -d --build --quiet-pull
trap 'printf "\n--- server log\n"; docker compose logs --no-log-prefix server | tail -30; docker compose down -v' EXIT

# 指紋が書かれる (立て直したときは書き換わる) まで待つ。古い指紋を掴ませない。
wait_for_certificate() {
    for _ in $(seq 100); do
        now=$(docker compose exec -T web cat /cert/certificate.json 2>/dev/null || true)
        [ -n "$now" ] && [ "$now" != "$1" ] && return 0
        sleep 0.2
    done
    echo "the server never wrote its certificate" >&2
    return 1
}

browse() {
    docker run --rm --network host --ipc host --init -v "$PWD/e2e:/e2e:ro" \
        "mcr.microsoft.com/playwright:v$PLAYWRIGHT-noble" sh -c "
            mkdir -p /tmp/t && cd /tmp/t &&
            npm install --silent --no-audit --no-fund playwright@$PLAYWRIGHT >/dev/null &&
            node /e2e/check.mjs $1 $token"
}

wait_for_certificate ""
browse live
before=$(docker compose exec -T web cat /cert/certificate.json)
docker compose restart server
wait_for_certificate "$before"
browse persist
