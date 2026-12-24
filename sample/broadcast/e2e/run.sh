#!/bin/sh
# 本物の OBS → apus の中継 → Chromium 2 枚、を通しで確かめる。DinD の `dev` で:
#
#   sh sample/broadcast/e2e/run.sh
set -eu
PLAYWRIGHT=1.66.1
cd "$(dirname "$0")/.."
root=$(cd ../.. && pwd)

cleanup() {
    printf '\n--- relay log\n'; docker compose logs --no-log-prefix relay | tail -20
    printf '\n--- obs log\n'; docker logs broadcast-obs 2>&1 | grep -iE "apus|error|fail|reconnect" | tail -30
    docker rm -f broadcast-obs broadcast-check >/dev/null 2>&1 || true
    docker compose down -v
}

# 組んだプラグインの置き場。`dind` からも見える所に置く (`docker/compose.yml`)。
built="$root/sample/broadcast/plugin/target/e2e"
docker build -q -f plugin/Dockerfile --target linux --output "$built" "$root"
docker build -q -t broadcast-obs e2e
rm -f private/publish.json
chmod 777 private
docker rm -f broadcast-obs broadcast-check >/dev/null 2>&1 || true
trap cleanup EXIT
docker compose up -d --build --quiet-pull
for _ in $(seq 100); do [ -s private/publish.json ] && break; sleep 0.2; done

docker run -d --name broadcast-obs --init --network host --shm-size 1g \
    -v "$PWD/private:/private:ro" \
    -v "$built/apus-broadcast.so:/root/.config/obs-studio/plugins/apus-broadcast/bin/64bit/apus-broadcast.so:ro" \
    broadcast-obs >/dev/null
docker run -d --name broadcast-check --network host --ipc host --init -v "$PWD/e2e:/e2e:ro" \
    "mcr.microsoft.com/playwright:v$PLAYWRIGHT-noble" sh -c "
        mkdir -p /tmp/t && cd /tmp/t &&
        npm install --silent --no-audit --no-fund playwright@$PLAYWRIGHT >/dev/null &&
        node /e2e/check.mjs" >/dev/null

# 確かめる側が合図を出したら、外側を動かす。
wait_mark() {
    for _ in $(seq 400); do
        docker logs broadcast-check 2>&1 | grep -q "^$1" && return 0
        [ "$(docker inspect -f '{{.State.Running}}' broadcast-check)" = true ] || return 1
        sleep 0.5
    done
    return 1
}
if wait_mark @restart-relay; then docker compose restart relay; fi
if wait_mark @stop-obs; then docker exec broadcast-obs pkill -INT -x obs; fi
status=$(timeout 120 docker wait broadcast-check)
docker logs broadcast-check
exit "$status"
