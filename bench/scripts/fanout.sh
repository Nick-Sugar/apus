#!/bin/sh
# 1 人 1 接続の大勢へ、毎秒 HZ 回データグラムを配る。サーバと負荷役を別のコアに固定する。
#
#   sh bench/scripts/fanout.sh <人数> <毎秒の回数> <1 回に 1 人へ送る通数> <1 通の長さ>
#
# SERVER_CPUS / CLIENT_CPUS で割り当てを変える。
set -eu
cd "$(dirname "$0")/.."
cargo build --release --bin fanout 2>/dev/null
bin="${CARGO_TARGET_DIR:-target}/release/fanout"
cert=$(mktemp -u)
echo "$1 clients, $2 Hz, $3 x $4 B per client per tick"
taskset -c "${SERVER_CPUS:-0-11}" "$bin" server "$cert" "$1" "$2" "$3" "$4" &
server=$!
trap 'kill $server 2>/dev/null || true; rm -f "$cert"' EXIT
for _ in $(seq 50); do [ -s "$cert" ] && break; sleep 0.1; done
timeout 120 taskset -c "${CLIENT_CPUS:-12-23}" "$bin" clients "$cert" "$1" "$2" "$3"
