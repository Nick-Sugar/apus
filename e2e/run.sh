#!/bin/sh
# 実際の Chromium で見本サーバ (`sample/server`) と繋ぐ。DinD の `dev` で:
#
#   sh e2e/run.sh
#
# Chromium は Playwright の公式イメージを `dind` の上で動かす。`--network host` は
# `dind` の名前空間のことなので、ホストのポートには触れない。
set -eu
PLAYWRIGHT=1.66.1

cargo build -q --manifest-path /work/sample/server/Cargo.toml
docker run --rm --network host --ipc host --init \
    -v /work:/work -v /cache/target:/cache/target \
    "mcr.microsoft.com/playwright:v$PLAYWRIGHT-noble" \
    sh /work/e2e/inside.sh "$PLAYWRIGHT"
