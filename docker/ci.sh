#!/bin/sh
# `.github/workflows` の ci・audit・interop・fuzz と同じ手順を、DinD の `dev` で回す。
#
#   docker compose -f docker/compose.yml exec dev sh docker/ci.sh
#
# fuzz は 1 ターゲットあたり FUZZ_SECONDS 秒 (既定 30)。0 で飛ばす。
# 実際の Chromium との往復 (`e2e/`) は E2E=0 で飛ばす。初回は Playwright の
# イメージを取ってくるので数分かかる。
set -eu
cd /work

step() { printf '\n== %s\n' "$1"; }

# Cargo.lock は追跡していない。GitHub と同じく、その場で最新を解決してから見る。
cargo generate-lockfile

step clippy;   cargo clippy --all-targets -- -D warnings
step test;     cargo test --all-targets
step doctest;  cargo test --doc
step doc;      RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
step release;  cargo build --release
# 作業ツリーが汚れていても中身を見る。上げるのは release.yml の `cargo publish` だけ。
step package;  cargo package --no-verify --allow-dirty
step audit;    cargo audit --deny warnings

step interop
(cd interop && cargo clippy --all-targets -- -D warnings && cargo test)

if [ "${E2E:-1}" != 0 ]; then
    step "e2e (chromium)"
    sh e2e/run.sh
fi

seconds=${FUZZ_SECONDS:-30}
if [ "$seconds" -gt 0 ]; then
    for target in capsules http3_frames huffman qpack structured_fields; do
        step "fuzz $target"
        (cd fuzz && cargo +nightly fuzz run "$target" -- -max_total_time="$seconds")
    done
fi

printf '\n== all passed\n'
