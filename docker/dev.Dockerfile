# 開発・検証用のコンテナ。`compose.yml` の `dev` が使う。
#
# Rust の stable と nightly (fuzz 用)、cargo-fuzz、cargo-audit、perf、docker CLI を持つ。
# `ci.sh` が GitHub の workflow と同じ手順を回す。docker CLI は
# 隣の `dind` のデーモンを指す (`DOCKER_HOST`) ので、検証で立てるコンテナはホストの
# デーモンに載らない。
FROM rust:1-bookworm

COPY --from=docker:28-cli /usr/local/bin/docker /usr/local/bin/docker
# compose と buildx。見本 (`sample/voicechat`) を DinD の上で組んで立てるのに使う。
COPY --from=docker:28-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins

RUN rustup component add clippy rustfmt \
 && rustup toolchain install nightly --profile minimal \
 && cargo install cargo-fuzz cargo-audit --locked \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends linux-perf \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory /work

WORKDIR /work
