# 開発・検証用のコンテナ。`compose.yml` の `dev` が使う。
#
# Rust の stable と nightly (fuzz 用)、cargo-fuzz、docker CLI を持つ。docker CLI は
# 隣の `dind` のデーモンを指す (`DOCKER_HOST`) ので、検証で立てるコンテナはホストの
# デーモンに載らない。
FROM rust:1-bookworm

COPY --from=docker:28-cli /usr/local/bin/docker /usr/local/bin/docker

RUN rustup component add clippy rustfmt \
 && rustup toolchain install nightly --profile minimal \
 && cargo install cargo-fuzz --locked \
 && git config --system --add safe.directory /work

WORKDIR /work
