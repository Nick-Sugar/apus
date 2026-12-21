# syntax=docker/dockerfile:1
# 文脈はリポジトリの根 (`compose.yml` の `context: ../..`)。apus をパスで参照するため。
# 文脈に入れるものは隣の `Dockerfile.dockerignore` で絞ってある。
FROM rust:1-bookworm AS build
WORKDIR /build
COPY Cargo.toml README.md ./
COPY src ./src
COPY sample/voicechat/server ./sample/voicechat/server
ENV CARGO_TARGET_DIR=/build/target
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --manifest-path sample/voicechat/server/Cargo.toml \
 && cp /build/target/release/apus-voicechat /usr/local/bin/

FROM debian:bookworm-slim
COPY --from=build /usr/local/bin/apus-voicechat /usr/local/bin/
# 名前付きボリュームは空のとき、ここの持ち主を引き継ぐ。root で動かさない。
RUN mkdir -p /data /cert && chown 65534:65534 /data /cert
USER 65534:65534
ENV VOICECHAT_BIND=0.0.0.0:4433 \
    VOICECHAT_DB=/data/voicechat.db \
    VOICECHAT_CERTIFICATE=/cert/certificate.json
EXPOSE 4433/udp
CMD ["apus-voicechat"]
