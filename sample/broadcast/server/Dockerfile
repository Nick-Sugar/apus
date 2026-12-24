# syntax=docker/dockerfile:1
# 文脈はリポジトリの根。理由は `sample/voicechat/server/Dockerfile` と同じ。
FROM rust:1-bookworm AS build
WORKDIR /build
COPY Cargo.toml README.md ./
COPY src ./src
COPY sample/broadcast/server ./sample/broadcast/server
ENV CARGO_TARGET_DIR=/build/target
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --manifest-path sample/broadcast/server/Cargo.toml \
 && cp /build/target/release/apus-broadcast-relay /usr/local/bin/

FROM debian:bookworm-slim
COPY --from=build /usr/local/bin/apus-broadcast-relay /usr/local/bin/
# 名前付きボリュームは空のとき、ここの持ち主を引き継ぐ。root で動かさない。
RUN mkdir -p /cert && chown 65534:65534 /cert
USER 65534:65534
ENV BROADCAST_BIND=0.0.0.0:4434 \
    BROADCAST_WATCH=/cert/watch.json \
    BROADCAST_PUBLISH=/private/publish.json
EXPOSE 4434/udp
CMD ["apus-broadcast-relay"]
