# syntax=docker/dockerfile:1
# 文脈はリポジトリの根。`docker build --target windows --output <dir>` で DLL を取り出す。
# OBS の開発用ファイルは要らない (理由は `src/obs.rs`)。
FROM rust:1-bookworm AS build
WORKDIR /build
COPY Cargo.toml README.md ./
COPY src ./src
COPY sample/broadcast/plugin ./sample/broadcast/plugin
ENV CARGO_TARGET_DIR=/build/target

FROM rust:1-bookworm AS mingw
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends gcc-mingw-w64-x86-64 \
 && rustup target add x86_64-pc-windows-gnu

FROM mingw AS build-windows
COPY --from=build /build /build
WORKDIR /build
ENV CARGO_TARGET_DIR=/build/target
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --target x86_64-pc-windows-gnu --manifest-path sample/broadcast/plugin/Cargo.toml \
 && cp target/x86_64-pc-windows-gnu/release/apus_broadcast.dll /apus-broadcast.dll

FROM scratch AS windows
COPY --from=build-windows /apus-broadcast.dll /

FROM build AS build-linux
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --manifest-path sample/broadcast/plugin/Cargo.toml \
 && cp target/release/libapus_broadcast.so /apus-broadcast.so

FROM scratch AS linux
COPY --from=build-linux /apus-broadcast.so /
