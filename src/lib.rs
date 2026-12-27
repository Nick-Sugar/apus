//! # apus
//!
//! WebTransport (HTTP/3 over QUIC) のクライアントとサーバ。QUIC は [`quinn`]、TLS と
//! 証明書検証は [`rustls`] に委ね、本クレートはその上の層を担う。
//!
//! ## 責務の分担
//!
//! | 層 | 担当 |
//! |----|------|
//! | QUIC トランスポート、損失回復、輻輳制御 | quinn |
//! | TLS 1.3、証明書チェーン検証 | rustls |
//! | HTTP/3 フレーム、QPACK、Capsule Protocol | 本クレート |
//! | WebTransport のセッション・ストリーム・データグラム | 本クレート |
//!
//! ## 準拠仕様
//!
//! | 仕様 | 内容 |
//! |------|------|
//! | RFC 9114 | HTTP/3 |
//! | RFC 9204 | QPACK (静的テーブルのみ) |
//! | RFC 9220 | HTTP/3 の拡張 CONNECT |
//! | RFC 9297 | HTTP Datagrams と Capsule Protocol |
//! | draft-ietf-webtrans-http3-17 | WebTransport over HTTP/3 (Internet-Draft) |
//! | W3C WebTransport | ブラウザ API のセマンティクス |
//!
//! ## レイヤ構成 (DDD 風)
//!
//! ```text
//! presentation    公開 API。W3C WebTransport のセマンティクスを Rust 型で表現する。
//!      ↓
//! application     ユースケース。送るべきバイト列を組み立てる。I/O は持たない。
//!      ↓          バイト列の形は infrastructure のコーデックを直接呼んで作る。
//! infrastructure  ワイヤフォーマットのコーデックと、quinn / rustls との境界。
//!      ↓
//! domain          セッションの状態遷移、フロー制御の勘定、値、エラー型。
//! ```
//!
//! ## 型の層
//!
//! | 型 | 単位 | 役割 |
//! |----|------|------|
//! | [`WebTransportClient`] / [`WebTransportServer`] | プロセス | UDP ソケットと TLS 設定 |
//! | [`WebTransportConnection`] | QUIC 接続 | HTTP/3 の初期化と受信の振り分け |
//! | [`Session`] | WebTransport セッション | ストリームとデータグラム |
//!
//! ## クライアント
//!
//! ```no_run
//! use apus::{SessionConfig, WebTransportClient};
//!
//! # async fn run() -> apus::Result<()> {
//! let client = WebTransportClient::open()?;
//! let address = "127.0.0.1:4433".parse().expect("valid address");
//! let session = client
//!     .connect(address, &SessionConfig::new("example.com", "/echo"))
//!     .await?;
//!
//! session.send_datagram(b"hello")?;
//! let reply = session.read_datagram().await?;
//! session.close(0, "done").await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## サーバ
//!
//! ```no_run
//! use apus::WebTransportServer;
//! # use rustls::pki_types::{CertificateDer, PrivateKeyDer};
//!
//! # async fn run(
//! #     certificate_chain: Vec<CertificateDer<'static>>,
//! #     private_key: PrivateKeyDer<'static>,
//! # ) -> apus::Result<()> {
//! let address = "0.0.0.0:4433".parse().expect("valid address");
//! let server = WebTransportServer::bind(address, certificate_chain, private_key)?;
//!
//! while let Some(connection) = server.accept().await {
//!     // 初期化に失敗した接続で待ち受けを終わらせない。
//!     let Ok(connection) = connection else { continue };
//!     // 1 本の接続に複数のセッションが載る。
//!     tokio::spawn(async move {
//!         while let Ok(incoming) = connection.accept_session().await {
//!             // 受け入れる前に `:path` や `origin` を見て判断できる。
//!             if incoming.peek_request().path != "/echo" {
//!                 let _ = incoming.reject(404).await;
//!                 continue;
//!             }
//!             // `origin` の照合は省けない。しないと任意のページから繋がれる。
//!             if !incoming.peek_request().matches_origin(&["https://example.com"]) {
//!                 let _ = incoming.reject(403).await;
//!                 continue;
//!             }
//!             let Ok(session) = incoming.accept().await else { continue };
//!             tokio::spawn(async move {
//!                 while let Ok(payload) = session.read_datagram().await {
//!                     let _ = session.send_datagram(&payload);
//!                 }
//!             });
//!         }
//!     });
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## 1 接続に複数セッション
//!
//! 同じ QUIC 接続の上に何本でもセッションを載せられる。TLS ハンドシェイクも輻輳
//! ウィンドウも共有できるので、セッションごとに接続を張り直すより有利。
//!
//! ```no_run
//! use apus::{SessionConfig, WebTransportClient};
//!
//! # async fn run() -> apus::Result<()> {
//! # let client = WebTransportClient::open()?;
//! # let address = "127.0.0.1:4433".parse().expect("valid address");
//! # let config = SessionConfig::new("example.com", "/");
//! let connection = client.connect_shared(address, &config).await?;
//! let chat = connection.open_session("/chat", None).await?;
//! let telemetry = connection.open_session("/telemetry", None).await?;
//! # Ok(())
//! # }
//! ```
//!
//! 受信は [`WebTransportConnection`] がまとめて引き受け、宛先セッションへ配る。
//! 各セッションが直接 quinn を読むと、他のセッション宛を取りこぼすため。

// 診断の設定は `Cargo.toml` の `[lints]` にまとめてある。ここに置くのは
// クレート単位でしか指定できないものだけ。
#![doc(html_root_url = "https://docs.rs/apus/0.2.0")]

pub mod application;
pub mod domain;
pub mod infrastructure;
pub mod presentation;

pub use domain::errors::{Error, Result};
pub use presentation::{
    IncomingSession, RecvStream, SendStream, Session, SessionConfig, WebTransportClient,
    WebTransportConnection, WebTransportServer,
};
