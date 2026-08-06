//! プレゼンテーション層。公開 API。
//!
//! W3C WebTransport のセマンティクスを Rust の型で表現する。QUIC のパケットや
//! TLS の鍵はここには現れない。
//!
//! 層は 3 段になる。
//!
//! | 型 | 単位 | 役割 |
//! |----|------|------|
//! | [`WebTransportClient`] / [`WebTransportServer`] | プロセス | UDP ソケットと TLS 設定 |
//! | [`WebTransportConnection`] | QUIC 接続 | HTTP/3 の初期化と受信の振り分け |
//! | [`Session`] | WebTransport セッション | ストリームとデータグラム |
//!
//! 1 つの接続に複数のセッションを載せられる。
//!
//! 非同期 API は tokio 上で動く。quinn がランタイムを要求するため、同期版は提供
//! しない。

pub mod clients;
pub mod connections;
pub mod servers;
pub mod sessions;
pub mod streams;

pub use clients::WebTransportClient;
pub use connections::{IncomingSession, WebTransportConnection};
pub use servers::WebTransportServer;
pub use sessions::{Session, SessionConfig};
pub use streams::{RecvStream, SendStream};
