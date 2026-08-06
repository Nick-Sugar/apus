//! プレゼンテーション層。公開 API。
//!
//! W3C WebTransport のセマンティクスを Rust の型で表現する。QUIC のパケットや
//! TLS の鍵はここには現れない。
//!
//! 非同期 API は tokio 上で動く。quinn がランタイムを要求するため、同期版は提供
//! しない。

pub mod clients;
pub mod sessions;
pub mod streams;

pub use clients::{WebTransportClient, establish_session};
pub use sessions::{Session, SessionConfig};
pub use streams::{RecvStream, SendStream};
