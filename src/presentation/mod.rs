//! プレゼンテーション層。公開 API。
//!
//! W3C WebTransport のセマンティクスを Rust の型で表現する。QUIC のパケットや
//! TLS の鍵はここには現れない。
//!
//! クライアント ([`clients`]) とサーバ ([`servers`]) は確立の手順が鏡写しで、
//! 確立した後は同じ [`Session`] を使う。
//!
//! 非同期 API は tokio 上で動く。quinn がランタイムを要求するため、同期版は提供
//! しない。

pub mod clients;
pub mod servers;
pub mod sessions;
pub mod streams;

pub use clients::{WebTransportClient, establish_session};
pub use servers::{IncomingSession, WebTransportServer};
pub use sessions::{Session, SessionConfig};
pub use streams::{RecvStream, SendStream};
