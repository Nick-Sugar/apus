//! # rustport
//!
//! 依存ライブラリゼロの WebTransport 実装。トランスポートは `std::net::UdpSocket` のみを使う。
//!
//! ## 準拠仕様
//!
//! | 仕様 | 内容 |
//! |------|------|
//! | RFC 9000 | QUIC トランスポート |
//! | RFC 9001 | QUIC で使用する TLS |
//! | RFC 9002 | QUIC 損失検知と輻輳制御 |
//! | RFC 9114 | HTTP/3 |
//! | RFC 9204 | QPACK |
//! | RFC 9221 | QUIC DATAGRAM 拡張 |
//! | RFC 9297 | HTTP Datagrams と Capsule Protocol |
//! | draft-ietf-webtrans-http3 | WebTransport over HTTP/3 |
//! | W3C WebTransport | ブラウザ API のセマンティクス |
//!
//! ## レイヤ構成 (DDD)
//!
//! ```text
//! presentation    公開 API。W3C WebTransport のセマンティクスを Rust 型で表現する。
//!      ↓
//! application     ユースケース。ポート (trait) 越しに I/O を駆動する。
//!      ↓
//! domain          純粋なドメイン。I/O もアロケーションも持たない。
//!      ↑
//! infrastructure  ポートの実装。std::net、暗号、ワイヤフォーマットのコーデック。
//! ```
//!
//! 依存の向きは常に `domain` へ向かう。`domain` は他のどのレイヤも参照しない。
//!
//! ## メモリ方針
//!
//! - パースはゼロコピー。フレームやヘッダは入力バッファを借用する。
//! - コネクション ID・鍵・ノンスは固定長配列。ヒープを使わない。
//! - I/O バッファは呼び出し側が用意する。ライブラリ内部で確保しない。
//!
//! ## セキュリティ上の注意
//!
//! 暗号プリミティブ ([`infrastructure::crypto`]) は依存ゼロの要件を満たすために
//! 自前実装している。第三者による監査を受けていないため、本番環境の対外通信に
//! そのまま用いないこと。

#![doc(html_root_url = "https://docs.rs/rustport/0.1.0")]
#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]

pub mod application;
pub mod domain;
pub mod infrastructure;
pub mod presentation;

pub use domain::errors::{Error, Result};
pub use presentation::{Endpoint, Session, SessionConfig};
