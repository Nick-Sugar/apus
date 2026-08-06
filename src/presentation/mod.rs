//! プレゼンテーション層。公開 API。
//!
//! W3C WebTransport のセマンティクスを Rust の型で表現する。下位レイヤの詳細
//! (パケット番号、鍵、フレーム) はここでは見えない。
//!
//! # いま動くもの
//!
//! - [`Endpoint`]: UDP ソケット越しに QUIC パケットを保護して送受信する。鍵を与えれば
//!   単体で完結して動く。RFC 9001 の鍵導出・AEAD・ヘッダ保護はすべて実装済み。
//! - [`Session`]: WebTransport セッションの状態遷移、拡張 CONNECT の組み立て、
//!   データグラムとストリームの多重化。
//!
//! # まだ動かないもの
//!
//! TLS 1.3 ハンドシェイクが未実装のため、任意のサーバへ「つなぐ」ことはできない。
//! 詳細と回避策は [`crate::application::ports::handshakes`] を参照。

pub mod endpoints;
pub mod sessions;

pub use endpoints::Endpoint;
pub use sessions::{Session, SessionConfig};
