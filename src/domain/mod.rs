//! ドメイン層。
//!
//! WebTransport の「意味」だけを表現する。I/O にも quinn にも依存しないので、
//! ソケットを開かずに状態遷移を試験できる。
//!
//! QUIC のコネクション状態・ストリーム状態・フロー制御・輻輳制御は quinn が
//! 持つため、ここには残していない。残るのは quinn より上、WebTransport 固有の
//! セッション概念だけ。

pub mod entities;
pub mod errors;
pub mod values;
