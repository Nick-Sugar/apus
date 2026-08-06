//! エンティティ。
//!
//! 識別子を持ち、状態遷移を通じて寿命を持つオブジェクト。遷移規則はここに閉じ込め、
//! 上位レイヤは「起きた出来事」を渡すだけにする。

pub mod connections;
pub mod session_registries;
pub mod sessions;
pub mod stream_registries;
pub mod streams;

pub use connections::{Connection, ConnectionState};
pub use session_registries::SessionRegistry;
pub use sessions::{CloseInfo, Session, SessionState};
pub use stream_registries::StreamRegistry;
pub use streams::{ReceiveState, SendState, Stream};
