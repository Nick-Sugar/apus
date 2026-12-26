//! エンティティ。
//!
//! 識別子を持ち、状態遷移を通じて寿命を持つオブジェクト。遷移規則はここに閉じ込め、
//! 上位レイヤは「起きた出来事」を渡すだけにする。

pub mod flow_controls;
pub mod sessions;

pub use flow_controls::{FlowControl, FlowLimits, FlowUpdate};
pub use sessions::{CloseInfo, Session, SessionState};
