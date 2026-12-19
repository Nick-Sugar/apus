//! 値オブジェクト。
//!
//! いずれも不変・`Copy`・生成時に不変条件を検証する。範囲外の値をコンストラクタで
//! 弾くことで、上位レイヤが範囲チェックを繰り返さずに済む。

pub mod application_codes;
pub mod session_ids;
pub mod stream_ids;
pub mod var_ints;

pub use session_ids::SessionId;
pub use stream_ids::{StreamDirection, StreamId, StreamInitiator};
pub use var_ints::VarInt;
