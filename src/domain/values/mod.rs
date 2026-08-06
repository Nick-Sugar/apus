//! 値オブジェクト。
//!
//! いずれも不変・`Copy`・生成時に不変条件を検証する。範囲外の値をコンストラクタで
//! 弾くことで、上位レイヤが範囲チェックを繰り返さずに済む。

pub mod connection_ids;
pub mod packet_numbers;
pub mod session_ids;
pub mod stream_ids;
pub mod transport_parameters;
pub mod var_ints;

pub use connection_ids::ConnectionId;
pub use packet_numbers::PacketNumber;
pub use session_ids::SessionId;
pub use stream_ids::{StreamDirection, StreamId, StreamInitiator};
pub use transport_parameters::TransportParameters;
pub use var_ints::VarInt;
