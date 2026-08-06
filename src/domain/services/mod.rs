//! ドメインサービス。
//!
//! 特定のエンティティに属さない計算ロジック。すべて純粋関数的で、時計もソケットも触らない。
//! 現在時刻が必要なものは引数で受け取る。

pub mod congestion_controls;
pub mod flow_controls;
pub mod loss_detections;

pub use congestion_controls::CongestionController;
pub use flow_controls::{ReceiveWindow, SendWindow};
pub use loss_detections::RoundTripEstimator;
