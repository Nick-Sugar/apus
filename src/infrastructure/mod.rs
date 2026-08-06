//! インフラストラクチャ層。
//!
//! ポートの具体実装と、ワイヤフォーマット・暗号のような「外の世界の決まりごと」を扱う。

pub mod certificates;
pub mod clocks;
pub mod codecs;
pub mod crypto;
pub mod entropies;
pub mod sockets;
pub mod tls;

pub use clocks::MonotonicClock;
pub use entropies::SystemEntropy;
pub use sockets::UdpDatagramSocket;
