//! ポート。アプリケーション層が外界に要求する能力を trait として宣言する。
//!
//! 実装は `infrastructure` 側が提供する。テストではモックに差し替えられる。

pub mod clocks;
pub mod entropies;
pub mod handshakes;
pub mod sockets;

pub use clocks::Clock;
pub use entropies::EntropySource;
pub use handshakes::{CryptoHandshake, EncryptionLevel, HandshakeSecrets};
pub use sockets::DatagramSocket;
