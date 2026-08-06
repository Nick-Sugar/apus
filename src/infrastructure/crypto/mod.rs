//! 暗号プリミティブ。
//!
//! 依存ゼロの要件を満たすためにすべて自前実装している。`unsafe` は使わず、外部
//! クレートも参照しない。
//!
//! # セキュリティ上の注意
//!
//! これらの実装は第三者による監査を受けていない。定数時間性についても、比較処理
//! ([`aeads`] のタグ検証) 以外は保証しない。本番環境の対外通信に用いる場合は
//! 監査済みの実装への差し替えを検討すること。

pub mod aeads;
pub mod big_integers;
pub mod block_ciphers;
pub mod curves;
pub mod hashes;
pub mod kdfs;
pub mod macs;
pub mod modular_arithmetics;
pub mod p256s;
pub mod packet_keys;
pub mod rsas;
pub mod stream_ciphers;

pub use aeads::{AeadAlgorithm, AeadKey};
pub use hashes::compute_sha256;
pub use kdfs::{expand_label, extract_pseudo_random_key};
pub use macs::compute_hmac_sha256;
