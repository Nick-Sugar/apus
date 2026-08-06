//! TLS 1.3 (RFC 8446) のうち QUIC が必要とする範囲。
//!
//! QUIC は TLS のレコード層を使わない (RFC 9001 §4)。ハンドシェイクメッセージは
//! CRYPTO フレームにそのまま載り、暗号化は QUIC のパケット保護が担う。したがって
//! ここに実装するのは次の 3 つだけになる。
//!
//! - ハンドシェイクメッセージの符号化・復号 ([`messages`], [`extensions`])
//! - トランスクリプトハッシュ ([`transcripts`])
//! - 鍵スケジュール ([`key_schedules`])
//!
//! レコード層、アラートプロトコル、鍵更新のレコード形式は不要。
//!
//! # 対応範囲
//!
//! - 暗号スイート: `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`
//!   (どちらもハッシュは SHA-256)。`TLS_AES_256_GCM_SHA384` は SHA-384 未実装のため非対応。
//! - 鍵共有: X25519 のみ。
//! - 認証: サーバ認証のみ。クライアント証明書と PSK / 0-RTT は非対応。

pub mod clients;
pub mod extensions;
pub mod key_schedules;
pub mod messages;
pub mod transcripts;
pub mod verifiers;

pub use clients::{ClientConfig, ClientHandshake};
pub use key_schedules::KeySchedule;
pub use transcripts::Transcript;
pub use verifiers::ServerVerifier;
