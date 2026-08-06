//! ハンドシェイクポート。
//!
//! QUIC は TLS 1.3 のハンドシェイクを CRYPTO フレームで運び、その鍵スケジュールから
//! パケット保護鍵を導出する (RFC 9001 §4)。ここではその境界だけを trait として定義し、
//! TLS の実装そのものは切り離す。
//!
//! # 実装状況
//!
//! 本クレートには TLS 1.3 ハンドシェイクの実装が **まだ含まれていない**。必要な暗号
//! プリミティブ (SHA-256, HKDF, AES-GCM, ChaCha20-Poly1305, X25519) はすべて
//! [`crate::infrastructure::crypto`] に揃っており、RFC のテストベクタで検証済みだが、
//! ハンドシェイクメッセージの組み立てと X.509 証明書の検証は未実装。
//!
//! そのため対外接続を行うには、この trait を自前で実装するか、TLS の実装が入るのを
//! 待つ必要がある。[`crate::application::use_cases::protect_packets`] 以下の
//! パケット処理は、鍵さえ与えられれば単体で完結して動く。

use crate::domain::errors::Result;
use crate::domain::values::transport_parameters::TransportParameters;
use crate::infrastructure::crypto::aeads::AeadAlgorithm;
use crate::infrastructure::crypto::hashes::DIGEST_LEN;

/// 鍵が使えるようになる段階 (RFC 9001 §4.1)。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum EncryptionLevel {
    /// Initial。宛先コネクション ID から導出する。
    Initial,
    /// 0-RTT。再開時のみ使う。
    ZeroRtt,
    /// Handshake。
    Handshake,
    /// 1-RTT (アプリケーションデータ)。
    OneRtt,
}

/// ハンドシェイクが出力した鍵素材。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HandshakeSecrets {
    /// 交渉した AEAD アルゴリズム。
    pub algorithm: AeadAlgorithm,
    /// 自分が送るパケットを保護する秘密。
    pub local: [u8; DIGEST_LEN],
    /// 相手が送るパケットを保護する秘密。
    pub remote: [u8; DIGEST_LEN],
}

/// ハンドシェイクを 1 段進めた結果。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct HandshakeProgress {
    /// 新しく利用可能になった鍵。
    pub secrets: Option<(EncryptionLevel, HandshakeSecrets)>,
    /// ハンドシェイクが完了したか。
    pub is_complete: bool,
    /// 相手から受け取ったトランスポートパラメータ。
    pub peer_parameters: Option<TransportParameters>,
}

/// QUIC に鍵を供給する TLS ハンドシェイク。
pub trait CryptoHandshake {
    /// 送出すべき CRYPTO データを `destination` に書き、その長さを返す。
    ///
    /// 送るものがなければ 0 を返す。
    fn write_handshake_data(
        &mut self,
        level: EncryptionLevel,
        destination: &mut [u8],
    ) -> Result<usize>;

    /// 受信した CRYPTO データを取り込み、進捗を返す。
    fn read_handshake_data(
        &mut self,
        level: EncryptionLevel,
        data: &[u8],
    ) -> Result<HandshakeProgress>;

    /// 相手へ通知する自分のトランスポートパラメータを返す。
    fn to_local_parameters(&self) -> &TransportParameters;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_encryption_levels_by_when_they_become_available() {
        assert!(EncryptionLevel::Initial < EncryptionLevel::Handshake);
        assert!(EncryptionLevel::Handshake < EncryptionLevel::OneRtt);
    }

    #[test]
    fn starts_with_no_progress() {
        let progress = HandshakeProgress::default();
        assert!(progress.secrets.is_none());
        assert!(!progress.is_complete);
        assert!(progress.peer_parameters.is_none());
    }
}
