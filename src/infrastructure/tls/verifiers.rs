//! サーバ認証の方針 (拡張点)。
//!
//! 証明書チェーンの検証と CertificateVerify の署名検証をどう行うかは、運用ごとに
//! 異なる。信頼するルート証明書の集合、失効確認の要否、名前照合の厳しさはいずれも
//! アプリケーションの判断であり、トランスポートライブラリが決めるべきことではない。
//! そのため trait として切り出す。

use crate::domain::errors::Result;
use crate::infrastructure::tls::messages::CertificateChain;

/// サーバ証明書を検証する方針。
pub trait ServerVerifier {
    /// 証明書チェーンを検証する。
    ///
    /// チェーンの先頭がサーバ証明書。信頼するルートまで辿れること、`server_name` に
    /// 一致すること、有効期限内であることを確かめる責任は実装側にある。
    fn verify_certificate_chain(
        &self,
        server_name: &str,
        chain: &CertificateChain<'_>,
    ) -> Result<()>;

    /// CertificateVerify の署名を検証する。
    ///
    /// `leaf` はサーバ証明書の DER、`scheme` は TLS の署名アルゴリズム識別子、
    /// `content` は RFC 8446 §4.4.3 の並びで組み立てた署名対象。
    fn verify_handshake_signature(
        &self,
        leaf: &[u8],
        scheme: u16,
        signature: &[u8],
        content: &[u8],
    ) -> Result<()>;
}

/// 検証を一切行わない実装。
///
/// # 危険
///
/// これを使うと **中間者攻撃を検出できない**。相手が本当に意図したサーバかを
/// 確かめないまま鍵交換を完了させる。ローカルのテストサーバや、別経路で真正性を
/// 保証している閉じた環境でのみ使うこと。
///
/// 誤って有効にしないよう、`dangerous-no-verification` フィーチャでのみ利用できる。
#[cfg(feature = "dangerous-no-verification")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SkipServerVerification;

#[cfg(feature = "dangerous-no-verification")]
impl ServerVerifier for SkipServerVerification {
    fn verify_certificate_chain(
        &self,
        _server_name: &str,
        _chain: &CertificateChain<'_>,
    ) -> Result<()> {
        Ok(())
    }

    fn verify_handshake_signature(
        &self,
        _leaf: &[u8],
        _scheme: u16,
        _signature: &[u8],
        _content: &[u8],
    ) -> Result<()> {
        Ok(())
    }
}

#[cfg(all(test, feature = "dangerous-no-verification"))]
mod tests {
    use super::*;
    use crate::infrastructure::tls::messages::read_certificate;

    #[test]
    fn accepts_anything_when_verification_is_skipped() {
        let body = [0x00u8, 0x00, 0x00, 0x00];
        let chain = read_certificate(&body).expect("valid structure");
        let verifier = SkipServerVerification;
        assert_eq!(verifier.verify_certificate_chain("example.com", &chain), Ok(()));
        assert_eq!(verifier.verify_handshake_signature(&[], 0x0403, &[], &[]), Ok(()));
    }
}
