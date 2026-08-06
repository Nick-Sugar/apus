//! X.509 証明書の解析と検証 (RFC 5280)。
//!
//! TLS 1.3 のサーバ認証に必要な範囲だけを扱う。
//!
//! - [`ders`] — ASN.1 DER の TLV 解析
//! - [`x509s`] — 証明書の構造、有効期限、公開鍵、拡張
//! - [`names`] — ホスト名と証明書名の照合
//! - [`chains`] — 信頼点までの経路構築と署名検証
//!
//! # 実装しないもの
//!
//! 失効確認 (CRL / OCSP)、名前制約、ポリシー制約、証明書透明性。いずれも
//! [`crate::infrastructure::tls::verifiers::ServerVerifier`] を自前実装すれば
//! 追加できる。

pub mod chains;
pub mod ders;
pub mod names;
pub mod x509s;

pub use chains::{TrustAnchors, WebPkiVerifier};
pub use x509s::Certificate;
