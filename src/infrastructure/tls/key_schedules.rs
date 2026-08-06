//! TLS 1.3 の鍵スケジュール (RFC 8446 §7.1)。
//!
//! HKDF-Extract と Derive-Secret を交互に適用して秘密を段階的に導出する。
//!
//! ```text
//!              0
//!              |
//!              v
//!    PSK ->  HKDF-Extract = Early Secret
//!              |
//!              v
//!        Derive-Secret(., "derived", "")
//!              |
//!              v
//! (EC)DHE -> HKDF-Extract = Handshake Secret
//!              |
//!              +-----> Derive-Secret(., "c hs traffic", ClientHello..ServerHello)
//!              +-----> Derive-Secret(., "s hs traffic", ClientHello..ServerHello)
//!              v
//!        Derive-Secret(., "derived", "")
//!              |
//!              v
//!    0    -> HKDF-Extract = Master Secret
//!              |
//!              +-----> Derive-Secret(., "c ap traffic", ClientHello..server Finished)
//!              +-----> Derive-Secret(., "s ap traffic", ClientHello..server Finished)
//! ```
//!
//! 本実装はハッシュを SHA-256 に固定する。PSK は使わないため Early Secret の入力は
//! 常にゼロ。

use crate::domain::errors::Result;
use crate::infrastructure::crypto::hashes::DIGEST_LEN;
use crate::infrastructure::crypto::kdfs::{expand_label, extract_pseudo_random_key};
use crate::infrastructure::crypto::macs::compute_hmac_sha256;

/// クライアントのハンドシェイクトラフィック秘密のラベル。
pub const LABEL_CLIENT_HANDSHAKE: &str = "c hs traffic";

/// サーバのハンドシェイクトラフィック秘密のラベル。
pub const LABEL_SERVER_HANDSHAKE: &str = "s hs traffic";

/// クライアントのアプリケーショントラフィック秘密のラベル。
pub const LABEL_CLIENT_APPLICATION: &str = "c ap traffic";

/// サーバのアプリケーショントラフィック秘密のラベル。
pub const LABEL_SERVER_APPLICATION: &str = "s ap traffic";

/// 段階を進めるときのラベル。
const LABEL_DERIVED: &str = "derived";

/// Finished 鍵のラベル。
const LABEL_FINISHED: &str = "finished";

/// 空文字列の SHA-256。Derive-Secret のコンテキストが空のときに使う。
const EMPTY_HASH: [u8; DIGEST_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// 鍵スケジュールの進行段階。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Stage {
    /// Early Secret。PSK を取り込んだ直後。
    Early,
    /// Handshake Secret。(EC)DHE 共有秘密を取り込んだ直後。
    Handshake,
    /// Master Secret。最終段階。
    Master,
}

/// TLS 1.3 の鍵スケジュール。現在段階の秘密だけを保持する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeySchedule {
    secret: [u8; DIGEST_LEN],
    stage: Stage,
}

impl KeySchedule {
    /// PSK なしで Early Secret から開始する。
    pub fn start() -> Self {
        Self {
            secret: extract_pseudo_random_key(&[], &[0u8; DIGEST_LEN]),
            stage: Stage::Early,
        }
    }

    /// 現在の段階を返す。
    pub const fn to_stage(&self) -> Stage {
        self.stage
    }

    /// (EC)DHE 共有秘密を取り込んで Handshake Secret へ進む。
    pub fn absorb_shared_secret(&mut self, shared_secret: &[u8]) -> Result<()> {
        self.advance(shared_secret)?;
        self.stage = Stage::Handshake;
        Ok(())
    }

    /// ゼロを取り込んで Master Secret へ進む。
    pub fn absorb_empty(&mut self) -> Result<()> {
        self.advance(&[0u8; DIGEST_LEN])?;
        self.stage = Stage::Master;
        Ok(())
    }

    /// `Derive-Secret(., "derived", "")` を挟んで次の HKDF-Extract を行う。
    fn advance(&mut self, input_key_material: &[u8]) -> Result<()> {
        let salt = self.derive_secret(LABEL_DERIVED, &EMPTY_HASH)?;
        self.secret = extract_pseudo_random_key(&salt, input_key_material);
        Ok(())
    }

    /// `Derive-Secret(Secret, Label, Messages)` を計算する。
    ///
    /// `transcript_hash` は `Transcript-Hash(Messages)`。
    pub fn derive_secret(
        &self,
        label: &str,
        transcript_hash: &[u8; DIGEST_LEN],
    ) -> Result<[u8; DIGEST_LEN]> {
        let mut derived = [0u8; DIGEST_LEN];
        expand_label(&self.secret, label, transcript_hash, &mut derived)?;
        Ok(derived)
    }

    /// 現在段階の秘密そのものを返す。
    pub const fn peek_secret(&self) -> &[u8; DIGEST_LEN] {
        &self.secret
    }
}

/// Finished 鍵を導出する (RFC 8446 §4.4.4)。
pub fn compute_finished_key(
    base_secret: &[u8; DIGEST_LEN],
) -> Result<[u8; DIGEST_LEN]> {
    let mut key = [0u8; DIGEST_LEN];
    expand_label(base_secret, LABEL_FINISHED, &[], &mut key)?;
    Ok(key)
}

/// Finished メッセージの `verify_data` を計算する。
pub fn compute_verify_data(
    base_secret: &[u8; DIGEST_LEN],
    transcript_hash: &[u8; DIGEST_LEN],
) -> Result<[u8; DIGEST_LEN]> {
    let key = compute_finished_key(base_secret)?;
    Ok(compute_hmac_sha256(&key, transcript_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::crypto::hashes::compute_sha256;

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn knows_the_hash_of_the_empty_string() {
        // Derive-Secret のコンテキストが空のときに使う定数。実際の SHA-256 と一致すること。
        assert_eq!(EMPTY_HASH, compute_sha256(b""));
    }

    #[test]
    fn matches_the_rfc_8448_early_secret() {
        // PSK なしの Early Secret は固定値になる (RFC 8448 §3 のトレース)。
        let schedule = KeySchedule::start();
        assert_eq!(
            encode_hex(schedule.peek_secret()),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
    }

    #[test]
    fn matches_the_rfc_8448_derived_secret() {
        // Derive-Secret(Early Secret, "derived", "") も固定値。
        let schedule = KeySchedule::start();
        let derived = schedule.derive_secret(LABEL_DERIVED, &EMPTY_HASH).expect("valid label");
        assert_eq!(
            encode_hex(&derived),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
    }

    #[test]
    fn walks_the_three_stages_in_order() {
        let mut schedule = KeySchedule::start();
        assert_eq!(schedule.to_stage(), Stage::Early);
        schedule.absorb_shared_secret(&[0x42; 32]).expect("valid label");
        assert_eq!(schedule.to_stage(), Stage::Handshake);
        schedule.absorb_empty().expect("valid label");
        assert_eq!(schedule.to_stage(), Stage::Master);
    }

    #[test]
    fn produces_a_different_secret_at_each_stage() {
        let early = KeySchedule::start();
        let mut handshake = early;
        handshake.absorb_shared_secret(&[0x42; 32]).expect("valid label");
        let mut master = handshake;
        master.absorb_empty().expect("valid label");

        assert_ne!(early.peek_secret(), handshake.peek_secret());
        assert_ne!(handshake.peek_secret(), master.peek_secret());
    }

    #[test]
    fn separates_the_client_and_server_traffic_secrets() {
        let mut schedule = KeySchedule::start();
        schedule.absorb_shared_secret(&[0x11; 32]).expect("valid label");
        let transcript = compute_sha256(b"ClientHello..ServerHello");

        let client = schedule.derive_secret(LABEL_CLIENT_HANDSHAKE, &transcript).expect("valid");
        let server = schedule.derive_secret(LABEL_SERVER_HANDSHAKE, &transcript).expect("valid");
        assert_ne!(client, server);
    }

    #[test]
    fn binds_the_traffic_secret_to_the_transcript() {
        let mut schedule = KeySchedule::start();
        schedule.absorb_shared_secret(&[0x11; 32]).expect("valid label");

        let first = schedule
            .derive_secret(LABEL_SERVER_HANDSHAKE, &compute_sha256(b"transcript a"))
            .expect("valid");
        let second = schedule
            .derive_secret(LABEL_SERVER_HANDSHAKE, &compute_sha256(b"transcript b"))
            .expect("valid");
        assert_ne!(first, second);
    }

    #[test]
    fn binds_verify_data_to_both_the_secret_and_the_transcript() {
        let secret = [0x7fu8; DIGEST_LEN];
        let transcript = compute_sha256(b"messages");

        let baseline = compute_verify_data(&secret, &transcript).expect("valid");
        let other_secret =
            compute_verify_data(&[0x80u8; DIGEST_LEN], &transcript).expect("valid");
        let other_transcript =
            compute_verify_data(&secret, &compute_sha256(b"different")).expect("valid");

        assert_ne!(baseline, other_secret);
        assert_ne!(baseline, other_transcript);
    }

    #[test]
    fn derives_a_finished_key_distinct_from_its_base() {
        let secret = [0x33u8; DIGEST_LEN];
        assert_ne!(compute_finished_key(&secret).expect("valid"), secret);
    }
}
