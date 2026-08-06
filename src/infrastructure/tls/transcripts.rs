//! トランスクリプトハッシュ (RFC 8446 §4.4.1)。
//!
//! ここまでに送受信したハンドシェイクメッセージすべてを連結したもののハッシュ。
//! 鍵導出と Finished の検証に使う。
//!
//! メッセージ本体は保持せず、ハッシュ状態だけを更新していく。ハンドシェイク全体で
//! 常駐するのは SHA-256 の内部状態 (104 バイト) のみ。

use crate::infrastructure::crypto::hashes::{DIGEST_LEN, Sha256};

/// ハンドシェイクメッセージの連結ハッシュ。
#[derive(Clone, Debug, Default)]
pub struct Transcript {
    hasher: Sha256,
}

impl Transcript {
    /// 空のトランスクリプトを作る。
    pub const fn new() -> Self {
        Self { hasher: Sha256::new() }
    }

    /// ハンドシェイクメッセージを 1 つ取り込む。
    ///
    /// 渡すのは 4 バイトのメッセージヘッダを含む完全なメッセージ。
    pub fn absorb(&mut self, message: &[u8]) {
        self.hasher.update(message);
    }

    /// 現在までのハッシュを求める。取り込みは続けられる。
    pub fn compute_hash(&self) -> [u8; DIGEST_LEN] {
        self.hasher.clone().finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::crypto::hashes::compute_sha256;

    #[test]
    fn hashes_the_empty_transcript() {
        let transcript = Transcript::new();
        assert_eq!(transcript.compute_hash(), compute_sha256(b""));
    }

    #[test]
    fn hashes_the_concatenation_of_every_message() {
        let mut transcript = Transcript::new();
        transcript.absorb(b"client hello");
        transcript.absorb(b"server hello");
        assert_eq!(transcript.compute_hash(), compute_sha256(b"client helloserver hello"));
    }

    #[test]
    fn keeps_absorbing_after_a_hash_is_taken() {
        let mut transcript = Transcript::new();
        transcript.absorb(b"first");
        let intermediate = transcript.compute_hash();
        transcript.absorb(b"second");

        assert_eq!(intermediate, compute_sha256(b"first"));
        assert_eq!(transcript.compute_hash(), compute_sha256(b"firstsecond"));
    }
}
