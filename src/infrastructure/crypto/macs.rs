//! HMAC-SHA256 (RFC 2104)。

use crate::infrastructure::crypto::hashes::{BLOCK_LEN, DIGEST_LEN, Sha256, compute_sha256};

/// 内側パディング。
const INNER_PAD: u8 = 0x36;

/// 外側パディング。
const OUTER_PAD: u8 = 0x5c;

/// HMAC-SHA256 の逐次計算器。
#[derive(Clone, Debug)]
pub struct HmacSha256 {
    inner: Sha256,
    outer_key: [u8; BLOCK_LEN],
}

impl HmacSha256 {
    /// 鍵を指定して開始する。鍵長に制限はない。
    pub fn new(key: &[u8]) -> Self {
        let normalized = normalize_key(key);
        let mut inner = Sha256::new();
        inner.update(&apply_pad(&normalized, INNER_PAD));
        Self { inner, outer_key: apply_pad(&normalized, OUTER_PAD) }
    }

    /// メッセージを追加する。
    pub fn update(&mut self, input: &[u8]) {
        self.inner.update(input);
    }

    /// タグを確定する。
    pub fn finish(self) -> [u8; DIGEST_LEN] {
        let inner_digest = self.inner.finish();
        let mut outer = Sha256::new();
        outer.update(&self.outer_key);
        outer.update(&inner_digest);
        outer.finish()
    }
}

/// 鍵をブロック長に正規化する。長すぎる鍵はハッシュして縮める。
fn normalize_key(key: &[u8]) -> [u8; BLOCK_LEN] {
    let mut normalized = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        normalized[..DIGEST_LEN].copy_from_slice(&compute_sha256(key));
        return normalized;
    }
    normalized[..key.len()].copy_from_slice(key);
    normalized
}

/// 正規化済みの鍵にパディングバイトを XOR する。
fn apply_pad(key: &[u8; BLOCK_LEN], pad: u8) -> [u8; BLOCK_LEN] {
    let mut padded = [pad; BLOCK_LEN];
    for (slot, byte) in padded.iter_mut().zip(key) {
        *slot ^= byte;
    }
    padded
}

/// 単発で HMAC-SHA256 を求める。
pub fn compute_hmac_sha256(key: &[u8], message: &[u8]) -> [u8; DIGEST_LEN] {
    let mut mac = HmacSha256::new(key);
    mac.update(message);
    mac.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn matches_rfc_4231_case_one() {
        let key = [0x0b; 20];
        let tag = compute_hmac_sha256(&key, b"Hi There");
        assert_eq!(
            tag.to_vec(),
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
    }

    #[test]
    fn matches_rfc_4231_case_two() {
        let tag = compute_hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            tag.to_vec(),
            decode_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn hashes_keys_longer_than_the_block() {
        // RFC 4231 case 4: 131 バイト鍵。
        let key = [0xaa; 131];
        let tag = compute_hmac_sha256(&key, b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            tag.to_vec(),
            decode_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
    }

    #[test]
    fn produces_the_same_tag_regardless_of_chunking() {
        let key = b"secret key";
        let message: Vec<u8> = (0..200u32).map(|value| value as u8).collect();
        let single = compute_hmac_sha256(key, &message);
        let mut streamed = HmacSha256::new(key);
        for chunk in message.chunks(13) {
            streamed.update(chunk);
        }
        assert_eq!(streamed.finish(), single);
    }
}
