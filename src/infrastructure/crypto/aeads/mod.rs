//! AEAD (認証付き暗号)。
//!
//! QUIC v1 が使う 3 つのアルゴリズムを 1 つの列挙で切り替える。動的ディスパッチを避け、
//! 鍵素材は固定長配列に収める。

pub mod aes_gcms;
pub mod chacha_poly1305s;
pub mod galois_hashes;
pub mod poly1305s;

use crate::domain::errors::{CryptoError, Result};
use aes_gcms::AesGcm;
use chacha_poly1305s::ChaChaPoly1305;

/// 認証タグ長。3 つのアルゴリズムすべてで 16 バイト。
pub const TAG_LEN: usize = 16;

/// ノンス長。3 つのアルゴリズムすべてで 12 バイト。
pub const NONCE_LEN: usize = 12;

/// QUIC v1 で使える AEAD アルゴリズム (RFC 9001 §5.3)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AeadAlgorithm {
    /// `TLS_AES_128_GCM_SHA256`。QUIC の必須スイート。
    Aes128Gcm,
    /// `TLS_AES_256_GCM_SHA384`。
    Aes256Gcm,
    /// `TLS_CHACHA20_POLY1305_SHA256`。
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// このアルゴリズムが要求する鍵長を返す。
    pub const fn measure_key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// ヘッダ保護鍵の長さを返す (RFC 9001 §5.4)。
    pub const fn measure_header_protection_key_len(self) -> usize {
        self.measure_key_len()
    }

    /// 1 つの鍵で保護してよいパケット数の上限 (RFC 9001 §6.6)。
    pub const fn measure_confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 1 << 23,
            // ChaCha20-Poly1305 の上限は実質的にパケット番号空間の上限と同じ。
            Self::ChaCha20Poly1305 => u64::MAX,
        }
    }

    /// 1 つの鍵で許容する復号失敗回数の上限 (RFC 9001 §6.6)。
    pub const fn measure_integrity_limit(self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 1 << 52,
            Self::ChaCha20Poly1305 => 1 << 36,
        }
    }
}

/// 展開済みの AEAD 鍵。
///
/// AES 側 (展開済みラウンド鍵 240 バイト) と ChaCha20 側 (32 バイト) で大きさが
/// 大きく異なるが、`Box` に逃がすことはしない。鍵はコネクションと鍵世代ごとに
/// 1 つだけ生成され、以後は使い回されるため、ヒープ確保とポインタ追跡を足す方が
/// 割に合わない。
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum AeadKey {
    /// AES-GCM (128 ビットまたは 256 ビット鍵)。
    Gcm(AesGcm),
    /// ChaCha20-Poly1305。
    ChaCha(ChaChaPoly1305),
}

impl AeadKey {
    /// アルゴリズムと鍵素材から鍵を展開する。
    pub fn expand(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        if key.len() != algorithm.measure_key_len() {
            return Err(CryptoError::InvalidKeyMaterial.into());
        }
        match algorithm {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
                Ok(Self::Gcm(AesGcm::new(key)?))
            }
            AeadAlgorithm::ChaCha20Poly1305 => Ok(Self::ChaCha(ChaChaPoly1305::new(key)?)),
        }
    }

    /// その場で暗号化し、末尾にタグを書く。書き込んだ総バイト数を返す。
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize> {
        match self {
            Self::Gcm(key) => key.seal(nonce, associated_data, buffer, plaintext_len),
            Self::ChaCha(key) => key.seal(nonce, associated_data, buffer, plaintext_len),
        }
    }

    /// タグを検証してからその場で復号する。平文の長さを返す。
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize> {
        match self {
            Self::Gcm(key) => key.open(nonce, associated_data, buffer),
            Self::ChaCha(key) => key.open(nonce, associated_data, buffer),
        }
    }
}

/// 認証タグを定数時間で比較する。
///
/// 一致・不一致にかかわらず必ず全バイトを走査し、早期 return しない。
pub fn verify_tags(expected: &[u8], received: &[u8]) -> Result<()> {
    if expected.len() != received.len() {
        return Err(CryptoError::AuthenticationFailed.into());
    }
    let mut difference = 0u8;
    for (left, right) in expected.iter().zip(received) {
        difference |= left ^ right;
    }
    if difference != 0 {
        return Err(CryptoError::AuthenticationFailed.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_identical_tags() {
        assert_eq!(verify_tags(&[1, 2, 3], &[1, 2, 3]), Ok(()));
    }

    #[test]
    fn rejects_tags_that_differ_in_any_position() {
        for position in 0..3usize {
            let mut received = [1u8, 2, 3];
            received[position] ^= 0xff;
            assert!(verify_tags(&[1, 2, 3], &received).is_err(), "position={position}");
        }
    }

    #[test]
    fn rejects_tags_of_the_wrong_length() {
        assert!(verify_tags(&[1, 2, 3], &[1, 2]).is_err());
    }

    #[test]
    fn rejects_key_material_of_the_wrong_length() {
        assert!(AeadKey::expand(AeadAlgorithm::Aes128Gcm, &[0u8; 32]).is_err());
        assert!(AeadKey::expand(AeadAlgorithm::ChaCha20Poly1305, &[0u8; 16]).is_err());
    }

    #[test]
    fn round_trips_through_every_algorithm() {
        let algorithms = [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ];
        for algorithm in algorithms {
            let material = vec![0x42u8; algorithm.measure_key_len()];
            let key = AeadKey::expand(algorithm, &material).expect("valid length");
            let nonce = [0x24u8; NONCE_LEN];
            let plaintext = b"one function, one job";

            let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
            buffer[..plaintext.len()].copy_from_slice(plaintext);
            let sealed = key.seal(&nonce, b"aad", &mut buffer, plaintext.len()).expect("sized");
            let opened = key.open(&nonce, b"aad", &mut buffer[..sealed]).expect("tag matches");
            assert_eq!(&buffer[..opened], plaintext, "algorithm={algorithm:?}");
        }
    }
}
