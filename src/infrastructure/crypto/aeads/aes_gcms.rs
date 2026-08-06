//! AES-GCM (NIST SP 800-38D)。
//!
//! QUIC は常に 96 ビットノンスを使う (RFC 9001 §5.3) ため、その場合だけを実装する。

use crate::domain::errors::{CryptoError, Result};
use crate::infrastructure::crypto::aeads::galois_hashes::GaloisHash;
use crate::infrastructure::crypto::aeads::verify_tags;
use crate::infrastructure::crypto::block_ciphers::{Aes, BLOCK_LEN};

/// ノンス長。
pub const NONCE_LEN: usize = 12;

/// 認証タグ長。
pub const TAG_LEN: usize = 16;

/// AES-GCM の鍵。
#[derive(Clone, Debug)]
pub struct AesGcm {
    cipher: Aes,
    /// ハッシュ副鍵 H = E_K(0^128)。
    hash_subkey: [u8; BLOCK_LEN],
}

impl AesGcm {
    /// 鍵を展開する。鍵長は 16 バイトまたは 32 バイト。
    pub fn new(key: &[u8]) -> Result<Self> {
        let cipher = Aes::expand_key(key)?;
        let mut hash_subkey = [0u8; BLOCK_LEN];
        cipher.encrypt_block(&mut hash_subkey);
        Ok(Self { cipher, hash_subkey })
    }

    /// その場で暗号化し、末尾にタグを書く。書き込んだ総バイト数を返す。
    ///
    /// `buffer` は `plaintext_len + TAG_LEN` 以上の長さが必要。
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize> {
        let sealed_len = plaintext_len + TAG_LEN;
        if buffer.len() < sealed_len {
            return Err(CryptoError::InvalidKeyMaterial.into());
        }
        let counter_base = build_counter_block(nonce);
        self.apply_counter_mode(&counter_base, 2, &mut buffer[..plaintext_len]);
        let tag =
            self.compute_tag(&counter_base, associated_data, &buffer[..plaintext_len]);
        buffer[plaintext_len..sealed_len].copy_from_slice(&tag);
        Ok(sealed_len)
    }

    /// タグを検証してからその場で復号する。平文の長さを返す。
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize> {
        if buffer.len() < TAG_LEN {
            return Err(CryptoError::AuthenticationFailed.into());
        }
        let plaintext_len = buffer.len() - TAG_LEN;
        let counter_base = build_counter_block(nonce);
        let expected =
            self.compute_tag(&counter_base, associated_data, &buffer[..plaintext_len]);
        verify_tags(&expected, &buffer[plaintext_len..])?;
        self.apply_counter_mode(&counter_base, 2, &mut buffer[..plaintext_len]);
        Ok(plaintext_len)
    }

    /// GCTR。`start` から始まるカウンタブロックのキーストリームを XOR する。
    fn apply_counter_mode(
        &self,
        counter_base: &[u8; BLOCK_LEN],
        start: u32,
        data: &mut [u8],
    ) {
        for (index, chunk) in data.chunks_mut(BLOCK_LEN).enumerate() {
            let mut block = *counter_base;
            let counter = start.wrapping_add(index as u32);
            block[BLOCK_LEN - 4..].copy_from_slice(&counter.to_be_bytes());
            self.cipher.encrypt_block(&mut block);
            for (byte, mask) in chunk.iter_mut().zip(block) {
                *byte ^= mask;
            }
        }
    }

    /// GHASH の結果を J0 のマスクで隠して認証タグを作る。
    fn compute_tag(
        &self,
        counter_base: &[u8; BLOCK_LEN],
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> [u8; TAG_LEN] {
        let mut hash = GaloisHash::new(self.hash_subkey);
        hash.update(associated_data);
        hash.update(ciphertext);
        hash.update_lengths(associated_data.len(), ciphertext.len());
        let mut tag = hash.finish();

        let mut mask = *counter_base;
        mask[BLOCK_LEN - 4..].copy_from_slice(&1u32.to_be_bytes());
        self.cipher.encrypt_block(&mut mask);
        for (slot, byte) in tag.iter_mut().zip(mask) {
            *slot ^= byte;
        }
        tag
    }
}

/// 96 ビットノンスから J0 の骨格 (`nonce || 0^32`) を組み立てる。
fn build_counter_block(nonce: &[u8; NONCE_LEN]) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    block[..NONCE_LEN].copy_from_slice(nonce);
    block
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

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn make_nonce(hex: &str) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&decode_hex(hex));
        nonce
    }

    #[test]
    fn matches_the_nist_gcm_case_one() {
        // 鍵・ノンス・平文すべてゼロ、AAD なし。
        let key = AesGcm::new(&[0u8; 16]).expect("valid key length");
        let mut buffer = [0u8; TAG_LEN];
        let written = key
            .seal(&make_nonce("000000000000000000000000"), &[], &mut buffer, 0)
            .expect("buffer is large enough");
        assert_eq!(written, TAG_LEN);
        assert_eq!(encode_hex(&buffer), "58e2fccefa7e3061367f1d57a4e7455a");
    }

    #[test]
    fn matches_the_nist_gcm_case_two() {
        // 平文 1 ブロック、AAD なし。
        let key = AesGcm::new(&[0u8; 16]).expect("valid key length");
        let mut buffer = [0u8; 16 + TAG_LEN];
        key.seal(&make_nonce("000000000000000000000000"), &[], &mut buffer, 16)
            .expect("buffer is large enough");
        assert_eq!(
            encode_hex(&buffer),
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
        );
    }

    #[test]
    fn matches_the_nist_gcm_case_four_with_associated_data() {
        let key = AesGcm::new(&decode_hex("feffe9928665731c6d6a8f9467308308"))
            .expect("valid key length");
        let plaintext = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let associated_data = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
        buffer[..plaintext.len()].copy_from_slice(&plaintext);
        key.seal(
            &make_nonce("cafebabefacedbaddecaf888"),
            &associated_data,
            &mut buffer,
            plaintext.len(),
        )
        .expect("buffer is large enough");
        assert_eq!(
            encode_hex(&buffer),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47"
        );
    }

    #[test]
    fn round_trips_through_seal_and_open() {
        let key = AesGcm::new(&[0x2bu8; 32]).expect("valid key length");
        let nonce = make_nonce("0123456789ab0123456789ab");
        let plaintext = b"webtransport over http/3";
        let associated_data = b"quic header";

        let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        let sealed = key
            .seal(&nonce, associated_data, &mut buffer, plaintext.len())
            .expect("buffer is large enough");

        let opened = key
            .open(&nonce, associated_data, &mut buffer[..sealed])
            .expect("tag matches");
        assert_eq!(&buffer[..opened], plaintext);
    }

    #[test]
    fn rejects_a_modified_ciphertext() {
        let key = AesGcm::new(&[0x2bu8; 16]).expect("valid key length");
        let nonce = make_nonce("0123456789ab0123456789ab");
        let plaintext = b"payload";
        let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        let sealed = key.seal(&nonce, &[], &mut buffer, plaintext.len()).expect("sized");

        buffer[0] ^= 0x01;
        assert_eq!(
            key.open(&nonce, &[], &mut buffer[..sealed]),
            Err(CryptoError::AuthenticationFailed.into())
        );
    }

    #[test]
    fn rejects_mismatched_associated_data() {
        let key = AesGcm::new(&[0x2bu8; 16]).expect("valid key length");
        let nonce = make_nonce("0123456789ab0123456789ab");
        let mut buffer = vec![0u8; TAG_LEN];
        let sealed = key.seal(&nonce, b"header a", &mut buffer, 0).expect("sized");
        assert_eq!(
            key.open(&nonce, b"header b", &mut buffer[..sealed]),
            Err(CryptoError::AuthenticationFailed.into())
        );
    }
}
