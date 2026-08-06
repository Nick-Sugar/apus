//! ChaCha20-Poly1305 AEAD (RFC 8439 §2.8)。

use crate::domain::errors::{CryptoError, Result};
use crate::infrastructure::crypto::aeads::poly1305s::{self, Poly1305};
use crate::infrastructure::crypto::aeads::verify_tags;
use crate::infrastructure::crypto::stream_ciphers::{self, generate_keystream_block};

/// 鍵長。
pub const KEY_LEN: usize = stream_ciphers::KEY_LEN;

/// ノンス長。
pub const NONCE_LEN: usize = stream_ciphers::NONCE_LEN;

/// 認証タグ長。
pub const TAG_LEN: usize = poly1305s::TAG_LEN;

/// ChaCha20-Poly1305 の鍵。
#[derive(Clone, Debug)]
pub struct ChaChaPoly1305 {
    key: [u8; KEY_LEN],
}

impl ChaChaPoly1305 {
    /// 鍵を取り込む。鍵長は 32 バイト固定。
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyMaterial.into());
        }
        let mut stored = [0u8; KEY_LEN];
        stored.copy_from_slice(key);
        Ok(Self { key: stored })
    }

    /// その場で暗号化し、末尾にタグを書く。書き込んだ総バイト数を返す。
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
        // ブロックカウンタ 0 は Poly1305 鍵の生成に使うため、本文は 1 から始める。
        stream_ciphers::apply_keystream(&self.key, 1, nonce, &mut buffer[..plaintext_len])?;
        let tag = self.compute_tag(nonce, associated_data, &buffer[..plaintext_len]);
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
        let expected = self.compute_tag(nonce, associated_data, &buffer[..plaintext_len]);
        verify_tags(&expected, &buffer[plaintext_len..])?;
        stream_ciphers::apply_keystream(&self.key, 1, nonce, &mut buffer[..plaintext_len])?;
        Ok(plaintext_len)
    }

    /// `AAD || pad || 暗号文 || pad || 長さ` に対する Poly1305 タグを求める。
    fn compute_tag(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> [u8; TAG_LEN] {
        let one_time_key = self.derive_one_time_key(nonce);
        let mut authenticator = Poly1305::new(&one_time_key);
        authenticator.update(associated_data);
        authenticator.pad_to_block();
        authenticator.update(ciphertext);
        authenticator.pad_to_block();
        authenticator.update(&(associated_data.len() as u64).to_le_bytes());
        authenticator.update(&(ciphertext.len() as u64).to_le_bytes());
        authenticator.finish()
    }

    /// ブロックカウンタ 0 のキーストリーム先頭 32 バイトを一回限りの鍵にする。
    fn derive_one_time_key(&self, nonce: &[u8; NONCE_LEN]) -> [u8; poly1305s::KEY_LEN] {
        let block = generate_keystream_block(&self.key, 0, nonce);
        let mut one_time_key = [0u8; poly1305s::KEY_LEN];
        one_time_key.copy_from_slice(&block[..poly1305s::KEY_LEN]);
        one_time_key
    }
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
    fn matches_the_rfc_8439_aead_vector() {
        // RFC 8439 §2.8.2
        let key = ChaChaPoly1305::new(&decode_hex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ))
        .expect("valid key length");
        let nonce = make_nonce("070000004041424344454647");
        let associated_data = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        key.seal(&nonce, &associated_data, &mut buffer, plaintext.len())
            .expect("buffer is large enough");

        assert_eq!(
            encode_hex(&buffer[..plaintext.len()]),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(
            encode_hex(&buffer[plaintext.len()..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
    }

    #[test]
    fn round_trips_through_seal_and_open() {
        let key = ChaChaPoly1305::new(&[0x77u8; KEY_LEN]).expect("valid key length");
        let nonce = make_nonce("0123456789ab0123456789ab");
        let plaintext = b"datagram body";

        let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        let sealed = key.seal(&nonce, b"aad", &mut buffer, plaintext.len()).expect("sized");

        let opened = key.open(&nonce, b"aad", &mut buffer[..sealed]).expect("tag matches");
        assert_eq!(&buffer[..opened], plaintext);
    }

    #[test]
    fn rejects_a_modified_tag() {
        let key = ChaChaPoly1305::new(&[0x77u8; KEY_LEN]).expect("valid key length");
        let nonce = make_nonce("0123456789ab0123456789ab");
        let mut buffer = vec![0u8; TAG_LEN];
        let sealed = key.seal(&nonce, &[], &mut buffer, 0).expect("sized");
        buffer[sealed - 1] ^= 0x80;
        assert_eq!(
            key.open(&nonce, &[], &mut buffer[..sealed]),
            Err(CryptoError::AuthenticationFailed.into())
        );
    }

    #[test]
    fn rejects_unsupported_key_lengths() {
        assert!(ChaChaPoly1305::new(&[0u8; 16]).is_err());
    }
}
