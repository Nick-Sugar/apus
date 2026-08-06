//! QUIC パケット保護 (RFC 9001 §5)。
//!
//! 鍵導出・ノンス生成・ペイロード保護・ヘッダ保護をまとめる。バッファは呼び出し側が
//! 用意し、暗号化・復号はすべてその場で行う。

use crate::domain::errors::{CryptoError, Result};
use crate::domain::values::packet_numbers::PacketNumber;
use crate::infrastructure::crypto::aeads::{AeadAlgorithm, AeadKey, NONCE_LEN, TAG_LEN};
use crate::infrastructure::crypto::block_ciphers::{Aes, BLOCK_LEN};
use crate::infrastructure::crypto::hashes::DIGEST_LEN;
use crate::infrastructure::crypto::kdfs::{expand_label, extract_pseudo_random_key};
use crate::infrastructure::crypto::stream_ciphers;

/// ヘッダ保護マスクの長さ。
pub const MASK_LEN: usize = 5;

/// ヘッダ保護に用いる標本の長さ。
pub const SAMPLE_LEN: usize = 16;

/// QUIC v1 の Initial 用ソルト (RFC 9001 §5.2)。
pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC v1 の Retry 完全性タグ用鍵 (RFC 9001 §5.8)。
pub const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// QUIC v1 の Retry 完全性タグ用ノンス (RFC 9001 §5.8)。
pub const RETRY_NONCE_V1: [u8; NONCE_LEN] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Initial パケット用に導出した両方向の秘密。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InitialSecrets {
    /// クライアントが送るパケットを保護する秘密。
    pub client: [u8; DIGEST_LEN],
    /// サーバが送るパケットを保護する秘密。
    pub server: [u8; DIGEST_LEN],
}

/// クライアントが選んだ宛先コネクション ID から Initial 秘密を導出する。
pub fn derive_initial_secrets(destination_connection_id: &[u8]) -> Result<InitialSecrets> {
    let root = extract_pseudo_random_key(&INITIAL_SALT_V1, destination_connection_id);
    let mut client = [0u8; DIGEST_LEN];
    let mut server = [0u8; DIGEST_LEN];
    expand_label(&root, "client in", &[], &mut client)?;
    expand_label(&root, "server in", &[], &mut server)?;
    Ok(InitialSecrets { client, server })
}

/// 鍵更新で次世代の秘密を導出する (RFC 9001 §6)。
pub fn advance_secret(secret: &[u8; DIGEST_LEN]) -> Result<[u8; DIGEST_LEN]> {
    let mut next = [0u8; DIGEST_LEN];
    expand_label(secret, "quic ku", &[], &mut next)?;
    Ok(next)
}

/// ヘッダ保護鍵。アルゴリズムによって生成方法が異なる。
///
/// 大きさの偏りを `Box` で均さない理由は [`AeadKey`] と同じ。
///
/// [`AeadKey`]: crate::infrastructure::crypto::aeads::AeadKey
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum HeaderProtectionKey {
    /// AES-ECB で標本を 1 ブロック暗号化する。
    Aes(Aes),
    /// ChaCha20 のキーストリーム先頭 5 バイトを使う。
    ChaCha([u8; stream_ciphers::KEY_LEN]),
}

impl HeaderProtectionKey {
    /// 鍵素材から生成する。
    pub fn expand(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        match algorithm {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
                Ok(Self::Aes(Aes::expand_key(key)?))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                if key.len() != stream_ciphers::KEY_LEN {
                    return Err(CryptoError::InvalidKeyMaterial.into());
                }
                let mut stored = [0u8; stream_ciphers::KEY_LEN];
                stored.copy_from_slice(key);
                Ok(Self::ChaCha(stored))
            }
        }
    }

    /// 標本からヘッダ保護マスクを導出する (RFC 9001 §5.4.3, §5.4.4)。
    pub fn derive_mask(&self, sample: &[u8]) -> Result<[u8; MASK_LEN]> {
        if sample.len() < SAMPLE_LEN {
            return Err(CryptoError::InvalidKeyMaterial.into());
        }
        match self {
            Self::Aes(cipher) => Ok(derive_aes_mask(cipher, sample)),
            Self::ChaCha(key) => Ok(derive_chacha_mask(key, sample)),
        }
    }
}

/// AES-ECB で標本 1 ブロックを暗号化し、先頭 5 バイトを取り出す。
fn derive_aes_mask(cipher: &Aes, sample: &[u8]) -> [u8; MASK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    block.copy_from_slice(&sample[..SAMPLE_LEN]);
    cipher.encrypt_block(&mut block);
    let mut mask = [0u8; MASK_LEN];
    mask.copy_from_slice(&block[..MASK_LEN]);
    mask
}

/// 標本の先頭 4 バイトをカウンタ、残り 12 バイトをノンスとして ChaCha20 を回す。
fn derive_chacha_mask(key: &[u8; stream_ciphers::KEY_LEN], sample: &[u8]) -> [u8; MASK_LEN] {
    let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
    let mut nonce = [0u8; stream_ciphers::NONCE_LEN];
    nonce.copy_from_slice(&sample[4..SAMPLE_LEN]);
    let keystream = stream_ciphers::generate_keystream_block(key, counter, &nonce);
    let mut mask = [0u8; MASK_LEN];
    mask.copy_from_slice(&keystream[..MASK_LEN]);
    mask
}

/// 1 つのパケット番号空間・1 世代ぶんのパケット保護鍵。
#[derive(Clone, Debug)]
pub struct PacketKeys {
    algorithm: AeadAlgorithm,
    payload: AeadKey,
    initialization_vector: [u8; NONCE_LEN],
    header_protection: HeaderProtectionKey,
}

impl PacketKeys {
    /// トラフィック秘密から鍵・IV・ヘッダ保護鍵を導出する (RFC 9001 §5.1)。
    pub fn derive(algorithm: AeadAlgorithm, secret: &[u8; DIGEST_LEN]) -> Result<Self> {
        let mut key = [0u8; 32];
        let mut header_key = [0u8; 32];
        let key_len = algorithm.measure_key_len();
        let mut initialization_vector = [0u8; NONCE_LEN];

        expand_label(secret, "quic key", &[], &mut key[..key_len])?;
        expand_label(secret, "quic iv", &[], &mut initialization_vector)?;
        expand_label(secret, "quic hp", &[], &mut header_key[..key_len])?;

        Ok(Self {
            algorithm,
            payload: AeadKey::expand(algorithm, &key[..key_len])?,
            initialization_vector,
            header_protection: HeaderProtectionKey::expand(algorithm, &header_key[..key_len])?,
        })
    }

    /// このアルゴリズムを返す。
    pub const fn to_algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// パケット番号を IV に XOR してノンスを作る (RFC 9001 §5.3)。
    pub fn compute_nonce(&self, packet_number: PacketNumber) -> [u8; NONCE_LEN] {
        let mut nonce = self.initialization_vector;
        let number = packet_number.to_u64().to_be_bytes();
        for (slot, byte) in nonce[NONCE_LEN - 8..].iter_mut().zip(number) {
            *slot ^= byte;
        }
        nonce
    }

    /// ペイロードをその場で暗号化し、末尾にタグを書く。
    ///
    /// `header` は保護前のパケットヘッダ全体で、そのまま AAD になる。
    pub fn protect_payload(
        &self,
        packet_number: PacketNumber,
        header: &[u8],
        buffer: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize> {
        let nonce = self.compute_nonce(packet_number);
        self.payload.seal(&nonce, header, buffer, plaintext_len)
    }

    /// ペイロードのタグを検証してその場で復号する。
    pub fn unprotect_payload(
        &self,
        packet_number: PacketNumber,
        header: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize> {
        let nonce = self.compute_nonce(packet_number);
        self.payload.open(&nonce, header, buffer)
    }

    /// ヘッダ保護マスクを導出する。
    pub fn derive_header_mask(&self, sample: &[u8]) -> Result<[u8; MASK_LEN]> {
        self.header_protection.derive_mask(sample)
    }

    /// 暗号化されたペイロードのうちヘッダ保護の標本にあたる範囲を返す。
    ///
    /// 標本はパケット番号フィールドの先頭から 4 バイト後ろに始まる 16 バイト
    /// (RFC 9001 §5.4.2)。
    pub fn locate_sample(payload: &[u8], packet_number_offset: usize) -> Result<&[u8]> {
        let start = packet_number_offset + 4;
        let end = start + SAMPLE_LEN;
        payload.get(start..end).ok_or(CryptoError::InvalidKeyMaterial.into())
    }
}

/// ヘッダ保護マスクを適用・除去する (RFC 9001 §5.4.1)。
///
/// XOR なので適用と除去は同一の操作になる。`packet_number_bytes` は 1〜4 バイト。
pub fn toggle_header_protection(
    mask: &[u8; MASK_LEN],
    first_byte: &mut u8,
    packet_number_bytes: &mut [u8],
) {
    let significant_bits = if *first_byte & 0x80 == 0x80 { 0x0f } else { 0x1f };
    *first_byte ^= mask[0] & significant_bits;
    for (slot, byte) in packet_number_bytes.iter_mut().zip(&mask[1..]) {
        *slot ^= byte;
    }
}

/// Retry パケットの完全性タグを計算する (RFC 9001 §5.8)。
///
/// `retry_without_tag` はタグを除いた Retry パケット全体。
pub fn compute_retry_integrity_tag(
    original_destination_connection_id: &[u8],
    retry_without_tag: &[u8],
) -> Result<[u8; TAG_LEN]> {
    if original_destination_connection_id.len() > 20 {
        return Err(CryptoError::InvalidKeyMaterial.into());
    }
    let mut pseudo_packet = Vec::with_capacity(1 + original_destination_connection_id.len() + retry_without_tag.len());
    pseudo_packet.push(original_destination_connection_id.len() as u8);
    pseudo_packet.extend_from_slice(original_destination_connection_id);
    pseudo_packet.extend_from_slice(retry_without_tag);

    let key = AeadKey::expand(AeadAlgorithm::Aes128Gcm, &RETRY_KEY_V1)?;
    let mut buffer = [0u8; TAG_LEN];
    key.seal(&RETRY_NONCE_V1, &pseudo_packet, &mut buffer, 0)?;
    Ok(buffer)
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

    /// RFC 9001 Appendix A で使われるクライアント選択の宛先コネクション ID。
    const SAMPLE_CONNECTION_ID: &str = "8394c8f03e515708";

    #[test]
    fn matches_the_rfc_9001_initial_secrets() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        assert_eq!(
            encode_hex(&secrets.client),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        assert_eq!(
            encode_hex(&secrets.server),
            "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
        );
    }

    #[test]
    fn matches_the_rfc_9001_client_initial_keys() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let keys =
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels");

        let mut key = [0u8; 16];
        let mut header_key = [0u8; 16];
        expand_label(&secrets.client, "quic key", &[], &mut key).expect("valid label");
        expand_label(&secrets.client, "quic hp", &[], &mut header_key).expect("valid label");

        assert_eq!(encode_hex(&key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(encode_hex(&keys.initialization_vector), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(encode_hex(&header_key), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn matches_the_rfc_9001_server_initial_keys() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let keys =
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.server).expect("valid labels");

        let mut key = [0u8; 16];
        let mut header_key = [0u8; 16];
        expand_label(&secrets.server, "quic key", &[], &mut key).expect("valid label");
        expand_label(&secrets.server, "quic hp", &[], &mut header_key).expect("valid label");

        assert_eq!(encode_hex(&key), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(encode_hex(&keys.initialization_vector), "0ac1493ca1905853b0bba03e");
        assert_eq!(encode_hex(&header_key), "c206b8d9b9f0f37644430b490eeaa314");
    }

    #[test]
    fn matches_the_rfc_9001_client_header_protection_mask() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let keys =
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels");
        let sample = decode_hex("d1b1c98dd7689fb8ec11d242b123dc9b");
        let mask = keys.derive_header_mask(&sample).expect("sample is long enough");
        assert_eq!(encode_hex(&mask), "437b9aec36");
    }

    #[test]
    fn matches_the_rfc_9001_retry_integrity_tag() {
        // RFC 9001 A.4: タグを除いた Retry パケットと、その元となる宛先コネクション ID。
        let retry_without_tag = decode_hex("ff000000010008f067a5502a4262b5746f6b656e");
        let tag =
            compute_retry_integrity_tag(&decode_hex(SAMPLE_CONNECTION_ID), &retry_without_tag)
                .expect("valid inputs");
        assert_eq!(encode_hex(&tag), "04a265ba2eff4d829058fb3f0f2496ba");
    }

    #[test]
    fn xors_the_packet_number_into_the_low_half_of_the_nonce() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let keys =
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels");
        // iv = fa044b2f42a3fd3b46fb255c, パケット番号 2 を XOR する。
        let nonce = keys.compute_nonce(PacketNumber::try_from_u64(2).expect("in range"));
        assert_eq!(encode_hex(&nonce), "fa044b2f42a3fd3b46fb255e");
    }

    #[test]
    fn restores_the_header_when_the_mask_is_applied_twice() {
        let mask = [0x43, 0x7b, 0x9a, 0xec, 0x36];
        let original_first = 0xc3u8;
        let original_number = [0x00u8, 0x00, 0x00, 0x02];

        let mut first_byte = original_first;
        let mut number = original_number;
        toggle_header_protection(&mask, &mut first_byte, &mut number);
        assert_ne!(first_byte, original_first);
        toggle_header_protection(&mask, &mut first_byte, &mut number);
        assert_eq!(first_byte, original_first);
        assert_eq!(number, original_number);
    }

    #[test]
    fn masks_four_bits_of_a_long_header_and_five_of_a_short_one() {
        let mask = [0xffu8, 0, 0, 0, 0];
        let mut long_header = 0xc0u8;
        let mut short_header = 0x40u8;
        let mut empty = [];
        toggle_header_protection(&mask, &mut long_header, &mut empty);
        toggle_header_protection(&mask, &mut short_header, &mut empty);
        assert_eq!(long_header, 0xcf);
        assert_eq!(short_header, 0x5f);
    }

    #[test]
    fn locates_the_sample_four_bytes_past_the_packet_number() {
        let payload: Vec<u8> = (0..40u32).map(|value| value as u8).collect();
        let sample = PacketKeys::locate_sample(&payload, 2).expect("long enough");
        assert_eq!(sample.len(), SAMPLE_LEN);
        assert_eq!(sample[0], 6);
    }

    #[test]
    fn rejects_a_payload_too_short_to_sample() {
        let payload = [0u8; 10];
        assert!(PacketKeys::locate_sample(&payload, 2).is_err());
    }

    #[test]
    fn round_trips_a_protected_payload() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let keys =
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels");
        let packet_number = PacketNumber::try_from_u64(7).expect("in range");
        let header = decode_hex("c300000001088394c8f03e5157080000449e00000002");
        let plaintext = b"CRYPTO frame payload";

        let mut buffer = vec![0u8; plaintext.len() + TAG_LEN];
        buffer[..plaintext.len()].copy_from_slice(plaintext);
        let sealed = keys
            .protect_payload(packet_number, &header, &mut buffer, plaintext.len())
            .expect("buffer is large enough");

        let opened = keys
            .unprotect_payload(packet_number, &header, &mut buffer[..sealed])
            .expect("tag matches");
        assert_eq!(&buffer[..opened], plaintext);
    }

    #[test]
    fn rejects_a_payload_opened_with_the_wrong_packet_number() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let keys =
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels");
        let header = decode_hex("c3");
        let mut buffer = vec![0u8; TAG_LEN];
        let sealed = keys
            .protect_payload(PacketNumber::try_from_u64(1).expect("in range"), &header, &mut buffer, 0)
            .expect("sized");
        let result = keys.unprotect_payload(
            PacketNumber::try_from_u64(2).expect("in range"),
            &header,
            &mut buffer[..sealed],
        );
        assert_eq!(result, Err(CryptoError::AuthenticationFailed.into()));
    }

    #[test]
    fn derives_a_distinct_secret_on_key_update() {
        let secrets =
            derive_initial_secrets(&decode_hex(SAMPLE_CONNECTION_ID)).expect("valid labels");
        let next = advance_secret(&secrets.client).expect("valid label");
        assert_ne!(next, secrets.client);
    }
}
