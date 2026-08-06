//! AES ブロック暗号 (FIPS 197)。
//!
//! AEAD (GCM) とヘッダ保護のいずれも暗号化方向しか使わないため、復号は実装しない。
//! T テーブルを持たず S-box 1 枚 (256 バイト) だけで動くので、常駐メモリが小さい。

use crate::domain::errors::{CryptoError, Result};

/// ブロック長。
pub const BLOCK_LEN: usize = 16;

/// AES-128 の鍵長。
pub const AES_128_KEY_LEN: usize = 16;

/// AES-256 の鍵長。
pub const AES_256_KEY_LEN: usize = 32;

/// ラウンド鍵の最大語数 (AES-256: 4 * (14 + 1))。
const MAX_ROUND_KEY_WORDS: usize = 60;

/// AES の S-box。
const SUBSTITUTION_BOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// 鍵拡張のラウンド定数。
const ROUND_CONSTANTS: [u8; 10] =
    [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// 鍵拡張済みの AES。
#[derive(Clone, Debug)]
pub struct Aes {
    round_keys: [u32; MAX_ROUND_KEY_WORDS],
    rounds: usize,
}

impl Aes {
    /// 鍵を拡張する。鍵長は 16 バイトまたは 32 バイト。
    pub fn expand_key(key: &[u8]) -> Result<Self> {
        let key_words = match key.len() {
            AES_128_KEY_LEN => 4usize,
            AES_256_KEY_LEN => 8usize,
            _ => return Err(CryptoError::InvalidKeyMaterial.into()),
        };
        let rounds = key_words + 6;
        let mut round_keys = [0u32; MAX_ROUND_KEY_WORDS];
        seed_round_keys(&mut round_keys, key);
        derive_round_keys(&mut round_keys, key_words, rounds);
        Ok(Self { round_keys, rounds })
    }

    /// 1 ブロックを暗号化する。入力は破壊的に書き換えられる。
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        self.mix_in_round_key(block, 0);
        for round in 1..self.rounds {
            substitute_bytes(block);
            shift_rows(block);
            mix_columns(block);
            self.mix_in_round_key(block, round);
        }
        substitute_bytes(block);
        shift_rows(block);
        self.mix_in_round_key(block, self.rounds);
    }

    /// 指定ラウンドのラウンド鍵を XOR する。
    fn mix_in_round_key(&self, block: &mut [u8; BLOCK_LEN], round: usize) {
        for column in 0..4 {
            let word = self.round_keys[round * 4 + column].to_be_bytes();
            for row in 0..4 {
                block[column * 4 + row] ^= word[row];
            }
        }
    }
}

/// 元の鍵をそのまま先頭のラウンド鍵として書き込む。
fn seed_round_keys(round_keys: &mut [u32; MAX_ROUND_KEY_WORDS], key: &[u8]) {
    for (slot, chunk) in round_keys.iter_mut().zip(key.chunks_exact(4)) {
        *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
}

/// 残りのラウンド鍵を導出する (FIPS 197 §5.2)。
fn derive_round_keys(
    round_keys: &mut [u32; MAX_ROUND_KEY_WORDS],
    key_words: usize,
    rounds: usize,
) {
    let total = 4 * (rounds + 1);
    for index in key_words..total {
        let mut temporary = round_keys[index - 1];
        if index % key_words == 0 {
            let constant = u32::from(ROUND_CONSTANTS[index / key_words - 1]) << 24;
            temporary = substitute_word(temporary.rotate_left(8)) ^ constant;
        } else if key_words > 6 && index % key_words == 4 {
            temporary = substitute_word(temporary);
        }
        round_keys[index] = round_keys[index - key_words] ^ temporary;
    }
}

/// 語の各バイトを S-box で置換する。
fn substitute_word(word: u32) -> u32 {
    let mut bytes = word.to_be_bytes();
    for byte in &mut bytes {
        *byte = SUBSTITUTION_BOX[*byte as usize];
    }
    u32::from_be_bytes(bytes)
}

/// SubBytes。
fn substitute_bytes(block: &mut [u8; BLOCK_LEN]) {
    for byte in block.iter_mut() {
        *byte = SUBSTITUTION_BOX[*byte as usize];
    }
}

/// ShiftRows。行 `r` を左に `r` だけ巡回させる。
fn shift_rows(block: &mut [u8; BLOCK_LEN]) {
    let source = *block;
    for column in 0..4 {
        for row in 0..4 {
            block[column * 4 + row] = source[((column + row) % 4) * 4 + row];
        }
    }
}

/// MixColumns。各列に固定多項式を掛ける。
fn mix_columns(block: &mut [u8; BLOCK_LEN]) {
    for column in block.chunks_exact_mut(4) {
        let [a0, a1, a2, a3] = [column[0], column[1], column[2], column[3]];
        column[0] = double(a0) ^ triple(a1) ^ a2 ^ a3;
        column[1] = a0 ^ double(a1) ^ triple(a2) ^ a3;
        column[2] = a0 ^ a1 ^ double(a2) ^ triple(a3);
        column[3] = triple(a0) ^ a1 ^ a2 ^ double(a3);
    }
}

/// GF(2^8) 上で 2 倍する (`xtime`)。
const fn double(value: u8) -> u8 {
    let shifted = value << 1;
    // 最上位ビットが立っていたら既約多項式 x^8+x^4+x^3+x+1 で還元する。
    shifted ^ (0x1b & (0u8.wrapping_sub(value >> 7)))
}

/// GF(2^8) 上で 3 倍する。
const fn triple(value: u8) -> u8 {
    double(value) ^ value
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

    fn encrypt_hex(key: &str, plaintext: &str) -> String {
        let cipher = Aes::expand_key(&decode_hex(key)).expect("valid key length");
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(&decode_hex(plaintext));
        cipher.encrypt_block(&mut block);
        block.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_the_fips_197_aes_128_vector() {
        // FIPS 197 Appendix C.1
        assert_eq!(
            encrypt_hex("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff"),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
    }

    #[test]
    fn matches_the_fips_197_aes_256_vector() {
        // FIPS 197 Appendix C.3
        assert_eq!(
            encrypt_hex(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff"
            ),
            "8ea2b7ca516745bfeafc49904b496089"
        );
    }

    #[test]
    fn matches_the_nist_all_zero_aes_128_vector() {
        assert_eq!(
            encrypt_hex("00000000000000000000000000000000", "00000000000000000000000000000000"),
            "66e94bd4ef8a2c3b884cfa59ca342b2e"
        );
    }

    #[test]
    fn rejects_unsupported_key_lengths() {
        for length in [0usize, 8, 24, 33] {
            let key = vec![0u8; length];
            assert!(Aes::expand_key(&key).is_err(), "length={length}");
        }
    }
}
