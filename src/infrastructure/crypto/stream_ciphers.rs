//! ChaCha20 ストリーム暗号 (RFC 8439 §2.4)。

use crate::domain::errors::{CryptoError, Result};

/// 鍵長。
pub const KEY_LEN: usize = 32;

/// ノンス長。
pub const NONCE_LEN: usize = 12;

/// キーストリームブロック長。
pub const BLOCK_LEN: usize = 64;

/// 状態の先頭 4 語を占める定数 `"expand 32-byte k"`。
const STATE_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// 二重ラウンドの回数。ChaCha20 は 20 ラウンド = 10 二重ラウンド。
const DOUBLE_ROUNDS: usize = 10;

/// ChaCha20 の 1 ブロックぶんのキーストリームを生成する。
pub fn generate_keystream_block(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
) -> [u8; BLOCK_LEN] {
    let initial = build_state(key, counter, nonce);
    let mut working = initial;
    for _ in 0..DOUBLE_ROUNDS {
        apply_column_round(&mut working);
        apply_diagonal_round(&mut working);
    }
    serialize_block(&initial, &working)
}

/// 平文をキーストリームで XOR する。`counter` は最初のブロックに対応する値。
pub fn apply_keystream(
    key: &[u8; KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) -> Result<()> {
    let blocks_needed = data.len().div_ceil(BLOCK_LEN) as u64;
    if initial_counter as u64 + blocks_needed > u64::from(u32::MAX) + 1 {
        return Err(CryptoError::ConfidentialityLimitReached.into());
    }
    for (index, chunk) in data.chunks_mut(BLOCK_LEN).enumerate() {
        let counter = initial_counter.wrapping_add(index as u32);
        let keystream = generate_keystream_block(key, counter, nonce);
        for (byte, mask) in chunk.iter_mut().zip(keystream) {
            *byte ^= mask;
        }
    }
    Ok(())
}

/// 初期状態 (定数 4 語 + 鍵 8 語 + カウンタ 1 語 + ノンス 3 語) を組み立てる。
fn build_state(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&STATE_CONSTANTS);
    for (slot, chunk) in state[4..12].iter_mut().zip(key.chunks_exact(4)) {
        *slot = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    state[12] = counter;
    for (slot, chunk) in state[13..16].iter_mut().zip(nonce.chunks_exact(4)) {
        *slot = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    state
}

/// 列に対する 4 回のクォーターラウンド。
fn apply_column_round(state: &mut [u32; 16]) {
    apply_quarter_round(state, 0, 4, 8, 12);
    apply_quarter_round(state, 1, 5, 9, 13);
    apply_quarter_round(state, 2, 6, 10, 14);
    apply_quarter_round(state, 3, 7, 11, 15);
}

/// 対角線に対する 4 回のクォーターラウンド。
fn apply_diagonal_round(state: &mut [u32; 16]) {
    apply_quarter_round(state, 0, 5, 10, 15);
    apply_quarter_round(state, 1, 6, 11, 12);
    apply_quarter_round(state, 2, 7, 8, 13);
    apply_quarter_round(state, 3, 4, 9, 14);
}

/// クォーターラウンド (RFC 8439 §2.1)。
fn apply_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// 初期状態と撹拌後の状態を足し合わせ、リトルエンディアンで直列化する。
fn serialize_block(initial: &[u32; 16], working: &[u32; 16]) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    for (index, chunk) in block.chunks_exact_mut(4).enumerate() {
        chunk.copy_from_slice(&working[index].wrapping_add(initial[index]).to_le_bytes());
    }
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

    #[test]
    fn matches_the_rfc_8439_block_function_vector() {
        // RFC 8439 §2.3.2
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&decode_hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ));
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&decode_hex("000000090000004a00000000"));

        let block = generate_keystream_block(&key, 1, &nonce);
        assert_eq!(
            encode_hex(&block),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    #[test]
    fn matches_the_rfc_8439_encryption_vector() {
        // RFC 8439 §2.4.2
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&decode_hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ));
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&decode_hex("000000000000004a00000000"));

        let mut data =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for \
              the future, sunscreen would be it."
                .to_vec();
        // 原文はテスト内で折り返しているため、余分な空白を取り除いて仕様の平文に戻す。
        data = normalize_plaintext(&data);

        apply_keystream(&key, 1, &nonce, &mut data).expect("counter in range");
        assert_eq!(
            encode_hex(&data),
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d"
        );
    }

    /// テストソース中の折り返しインデントを取り除く。
    fn normalize_plaintext(source: &[u8]) -> Vec<u8> {
        let text = core::str::from_utf8(source).expect("ascii");
        text.split_whitespace().collect::<Vec<_>>().join(" ").into_bytes()
    }

    #[test]
    fn round_trips_by_applying_the_keystream_twice() {
        let key = [0x5au8; KEY_LEN];
        let nonce = [0x11u8; NONCE_LEN];
        let original: Vec<u8> = (0..200u32).map(|value| value as u8).collect();
        let mut data = original.clone();
        apply_keystream(&key, 0, &nonce, &mut data).expect("counter in range");
        assert_ne!(data, original);
        apply_keystream(&key, 0, &nonce, &mut data).expect("counter in range");
        assert_eq!(data, original);
    }

    #[test]
    fn refuses_to_wrap_the_block_counter() {
        let key = [0u8; KEY_LEN];
        let nonce = [0u8; NONCE_LEN];
        let mut data = vec![0u8; BLOCK_LEN * 2];
        assert!(apply_keystream(&key, u32::MAX, &nonce, &mut data).is_err());
    }
}
