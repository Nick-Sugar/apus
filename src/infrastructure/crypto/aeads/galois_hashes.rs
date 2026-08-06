//! GHASH (NIST SP 800-38D §6.4)。GCM の認証部分を担う。
//!
//! テーブルを持たないビット単位の実装。128 ビット分の乗算に 128 回の反復を要するが、
//! 常駐メモリは 32 バイトで済む。

/// ブロック長。
pub const BLOCK_LEN: usize = 16;

/// GF(2^128) の既約多項式の下位表現 (`11100001 || 0^120` の先頭バイト)。
const REDUCTION_BYTE: u8 = 0xe1;

/// GHASH の逐次計算器。
#[derive(Clone, Debug)]
pub struct GaloisHash {
    /// ハッシュ副鍵 H。
    subkey: [u8; BLOCK_LEN],
    /// 累積値 Y。
    accumulator: [u8; BLOCK_LEN],
}

impl GaloisHash {
    /// ハッシュ副鍵を指定して開始する。
    pub const fn new(subkey: [u8; BLOCK_LEN]) -> Self {
        Self { subkey, accumulator: [0; BLOCK_LEN] }
    }

    /// 16 バイト境界に満たない末尾はゼロ埋めして取り込む。
    pub fn update(&mut self, data: &[u8]) {
        for chunk in data.chunks(BLOCK_LEN) {
            let mut block = [0u8; BLOCK_LEN];
            block[..chunk.len()].copy_from_slice(chunk);
            self.absorb_block(&block);
        }
    }

    /// 平文長と AAD 長のビット数を書いた最終ブロックを取り込む。
    pub fn update_lengths(&mut self, aad_len: usize, ciphertext_len: usize) {
        let mut block = [0u8; BLOCK_LEN];
        block[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
        block[8..].copy_from_slice(&((ciphertext_len as u64) * 8).to_be_bytes());
        self.absorb_block(&block);
    }

    /// 累積値を確定する。
    pub const fn finish(self) -> [u8; BLOCK_LEN] {
        self.accumulator
    }

    /// `Y = (Y XOR block) * H` を 1 ブロック分適用する。
    fn absorb_block(&mut self, block: &[u8; BLOCK_LEN]) {
        for (slot, byte) in self.accumulator.iter_mut().zip(block) {
            *slot ^= byte;
        }
        multiply_in_field(&mut self.accumulator, &self.subkey);
    }
}

/// GF(2^128) 上で `left = left * right` を計算する (SP 800-38D Algorithm 1)。
fn multiply_in_field(left: &mut [u8; BLOCK_LEN], right: &[u8; BLOCK_LEN]) {
    let operand = *left;
    let mut product = [0u8; BLOCK_LEN];
    let mut shifted = *right;
    for bit_index in 0..128 {
        if read_bit(&operand, bit_index) == 1 {
            for (slot, byte) in product.iter_mut().zip(shifted) {
                *slot ^= byte;
            }
        }
        shift_right_once(&mut shifted);
    }
    *left = product;
}

/// ビッグエンディアン順で `index` 番目のビットを読む (0 が最上位)。
const fn read_bit(block: &[u8; BLOCK_LEN], index: usize) -> u8 {
    (block[index / 8] >> (7 - index % 8)) & 1
}

/// 1 ビット右シフトし、はみ出したビットに応じて既約多項式で還元する。
fn shift_right_once(block: &mut [u8; BLOCK_LEN]) {
    let overflow = block[BLOCK_LEN - 1] & 1;
    let mut carry = 0u8;
    for byte in block.iter_mut() {
        let next_carry = *byte & 1;
        *byte = (*byte >> 1) | (carry << 7);
        carry = next_carry;
    }
    if overflow == 1 {
        block[0] ^= REDUCTION_BYTE;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> [u8; BLOCK_LEN] {
        let mut block = [0u8; BLOCK_LEN];
        for (slot, index) in block.iter_mut().zip((0..text.len()).step_by(2)) {
            *slot = u8::from_str_radix(&text[index..index + 2], 16).expect("hex");
        }
        block
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn multiplies_by_the_identity_element() {
        // GF(2^128) の乗法単位元は 0x80 followed by zeros (最上位ビットのみ 1)。
        let mut value = decode_hex("0388dace60b6a392f328c2b971b2fe78");
        let identity = decode_hex("80000000000000000000000000000000");
        let expected = value;
        multiply_in_field(&mut value, &identity);
        assert_eq!(value, expected);
    }

    #[test]
    fn matches_the_nist_gcm_case_two_hash() {
        // NIST GCM spec Test Case 2: H = 66e94bd4ef8a2c3b884cfa59ca342b2e,
        // AAD なし・暗号文 1 ブロック。
        let subkey = decode_hex("66e94bd4ef8a2c3b884cfa59ca342b2e");
        let mut hash = GaloisHash::new(subkey);
        hash.update(&decode_hex("0388dace60b6a392f328c2b971b2fe78"));
        hash.update_lengths(0, 16);
        assert_eq!(encode_hex(&hash.finish()), "f38cbb1ad69223dcc3457ae5b6b0f885");
    }

    #[test]
    fn treats_a_short_trailing_chunk_as_zero_padded() {
        let subkey = decode_hex("66e94bd4ef8a2c3b884cfa59ca342b2e");
        let mut padded = GaloisHash::new(subkey);
        padded.update(&[0xab, 0xcd]);

        let mut explicit = GaloisHash::new(subkey);
        let mut block = [0u8; BLOCK_LEN];
        block[0] = 0xab;
        block[1] = 0xcd;
        explicit.update(&block);

        assert_eq!(padded.finish(), explicit.finish());
    }
}
