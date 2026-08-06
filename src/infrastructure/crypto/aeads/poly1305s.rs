//! Poly1305 一回限りの認証子 (RFC 8439 §2.5)。
//!
//! 2^130 - 5 を法とする演算を 26 ビット × 5 のリムで表現する。64 ビット乗算だけで
//! 閉じるため、128 ビット整数を必要としない。

/// 鍵長 (r 16 バイト + s 16 バイト)。
pub const KEY_LEN: usize = 32;

/// タグ長。
pub const TAG_LEN: usize = 16;

/// ブロック長。
pub const BLOCK_LEN: usize = 16;

/// 各リムのビットマスク。
const LIMB_MASK: u32 = 0x3ff_ffff;

/// 完全な 16 バイトブロックに立てる 2^128 のビット。
const FULL_BLOCK_BIT: u32 = 1 << 24;

/// Poly1305 の逐次計算器。
#[derive(Clone, Debug)]
pub struct Poly1305 {
    /// 鍵の r 部分をクランプして 5 リムに分解したもの。
    multiplier: [u32; 5],
    /// 累積値。
    accumulator: [u32; 5],
    /// 鍵の s 部分。最後に加算する。
    addend: [u32; 4],
    buffer: [u8; BLOCK_LEN],
    buffered: usize,
}

impl Poly1305 {
    /// 一回限りの鍵を指定して開始する。同じ鍵を 2 度使ってはならない。
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        Self {
            multiplier: clamp_multiplier(key),
            accumulator: [0; 5],
            addend: [
                read_u32_le(&key[16..20]),
                read_u32_le(&key[20..24]),
                read_u32_le(&key[24..28]),
                read_u32_le(&key[28..32]),
            ],
            buffer: [0; BLOCK_LEN],
            buffered: 0,
        }
    }

    /// メッセージを追加する。
    pub fn update(&mut self, mut input: &[u8]) {
        if self.buffered > 0 {
            let Some(rest) = self.drain_into_buffer(input) else {
                return;
            };
            input = rest;
        }
        while input.len() >= BLOCK_LEN {
            let (block, rest) = input.split_at(BLOCK_LEN);
            let mut aligned = [0u8; BLOCK_LEN];
            aligned.copy_from_slice(block);
            self.absorb_block(&aligned, FULL_BLOCK_BIT);
            input = rest;
        }
        self.buffer[..input.len()].copy_from_slice(input);
        self.buffered = input.len();
    }

    /// 端数バッファを埋め、満杯になったら吸収して残りの入力を返す。
    ///
    /// 入力を使い切ってもブロックが埋まらなかった場合は [`None`] を返す。
    fn drain_into_buffer<'a>(&mut self, input: &'a [u8]) -> Option<&'a [u8]> {
        let needed = BLOCK_LEN - self.buffered;
        let taken = needed.min(input.len());
        self.buffer[self.buffered..self.buffered + taken].copy_from_slice(&input[..taken]);
        self.buffered += taken;
        if self.buffered < BLOCK_LEN {
            return None;
        }
        let block = self.buffer;
        self.absorb_block(&block, FULL_BLOCK_BIT);
        self.buffered = 0;
        Some(&input[taken..])
    }

    /// 16 バイト境界まで 0 を詰める。AEAD の構成で使う。
    pub fn pad_to_block(&mut self) {
        if self.buffered == 0 {
            return;
        }
        let padding = [0u8; BLOCK_LEN];
        let needed = BLOCK_LEN - self.buffered;
        self.update(&padding[..needed]);
    }

    /// タグを確定する。
    pub fn finish(mut self) -> [u8; TAG_LEN] {
        self.absorb_remainder();
        let reduced = self.reduce_fully();
        let packed = pack_into_u32s(reduced);
        add_addend(packed, self.addend)
    }

    /// 端数ブロックに 0x01 を置いて吸収する。
    fn absorb_remainder(&mut self) {
        if self.buffered == 0 {
            return;
        }
        let mut block = self.buffer;
        block[self.buffered] = 1;
        block[self.buffered + 1..].fill(0);
        self.buffered = 0;
        self.absorb_block(&block, 0);
    }

    /// `accumulator = (accumulator + block) * multiplier mod 2^130-5` を適用する。
    fn absorb_block(&mut self, block: &[u8; BLOCK_LEN], high_bit: u32) {
        let mut limbs = self.accumulator;
        limbs[0] += read_u32_le(&block[0..4]) & LIMB_MASK;
        limbs[1] += (read_u32_le(&block[3..7]) >> 2) & LIMB_MASK;
        limbs[2] += (read_u32_le(&block[6..10]) >> 4) & LIMB_MASK;
        limbs[3] += (read_u32_le(&block[9..13]) >> 6) & LIMB_MASK;
        limbs[4] += (read_u32_le(&block[12..16]) >> 8) | high_bit;
        self.accumulator = multiply_limbs(limbs, self.multiplier);
    }

    /// 桁上げを完全に伝播し、必要なら 2^130-5 を引く。
    fn reduce_fully(&self) -> [u32; 5] {
        let mut limbs = self.accumulator;
        propagate_carries(&mut limbs);
        let candidate = subtract_modulus(limbs);
        select_smaller(limbs, candidate)
    }
}

/// 鍵の r 部分に RFC 8439 のクランプを適用して 5 リムへ分解する。
fn clamp_multiplier(key: &[u8; KEY_LEN]) -> [u32; 5] {
    [
        read_u32_le(&key[0..4]) & 0x3ff_ffff,
        (read_u32_le(&key[3..7]) >> 2) & 0x3ff_ff03,
        (read_u32_le(&key[6..10]) >> 4) & 0x3ff_c0ff,
        (read_u32_le(&key[9..13]) >> 6) & 0x3f0_3fff,
        (read_u32_le(&key[12..16]) >> 8) & 0x00f_ffff,
    ]
}

/// 5 リム同士を掛けて 2^130-5 で部分還元する。
fn multiply_limbs(left: [u32; 5], right: [u32; 5]) -> [u32; 5] {
    // 2^130 ≡ 5 なので、上位へ回り込む項は 5 倍して下位に足し戻せる。
    let folded = [
        0u64,
        u64::from(right[1]) * 5,
        u64::from(right[2]) * 5,
        u64::from(right[3]) * 5,
        u64::from(right[4]) * 5,
    ];
    let wide = [
        mix(left, [u64::from(right[0]), folded[4], folded[3], folded[2], folded[1]]),
        mix(left, [u64::from(right[1]), u64::from(right[0]), folded[4], folded[3], folded[2]]),
        mix(left, [u64::from(right[2]), u64::from(right[1]), u64::from(right[0]), folded[4], folded[3]]),
        mix(left, [
            u64::from(right[3]),
            u64::from(right[2]),
            u64::from(right[1]),
            u64::from(right[0]),
            folded[4],
        ]),
        mix(left, [
            u64::from(right[4]),
            u64::from(right[3]),
            u64::from(right[2]),
            u64::from(right[1]),
            u64::from(right[0]),
        ]),
    ];
    fold_wide(wide)
}

/// 1 桁ぶんの畳み込み積 `Σ left[i] * weights[i]` を求める。
fn mix(left: [u32; 5], weights: [u64; 5]) -> u64 {
    (0..5).map(|index| u64::from(left[index]) * weights[index]).sum()
}

/// 64 ビットの中間結果を 26 ビットリムへ畳み込む。
fn fold_wide(wide: [u64; 5]) -> [u32; 5] {
    let mut limbs = [0u32; 5];
    let mut carry = 0u64;
    for (index, value) in wide.into_iter().enumerate() {
        let total = value + carry;
        limbs[index] = (total as u32) & LIMB_MASK;
        carry = total >> 26;
    }
    // 最上位からあふれた分は 5 倍して最下位へ戻す。
    let wrapped = carry * 5 + u64::from(limbs[0]);
    limbs[0] = (wrapped as u32) & LIMB_MASK;
    limbs[1] += (wrapped >> 26) as u32;
    limbs
}

/// 桁上げを最下位から最上位まで伝播させる。
fn propagate_carries(limbs: &mut [u32; 5]) {
    for index in 1..5 {
        limbs[index] += limbs[index - 1] >> 26;
        limbs[index - 1] &= LIMB_MASK;
    }
    let overflow = limbs[4] >> 26;
    limbs[4] &= LIMB_MASK;
    limbs[0] += overflow * 5;
    limbs[1] += limbs[0] >> 26;
    limbs[0] &= LIMB_MASK;
}

/// `limbs - (2^130 - 5)` を計算する。借りが出た場合は最上位リムの符号ビットが立つ。
fn subtract_modulus(limbs: [u32; 5]) -> [u32; 5] {
    let mut candidate = [0u32; 5];
    let mut carry = 5u32;
    for index in 0..4 {
        let value = limbs[index] + carry;
        candidate[index] = value & LIMB_MASK;
        carry = value >> 26;
    }
    candidate[4] = limbs[4].wrapping_add(carry).wrapping_sub(1 << 26);
    candidate
}

/// 借りの有無を定数時間で判定し、法未満の方を選ぶ。
fn select_smaller(original: [u32; 5], candidate: [u32; 5]) -> [u32; 5] {
    // 借りが出た (= 元の値が法未満) なら candidate の最上位に符号ビットが立つ。
    let take_candidate = (candidate[4] >> 31).wrapping_sub(1);
    let keep_original = !take_candidate;
    let mut selected = [0u32; 5];
    for index in 0..5 {
        selected[index] = (original[index] & keep_original) | (candidate[index] & take_candidate);
    }
    selected
}

/// 5 リムを 4 個の `u32` (2^128 未満) へ詰め直す。
fn pack_into_u32s(limbs: [u32; 5]) -> [u32; 4] {
    [
        limbs[0] | (limbs[1] << 26),
        (limbs[1] >> 6) | (limbs[2] << 20),
        (limbs[2] >> 12) | (limbs[3] << 14),
        (limbs[3] >> 18) | (limbs[4] << 8),
    ]
}

/// 鍵の s 部分を 2^128 を法として加算し、タグを直列化する。
fn add_addend(packed: [u32; 4], addend: [u32; 4]) -> [u8; TAG_LEN] {
    let mut tag = [0u8; TAG_LEN];
    let mut carry = 0u64;
    for index in 0..4 {
        let total = u64::from(packed[index]) + u64::from(addend[index]) + carry;
        tag[index * 4..index * 4 + 4].copy_from_slice(&(total as u32).to_le_bytes());
        carry = total >> 32;
    }
    tag
}

/// 4 バイトをリトルエンディアンの `u32` として読む。
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// 単発でタグを求める。
pub fn compute_poly1305(key: &[u8; KEY_LEN], message: &[u8]) -> [u8; TAG_LEN] {
    let mut authenticator = Poly1305::new(key);
    authenticator.update(message);
    authenticator.finish()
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

    fn make_key(hex: &str) -> [u8; KEY_LEN] {
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&decode_hex(hex));
        key
    }

    #[test]
    fn matches_the_rfc_8439_reference_vector() {
        // RFC 8439 §2.5.2
        let key = make_key(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        );
        let tag = compute_poly1305(&key, b"Cryptographic Forum Research Group");
        assert_eq!(encode_hex(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn matches_the_all_zero_key_vector() {
        // RFC 8439 Appendix A.3 Test Vector #1
        let key = [0u8; KEY_LEN];
        let tag = compute_poly1305(&key, &[0u8; 64]);
        assert_eq!(encode_hex(&tag), "00000000000000000000000000000000");
    }

    #[test]
    fn matches_the_maximal_accumulator_vector() {
        // RFC 8439 Appendix A.3 Test Vector #7:
        // 2^130-5 の直前まで累積が伸びる境界ケース。桁上げ処理の検証になる。
        let key = make_key(
            "0100000000000000000000000000000000000000000000000000000000000000",
        );
        let message = decode_hex(
            "ffffffffffffffffffffffffffffffff\
             f0ffffffffffffffffffffffffffffff\
             11000000000000000000000000000000",
        );
        let tag = compute_poly1305(&key, &message);
        assert_eq!(encode_hex(&tag), "05000000000000000000000000000000");
    }

    #[test]
    fn reduces_an_accumulator_that_lands_exactly_on_the_modulus() {
        // RFC 8439 Appendix A.3 Test Vector #5: 累積値がちょうど 2^130-5 になる。
        let key = make_key(
            "0200000000000000000000000000000000000000000000000000000000000000",
        );
        let message = decode_hex("ffffffffffffffffffffffffffffffff");
        let tag = compute_poly1305(&key, &message);
        assert_eq!(encode_hex(&tag), "03000000000000000000000000000000");
    }

    #[test]
    fn produces_the_same_tag_regardless_of_chunking() {
        let key = make_key(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        );
        let message: Vec<u8> = (0..200u32).map(|value| value as u8).collect();
        let single = compute_poly1305(&key, &message);
        for chunk_size in [1usize, 5, 15, 16, 17, 33] {
            let mut streamed = Poly1305::new(&key);
            for chunk in message.chunks(chunk_size) {
                streamed.update(chunk);
            }
            assert_eq!(streamed.finish(), single, "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn pads_to_the_next_block_boundary() {
        let key = make_key(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        );
        let mut padded = Poly1305::new(&key);
        padded.update(&[0xaa, 0xbb]);
        padded.pad_to_block();

        let mut explicit = Poly1305::new(&key);
        let mut block = [0u8; BLOCK_LEN];
        block[0] = 0xaa;
        block[1] = 0xbb;
        explicit.update(&block);

        assert_eq!(padded.finish(), explicit.finish());
    }
}
