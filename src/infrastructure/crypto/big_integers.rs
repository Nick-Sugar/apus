//! 可変幅の多倍長モジュラ演算。RSA の署名検証に使う。
//!
//! [`modular_arithmetics`] が 256 ビット固定なのに対し、こちらは実行時に幅が決まる。
//! アルゴリズムは同じくモンゴメリ乗算 (CIOS 法)。
//!
//! 幅の上限は RSA-4096。値は固定長配列に置くためヒープを使わないが、1 つあたり
//! 512 バイトを占める。べき剰余の作業領域も同じ大きさなので、スタック上に数 KB を
//! 一時的に使う。
//!
//! # 定数時間性
//!
//! 指数のビットで分岐する。**秘密指数には使えない**。署名検証で使う指数は公開鍵の
//! `e` であり、公開情報。
//!
//! [`modular_arithmetics`]: super::modular_arithmetics

/// 扱える最大リム数。64 リム × 64 ビット = 4096 ビット。
pub const MAX_LIMBS: usize = 64;

/// 扱える最大バイト長。
pub const MAX_BYTES: usize = MAX_LIMBS * 8;

/// 多倍長の値。リトルエンディアンのリム列。
type Limbs = [u64; MAX_LIMBS];

/// モンゴメリ演算に必要な法のパラメータ。
#[derive(Clone)]
pub struct BigModulus {
    value: Limbs,
    /// 有効リム数。
    limbs: usize,
    /// 法のバイト長 (先行ゼロを含まない)。
    byte_len: usize,
    /// `-m^-1 mod 2^64`。
    inverse: u64,
    /// `R^2 mod m`。
    r_squared: Limbs,
}

impl core::fmt::Debug for BigModulus {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("BigModulus")
            .field("bits", &(self.byte_len * 8))
            .finish_non_exhaustive()
    }
}

impl BigModulus {
    /// ビッグエンディアンのバイト列から法を作る。
    ///
    /// 法は奇数でなければならない (モンゴメリ乗算の前提)。RSA の法は 2 つの奇素数の
    /// 積なので常に奇数。
    pub fn from_big_endian(bytes: &[u8]) -> Option<Self> {
        let trimmed = strip_leading_zeros(bytes);
        if trimmed.is_empty() || trimmed.len() > MAX_BYTES {
            return None;
        }
        if trimmed[trimmed.len() - 1] & 1 == 0 {
            return None;
        }
        let value = read_big_endian(trimmed)?;
        let limbs = count_significant_limbs(&value);
        let inverse = compute_inverse_mod_word(value[0]);
        let r_squared = compute_r_squared(&value, limbs);
        Some(Self { value, limbs, byte_len: trimmed.len(), inverse, r_squared })
    }

    /// 法のバイト長を返す。RSA の `k` にあたる。
    pub const fn measure_byte_len(&self) -> usize {
        self.byte_len
    }

    /// 法のビット長を返す。
    pub fn measure_bit_len(&self) -> usize {
        let top = self.value[self.limbs - 1];
        self.limbs * 64 - top.leading_zeros() as usize
    }

    /// `base^exponent mod m` を求め、法と同じ長さのビッグエンディアンで書き出す。
    ///
    /// `base` が法以上なら [`None`]。
    pub fn exponentiate(
        &self,
        base: &[u8],
        exponent: &[u8],
        destination: &mut [u8],
    ) -> Option<usize> {
        let base = read_big_endian(strip_leading_zeros(base))?;
        if !is_less_than(&base, &self.value, self.limbs) {
            return None;
        }
        let exponent = strip_leading_zeros(exponent);
        if exponent.is_empty() {
            return None;
        }
        let result = self.exponentiate_limbs(&base, exponent);
        write_big_endian(&result, self.limbs, destination)
    }

    /// リム表現のままべき乗する。
    fn exponentiate_limbs(&self, base: &Limbs, exponent: &[u8]) -> Limbs {
        let montgomery_base = self.multiply(base, &self.r_squared);
        let mut result = self.multiply(&ONE_LIMBS, &self.r_squared);
        for byte in exponent {
            for bit in (0..8).rev() {
                result = self.multiply(&result, &result);
                if (byte >> bit) & 1 == 1 {
                    result = self.multiply(&result, &montgomery_base);
                }
            }
        }
        self.multiply(&result, &ONE_LIMBS)
    }

    /// モンゴメリ乗算 `a * b * R^-1 mod m`。
    fn multiply(&self, left: &Limbs, right: &Limbs) -> Limbs {
        let mut accumulator = [0u64; MAX_LIMBS + 2];
        for word in &right[..self.limbs] {
            accumulate_product(&mut accumulator, left, *word, self.limbs);
            reduce_one_word(&mut accumulator, &self.value, self.inverse, self.limbs);
        }
        let mut result = [0u64; MAX_LIMBS];
        result[..self.limbs].copy_from_slice(&accumulator[..self.limbs]);
        if accumulator[self.limbs] != 0 || !is_less_than(&result, &self.value, self.limbs) {
            subtract_in_place(&mut result, &self.value, self.limbs);
        }
        result
    }
}

/// リム表現の 1。
const ONE_LIMBS: Limbs = {
    let mut value = [0u64; MAX_LIMBS];
    value[0] = 1;
    value
};

/// `accumulator += left * word`。
fn accumulate_product(
    accumulator: &mut [u64; MAX_LIMBS + 2],
    left: &Limbs,
    word: u64,
    limbs: usize,
) {
    let mut carry = 0u64;
    for index in 0..limbs {
        let wide = u128::from(left[index]) * u128::from(word)
            + u128::from(accumulator[index])
            + u128::from(carry);
        accumulator[index] = wide as u64;
        carry = (wide >> 64) as u64;
    }
    let wide = u128::from(accumulator[limbs]) + u128::from(carry);
    accumulator[limbs] = wide as u64;
    accumulator[limbs + 1] = (wide >> 64) as u64;
}

/// 最下位ワードを 0 にして 1 ワード右へずらす。
fn reduce_one_word(
    accumulator: &mut [u64; MAX_LIMBS + 2],
    modulus: &Limbs,
    inverse: u64,
    limbs: usize,
) {
    let factor = accumulator[0].wrapping_mul(inverse);
    let wide = u128::from(factor) * u128::from(modulus[0]) + u128::from(accumulator[0]);
    let mut carry = (wide >> 64) as u64;

    for index in 1..limbs {
        let wide = u128::from(factor) * u128::from(modulus[index])
            + u128::from(accumulator[index])
            + u128::from(carry);
        accumulator[index - 1] = wide as u64;
        carry = (wide >> 64) as u64;
    }
    let wide = u128::from(accumulator[limbs]) + u128::from(carry);
    accumulator[limbs - 1] = wide as u64;
    accumulator[limbs] = accumulator[limbs + 1] + ((wide >> 64) as u64);
    accumulator[limbs + 1] = 0;
}

/// `-m^-1 mod 2^64` をニュートン法で求める。
fn compute_inverse_mod_word(modulus_low: u64) -> u64 {
    let mut inverse = modulus_low;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(modulus_low.wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

/// `R^2 mod m` を 1 から法つき倍加して求める。
fn compute_r_squared(modulus: &Limbs, limbs: usize) -> Limbs {
    let mut value = ONE_LIMBS;
    for _ in 0..(limbs * 64 * 2) {
        let addend = value;
        let carry = add_in_place(&mut value, &addend, limbs);
        if carry != 0 || !is_less_than(&value, modulus, limbs) {
            subtract_in_place(&mut value, modulus, limbs);
        }
    }
    value
}

/// `target += addend`。繰り上がりを返す。
fn add_in_place(target: &mut Limbs, addend: &Limbs, limbs: usize) -> u64 {
    let mut carry = 0u64;
    for index in 0..limbs {
        let wide =
            u128::from(target[index]) + u128::from(addend[index]) + u128::from(carry);
        target[index] = wide as u64;
        carry = (wide >> 64) as u64;
    }
    carry
}

/// `target -= subtrahend`。借りを返す。
fn subtract_in_place(target: &mut Limbs, subtrahend: &Limbs, limbs: usize) -> u64 {
    let mut borrow = 0u64;
    for index in 0..limbs {
        let wide = i128::from(target[index]) - i128::from(subtrahend[index]) - i128::from(borrow);
        target[index] = wide as u64;
        borrow = u64::from(wide < 0);
    }
    borrow
}

/// 大小を比較する。
fn is_less_than(left: &Limbs, right: &Limbs, limbs: usize) -> bool {
    for index in (0..limbs).rev() {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
    }
    false
}

/// 有効リム数を数える。
fn count_significant_limbs(value: &Limbs) -> usize {
    for index in (0..MAX_LIMBS).rev() {
        if value[index] != 0 {
            return index + 1;
        }
    }
    1
}

/// 先行ゼロを取り除く。
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// ビッグエンディアンのバイト列をリム表現へ読み込む。
fn read_big_endian(bytes: &[u8]) -> Option<Limbs> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut value = [0u64; MAX_LIMBS];
    for (offset, byte) in bytes.iter().rev().enumerate() {
        value[offset / 8] |= u64::from(*byte) << ((offset % 8) * 8);
    }
    Some(value)
}

/// リム表現を `destination` の先頭からビッグエンディアンで書き出す。
///
/// 書き出す長さは `destination` の長さ。値が入りきらなければ [`None`]。
fn write_big_endian(value: &Limbs, limbs: usize, destination: &mut [u8]) -> Option<usize> {
    let length = destination.len();
    if length > limbs * 8 {
        // 上位側は 0 で埋める。
        let (padding, body) = destination.split_at_mut(length - limbs * 8);
        padding.fill(0);
        return write_big_endian(value, limbs, body).map(|written| written + padding.len());
    }
    for (offset, slot) in destination.iter_mut().rev().enumerate() {
        *slot = (value[offset / 8] >> ((offset % 8) * 8)) as u8;
    }
    // 書き出せなかった上位バイトが 0 でなければ、値が長すぎる。
    for offset in length..limbs * 8 {
        if (value[offset / 8] >> ((offset % 8) * 8)) as u8 != 0 {
            return None;
        }
    }
    Some(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `u64` をビッグエンディアンのバイト列にする。
    fn to_bytes(value: u64) -> Vec<u8> {
        strip_leading_zeros(&value.to_be_bytes()).to_vec()
    }

    /// 小さな値でべき剰余を計算する。
    fn exponentiate_small(base: u64, exponent: u64, modulus: u64) -> u64 {
        let big = BigModulus::from_big_endian(&to_bytes(modulus)).expect("odd modulus");
        let mut output = vec![0u8; big.measure_byte_len()];
        big.exponentiate(&to_bytes(base), &to_bytes(exponent), &mut output)
            .expect("in range");
        output.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte))
    }

    #[test]
    fn matches_hand_computed_small_powers() {
        assert_eq!(exponentiate_small(3, 5, 7), 5); // 243 mod 7 = 5
        assert_eq!(exponentiate_small(2, 10, 1001), 23); // 1024 mod 1001 = 23
        assert_eq!(exponentiate_small(5, 3, 13), 8); // 125 mod 13 = 8
        assert_eq!(exponentiate_small(7, 1, 9), 7);
    }

    #[test]
    fn satisfies_fermats_little_theorem() {
        // a^(p-1) ≡ 1 (mod p) for prime p not dividing a.
        for (base, prime) in [(2u64, 1_000_003u64), (3, 1_000_003), (12345, 999_983)] {
            assert_eq!(exponentiate_small(base, prime - 1, prime), 1, "base={base}");
        }
    }

    #[test]
    fn round_trips_an_rsa_style_key_pair() {
        // p = 61, q = 53, n = 3233, e = 17, d = 413 (教科書的な小さな鍵)。
        let signature = exponentiate_small(65, 413, 3233); // 署名 = m^d
        let recovered = exponentiate_small(signature, 17, 3233); // 検証 = s^e
        assert_eq!(recovered, 65);
    }

    #[test]
    fn refuses_an_even_modulus() {
        // モンゴメリ乗算は奇数の法を前提にする。
        assert!(BigModulus::from_big_endian(&[0x10]).is_none());
    }

    #[test]
    fn refuses_a_zero_or_oversized_modulus() {
        assert!(BigModulus::from_big_endian(&[]).is_none());
        assert!(BigModulus::from_big_endian(&[0x00, 0x00]).is_none());
        let mut oversized = vec![0xffu8; MAX_BYTES + 1];
        oversized[MAX_BYTES] = 0xff;
        assert!(BigModulus::from_big_endian(&oversized).is_none());
    }

    #[test]
    fn refuses_a_base_that_reaches_the_modulus() {
        let modulus = BigModulus::from_big_endian(&[0x0d]).expect("odd");
        let mut output = [0u8; 1];
        assert_eq!(modulus.exponentiate(&[0x0d], &[0x03], &mut output), None);
        assert_eq!(modulus.exponentiate(&[0x0e], &[0x03], &mut output), None);
        assert!(modulus.exponentiate(&[0x0c], &[0x03], &mut output).is_some());
    }

    #[test]
    fn measures_the_modulus_size() {
        let modulus = BigModulus::from_big_endian(&[0x01, 0x00, 0x01]).expect("odd");
        assert_eq!(modulus.measure_byte_len(), 3);
        assert_eq!(modulus.measure_bit_len(), 17);

        let padded = BigModulus::from_big_endian(&[0x00, 0x00, 0x01, 0x00, 0x01]).expect("odd");
        assert_eq!(padded.measure_byte_len(), 3);
    }

    #[test]
    fn writes_results_left_padded_to_the_requested_width() {
        let modulus = BigModulus::from_big_endian(&[0x01, 0x00, 0x01]).expect("odd");
        let mut output = [0xffu8; 3];
        modulus.exponentiate(&[0x02], &[0x03], &mut output).expect("in range");
        assert_eq!(output, [0x00, 0x00, 0x08]);
    }

    #[test]
    fn handles_a_modulus_spanning_several_limbs() {
        // 2^127 - 1 はメルセンヌ素数。a^(p-1) ≡ 1 が成り立つ。
        let mut modulus_bytes = vec![0x7fu8];
        modulus_bytes.extend([0xffu8; 15]);
        let modulus = BigModulus::from_big_endian(&modulus_bytes).expect("odd");
        assert_eq!(modulus.measure_bit_len(), 127);

        let mut exponent = modulus_bytes.clone();
        exponent[15] -= 1;

        let mut output = vec![0u8; modulus.measure_byte_len()];
        modulus.exponentiate(&[0x02], &exponent, &mut output).expect("in range");
        let mut expected = vec![0u8; modulus.measure_byte_len()];
        expected[15] = 1;
        assert_eq!(output, expected);
    }
}
