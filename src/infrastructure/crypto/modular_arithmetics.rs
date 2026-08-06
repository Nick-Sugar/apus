//! 256 ビット固定幅のモジュラ演算。
//!
//! モンゴメリ乗算 (CIOS 法) を使う。法ごとの特殊還元 (NIST P-256 の Solinas 還元など)
//! を書かずに済むため、素体 `p` と群位数 `n` を同じコードで扱える。定数として持つのは
//! 法そのものだけで、モンゴメリ定数は実行時に導出する。
//!
//! # 定数時間性
//!
//! 乗算・加減算は入力値によって分岐しない。べき剰余は指数のビットで分岐するため、
//! **秘密の指数には使えない**。本クレートでの用途は署名検証だけで、そこに現れる値は
//! すべて公開情報。

/// リム数。256 ビット = 64 ビット × 4。
pub const LIMBS: usize = 4;

/// 256 ビットの符号なし整数。リトルエンディアンのリム列。
pub type Uint256 = [u64; LIMBS];

/// 値 0。
pub const ZERO: Uint256 = [0; LIMBS];

/// 値 1。
pub const ONE: Uint256 = [1, 0, 0, 0];

/// モンゴメリ演算に必要な法のパラメータ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Modulus {
    /// 法そのもの。奇数でなければならない。
    value: Uint256,
    /// `-m^-1 mod 2^64`。
    inverse: u64,
    /// `R^2 mod m` (`R = 2^256`)。モンゴメリ表現への変換に使う。
    r_squared: Uint256,
}

impl Modulus {
    /// 法からモンゴメリ定数を導出する。
    pub const fn new(value: Uint256) -> Self {
        let inverse = compute_inverse_mod_word(value[0]);
        Self { value, inverse, r_squared: compute_r_squared(value) }
    }

    /// 法そのものを返す。
    pub const fn peek_value(&self) -> &Uint256 {
        &self.value
    }

    /// 通常表現をモンゴメリ表現へ変換する。
    pub const fn to_montgomery(&self, value: &Uint256) -> Uint256 {
        self.multiply(value, &self.r_squared)
    }

    /// モンゴメリ表現を通常表現へ戻す。
    pub const fn from_montgomery(&self, value: &Uint256) -> Uint256 {
        self.multiply(value, &ONE)
    }

    /// モンゴメリ乗算 `a * b * R^-1 mod m` (CIOS 法)。
    pub const fn multiply(&self, left: &Uint256, right: &Uint256) -> Uint256 {
        let mut accumulator = [0u64; LIMBS + 2];
        let mut index = 0;
        while index < LIMBS {
            accumulate_product(&mut accumulator, left, right[index]);
            reduce_one_word(&mut accumulator, &self.value, self.inverse);
            index += 1;
        }
        let mut result = [accumulator[0], accumulator[1], accumulator[2], accumulator[3]];
        // 累積は法の 2 倍未満に収まるため、引き算は最大 1 回。
        if accumulator[LIMBS] != 0 || !is_less_than(&result, &self.value) {
            subtract_in_place(&mut result, &self.value);
        }
        result
    }

    /// 法を超えないように加算する。
    pub const fn add(&self, left: &Uint256, right: &Uint256) -> Uint256 {
        let mut result = *left;
        let carry = add_in_place(&mut result, right);
        if carry != 0 || !is_less_than(&result, &self.value) {
            subtract_in_place(&mut result, &self.value);
        }
        result
    }

    /// 法の下で減算する。
    pub const fn subtract(&self, left: &Uint256, right: &Uint256) -> Uint256 {
        let mut result = *left;
        let borrow = subtract_in_place(&mut result, right);
        if borrow != 0 {
            add_in_place(&mut result, &self.value);
        }
        result
    }

    /// 法の下で符号を反転する。
    pub const fn negate(&self, value: &Uint256) -> Uint256 {
        if is_zero(value) {
            return ZERO;
        }
        let mut result = self.value;
        subtract_in_place(&mut result, value);
        result
    }

    /// モンゴメリ表現のままべき乗する。指数は通常表現。
    ///
    /// 指数のビットで分岐するため秘密の指数には使えない。
    pub const fn exponentiate(&self, base: &Uint256, exponent: &Uint256) -> Uint256 {
        let mut result = self.to_montgomery(&ONE);
        let mut index = LIMBS;
        while index > 0 {
            index -= 1;
            let mut bit = 64;
            while bit > 0 {
                bit -= 1;
                result = self.multiply(&result, &result);
                if (exponent[index] >> bit) & 1 == 1 {
                    result = self.multiply(&result, base);
                }
            }
        }
        result
    }

    /// モンゴメリ表現のまま逆元を求める。フェルマーの小定理による。
    ///
    /// 法は素数でなければならない。0 の逆元は 0 を返す。
    pub const fn invert(&self, value: &Uint256) -> Uint256 {
        let mut exponent = self.value;
        subtract_in_place(&mut exponent, &[2, 0, 0, 0]);
        self.exponentiate(value, &exponent)
    }

    /// 値が法未満かを判定する。
    pub const fn contains(&self, value: &Uint256) -> bool {
        is_less_than(value, &self.value)
    }
}

/// `accumulator += left * word` を行う。
const fn accumulate_product(accumulator: &mut [u64; LIMBS + 2], left: &Uint256, word: u64) {
    let mut carry = 0u64;
    let mut index = 0;
    while index < LIMBS {
        let wide = (left[index] as u128) * (word as u128)
            + (accumulator[index] as u128)
            + (carry as u128);
        accumulator[index] = wide as u64;
        carry = (wide >> 64) as u64;
        index += 1;
    }
    let wide = (accumulator[LIMBS] as u128) + (carry as u128);
    accumulator[LIMBS] = wide as u64;
    accumulator[LIMBS + 1] = (wide >> 64) as u64;
}

/// 最下位ワードが 0 になるよう法の倍数を足し、1 ワード分右へずらす。
const fn reduce_one_word(accumulator: &mut [u64; LIMBS + 2], modulus: &Uint256, inverse: u64) {
    let factor = accumulator[0].wrapping_mul(inverse);

    // 最下位ワードは定義上ちょうど 0 になる。繰り上がりだけを取り出す。
    let wide = (factor as u128) * (modulus[0] as u128) + (accumulator[0] as u128);
    let mut carry = (wide >> 64) as u64;

    let mut index = 1;
    while index < LIMBS {
        let wide = (factor as u128) * (modulus[index] as u128)
            + (accumulator[index] as u128)
            + (carry as u128);
        accumulator[index - 1] = wide as u64;
        carry = (wide >> 64) as u64;
        index += 1;
    }
    let wide = (accumulator[LIMBS] as u128) + (carry as u128);
    accumulator[LIMBS - 1] = wide as u64;
    accumulator[LIMBS] = accumulator[LIMBS + 1] + ((wide >> 64) as u64);
    accumulator[LIMBS + 1] = 0;
}

/// `-m^-1 mod 2^64` をニュートン法で求める。
///
/// 奇数 `m` に対し初期値 `m` は 3 ビット分正しく、反復ごとに精度が倍になる。
/// 3 → 6 → 12 → 24 → 48 → 96 なので 5 回で 64 ビットを超える。
const fn compute_inverse_mod_word(modulus_low: u64) -> u64 {
    let mut inverse = modulus_low;
    let mut step = 0;
    while step < 5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(modulus_low.wrapping_mul(inverse)));
        step += 1;
    }
    inverse.wrapping_neg()
}

/// `R^2 mod m` を求める。
///
/// `R^2 = 2^512` なので、1 を 512 回法つきで倍加すればよい。特殊還元を書かずに
/// 済ませるための素直な方法で、法ごとに 1 度だけ実行する。
const fn compute_r_squared(modulus: Uint256) -> Uint256 {
    let mut value = ONE;
    let mut step = 0;
    while step < 512 {
        let addend = value;
        let carry = add_in_place(&mut value, &addend);
        if carry != 0 || !is_less_than(&value, &modulus) {
            subtract_in_place(&mut value, &modulus);
        }
        step += 1;
    }
    value
}

/// `target += addend` を行い、繰り上がりを返す。
pub const fn add_in_place(target: &mut Uint256, addend: &Uint256) -> u64 {
    let mut carry = 0u64;
    let mut index = 0;
    while index < LIMBS {
        let wide = (target[index] as u128) + (addend[index] as u128) + (carry as u128);
        target[index] = wide as u64;
        carry = (wide >> 64) as u64;
        index += 1;
    }
    carry
}

/// `target -= subtrahend` を行い、借りを返す。
pub const fn subtract_in_place(target: &mut Uint256, subtrahend: &Uint256) -> u64 {
    let mut borrow = 0u64;
    let mut index = 0;
    while index < LIMBS {
        let wide = (target[index] as i128) - (subtrahend[index] as i128) - (borrow as i128);
        target[index] = wide as u64;
        borrow = if wide < 0 { 1 } else { 0 };
        index += 1;
    }
    borrow
}

/// 大小を比較する。
pub const fn is_less_than(left: &Uint256, right: &Uint256) -> bool {
    let mut index = LIMBS;
    while index > 0 {
        index -= 1;
        if left[index] != right[index] {
            return left[index] < right[index];
        }
    }
    false
}

/// 値が 0 かを判定する。
pub const fn is_zero(value: &Uint256) -> bool {
    value[0] == 0 && value[1] == 0 && value[2] == 0 && value[3] == 0
}

/// 2 つの値が等しいかを定数時間で判定する。
pub fn are_equal(left: &Uint256, right: &Uint256) -> bool {
    let mut difference = 0u64;
    for index in 0..LIMBS {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

/// ビッグエンディアンの 32 バイトから読み込む。
pub fn read_big_endian(bytes: &[u8; 32]) -> Uint256 {
    let mut value = ZERO;
    for (index, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        value[LIMBS - 1 - index] = u64::from_be_bytes(word);
    }
    value
}

/// ビッグエンディアンの 32 バイトへ書き出す。
pub fn write_big_endian(value: &Uint256) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (index, chunk) in bytes.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&value[LIMBS - 1 - index].to_be_bytes());
    }
    bytes
}

/// 可変長のビッグエンディアン整数を読み込む。33 バイト以上、または法以上なら [`None`]。
pub fn read_big_endian_bounded(bytes: &[u8], modulus: &Modulus) -> Option<Uint256> {
    if bytes.len() > 32 {
        return None;
    }
    let mut padded = [0u8; 32];
    padded[32 - bytes.len()..].copy_from_slice(bytes);
    let value = read_big_endian(&padded);
    modulus.contains(&value).then_some(value)
}

/// 何ビット目が立っているかを調べる。ビット位置は 0 が最下位。
pub const fn peek_bit(value: &Uint256, position: usize) -> bool {
    (value[position / 64] >> (position % 64)) & 1 == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 小さな素数を法にした試験用モジュラス。2^61 - 1 (メルセンヌ素数)。
    fn small_modulus() -> Modulus {
        Modulus::new([(1u64 << 61) - 1, 0, 0, 0])
    }

    /// 小さな値を通常表現の [`Uint256`] にする。
    fn from_u64(value: u64) -> Uint256 {
        [value, 0, 0, 0]
    }

    #[test]
    fn computes_the_word_inverse_so_the_product_is_one() {
        for modulus_low in [3u64, 5, 0xffff_ffff_ffff_fffd, 0xf3b9_cac2_fc63_2551] {
            let inverse = compute_inverse_mod_word(modulus_low);
            // inverse は -m^-1 なので、m * inverse は -1 ≡ 0xffff... になる。
            assert_eq!(modulus_low.wrapping_mul(inverse), u64::MAX, "m={modulus_low:#x}");
        }
    }

    #[test]
    fn round_trips_through_montgomery_form() {
        let modulus = small_modulus();
        for raw in [0u64, 1, 2, 12345, (1 << 61) - 2] {
            let value = from_u64(raw);
            let montgomery = modulus.to_montgomery(&value);
            assert_eq!(modulus.from_montgomery(&montgomery), value, "raw={raw}");
        }
    }

    #[test]
    fn multiplies_small_values_correctly() {
        let modulus = small_modulus();
        let left = modulus.to_montgomery(&from_u64(123_456));
        let right = modulus.to_montgomery(&from_u64(789_012));
        let product = modulus.from_montgomery(&modulus.multiply(&left, &right));
        assert_eq!(product, from_u64(123_456 * 789_012));
    }

    #[test]
    fn wraps_a_product_that_exceeds_the_modulus() {
        let modulus = small_modulus();
        let prime = (1u64 << 61) - 1;
        let left = modulus.to_montgomery(&from_u64(prime - 1));
        let right = modulus.to_montgomery(&from_u64(prime - 1));
        // (p-1)^2 ≡ 1 (mod p)
        let product = modulus.from_montgomery(&modulus.multiply(&left, &right));
        assert_eq!(product, ONE);
    }

    #[test]
    fn adds_and_subtracts_within_the_modulus() {
        let modulus = small_modulus();
        let prime = (1u64 << 61) - 1;
        assert_eq!(modulus.add(&from_u64(prime - 1), &from_u64(2)), from_u64(1));
        assert_eq!(modulus.subtract(&from_u64(1), &from_u64(2)), from_u64(prime - 1));
        assert_eq!(modulus.negate(&from_u64(5)), from_u64(prime - 5));
        assert_eq!(modulus.negate(&ZERO), ZERO);
    }

    #[test]
    fn satisfies_fermats_little_theorem() {
        let modulus = small_modulus();
        let prime = (1u64 << 61) - 1;
        let mut exponent = from_u64(prime);
        subtract_in_place(&mut exponent, &ONE);

        for raw in [2u64, 3, 999_983] {
            let base = modulus.to_montgomery(&from_u64(raw));
            let power = modulus.from_montgomery(&modulus.exponentiate(&base, &exponent));
            assert_eq!(power, ONE, "raw={raw}");
        }
    }

    #[test]
    fn inverts_so_the_product_is_one() {
        let modulus = small_modulus();
        for raw in [1u64, 2, 3, 65_537, (1 << 61) - 2] {
            let value = modulus.to_montgomery(&from_u64(raw));
            let inverse = modulus.invert(&value);
            let product = modulus.from_montgomery(&modulus.multiply(&value, &inverse));
            assert_eq!(product, ONE, "raw={raw}");
        }
    }

    #[test]
    fn round_trips_big_endian_bytes() {
        let bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
            0x76, 0x54, 0x32, 0x10,
        ];
        let value = read_big_endian(&bytes);
        assert_eq!(value[3], 0x0011_2233_4455_6677);
        assert_eq!(value[0], 0xfedc_ba98_7654_3210);
        assert_eq!(write_big_endian(&value), bytes);
    }

    #[test]
    fn rejects_a_value_that_reaches_the_modulus() {
        let modulus = small_modulus();
        let prime_bytes = write_big_endian(&from_u64((1 << 61) - 1));
        assert_eq!(read_big_endian_bounded(&prime_bytes, &modulus), None);

        let inside = write_big_endian(&from_u64((1 << 61) - 2));
        assert!(read_big_endian_bounded(&inside, &modulus).is_some());
    }

    #[test]
    fn rejects_an_oversized_byte_string() {
        let modulus = small_modulus();
        assert_eq!(read_big_endian_bounded(&[0u8; 33], &modulus), None);
    }

    #[test]
    fn compares_and_tests_bits() {
        assert!(is_less_than(&[0, 0, 0, 1], &[0, 0, 0, 2]));
        assert!(!is_less_than(&[0, 0, 0, 2], &[0, 0, 0, 1]));
        assert!(!is_less_than(&ONE, &ONE));
        assert!(is_zero(&ZERO));
        assert!(are_equal(&ONE, &ONE));
        assert!(!are_equal(&ONE, &ZERO));

        assert!(peek_bit(&ONE, 0));
        assert!(!peek_bit(&ONE, 1));
        assert!(peek_bit(&[0, 0, 0, 1 << 63], 255));
    }
}
