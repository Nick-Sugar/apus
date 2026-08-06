//! X25519 鍵共有 (RFC 7748)。TLS 1.3 の `key_share` で使う。
//!
//! 体 GF(2^255 - 19) の元を 51 ビット × 5 リムで表す。中間結果は `u128` に収まるため
//! 多倍長ライブラリを必要としない。分岐は入力値に依存させず、条件付き交換はマスクで行う。

use crate::domain::errors::{CryptoError, Result};

/// スカラー (秘密鍵) の長さ。
pub const SCALAR_LEN: usize = 32;

/// u 座標 (公開鍵・共有秘密) の長さ。
pub const POINT_LEN: usize = 32;

/// 各リムのビットマスク。
const LIMB_MASK: u64 = (1 << 51) - 1;

/// モンゴメリ曲線の定数 `(A - 2) / 4`。
const CURVE_CONSTANT: u64 = 121_665;

/// `2p` の最下位リム (2^52 - 38)。減算で借りを出さないために足し込む。
const DOUBLE_MODULUS_LOW: u64 = 0xf_ffff_ffff_ffda;

/// `2p` の残りのリム (2^52 - 2)。
const DOUBLE_MODULUS_HIGH: u64 = 0xf_ffff_ffff_fffe;

/// GF(2^255 - 19) の元。
type FieldElement = [u64; 5];

/// 加法単位元。
const ZERO: FieldElement = [0; 5];

/// 乗法単位元。
const ONE: FieldElement = [1, 0, 0, 0, 0];

/// 秘密鍵から公開鍵 (基点 u = 9 とのスカラー倍) を求める。
pub fn compute_public_key(private_key: &[u8; SCALAR_LEN]) -> [u8; POINT_LEN] {
    let mut base_point = [0u8; POINT_LEN];
    base_point[0] = 9;
    multiply_point(private_key, &base_point)
}

/// 自分の秘密鍵と相手の公開鍵から共有秘密を求める。
///
/// 結果が全ゼロになる場合、相手の公開鍵は低位数の点である。RFC 7748 §6.1 に従い
/// [`CryptoError::DegenerateSharedSecret`] として拒否する。
pub fn compute_shared_secret(
    private_key: &[u8; SCALAR_LEN],
    peer_public_key: &[u8; POINT_LEN],
) -> Result<[u8; POINT_LEN]> {
    let shared = multiply_point(private_key, peer_public_key);
    if shared.iter().all(|byte| *byte == 0) {
        return Err(CryptoError::DegenerateSharedSecret.into());
    }
    Ok(shared)
}

/// モンゴメリラダーによるスカラー倍 (RFC 7748 §5)。
pub fn multiply_point(scalar: &[u8; SCALAR_LEN], point: &[u8; POINT_LEN]) -> [u8; POINT_LEN] {
    let clamped = clamp_scalar(scalar);
    let base = decode_point(point);

    let mut x_double = ONE;
    let mut z_double = ZERO;
    let mut x_triple = base;
    let mut z_triple = ONE;
    let mut previous_bit = 0u64;

    for bit_index in (0..255).rev() {
        let bit = u64::from((clamped[bit_index / 8] >> (bit_index % 8)) & 1);
        let must_swap = bit ^ previous_bit;
        swap_conditionally(&mut x_double, &mut x_triple, must_swap);
        swap_conditionally(&mut z_double, &mut z_triple, must_swap);
        previous_bit = bit;

        let step = advance_ladder(&base, &x_double, &z_double, &x_triple, &z_triple);
        (x_double, z_double, x_triple, z_triple) = step;
    }

    swap_conditionally(&mut x_double, &mut x_triple, previous_bit);
    swap_conditionally(&mut z_double, &mut z_triple, previous_bit);
    encode_field_element(multiply(x_double, invert(z_double)))
}

/// ラダーの 1 段ぶんの差分加算と 2 倍算をまとめて行う。
fn advance_ladder(
    base: &FieldElement,
    x_double: &FieldElement,
    z_double: &FieldElement,
    x_triple: &FieldElement,
    z_triple: &FieldElement,
) -> (FieldElement, FieldElement, FieldElement, FieldElement) {
    let sum_double = add(*x_double, *z_double);
    let difference_double = subtract(*x_double, *z_double);
    let squared_sum = square(sum_double);
    let squared_difference = square(difference_double);
    let gap = subtract(squared_sum, squared_difference);

    let sum_triple = add(*x_triple, *z_triple);
    let difference_triple = subtract(*x_triple, *z_triple);
    let cross_low = multiply(difference_triple, sum_double);
    let cross_high = multiply(sum_triple, difference_double);

    let next_x_triple = square(add(cross_low, cross_high));
    let next_z_triple = multiply(*base, square(subtract(cross_low, cross_high)));
    let next_x_double = multiply(squared_sum, squared_difference);
    // RFC 7748 §5 は a24 = 121665 と AA を組で使う (a24 = 121666 と BB の組と等価)。
    let next_z_double = multiply(gap, add(squared_sum, multiply_small(gap, CURVE_CONSTANT)));
    (next_x_double, next_z_double, next_x_triple, next_z_triple)
}

/// スカラーに RFC 7748 のクランプを適用する。
fn clamp_scalar(scalar: &[u8; SCALAR_LEN]) -> [u8; SCALAR_LEN] {
    let mut clamped = *scalar;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    clamped
}

/// u 座標をリム表現へ展開する。最上位ビットは仕様どおり無視する。
fn decode_point(point: &[u8; POINT_LEN]) -> FieldElement {
    let mut masked = *point;
    masked[31] &= 0x7f;
    [
        read_u64_le(&masked[0..8]) & LIMB_MASK,
        (read_u64_le(&masked[6..14]) >> 3) & LIMB_MASK,
        (read_u64_le(&masked[12..20]) >> 6) & LIMB_MASK,
        (read_u64_le(&masked[19..27]) >> 1) & LIMB_MASK,
        (read_u64_le(&masked[24..32]) >> 12) & LIMB_MASK,
    ]
}

/// リム表現を完全に還元してバイト列へ直列化する。
fn encode_field_element(value: FieldElement) -> [u8; POINT_LEN] {
    let reduced = reduce_fully(value);
    let mut bytes = [0u8; POINT_LEN];
    bytes[0..8].copy_from_slice(&(reduced[0] | (reduced[1] << 51)).to_le_bytes());
    bytes[8..16].copy_from_slice(&((reduced[1] >> 13) | (reduced[2] << 38)).to_le_bytes());
    bytes[16..24].copy_from_slice(&((reduced[2] >> 26) | (reduced[3] << 25)).to_le_bytes());
    bytes[24..32].copy_from_slice(&((reduced[3] >> 39) | (reduced[4] << 12)).to_le_bytes());
    bytes
}

/// 桁上げを伝播させ、`p` 以上なら `p` を引く。
fn reduce_fully(value: FieldElement) -> FieldElement {
    let mut limbs = value;
    propagate_carries(&mut limbs);

    // 各リムに 19 を足して最上位まで繰り上がるかどうかで p 以上かを判定する。
    let mut overflow = (limbs[0] + 19) >> 51;
    for limb in &limbs[1..5] {
        overflow = (limb + overflow) >> 51;
    }
    limbs[0] += 19 * overflow;

    // ここで最上位からあふれるビットは 2^255 に相当し、ちょうど引いた p の分にあたる。
    // 19 倍して折り返すと p を足し戻してしまうため、そのまま捨てる。
    for index in 0..4 {
        limbs[index + 1] += limbs[index] >> 51;
        limbs[index] &= LIMB_MASK;
    }
    limbs[4] &= LIMB_MASK;
    limbs
}

/// 最下位リムから順に桁上げを伝播させる。最上位のあふれは 19 倍して戻す。
fn propagate_carries(limbs: &mut FieldElement) {
    for index in 0..4 {
        limbs[index + 1] += limbs[index] >> 51;
        limbs[index] &= LIMB_MASK;
    }
    let overflow = limbs[4] >> 51;
    limbs[4] &= LIMB_MASK;
    limbs[0] += overflow * 19;
    limbs[1] += limbs[0] >> 51;
    limbs[0] &= LIMB_MASK;
}

/// 体の加算。
fn add(left: FieldElement, right: FieldElement) -> FieldElement {
    let mut sum = [0u64; 5];
    for index in 0..5 {
        sum[index] = left[index] + right[index];
    }
    sum
}

/// 体の減算。借りを避けるため先に `2p` を足す。
fn subtract(left: FieldElement, right: FieldElement) -> FieldElement {
    let mut difference = [0u64; 5];
    difference[0] = left[0] + DOUBLE_MODULUS_LOW - right[0];
    for index in 1..5 {
        difference[index] = left[index] + DOUBLE_MODULUS_HIGH - right[index];
    }
    propagate_carries(&mut difference);
    difference
}

/// 体の乗算。2^255 ≡ 19 を使って上位へ回り込む項を畳み込む。
fn multiply(left: FieldElement, right: FieldElement) -> FieldElement {
    let folded = [
        u128::from(right[0]),
        u128::from(right[1]) * 19,
        u128::from(right[2]) * 19,
        u128::from(right[3]) * 19,
        u128::from(right[4]) * 19,
    ];
    let wide = [
        accumulate(left, [folded[0], folded[4], folded[3], folded[2], folded[1]]),
        accumulate(left, [
            u128::from(right[1]),
            folded[0],
            folded[4],
            folded[3],
            folded[2],
        ]),
        accumulate(left, [
            u128::from(right[2]),
            u128::from(right[1]),
            folded[0],
            folded[4],
            folded[3],
        ]),
        accumulate(left, [
            u128::from(right[3]),
            u128::from(right[2]),
            u128::from(right[1]),
            folded[0],
            folded[4],
        ]),
        accumulate(left, [
            u128::from(right[4]),
            u128::from(right[3]),
            u128::from(right[2]),
            u128::from(right[1]),
            folded[0],
        ]),
    ];
    fold_wide(wide)
}

/// 1 桁ぶんの畳み込み積を求める。
fn accumulate(left: FieldElement, weights: [u128; 5]) -> u128 {
    (0..5).map(|index| u128::from(left[index]) * weights[index]).sum()
}

/// 128 ビットの中間結果を 51 ビットリムへ畳み込む。
fn fold_wide(wide: [u128; 5]) -> FieldElement {
    let mut limbs = [0u64; 5];
    let mut carry = 0u128;
    for (index, value) in wide.into_iter().enumerate() {
        let total = value + carry;
        limbs[index] = (total as u64) & LIMB_MASK;
        carry = total >> 51;
    }
    limbs[0] += (carry as u64) * 19;
    limbs[1] += limbs[0] >> 51;
    limbs[0] &= LIMB_MASK;
    limbs
}

/// 体の 2 乗。
fn square(value: FieldElement) -> FieldElement {
    multiply(value, value)
}

/// 小さなスカラーとの乗算。曲線定数を掛けるときに使う。
fn multiply_small(value: FieldElement, scalar: u64) -> FieldElement {
    let mut product = [0u64; 5];
    let mut carry = 0u128;
    for index in 0..5 {
        let total = u128::from(value[index]) * u128::from(scalar) + carry;
        product[index] = (total as u64) & LIMB_MASK;
        carry = total >> 51;
    }
    product[0] += (carry as u64) * 19;
    product[1] += product[0] >> 51;
    product[0] &= LIMB_MASK;
    product
}

/// `times` 回続けて 2 乗する。
fn square_repeatedly(value: FieldElement, times: usize) -> FieldElement {
    let mut result = value;
    for _ in 0..times {
        result = square(result);
    }
    result
}

/// 逆元 `value^(p-2)` をフェルマーの小定理で求める。
fn invert(value: FieldElement) -> FieldElement {
    let squared = square(value);
    let power_of_eight = square_repeatedly(squared, 2);
    let power_of_nine = multiply(power_of_eight, value);
    let power_of_eleven = multiply(power_of_nine, squared);
    let bits_5 = multiply(square(power_of_eleven), power_of_nine);
    let bits_10 = multiply(square_repeatedly(bits_5, 5), bits_5);
    let bits_20 = multiply(square_repeatedly(bits_10, 10), bits_10);
    let bits_40 = multiply(square_repeatedly(bits_20, 20), bits_20);
    let bits_50 = multiply(square_repeatedly(bits_40, 10), bits_10);
    let bits_100 = multiply(square_repeatedly(bits_50, 50), bits_50);
    let bits_200 = multiply(square_repeatedly(bits_100, 100), bits_100);
    let bits_250 = multiply(square_repeatedly(bits_200, 50), bits_50);
    multiply(square_repeatedly(bits_250, 5), power_of_eleven)
}

/// `condition` が 1 のときだけ 2 つの元を交換する。分岐を使わない。
fn swap_conditionally(left: &mut FieldElement, right: &mut FieldElement, condition: u64) {
    let mask = 0u64.wrapping_sub(condition);
    for index in 0..5 {
        let difference = mask & (left[index] ^ right[index]);
        left[index] ^= difference;
        right[index] ^= difference;
    }
}

/// 8 バイトをリトルエンディアンの `u64` として読む。
fn read_u64_le(bytes: &[u8]) -> u64 {
    let mut aligned = [0u8; 8];
    aligned.copy_from_slice(bytes);
    u64::from_le_bytes(aligned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (slot, index) in bytes.iter_mut().zip((0..text.len()).step_by(2)) {
            *slot = u8::from_str_radix(&text[index..index + 2], 16).expect("hex");
        }
        bytes
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_the_rfc_7748_first_scalar_multiplication_vector() {
        let scalar =
            decode_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let point =
            decode_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            encode_hex(&multiply_point(&scalar, &point)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn matches_the_rfc_7748_second_scalar_multiplication_vector() {
        let scalar =
            decode_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let point =
            decode_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            encode_hex(&multiply_point(&scalar, &point)),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn derives_the_rfc_7748_public_keys() {
        let alice_private =
            decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_private =
            decode_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        assert_eq!(
            encode_hex(&compute_public_key(&alice_private)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            encode_hex(&compute_public_key(&bob_private)),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
    }

    #[test]
    fn agrees_on_the_rfc_7748_shared_secret() {
        let alice_private =
            decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_private =
            decode_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_public = compute_public_key(&alice_private);
        let bob_public = compute_public_key(&bob_private);

        let from_alice =
            compute_shared_secret(&alice_private, &bob_public).expect("non-degenerate");
        let from_bob = compute_shared_secret(&bob_private, &alice_public).expect("non-degenerate");
        assert_eq!(from_alice, from_bob);
        assert_eq!(
            encode_hex(&from_alice),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn rejects_low_order_peer_keys() {
        let private_key = [0x11u8; SCALAR_LEN];
        // u = 0 は位数 1 の点。共有秘密は必ず全ゼロになる。
        let result = compute_shared_secret(&private_key, &[0u8; POINT_LEN]);
        assert_eq!(result, Err(CryptoError::DegenerateSharedSecret.into()));
    }

    #[test]
    fn ignores_the_high_bit_of_the_u_coordinate() {
        let scalar = [0x22u8; SCALAR_LEN];
        let mut point =
            decode_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let plain = multiply_point(&scalar, &point);
        point[31] |= 0x80;
        assert_eq!(multiply_point(&scalar, &point), plain);
    }
}
