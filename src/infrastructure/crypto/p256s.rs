//! NIST P-256 (secp256r1) 上の ECDSA 署名検証 (FIPS 186-4, SEC 1)。
//!
//! 曲線は `y² = x³ - 3x + b` over `GF(p)`。係数 `a = -3` を前提とした 2 倍算の
//! 短縮式を使う。
//!
//! 点はヤコビアン座標 `(X : Y : Z)` で持つ (`x = X/Z²`, `y = Y/Z³`)。加算・2 倍算に
//! 逆元計算が要らず、逆元は最後にアフィン座標へ戻すときの 1 回だけで済む。座標は
//! すべてモンゴメリ表現のまま扱う。
//!
//! # 定数時間性
//!
//! スカラー倍はビットで分岐する。**秘密のスカラーには使えない**。署名検証に現れる
//! スカラーはすべて公開情報なので問題にならない。署名生成を足すときは別実装が要る。

use crate::domain::errors::{CodecError, CryptoError, Error, Result};
use crate::infrastructure::certificates::ders::{DerReader, TAG_INTEGER, TAG_SEQUENCE};
use crate::infrastructure::crypto::hashes::compute_sha256;
use crate::infrastructure::crypto::modular_arithmetics::{
    Modulus, ONE, Uint256, ZERO, are_equal, is_less_than, is_zero, peek_bit, read_big_endian,
    read_big_endian_bounded, subtract_in_place,
};

/// 非圧縮形式の公開鍵の長さ (`0x04 || X || Y`)。
pub const UNCOMPRESSED_POINT_LEN: usize = 65;

/// 座標 1 つのバイト長。
pub const COORDINATE_LEN: usize = 32;

/// 素体の法 `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`。
const FIELD: Modulus = Modulus::new([
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
]);

/// 群の位数 `n`。
const ORDER: Modulus = Modulus::new([
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
]);

/// 曲線係数 `b` (通常表現)。
const CURVE_B: Uint256 = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// 基点の x 座標 (通常表現)。
const BASE_X: Uint256 = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];

/// 基点の y 座標 (通常表現)。
const BASE_Y: Uint256 = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

/// ヤコビアン座標の点。座標はモンゴメリ表現。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Point {
    x: Uint256,
    y: Uint256,
    z: Uint256,
}

impl Point {
    /// 無限遠点。
    const fn infinity() -> Self {
        Self { x: ONE, y: ONE, z: ZERO }
    }

    /// 無限遠点かを判定する。
    fn is_infinity(&self) -> bool {
        is_zero(&self.z)
    }

    /// アフィン座標 (モンゴメリ表現) から作る。
    const fn from_affine(x: Uint256, y: Uint256) -> Self {
        Self { x, y, z: FIELD.to_montgomery(&ONE) }
    }

    /// アフィンの x 座標を通常表現で返す。無限遠点なら [`None`]。
    fn to_affine_x(self) -> Option<Uint256> {
        if self.is_infinity() {
            return None;
        }
        let z_inverse = FIELD.invert(&self.z);
        let z_inverse_squared = FIELD.multiply(&z_inverse, &z_inverse);
        Some(FIELD.from_montgomery(&FIELD.multiply(&self.x, &z_inverse_squared)))
    }
}

/// 基点 G。
fn base_point() -> Point {
    Point::from_affine(FIELD.to_montgomery(&BASE_X), FIELD.to_montgomery(&BASE_Y))
}

/// 点の 2 倍算 (a = -3 の短縮式、"dbl-2001-b")。
fn double_point(point: &Point) -> Point {
    if point.is_infinity() {
        return Point::infinity();
    }
    let delta = FIELD.multiply(&point.z, &point.z);
    let gamma = FIELD.multiply(&point.y, &point.y);
    let beta = FIELD.multiply(&point.x, &gamma);

    let difference = FIELD.subtract(&point.x, &delta);
    let sum = FIELD.add(&point.x, &delta);
    let product = FIELD.multiply(&difference, &sum);
    let alpha = FIELD.add(&product, &FIELD.add(&product, &product));

    let x = FIELD.subtract(&FIELD.multiply(&alpha, &alpha), &scale(&beta, 8));

    let y_plus_z = FIELD.add(&point.y, &point.z);
    let z = FIELD.subtract(
        &FIELD.subtract(&FIELD.multiply(&y_plus_z, &y_plus_z), &gamma),
        &delta,
    );

    let gamma_squared = FIELD.multiply(&gamma, &gamma);
    let y = FIELD.subtract(
        &FIELD.multiply(&alpha, &FIELD.subtract(&scale(&beta, 4), &x)),
        &scale(&gamma_squared, 8),
    );
    Point { x, y, z }
}

/// 小さな整数倍を加算の繰り返しで求める。
fn scale(value: &Uint256, factor: u32) -> Uint256 {
    let mut result = ZERO;
    let mut addend = *value;
    let mut remaining = factor;
    while remaining > 0 {
        if remaining & 1 == 1 {
            result = FIELD.add(&result, &addend);
        }
        addend = FIELD.add(&addend, &addend);
        remaining >>= 1;
    }
    result
}

/// 点の加算 ("add-2007-bl")。
fn add_points(left: &Point, right: &Point) -> Point {
    if left.is_infinity() {
        return *right;
    }
    if right.is_infinity() {
        return *left;
    }
    let left_z_squared = FIELD.multiply(&left.z, &left.z);
    let right_z_squared = FIELD.multiply(&right.z, &right.z);
    let left_u = FIELD.multiply(&left.x, &right_z_squared);
    let right_u = FIELD.multiply(&right.x, &left_z_squared);
    let left_s = FIELD.multiply(&left.y, &FIELD.multiply(&right.z, &right_z_squared));
    let right_s = FIELD.multiply(&right.y, &FIELD.multiply(&left.z, &left_z_squared));

    let height = FIELD.subtract(&right_u, &left_u);
    let slope = FIELD.subtract(&right_s, &left_s);
    if is_zero(&height) {
        // x が同じ。y も同じなら同一点なので 2 倍算、違えば互いに逆元で無限遠点。
        return if is_zero(&slope) { double_point(left) } else { Point::infinity() };
    }

    let doubled_height = FIELD.add(&height, &height);
    let square = FIELD.multiply(&doubled_height, &doubled_height);
    let cube = FIELD.multiply(&height, &square);
    let doubled_slope = FIELD.add(&slope, &slope);
    let shifted = FIELD.multiply(&left_u, &square);

    let x = FIELD.subtract(
        &FIELD.subtract(&FIELD.multiply(&doubled_slope, &doubled_slope), &cube),
        &FIELD.add(&shifted, &shifted),
    );
    let y = FIELD.subtract(
        &FIELD.multiply(&doubled_slope, &FIELD.subtract(&shifted, &x)),
        &scale(&FIELD.multiply(&left_s, &cube), 2),
    );
    let z_sum = FIELD.add(&left.z, &right.z);
    let z = FIELD.multiply(
        &FIELD.subtract(
            &FIELD.subtract(&FIELD.multiply(&z_sum, &z_sum), &left_z_squared),
            &right_z_squared,
        ),
        &height,
    );
    Point { x, y, z }
}

/// スカラー倍。上位ビットから二進法で回す。
fn multiply_point(scalar: &Uint256, point: &Point) -> Point {
    let mut result = Point::infinity();
    let mut position = 256;
    while position > 0 {
        position -= 1;
        result = double_point(&result);
        if peek_bit(scalar, position) {
            result = add_points(&result, point);
        }
    }
    result
}

/// 点が曲線上にあるかを確かめる。座標はモンゴメリ表現。
fn lies_on_curve(x: &Uint256, y: &Uint256) -> bool {
    let left = FIELD.multiply(y, y);
    let x_cubed = FIELD.multiply(&FIELD.multiply(x, x), x);
    let three_x = scale(x, 3);
    let right = FIELD.add(&FIELD.subtract(&x_cubed, &three_x), &FIELD.to_montgomery(&CURVE_B));
    are_equal(&left, &right)
}

/// 非圧縮形式の公開鍵を解析し、曲線上にあることを確かめる。
fn parse_public_key(point: &[u8]) -> Result<Point> {
    if point.len() != UNCOMPRESSED_POINT_LEN || point[0] != 0x04 {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    }
    let x = read_coordinate(&point[1..1 + COORDINATE_LEN])?;
    let y = read_coordinate(&point[1 + COORDINATE_LEN..])?;
    // 無限遠点は非圧縮形式で表現されない。両座標 0 は曲線上にもない。
    let x = FIELD.to_montgomery(&x);
    let y = FIELD.to_montgomery(&y);
    if !lies_on_curve(&x, &y) {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    }
    Ok(Point::from_affine(x, y))
}

/// 32 バイトの座標を読み、素体に収まることを確かめる。
fn read_coordinate(bytes: &[u8]) -> Result<Uint256> {
    let mut fixed = [0u8; COORDINATE_LEN];
    fixed.copy_from_slice(bytes);
    let value = read_big_endian(&fixed);
    if !FIELD.contains(&value) {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    }
    Ok(value)
}

/// DER の `SEQUENCE { r INTEGER, s INTEGER }` から `(r, s)` を取り出す。
fn parse_signature(der: &[u8]) -> Result<(Uint256, Uint256)> {
    let mut outer = DerReader::new(der);
    let mut reader = DerReader::new(outer.read_tagged(TAG_SEQUENCE)?);
    let r = read_scalar(reader.read_tagged(TAG_INTEGER)?)?;
    let s = read_scalar(reader.read_tagged(TAG_INTEGER)?)?;
    if !reader.is_empty() || !outer.is_empty() {
        return Err(Error::Codec(CodecError::MalformedField));
    }
    Ok((r, s))
}

/// 署名成分を読む。`[1, n-1]` の範囲になければ拒否する。
fn read_scalar(contents: &[u8]) -> Result<Uint256> {
    let digits = crate::infrastructure::certificates::ders::read_unsigned_integer(contents)?;
    let value = read_big_endian_bounded(digits, &ORDER)
        .ok_or(Error::Crypto(CryptoError::AuthenticationFailed))?;
    if is_zero(&value) {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    Ok(value)
}

/// メッセージハッシュをスカラーへ変換する (FIPS 186-4 §6.4)。
///
/// SHA-256 の出力は n と同じ 256 ビットなので切り詰めは不要。値が n 以上なら
/// 1 度だけ引く。
fn reduce_digest(digest: &[u8; 32]) -> Uint256 {
    let mut value = read_big_endian(digest);
    if !ORDER.contains(&value) {
        subtract_in_place(&mut value, ORDER.peek_value());
    }
    value
}

/// ECDSA-SHA256 の署名を検証する。
///
/// `public_key` は非圧縮形式の点、`signature` は DER 符号化された `(r, s)`。
pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let public_point = parse_public_key(public_key)?;
    let (r, s) = parse_signature(signature)?;
    let digest = reduce_digest(&compute_sha256(message));

    // w = s^-1 mod n, u1 = e*w, u2 = r*w
    let s_montgomery = ORDER.to_montgomery(&s);
    let w = ORDER.invert(&s_montgomery);
    let first = ORDER.from_montgomery(&ORDER.multiply(&ORDER.to_montgomery(&digest), &w));
    let second = ORDER.from_montgomery(&ORDER.multiply(&ORDER.to_montgomery(&r), &w));

    let combined = add_points(
        &multiply_point(&first, &base_point()),
        &multiply_point(&second, &public_point),
    );
    let Some(mut x) = combined.to_affine_x() else {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    };
    // x は素体の元。群位数を法として比較する。p < 2n なので引き算は最大 1 回。
    if !is_less_than(&x, ORDER.peek_value()) {
        subtract_in_place(&mut x, ORDER.peek_value());
    }
    if !are_equal(&x, &r) {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    Ok(())
}

/// テスト専用の公開鍵導出。
///
/// 署名検証のテストで、実際に署名された証明書を組み立てるために必要。
#[cfg(test)]
pub(crate) fn compute_public_key_for_tests(private_key: &Uint256) -> Vec<u8> {
    use crate::infrastructure::crypto::modular_arithmetics::write_big_endian;

    let point = multiply_point(private_key, &base_point());
    let z_inverse = FIELD.invert(&point.z);
    let z_inverse_squared = FIELD.multiply(&z_inverse, &z_inverse);
    let x = FIELD.from_montgomery(&FIELD.multiply(&point.x, &z_inverse_squared));
    let y = FIELD.from_montgomery(
        &FIELD.multiply(&point.y, &FIELD.multiply(&z_inverse_squared, &z_inverse)),
    );

    let mut encoded = vec![0x04];
    encoded.extend(write_big_endian(&x));
    encoded.extend(write_big_endian(&y));
    encoded
}

/// テスト専用の ECDSA 署名生成。
///
/// ノンスを引数で受け取るため **本番には使えない**。ノンスが漏れる、あるいは 2 度
/// 使われると秘密鍵が復元できる。ここでの用途は、使い捨ての鍵で試験用証明書に
/// 署名することだけ。
#[cfg(test)]
pub(crate) fn sign_for_tests(
    private_key: &Uint256,
    message: &[u8],
    nonce: &Uint256,
) -> Vec<u8> {
    use crate::infrastructure::crypto::modular_arithmetics::write_big_endian;

    let point = multiply_point(nonce, &base_point());
    let mut r = point.to_affine_x().expect("nonce is not the group order");
    if !is_less_than(&r, ORDER.peek_value()) {
        subtract_in_place(&mut r, ORDER.peek_value());
    }

    let digest = reduce_digest(&compute_sha256(message));
    let nonce_inverse = ORDER.invert(&ORDER.to_montgomery(nonce));
    let product = ORDER.multiply(&ORDER.to_montgomery(&r), &ORDER.to_montgomery(private_key));
    let sum = ORDER.add(&ORDER.to_montgomery(&digest), &product);
    let s = ORDER.from_montgomery(&ORDER.multiply(&sum, &nonce_inverse));

    encode_signature_for_tests(&write_big_endian(&r), &write_big_endian(&s))
}

/// テスト専用。`(r, s)` を DER の `SEQUENCE { INTEGER, INTEGER }` にする。
#[cfg(test)]
fn encode_signature_for_tests(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn integer(value: &[u8]) -> Vec<u8> {
        let trimmed = value.iter().position(|byte| *byte != 0).map_or(&value[..0], |start| &value[start..]);
        let mut contents = Vec::new();
        if trimmed.is_empty() {
            contents.push(0x00);
        } else {
            if trimmed[0] & 0x80 != 0 {
                contents.push(0x00);
            }
            contents.extend(trimmed);
        }
        let mut encoded = vec![TAG_INTEGER, contents.len() as u8];
        encoded.extend(contents);
        encoded
    }
    let body = [integer(r), integer(s)].concat();
    let mut encoded = vec![TAG_SEQUENCE, body.len() as u8];
    encoded.extend(body);
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::crypto::modular_arithmetics::write_big_endian;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// 非圧縮形式の公開鍵を組み立てる。
    fn build_public_key(x: &str, y: &str) -> Vec<u8> {
        let mut key = vec![0x04];
        key.extend(decode_hex(x));
        key.extend(decode_hex(y));
        key
    }

    /// DER の `SEQUENCE { INTEGER r, INTEGER s }` を組み立てる。
    fn build_signature(r: &str, s: &str) -> Vec<u8> {
        fn integer(value: &[u8]) -> Vec<u8> {
            let mut contents = Vec::new();
            // 最上位ビットが立っていれば符号の 0 を足す。
            if value[0] & 0x80 != 0 {
                contents.push(0x00);
            }
            contents.extend(value);
            let mut encoded = vec![TAG_INTEGER, contents.len() as u8];
            encoded.extend(contents);
            encoded
        }
        let body = [integer(&decode_hex(r)), integer(&decode_hex(s))].concat();
        let mut encoded = vec![TAG_SEQUENCE, body.len() as u8];
        encoded.extend(body);
        encoded
    }

    #[test]
    fn places_the_base_point_on_the_curve() {
        // 曲線係数と基点の定数がすべて正しいことをここで確かめる。
        let x = FIELD.to_montgomery(&BASE_X);
        let y = FIELD.to_montgomery(&BASE_Y);
        assert!(lies_on_curve(&x, &y));
    }

    #[test]
    fn returns_the_base_point_for_scalar_one() {
        let result = multiply_point(&ONE, &base_point());
        assert_eq!(write_big_endian(&result.to_affine_x().expect("finite")), write_big_endian(&BASE_X));
    }

    #[test]
    fn reaches_infinity_at_the_group_order() {
        let result = multiply_point(ORDER.peek_value(), &base_point());
        assert!(result.is_infinity());
    }

    #[test]
    fn agrees_between_doubling_and_adding_a_point_to_itself() {
        let doubled = double_point(&base_point());
        let added = add_points(&base_point(), &base_point());
        assert_eq!(
            doubled.to_affine_x().expect("finite"),
            added.to_affine_x().expect("finite")
        );
    }

    #[test]
    fn matches_the_documented_double_of_the_base_point() {
        // 2G の x 座標 (SEC 2 / 各種実装で広く公開されている値)。
        let doubled = double_point(&base_point());
        assert_eq!(
            encode_hex(&write_big_endian(&doubled.to_affine_x().expect("finite"))),
            "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        );
    }

    #[test]
    fn keeps_scalar_multiplication_distributive() {
        // 3G = 2G + G を 2 通りの経路で求めて一致を見る。
        let three = [3u64, 0, 0, 0];
        let direct = multiply_point(&three, &base_point());
        let stepwise = add_points(&double_point(&base_point()), &base_point());
        assert_eq!(
            direct.to_affine_x().expect("finite"),
            stepwise.to_affine_x().expect("finite")
        );
    }

    #[test]
    fn cancels_a_point_with_its_negation() {
        let point = base_point();
        let negated = Point { x: point.x, y: FIELD.negate(&point.y), z: point.z };
        assert!(add_points(&point, &negated).is_infinity());
    }

    #[test]
    fn matches_the_rfc_6979_signature_over_sample() {
        // RFC 6979 Appendix A.2.5: P-256, SHA-256, message = "sample".
        let public_key = build_public_key(
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        );
        let signature = build_signature(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        );
        assert_eq!(verify_signature(&public_key, b"sample", &signature), Ok(()));
    }

    #[test]
    fn matches_the_rfc_6979_signature_over_test() {
        // RFC 6979 Appendix A.2.5: 同じ鍵で message = "test".
        let public_key = build_public_key(
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        );
        let signature = build_signature(
            "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
        );
        assert_eq!(verify_signature(&public_key, b"test", &signature), Ok(()));
    }

    #[test]
    fn rejects_a_signature_over_a_different_message() {
        let public_key = build_public_key(
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        );
        let signature = build_signature(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        );
        assert_eq!(
            verify_signature(&public_key, b"sampld", &signature),
            Err(Error::Crypto(CryptoError::AuthenticationFailed))
        );
    }

    #[test]
    fn rejects_a_signature_verified_against_a_different_key() {
        // 2G を公開鍵として使う。曲線上にはあるが対応する署名ではない。
        let doubled = double_point(&base_point());
        let z_inverse = FIELD.invert(&doubled.z);
        let z_inverse_squared = FIELD.multiply(&z_inverse, &z_inverse);
        let x = FIELD.from_montgomery(&FIELD.multiply(&doubled.x, &z_inverse_squared));
        let y = FIELD.from_montgomery(&FIELD.multiply(
            &doubled.y,
            &FIELD.multiply(&z_inverse_squared, &z_inverse),
        ));

        let mut public_key = vec![0x04];
        public_key.extend(write_big_endian(&x));
        public_key.extend(write_big_endian(&y));

        let signature = build_signature(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        );
        assert!(verify_signature(&public_key, b"sample", &signature).is_err());
    }

    #[test]
    fn rejects_a_public_key_that_is_not_on_the_curve() {
        let mut public_key = build_public_key(
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        );
        public_key[64] ^= 0x01;
        assert_eq!(
            verify_signature(&public_key, b"sample", &build_signature("01", "01")),
            Err(Error::Crypto(CryptoError::InvalidKeyMaterial))
        );
    }

    #[test]
    fn rejects_a_compressed_public_key() {
        let compressed = [0x02u8; 33];
        assert!(verify_signature(&compressed, b"sample", &build_signature("01", "01")).is_err());
    }

    #[test]
    fn rejects_signature_components_outside_the_group() {
        let public_key = build_public_key(
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        );
        // r = 0 は不正。
        let zero_r = build_signature("00", "01");
        assert!(verify_signature(&public_key, b"sample", &zero_r).is_err());

        // r = n も不正。
        let order_bytes = encode_hex(&write_big_endian(ORDER.peek_value()));
        let too_large = build_signature(&order_bytes, "01");
        assert!(verify_signature(&public_key, b"sample", &too_large).is_err());
    }

    #[test]
    fn verifies_a_signature_it_produced_itself() {
        // 署名生成は検証とは別経路 (スカラー倍と逆元) を通るため、往復が通れば
        // 両方が同じ群演算を共有していることの確認になる。
        let private_key = [0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210, 7, 11];
        let nonce = [0x2222_3333_4444_5555u64, 0x6666_7777_8888_9999, 3, 5];
        let public_key = compute_public_key_for_tests(&private_key);
        let signature = sign_for_tests(&private_key, b"chain payload", &nonce);

        assert_eq!(verify_signature(&public_key, b"chain payload", &signature), Ok(()));
        assert!(verify_signature(&public_key, b"chain payloae", &signature).is_err());
    }

    #[test]
    fn rejects_a_signature_with_trailing_der_bytes() {
        let public_key = build_public_key(
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        );
        let mut signature = build_signature(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        );
        signature.push(0x00);
        assert!(verify_signature(&public_key, b"sample", &signature).is_err());
    }
}
