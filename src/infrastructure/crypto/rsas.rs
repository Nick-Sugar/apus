//! RSA 署名検証 (RFC 8017)。
//!
//! 2 つの方式を扱う。
//!
//! - **RSASSA-PKCS1-v1_5** (§8.2.2) — 証明書チェーンの署名で今も広く使われる。
//! - **RSASSA-PSS** (§8.1.2) — TLS 1.3 の CertificateVerify はこちらしか許さない。
//!
//! どちらもハッシュは SHA-256 のみ。SHA-384 / SHA-512 は未実装のため、それらを使う
//! 署名は拒否する。提示する `signature_algorithms` もそれに合わせてある。
//!
//! # パディング検証について
//!
//! 攻撃はべき剰余ではなくパディング検証の緩さから来る。PKCS#1 v1.5 では、末尾から
//! DigestInfo を探すだけの実装が Bleichenbacher の署名偽造を許した (2006 年、
//! `e = 3` の鍵に対して)。ここでは復元した `EM` を先頭から末尾まで完全に照合し、
//! 「解釈して探す」ことをしない。

use crate::domain::errors::{CryptoError, Error, Result};
use crate::infrastructure::crypto::big_integers::BigModulus;
use crate::infrastructure::crypto::hashes::{DIGEST_LEN, Sha256, compute_sha256};

/// 扱える最大の法のバイト長 (RSA-4096)。
pub const MAX_MODULUS_LEN: usize = 512;

/// 受け付ける最小の法のビット長。
///
/// これ未満は現実的に因数分解できる。WebPKI はさらに厳しく 2048 ビット以上を求めるが、
/// その方針は呼び出し側で決める。
pub const MIN_MODULUS_BITS: usize = 1024;

/// PKCS#1 v1.5 の SHA-256 用 `DigestInfo` 前置。
///
/// `SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }, OCTET STRING(32) }`
/// を DER 符号化したもの。
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

/// PKCS#1 v1.5 が要求する最小のパディング長 (RFC 8017 §9.2)。
const MIN_PADDING_LEN: usize = 8;

/// RSASSA-PKCS1-v1_5 (SHA-256) の署名を検証する。
pub fn verify_pkcs1_sha256(
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let digest = compute_sha256(message);
    let mut encoded = [0u8; MAX_MODULUS_LEN];
    let encoded = recover_encoded_message(modulus, exponent, signature, &mut encoded)?;
    verify_pkcs1_encoding(encoded, &digest)
}

/// RSASSA-PSS (SHA-256, ソルト長 32) の署名を検証する。
pub fn verify_pss_sha256(
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let digest = compute_sha256(message);
    let mut buffer = [0u8; MAX_MODULUS_LEN];
    let modulus_bits = measure_modulus_bits(modulus)?;
    let encoded = recover_encoded_message(modulus, exponent, signature, &mut buffer)?;
    verify_pss_encoding(encoded, &digest, modulus_bits)
}

/// 法のビット長を求め、下限を満たすことを確かめる。
fn measure_modulus_bits(modulus: &[u8]) -> Result<usize> {
    let parsed =
        BigModulus::from_big_endian(modulus).ok_or(Error::Crypto(CryptoError::InvalidKeyMaterial))?;
    let bits = parsed.measure_bit_len();
    if bits < MIN_MODULUS_BITS {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    }
    Ok(bits)
}

/// `s^e mod n` を求めて符号化メッセージ `EM` を復元する。
fn recover_encoded_message<'a>(
    modulus: &[u8],
    exponent: &[u8],
    signature: &[u8],
    destination: &'a mut [u8; MAX_MODULUS_LEN],
) -> Result<&'a [u8]> {
    let parsed =
        BigModulus::from_big_endian(modulus).ok_or(Error::Crypto(CryptoError::InvalidKeyMaterial))?;
    let key_len = parsed.measure_byte_len();
    if key_len > MAX_MODULUS_LEN {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    }
    // 署名は法とちょうど同じ長さでなければならない (RFC 8017 §8.2.2 手順 1)。
    if signature.len() != key_len {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    parsed
        .exponentiate(signature, exponent, &mut destination[..key_len])
        .ok_or(Error::Crypto(CryptoError::AuthenticationFailed))?;
    Ok(&destination[..key_len])
}

/// PKCS#1 v1.5 の `EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo` を照合する。
///
/// 期待する並びを組み立ててから全体を比較する。探索も部分一致もしない。
fn verify_pkcs1_encoding(encoded: &[u8], digest: &[u8; DIGEST_LEN]) -> Result<()> {
    let suffix_len = SHA256_DIGEST_INFO.len() + DIGEST_LEN;
    let padding_len = encoded
        .len()
        .checked_sub(suffix_len + 3)
        .ok_or(Error::Crypto(CryptoError::AuthenticationFailed))?;
    if padding_len < MIN_PADDING_LEN {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }

    // 先頭 2 バイト、パディング、区切りの 0x00、DigestInfo、ダイジェストを
    // ひとつの差分に畳み込む。どこで食い違っても同じように失敗する。
    let mut difference = 0u8;
    difference |= encoded[0];
    difference |= encoded[1] ^ 0x01;
    for byte in &encoded[2..2 + padding_len] {
        difference |= byte ^ 0xff;
    }
    difference |= encoded[2 + padding_len];

    let body = &encoded[3 + padding_len..];
    for (left, right) in body.iter().zip(SHA256_DIGEST_INFO.iter().chain(digest.iter())) {
        difference |= left ^ right;
    }
    if difference != 0 {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    Ok(())
}

/// PSS の符号化を検証する (RFC 8017 §9.1.2)。ソルト長はハッシュ長に等しいものとする。
fn verify_pss_encoding(
    encoded: &[u8],
    digest: &[u8; DIGEST_LEN],
    modulus_bits: usize,
) -> Result<()> {
    let significant_bits = modulus_bits - 1;
    let encoded = trim_to_significant_bytes(encoded, significant_bits)?;
    if encoded.len() < 2 * DIGEST_LEN + 2 {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    if encoded[encoded.len() - 1] != 0xbc {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }

    let masked_len = encoded.len() - DIGEST_LEN - 1;
    let (masked_block, tail) = encoded.split_at(masked_len);
    let seed = &tail[..DIGEST_LEN];

    // 上位の余りビットは 0 でなければならない。
    let spare_bits = 8 * encoded.len() - significant_bits;
    if masked_block[0] & high_bit_mask(spare_bits) != 0 {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }

    let mut block = [0u8; MAX_MODULUS_LEN];
    let block = &mut block[..masked_len];
    generate_mask(seed, block);
    for (slot, byte) in block.iter_mut().zip(masked_block) {
        *slot ^= byte;
    }
    block[0] &= !high_bit_mask(spare_bits);

    let separator = masked_len - DIGEST_LEN - 1;
    if block[..separator].iter().any(|byte| *byte != 0) || block[separator] != 0x01 {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    verify_salted_digest(digest, &block[separator + 1..], seed)
}

/// `M' = 0x00 * 8 || mHash || salt` のハッシュが `H` と一致するかを確かめる。
fn verify_salted_digest(
    digest: &[u8; DIGEST_LEN],
    salt: &[u8],
    expected: &[u8],
) -> Result<()> {
    let mut hasher = Sha256::new();
    hasher.update(&[0u8; 8]);
    hasher.update(digest);
    hasher.update(salt);
    crate::infrastructure::crypto::aeads::verify_tags(&hasher.finish(), expected)
}

/// 有効ビット数に収まるよう先頭の余分なバイトを落とす。
fn trim_to_significant_bytes(encoded: &[u8], significant_bits: usize) -> Result<&[u8]> {
    let needed = significant_bits.div_ceil(8);
    let extra = encoded
        .len()
        .checked_sub(needed)
        .ok_or(Error::Crypto(CryptoError::AuthenticationFailed))?;
    // 落とすバイトはすべて 0 でなければならない。
    if encoded[..extra].iter().any(|byte| *byte != 0) {
        return Err(Error::Crypto(CryptoError::AuthenticationFailed));
    }
    Ok(&encoded[extra..])
}

/// 上位 `count` ビットだけを立てたマスクを作る。
const fn high_bit_mask(count: usize) -> u8 {
    if count == 0 { 0 } else { (0xffu16 << (8 - count)) as u8 }
}

/// MGF1 (RFC 8017 Appendix B.2.1) でマスクを生成する。
fn generate_mask(seed: &[u8], destination: &mut [u8]) {
    for (counter, chunk) in destination.chunks_mut(DIGEST_LEN).enumerate() {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(&(counter as u32).to_be_bytes());
        let block = hasher.finish();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 正しい PKCS#1 v1.5 の `EM` を組み立てる。
    fn build_pkcs1_encoding(digest: &[u8; DIGEST_LEN], key_len: usize) -> Vec<u8> {
        let mut encoded = vec![0x00, 0x01];
        let padding_len = key_len - 3 - SHA256_DIGEST_INFO.len() - DIGEST_LEN;
        encoded.extend(core::iter::repeat_n(0xff, padding_len));
        encoded.push(0x00);
        encoded.extend(SHA256_DIGEST_INFO);
        encoded.extend(digest);
        encoded
    }

    /// 正しい PSS の `EM` を組み立てる (RFC 8017 §9.1.1 の符号化手順)。
    fn build_pss_encoding(
        digest: &[u8; DIGEST_LEN],
        salt: &[u8; DIGEST_LEN],
        modulus_bits: usize,
    ) -> Vec<u8> {
        let significant_bits = modulus_bits - 1;
        let encoded_len = significant_bits.div_ceil(8);

        let mut hasher = Sha256::new();
        hasher.update(&[0u8; 8]);
        hasher.update(digest);
        hasher.update(salt);
        let seed = hasher.finish();

        let masked_len = encoded_len - DIGEST_LEN - 1;
        let mut block = vec![0u8; masked_len];
        let separator = masked_len - DIGEST_LEN - 1;
        block[separator] = 0x01;
        block[separator + 1..].copy_from_slice(salt);

        let mut mask = vec![0u8; masked_len];
        generate_mask(&seed, &mut mask);
        for (slot, byte) in block.iter_mut().zip(&mask) {
            *slot ^= byte;
        }
        block[0] &= !high_bit_mask(8 * encoded_len - significant_bits);

        let mut encoded = block;
        encoded.extend(seed);
        encoded.push(0xbc);
        encoded
    }

    #[test]
    fn accepts_a_well_formed_pkcs1_encoding() {
        let digest = compute_sha256(b"message");
        let encoded = build_pkcs1_encoding(&digest, 256);
        assert_eq!(verify_pkcs1_encoding(&encoded, &digest), Ok(()));
    }

    #[test]
    fn rejects_a_pkcs1_encoding_for_a_different_digest() {
        let encoded = build_pkcs1_encoding(&compute_sha256(b"message"), 256);
        let other = compute_sha256(b"other");
        assert_eq!(
            verify_pkcs1_encoding(&encoded, &other),
            Err(Error::Crypto(CryptoError::AuthenticationFailed))
        );
    }

    #[test]
    fn rejects_a_pkcs1_encoding_with_a_wrong_leading_byte() {
        let digest = compute_sha256(b"message");
        for position in [0usize, 1] {
            let mut encoded = build_pkcs1_encoding(&digest, 256);
            encoded[position] ^= 0x01;
            assert!(verify_pkcs1_encoding(&encoded, &digest).is_err(), "position={position}");
        }
    }

    #[test]
    fn rejects_a_pkcs1_encoding_whose_padding_is_not_all_ones() {
        let digest = compute_sha256(b"message");
        let mut encoded = build_pkcs1_encoding(&digest, 256);
        encoded[10] = 0xfe;
        assert!(verify_pkcs1_encoding(&encoded, &digest).is_err());
    }

    #[test]
    fn rejects_a_bleichenbacher_style_forgery() {
        // 正しい末尾構造を持ちながら、パディングの後ろに詰め物を足した EM。
        // 「末尾から DigestInfo を探す」実装はこれを通してしまう。
        let digest = compute_sha256(b"message");
        let mut encoded = vec![0x00, 0x01];
        encoded.extend(core::iter::repeat_n(0xff, MIN_PADDING_LEN));
        encoded.push(0x00);
        encoded.extend(SHA256_DIGEST_INFO);
        encoded.extend(digest);
        // 残りをゴミで埋める。正しい実装は全長の照合で弾く。
        encoded.extend(core::iter::repeat_n(0xaa, 256 - encoded.len()));
        assert_eq!(encoded.len(), 256);
        assert!(verify_pkcs1_encoding(&encoded, &digest).is_err());
    }

    #[test]
    fn rejects_a_pkcs1_encoding_with_too_little_padding() {
        let digest = compute_sha256(b"message");
        // ちょうど収まるだけの長さにするとパディングが 8 バイト未満になる。
        let key_len = 3 + SHA256_DIGEST_INFO.len() + DIGEST_LEN + MIN_PADDING_LEN - 1;
        let encoded = build_pkcs1_encoding(&digest, key_len);
        assert!(verify_pkcs1_encoding(&encoded, &digest).is_err());
    }

    #[test]
    fn accepts_a_well_formed_pss_encoding() {
        let digest = compute_sha256(b"message");
        let salt = [0x5au8; DIGEST_LEN];
        let encoded = build_pss_encoding(&digest, &salt, 2048);
        assert_eq!(verify_pss_encoding(&encoded, &digest, 2048), Ok(()));
    }

    #[test]
    fn accepts_a_pss_encoding_whose_modulus_is_not_byte_aligned() {
        // modBits = 2047 だと余りビットの処理が効いてくる。
        let digest = compute_sha256(b"message");
        let salt = [0x11u8; DIGEST_LEN];
        let encoded = build_pss_encoding(&digest, &salt, 2047);
        assert_eq!(verify_pss_encoding(&encoded, &digest, 2047), Ok(()));
    }

    #[test]
    fn rejects_a_pss_encoding_for_a_different_digest() {
        let salt = [0x5au8; DIGEST_LEN];
        let encoded = build_pss_encoding(&compute_sha256(b"message"), &salt, 2048);
        assert!(verify_pss_encoding(&encoded, &compute_sha256(b"other"), 2048).is_err());
    }

    #[test]
    fn rejects_a_pss_encoding_without_the_trailing_marker() {
        let digest = compute_sha256(b"message");
        let mut encoded = build_pss_encoding(&digest, &[0u8; DIGEST_LEN], 2048);
        let last = encoded.len() - 1;
        encoded[last] = 0xbd;
        assert!(verify_pss_encoding(&encoded, &digest, 2048).is_err());
    }

    #[test]
    fn rejects_a_pss_encoding_with_a_corrupted_separator() {
        let digest = compute_sha256(b"message");
        let salt = [0x5au8; DIGEST_LEN];
        let mut encoded = build_pss_encoding(&digest, &salt, 2048);
        // マスクを剥がした後の 0x01 が壊れるよう、マスク済みブロックを 1 ビット変える。
        let separator = encoded.len() - 2 * DIGEST_LEN - 2;
        encoded[separator] ^= 0x01;
        assert!(verify_pss_encoding(&encoded, &digest, 2048).is_err());
    }

    #[test]
    fn rejects_a_pss_encoding_with_spare_bits_set() {
        let digest = compute_sha256(b"message");
        let mut encoded = build_pss_encoding(&digest, &[0u8; DIGEST_LEN], 2047);
        encoded[0] |= 0x80;
        assert!(verify_pss_encoding(&encoded, &digest, 2047).is_err());
    }

    #[test]
    fn produces_mgf1_blocks_that_depend_on_the_counter() {
        let seed = b"seed";
        let mut mask = [0u8; DIGEST_LEN * 2];
        generate_mask(seed, &mut mask);

        let mut first = Sha256::new();
        first.update(seed);
        first.update(&0u32.to_be_bytes());
        assert_eq!(&mask[..DIGEST_LEN], &first.finish());

        let mut second = Sha256::new();
        second.update(seed);
        second.update(&1u32.to_be_bytes());
        assert_eq!(&mask[DIGEST_LEN..], &second.finish());
    }

    #[test]
    fn builds_the_high_bit_mask() {
        assert_eq!(high_bit_mask(0), 0x00);
        assert_eq!(high_bit_mask(1), 0x80);
        assert_eq!(high_bit_mask(4), 0xf0);
        assert_eq!(high_bit_mask(8), 0xff);
    }

    #[test]
    fn refuses_a_modulus_below_the_size_floor() {
        let small = vec![0xffu8; MIN_MODULUS_BITS / 8 - 1];
        assert_eq!(
            measure_modulus_bits(&small),
            Err(Error::Crypto(CryptoError::InvalidKeyMaterial))
        );
    }

    #[test]
    fn refuses_a_signature_of_the_wrong_length() {
        let modulus = vec![0xffu8; 256];
        let mut buffer = [0u8; MAX_MODULUS_LEN];
        assert_eq!(
            recover_encoded_message(&modulus, &[0x01, 0x00, 0x01], &[0u8; 255], &mut buffer)
                .map(|_| ()),
            Err(Error::Crypto(CryptoError::AuthenticationFailed))
        );
    }

    #[test]
    fn recovers_the_encoded_message_through_a_real_modular_exponentiation() {
        // 小さな鍵で「署名 → 検証」を通す。p = 0xfd, q = 0xfb は素数、
        // n = 0xf80f, e = 3, d = 3^-1 mod lcm(p-1, q-1)。
        // 桁数が足りずパディング検証までは通せないため、べき剰余の往復だけを見る。
        let modulus = [0xf8u8, 0x0f];
        let parsed = BigModulus::from_big_endian(&modulus).expect("odd");
        let mut recovered = [0u8; 2];
        // 5^3 = 125 は法より小さいので、そのまま戻るはず。
        parsed.exponentiate(&[0x05], &[0x03], &mut recovered).expect("in range");
        assert_eq!(recovered, [0x00, 0x7d]);
    }
}
