//! HKDF (RFC 5869) と TLS 1.3 の `HKDF-Expand-Label` (RFC 8446 §7.1)。

use crate::domain::errors::{CryptoError, Result};
use crate::infrastructure::crypto::hashes::DIGEST_LEN;
use crate::infrastructure::crypto::macs::{HmacSha256, compute_hmac_sha256};

/// `HKDF-Expand` が 1 回の呼び出しで生成できる最大バイト数 (255 * HashLen)。
pub const MAX_EXPAND_LEN: usize = 255 * DIGEST_LEN;

/// TLS 1.3 のラベル接頭辞。
const LABEL_PREFIX: &[u8] = b"tls13 ";

/// ラベル全体 (接頭辞込み) の最大長。
const MAX_LABEL_LEN: usize = 255;

/// コンテキスト (Transcript-Hash) の最大長。
const MAX_CONTEXT_LEN: usize = 255;

/// `HKDF-Extract`。salt を鍵として入力鍵素材を HMAC にかける。
pub fn extract_pseudo_random_key(salt: &[u8], input_key_material: &[u8]) -> [u8; DIGEST_LEN] {
    compute_hmac_sha256(salt, input_key_material)
}

/// `HKDF-Expand`。`output` の長さぶんだけ鍵素材を伸長する。
pub fn expand_key(
    pseudo_random_key: &[u8; DIGEST_LEN],
    info: &[u8],
    output: &mut [u8],
) -> Result<()> {
    if output.len() > MAX_EXPAND_LEN {
        return Err(CryptoError::InvalidKeyMaterial.into());
    }
    let mut previous = [0u8; DIGEST_LEN];
    let mut produced = 0usize;
    let mut counter = 1u8;
    while produced < output.len() {
        let block = compute_expansion_block(pseudo_random_key, &previous, info, counter, produced);
        let taken = (output.len() - produced).min(DIGEST_LEN);
        output[produced..produced + taken].copy_from_slice(&block[..taken]);
        previous = block;
        produced += taken;
        counter += 1;
    }
    Ok(())
}

/// `T(n) = HMAC(PRK, T(n-1) || info || n)` を 1 ブロック分計算する。
fn compute_expansion_block(
    pseudo_random_key: &[u8; DIGEST_LEN],
    previous: &[u8; DIGEST_LEN],
    info: &[u8],
    counter: u8,
    produced: usize,
) -> [u8; DIGEST_LEN] {
    let mut mac = HmacSha256::new(pseudo_random_key);
    if produced > 0 {
        mac.update(previous);
    }
    mac.update(info);
    mac.update(&[counter]);
    mac.finish()
}

/// `HKDF-Expand-Label`。TLS 1.3 と QUIC の鍵導出で使う。
///
/// `label` には `"tls13 "` を除いた部分を渡す (例: `"quic key"`)。
pub fn expand_label(
    secret: &[u8; DIGEST_LEN],
    label: &str,
    context: &[u8],
    output: &mut [u8],
) -> Result<()> {
    let mut info = [0u8; 2 + 1 + MAX_LABEL_LEN + 1 + MAX_CONTEXT_LEN];
    let written = write_hkdf_label(&mut info, label, context, output.len())?;
    expand_key(secret, &info[..written], output)
}

/// `HkdfLabel` 構造体を書き出し、書いたバイト数を返す。
fn write_hkdf_label(
    destination: &mut [u8],
    label: &str,
    context: &[u8],
    output_len: usize,
) -> Result<usize> {
    let label_len = LABEL_PREFIX.len() + label.len();
    if label_len > MAX_LABEL_LEN || context.len() > MAX_CONTEXT_LEN {
        return Err(CryptoError::InvalidKeyMaterial.into());
    }
    if output_len > u16::MAX as usize {
        return Err(CryptoError::InvalidKeyMaterial.into());
    }
    let mut cursor = 0usize;
    destination[cursor..cursor + 2].copy_from_slice(&(output_len as u16).to_be_bytes());
    cursor += 2;
    destination[cursor] = label_len as u8;
    cursor += 1;
    destination[cursor..cursor + LABEL_PREFIX.len()].copy_from_slice(LABEL_PREFIX);
    cursor += LABEL_PREFIX.len();
    destination[cursor..cursor + label.len()].copy_from_slice(label.as_bytes());
    cursor += label.len();
    destination[cursor] = context.len() as u8;
    cursor += 1;
    destination[cursor..cursor + context.len()].copy_from_slice(context);
    Ok(cursor + context.len())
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

    #[test]
    fn matches_rfc_5869_test_case_one() {
        let input_key_material = [0x0b; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");

        let prk = extract_pseudo_random_key(&salt, &input_key_material);
        assert_eq!(
            prk.to_vec(),
            decode_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );

        let mut output = [0u8; 42];
        expand_key(&prk, &info, &mut output).expect("within limit");
        assert_eq!(
            output.to_vec(),
            decode_hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    #[test]
    fn matches_rfc_5869_test_case_three_with_empty_salt_and_info() {
        let input_key_material = [0x0b; 22];
        let prk = extract_pseudo_random_key(&[], &input_key_material);
        assert_eq!(
            prk.to_vec(),
            decode_hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
        );

        let mut output = [0u8; 42];
        expand_key(&prk, &[], &mut output).expect("within limit");
        assert_eq!(
            output.to_vec(),
            decode_hex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
            )
        );
    }

    #[test]
    fn builds_the_tls13_label_structure() {
        let mut buffer = [0u8; 64];
        let written = write_hkdf_label(&mut buffer, "quic key", &[], 16).expect("valid label");
        // length(2) || label_len(1) || "tls13 quic key"(14) || context_len(1)
        assert_eq!(&buffer[..written], b"\x00\x10\x0etls13 quic key\x00");
    }

    #[test]
    fn rejects_an_output_longer_than_the_hkdf_limit() {
        let secret = [0u8; DIGEST_LEN];
        let mut output = vec![0u8; MAX_EXPAND_LEN + 1];
        assert!(expand_key(&secret, b"info", &mut output).is_err());
    }

    #[test]
    fn produces_distinct_keys_for_distinct_labels() {
        let secret = [0x42u8; DIGEST_LEN];
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        expand_label(&secret, "quic key", &[], &mut key).expect("valid label");
        expand_label(&secret, "quic iv", &[], &mut iv).expect("valid label");
        assert_ne!(&key[..12], &iv[..]);
    }
}
