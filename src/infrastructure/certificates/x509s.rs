//! X.509 v3 証明書の構造 (RFC 5280 §4)。
//!
//! ```text
//! Certificate ::= SEQUENCE {
//!     tbsCertificate       TBSCertificate,
//!     signatureAlgorithm   AlgorithmIdentifier,
//!     signatureValue       BIT STRING }
//! ```
//!
//! 署名は `tbsCertificate` の DER バイト列そのものに掛かる。そのため解析時に
//! [`Certificate::tbs_der`] としてその範囲を borrow したまま保持する。再符号化して
//! 署名対象を作り直すと、元と 1 バイトでも違えば検証が通らなくなる。

use crate::domain::errors::CodecError;
use crate::infrastructure::certificates::ders::{
    DerReader, TAG_BIT_STRING, TAG_BOOLEAN, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING,
    TAG_OID, TAG_SEQUENCE, TAG_UTC_TIME, make_context_tag, read_bit_string, read_unsigned_integer,
};

#[cfg(test)]
use crate::infrastructure::certificates::ders::TAG_SET;

/// アルゴリズム識別子の OID (タグと長さを除いた内容)。
pub mod oids {
    /// `id-ecPublicKey` 1.2.840.10045.2.1。
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// `prime256v1` (secp256r1) 1.2.840.10045.3.1.7。
    pub const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// `ecdsa-with-SHA256` 1.2.840.10045.4.3.2。
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    /// `rsaEncryption` 1.2.840.113549.1.1.1。
    pub const RSA_ENCRYPTION: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    /// `sha256WithRSAEncryption` 1.2.840.113549.1.1.11。
    pub const SHA256_WITH_RSA: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    /// `sha384WithRSAEncryption` 1.2.840.113549.1.1.12。
    pub const SHA384_WITH_RSA: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    /// `sha512WithRSAEncryption` 1.2.840.113549.1.1.13。
    pub const SHA512_WITH_RSA: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    /// `id-RSASSA-PSS` 1.2.840.113549.1.1.10。
    pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    /// `id-Ed25519` 1.3.101.112。
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    /// `id-ce-subjectAltName` 2.5.29.17。
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    /// `id-ce-basicConstraints` 2.5.29.19。
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    /// `id-ce-keyUsage` 2.5.29.15。
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    /// `id-at-commonName` 2.5.4.3。
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
}

/// `GeneralName` の `dNSName [2] IA5String`。
pub const GENERAL_NAME_DNS: u8 = make_context_tag(2, false);

/// `GeneralName` の `iPAddress [7] OCTET STRING`。
pub const GENERAL_NAME_IP: u8 = make_context_tag(7, false);

/// 証明書の有効期間。Unix エポックからの秒数で保持する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Validity {
    /// この時刻以降に有効。
    pub not_before: i64,
    /// この時刻まで有効。
    pub not_after: i64,
}

impl Validity {
    /// 指定時刻に有効かを判定する。
    pub const fn covers(&self, unix_seconds: i64) -> bool {
        self.not_before <= unix_seconds && unix_seconds <= self.not_after
    }
}

/// 証明書が持つ公開鍵。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PublicKey<'a> {
    /// NIST P-256 上の ECDSA 鍵。非圧縮形式の点 (`0x04 || X || Y`)。
    EcdsaP256 {
        /// 非圧縮の点。65 バイト。
        point: &'a [u8],
    },
    /// RSA 鍵。
    Rsa {
        /// 法 n。先行ゼロを取り除いたビッグエンディアン。
        modulus: &'a [u8],
        /// 公開指数 e。
        exponent: &'a [u8],
    },
    /// Ed25519 鍵。
    Ed25519 {
        /// 32 バイトの公開鍵。
        key: &'a [u8],
    },
    /// 本実装が検証できないアルゴリズム。
    Unsupported {
        /// アルゴリズムの OID。
        algorithm: &'a [u8],
    },
}

/// `basicConstraints` 拡張。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct BasicConstraints {
    /// この証明書が CA かどうか。
    pub is_certificate_authority: bool,
    /// 経路長制約。[`None`] は無制限。
    pub path_length: Option<u32>,
}

/// 解析した X.509 証明書。すべてのフィールドは入力を借用する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Certificate<'a> {
    /// 証明書全体の DER。
    pub der: &'a [u8],
    /// `tbsCertificate` の DER。署名対象そのもの。
    pub tbs_der: &'a [u8],
    /// 外側の `signatureAlgorithm` の OID。
    pub signature_algorithm: &'a [u8],
    /// 署名値。
    pub signature: &'a [u8],
    /// 発行者の `Name` の DER。上位証明書の `subject` と突き合わせる。
    pub issuer_der: &'a [u8],
    /// 主体者の `Name` の DER。
    pub subject_der: &'a [u8],
    /// 有効期間。
    pub validity: Validity,
    /// 主体者の公開鍵。
    pub public_key: PublicKey<'a>,
    /// `subjectAltName` 拡張の `GeneralNames` の内容。
    pub subject_alt_names: Option<&'a [u8]>,
    /// `basicConstraints` 拡張。
    pub basic_constraints: Option<BasicConstraints>,
}

impl<'a> Certificate<'a> {
    /// DER から証明書を解析する。
    pub fn parse(der: &'a [u8]) -> Result<Self, CodecError> {
        let mut outer = DerReader::new(der);
        let certificate = outer.read_value()?;
        if certificate.tag != TAG_SEQUENCE || !outer.is_empty() {
            return Err(CodecError::MalformedField);
        }

        let mut body = certificate.to_reader();
        let tbs_der = body.read_element()?;
        let signature_algorithm = read_algorithm_oid(&mut body)?;
        let signature = read_bit_string(body.read_tagged(TAG_BIT_STRING)?)?;
        if !body.is_empty() {
            return Err(CodecError::MalformedField);
        }

        let fields = parse_tbs_certificate(tbs_der)?;
        Ok(Self {
            der,
            tbs_der,
            signature_algorithm,
            signature,
            issuer_der: fields.issuer_der,
            subject_der: fields.subject_der,
            validity: fields.validity,
            public_key: fields.public_key,
            subject_alt_names: fields.subject_alt_names,
            basic_constraints: fields.basic_constraints,
        })
    }

    /// この証明書が CA として使えるかを判定する。
    pub fn is_certificate_authority(&self) -> bool {
        self.basic_constraints
            .is_some_and(|constraints| constraints.is_certificate_authority)
    }

    /// 自己署名 (発行者と主体者が同一) かを判定する。
    pub fn is_self_issued(&self) -> bool {
        self.issuer_der == self.subject_der
    }
}

/// `tbsCertificate` から取り出したフィールド。
struct TbsFields<'a> {
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    validity: Validity,
    public_key: PublicKey<'a>,
    subject_alt_names: Option<&'a [u8]>,
    basic_constraints: Option<BasicConstraints>,
}

/// `tbsCertificate` を解析する。
fn parse_tbs_certificate(tbs_der: &[u8]) -> Result<TbsFields<'_>, CodecError> {
    let mut outer = DerReader::new(tbs_der);
    let mut reader = outer.read_value()?.to_reader();

    // version [0] EXPLICIT は v1 では省略される。
    reader.read_optional(make_context_tag(0, true))?;
    reader.read_tagged(TAG_INTEGER)?; // serialNumber
    read_algorithm_oid(&mut reader)?; // signature (内側。外側と一致すべき)
    let issuer_der = reader.read_element()?;
    let validity = parse_validity(reader.read_tagged(TAG_SEQUENCE)?)?;
    let subject_der = reader.read_element()?;
    let public_key = parse_public_key(reader.read_tagged(TAG_SEQUENCE)?)?;

    // issuerUniqueID [1], subjectUniqueID [2] は使わない。
    reader.read_optional(make_context_tag(1, false))?;
    reader.read_optional(make_context_tag(2, false))?;

    let extensions = reader.read_optional(make_context_tag(3, true))?;
    let (subject_alt_names, basic_constraints) = match extensions {
        Some(body) => parse_extensions(body)?,
        None => (None, None),
    };
    Ok(TbsFields {
        issuer_der,
        subject_der,
        validity,
        public_key,
        subject_alt_names,
        basic_constraints,
    })
}

/// `AlgorithmIdentifier` を読み、OID だけを返す。
fn read_algorithm_oid<'a>(reader: &mut DerReader<'a>) -> Result<&'a [u8], CodecError> {
    let mut algorithm = DerReader::new(reader.read_tagged(TAG_SEQUENCE)?);
    algorithm.read_tagged(TAG_OID)
    // parameters は NULL か曲線 OID。ここでは読み飛ばす。
}

/// `Validity` を解析する。
fn parse_validity(body: &[u8]) -> Result<Validity, CodecError> {
    let mut reader = DerReader::new(body);
    let not_before = parse_time(reader.read_value()?)?;
    let not_after = parse_time(reader.read_value()?)?;
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(Validity { not_before, not_after })
}

/// `UTCTime` または `GeneralizedTime` を Unix 秒へ変換する。
fn parse_time(
    value: crate::infrastructure::certificates::ders::DerValue<'_>,
) -> Result<i64, CodecError> {
    match value.tag {
        TAG_UTC_TIME => parse_utc_time(value.contents),
        TAG_GENERALIZED_TIME => parse_generalized_time(value.contents),
        _ => Err(CodecError::MalformedField),
    }
}

/// `YYMMDDHHMMSSZ` を Unix 秒へ変換する。
///
/// RFC 5280 §4.1.2.5.1 により、`YY` が 50 以上なら 19xx 年、そうでなければ 20xx 年。
fn parse_utc_time(text: &[u8]) -> Result<i64, CodecError> {
    if text.len() != 13 || text[12] != b'Z' {
        return Err(CodecError::MalformedField);
    }
    let short_year = read_digits(&text[0..2])?;
    let year = if short_year >= 50 { 1900 + short_year } else { 2000 + short_year };
    compose_timestamp(year, &text[2..12])
}

/// `YYYYMMDDHHMMSSZ` を Unix 秒へ変換する。
fn parse_generalized_time(text: &[u8]) -> Result<i64, CodecError> {
    if text.len() != 15 || text[14] != b'Z' {
        return Err(CodecError::MalformedField);
    }
    let year = read_digits(&text[0..4])?;
    compose_timestamp(year, &text[4..14])
}

/// `MMDDHHMMSS` と年から Unix 秒を組み立てる。
fn compose_timestamp(year: i64, rest: &[u8]) -> Result<i64, CodecError> {
    let month = read_digits(&rest[0..2])?;
    let day = read_digits(&rest[2..4])?;
    let hour = read_digits(&rest[4..6])?;
    let minute = read_digits(&rest[6..8])?;
    let second = read_digits(&rest[8..10])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(CodecError::MalformedField);
    }
    if hour > 23 || minute > 59 || second > 60 {
        return Err(CodecError::MalformedField);
    }
    let days = count_days_from_civil(year, month as u32, day as u32);
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// 10 進数字列を整数として読む。
fn read_digits(text: &[u8]) -> Result<i64, CodecError> {
    let mut value = 0i64;
    for byte in text {
        if !byte.is_ascii_digit() {
            return Err(CodecError::MalformedField);
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Ok(value)
}

/// 暦日から Unix エポックまでの日数を求める。
///
/// Howard Hinnant の `days_from_civil`。閏年規則をそのまま式に落としたもので、
/// 3 月始まりの年に置き換えることで閏日を年末に寄せている。
fn count_days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let shifted_year = year - i64::from(month <= 2);
    let era = if shifted_year >= 0 { shifted_year } else { shifted_year - 399 } / 400;
    let year_of_era = shifted_year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * i64::from(shifted_month) + 2) / 5 + i64::from(day) - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// `SubjectPublicKeyInfo` から公開鍵を取り出す。
fn parse_public_key(body: &[u8]) -> Result<PublicKey<'_>, CodecError> {
    let mut reader = DerReader::new(body);
    let mut algorithm = DerReader::new(reader.read_tagged(TAG_SEQUENCE)?);
    let oid = algorithm.read_tagged(TAG_OID)?;
    let curve = algorithm.read_optional(TAG_OID)?;
    let key = read_bit_string(reader.read_tagged(TAG_BIT_STRING)?)?;

    if oid == oids::EC_PUBLIC_KEY {
        return classify_ec_key(curve, key, oid);
    }
    if oid == oids::RSA_ENCRYPTION {
        return parse_rsa_key(key);
    }
    if oid == oids::ED25519 {
        if key.len() != 32 {
            return Err(CodecError::MalformedField);
        }
        return Ok(PublicKey::Ed25519 { key });
    }
    Ok(PublicKey::Unsupported { algorithm: oid })
}

/// 楕円曲線鍵を曲線 OID で振り分ける。
fn classify_ec_key<'a>(
    curve: Option<&'a [u8]>,
    key: &'a [u8],
    algorithm: &'a [u8],
) -> Result<PublicKey<'a>, CodecError> {
    if curve != Some(oids::PRIME256V1) {
        return Ok(PublicKey::Unsupported { algorithm });
    }
    // 非圧縮形式のみ受け付ける。圧縮点は WebPKI では使われない。
    if key.len() != 65 || key[0] != 0x04 {
        return Err(CodecError::MalformedField);
    }
    Ok(PublicKey::EcdsaP256 { point: key })
}

/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` を読む。
fn parse_rsa_key(key: &[u8]) -> Result<PublicKey<'_>, CodecError> {
    let mut outer = DerReader::new(key);
    let mut reader = DerReader::new(outer.read_tagged(TAG_SEQUENCE)?);
    let modulus = read_unsigned_integer(reader.read_tagged(TAG_INTEGER)?)?;
    let exponent = read_unsigned_integer(reader.read_tagged(TAG_INTEGER)?)?;
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(PublicKey::Rsa { modulus, exponent })
}

/// 拡張列から subjectAltName と basicConstraints を取り出す。
fn parse_extensions(
    body: &[u8],
) -> Result<(Option<&[u8]>, Option<BasicConstraints>), CodecError> {
    let mut outer = DerReader::new(body);
    let mut list = DerReader::new(outer.read_tagged(TAG_SEQUENCE)?);
    let mut subject_alt_names = None;
    let mut basic_constraints = None;

    while !list.is_empty() {
        let mut extension = DerReader::new(list.read_tagged(TAG_SEQUENCE)?);
        let oid = extension.read_tagged(TAG_OID)?;
        extension.read_optional(TAG_BOOLEAN)?; // critical
        let value = extension.read_tagged(TAG_OCTET_STRING)?;

        if oid == oids::SUBJECT_ALT_NAME {
            let mut names = DerReader::new(value);
            subject_alt_names = Some(names.read_tagged(TAG_SEQUENCE)?);
        } else if oid == oids::BASIC_CONSTRAINTS {
            basic_constraints = Some(parse_basic_constraints(value)?);
        }
    }
    Ok((subject_alt_names, basic_constraints))
}

/// `basicConstraints` の中身を読む。
fn parse_basic_constraints(value: &[u8]) -> Result<BasicConstraints, CodecError> {
    let mut outer = DerReader::new(value);
    let mut reader = DerReader::new(outer.read_tagged(TAG_SEQUENCE)?);
    let is_certificate_authority = match reader.read_optional(TAG_BOOLEAN)? {
        Some(contents) => *contents.first().ok_or(CodecError::UnexpectedEnd)? != 0,
        None => false,
    };
    let path_length = match reader.read_optional(TAG_INTEGER)? {
        Some(contents) => Some(read_small_integer(contents)?),
        None => None,
    };
    Ok(BasicConstraints { is_certificate_authority, path_length })
}

/// 4 バイト以内の非負 INTEGER を読む。
fn read_small_integer(contents: &[u8]) -> Result<u32, CodecError> {
    let digits = read_unsigned_integer(contents)?;
    if digits.len() > 4 {
        return Err(CodecError::MalformedField);
    }
    Ok(digits.iter().fold(0u32, |value, byte| (value << 8) | u32::from(*byte)))
}

/// `subjectAltName` から DNS 名を順に取り出す。
pub fn iterate_dns_names(general_names: &[u8]) -> DnsNameIterator<'_> {
    DnsNameIterator { reader: DerReader::new(general_names) }
}

/// [`iterate_dns_names`] の走査子。
#[derive(Clone, Debug)]
pub struct DnsNameIterator<'a> {
    reader: DerReader<'a>,
}

impl<'a> Iterator for DnsNameIterator<'a> {
    type Item = Result<&'a [u8], CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.reader.is_empty() {
            let value = match self.reader.read_value() {
                Ok(value) => value,
                Err(error) => return Some(Err(error)),
            };
            if value.tag == GENERAL_NAME_DNS {
                return Some(Ok(value.contents));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TLV をひとつ組み立てる。長さは DER の最短形で書く。
    fn encode(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut encoded = vec![tag];
        match contents.len() {
            length if length < 0x80 => encoded.push(length as u8),
            length if length <= 0xff => encoded.extend([0x81, length as u8]),
            length => encoded.extend([0x82, (length >> 8) as u8, length as u8]),
        }
        encoded.extend(contents);
        encoded
    }

    /// 複数の TLV を連結する。
    fn concatenate(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    /// `commonName` ひとつだけの `Name` を作る。
    fn build_name(common_name: &str) -> Vec<u8> {
        let attribute = encode(
            TAG_SEQUENCE,
            &concatenate(&[
                encode(TAG_OID, oids::COMMON_NAME),
                encode(0x0c, common_name.as_bytes()),
            ]),
        );
        encode(TAG_SEQUENCE, &encode(TAG_SET, &attribute))
    }

    /// 試験用の P-256 証明書を組み立てる。署名値はダミー。
    fn build_test_certificate(subject: &str, dns_name: &str, is_authority: bool) -> Vec<u8> {
        let algorithm = encode(TAG_SEQUENCE, &encode(TAG_OID, oids::ECDSA_WITH_SHA256));
        let validity = encode(
            TAG_SEQUENCE,
            &concatenate(&[
                encode(TAG_UTC_TIME, b"240101000000Z"),
                encode(TAG_UTC_TIME, b"340101000000Z"),
            ]),
        );
        let public_key = encode(
            TAG_SEQUENCE,
            &concatenate(&[
                encode(
                    TAG_SEQUENCE,
                    &concatenate(&[
                        encode(TAG_OID, oids::EC_PUBLIC_KEY),
                        encode(TAG_OID, oids::PRIME256V1),
                    ]),
                ),
                encode(TAG_BIT_STRING, &{
                    let mut key = vec![0x00, 0x04];
                    key.extend([0x11u8; 64]);
                    key
                }),
            ]),
        );

        let san_value = encode(TAG_SEQUENCE, &encode(GENERAL_NAME_DNS, dns_name.as_bytes()));
        let san_extension = encode(
            TAG_SEQUENCE,
            &concatenate(&[
                encode(TAG_OID, oids::SUBJECT_ALT_NAME),
                encode(TAG_OCTET_STRING, &san_value),
            ]),
        );
        let constraints_value = encode(
            TAG_SEQUENCE,
            &if is_authority { encode(TAG_BOOLEAN, &[0xff]) } else { Vec::new() },
        );
        let constraints_extension = encode(
            TAG_SEQUENCE,
            &concatenate(&[
                encode(TAG_OID, oids::BASIC_CONSTRAINTS),
                encode(TAG_BOOLEAN, &[0xff]),
                encode(TAG_OCTET_STRING, &constraints_value),
            ]),
        );
        let extensions = encode(
            make_context_tag(3, true),
            &encode(TAG_SEQUENCE, &concatenate(&[san_extension, constraints_extension])),
        );

        let tbs = encode(
            TAG_SEQUENCE,
            &concatenate(&[
                encode(make_context_tag(0, true), &encode(TAG_INTEGER, &[0x02])),
                encode(TAG_INTEGER, &[0x01, 0x23]),
                algorithm.clone(),
                build_name("Test CA"),
                validity,
                build_name(subject),
                public_key,
                extensions,
            ]),
        );
        encode(
            TAG_SEQUENCE,
            &concatenate(&[
                tbs,
                algorithm,
                encode(TAG_BIT_STRING, &{
                    let mut signature = vec![0x00];
                    signature.extend([0x42u8; 70]);
                    signature
                }),
            ]),
        )
    }

    #[test]
    fn parses_every_field_of_a_complete_certificate() {
        let der = build_test_certificate("example.com", "*.example.com", false);
        let certificate = Certificate::parse(&der).expect("valid certificate");

        assert_eq!(certificate.signature_algorithm, oids::ECDSA_WITH_SHA256);
        assert_eq!(certificate.signature.len(), 70);
        assert_eq!(certificate.validity.not_before, 1_704_067_200);
        assert!(certificate.validity.covers(1_800_000_000));
        assert!(!certificate.is_certificate_authority());
        assert!(!certificate.is_self_issued());

        let PublicKey::EcdsaP256 { point } = certificate.public_key else {
            panic!("expected a P-256 key");
        };
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);

        let names = certificate.subject_alt_names.expect("has subjectAltName");
        let listed: Vec<&[u8]> =
            iterate_dns_names(names).map(|name| name.expect("valid")).collect();
        assert_eq!(listed, vec![&b"*.example.com"[..]]);
    }

    #[test]
    fn keeps_the_tbs_bytes_verbatim_for_signature_checking() {
        let der = build_test_certificate("example.com", "example.com", false);
        let certificate = Certificate::parse(&der).expect("valid certificate");

        // 署名対象は、外側 SEQUENCE の内容の先頭にある完全な TLV そのもの。
        // 再符号化せず借用していることをここで固定する。
        let outer = DerReader::new(&der).read_value().expect("valid").contents;
        assert!(outer.starts_with(certificate.tbs_der));
        assert_eq!(certificate.tbs_der[0], TAG_SEQUENCE);
    }

    #[test]
    fn recognises_a_certificate_authority() {
        let der = build_test_certificate("Test CA", "ca.example", true);
        let certificate = Certificate::parse(&der).expect("valid certificate");
        assert!(certificate.is_certificate_authority());
        assert!(certificate.is_self_issued());
    }

    #[test]
    fn rejects_trailing_bytes_after_the_certificate() {
        let mut der = build_test_certificate("example.com", "example.com", false);
        der.push(0x00);
        assert_eq!(Certificate::parse(&der), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_truncated_certificate() {
        let der = build_test_certificate("example.com", "example.com", false);
        assert!(Certificate::parse(&der[..der.len() - 1]).is_err());
    }

    #[test]
    fn converts_the_unix_epoch_to_zero_days() {
        assert_eq!(count_days_from_civil(1970, 1, 1), 0);
    }

    #[test]
    fn counts_days_across_leap_years() {
        assert_eq!(count_days_from_civil(1970, 1, 2), 1);
        assert_eq!(count_days_from_civil(1971, 1, 1), 365);
        // 1972 は閏年。
        assert_eq!(count_days_from_civil(1973, 1, 1), 365 + 365 + 366);
        // 2000 は 400 で割り切れるので閏年、1900 は 100 で割り切れるので平年。
        assert_eq!(count_days_from_civil(2000, 3, 1) - count_days_from_civil(2000, 2, 28), 2);
        assert_eq!(count_days_from_civil(1900, 3, 1) - count_days_from_civil(1900, 2, 28), 1);
    }

    #[test]
    fn parses_a_utc_time_in_both_centuries() {
        // 2024-01-15T12:30:45Z
        assert_eq!(parse_utc_time(b"240115123045Z").expect("valid"), 1_705_321_845);
        // 1999-12-31T23:59:59Z
        assert_eq!(parse_utc_time(b"991231235959Z").expect("valid"), 946_684_799);
    }

    #[test]
    fn parses_a_generalized_time() {
        // 2050-01-01T00:00:00Z
        assert_eq!(parse_generalized_time(b"20500101000000Z").expect("valid"), 2_524_608_000);
    }

    #[test]
    fn rejects_malformed_times() {
        assert!(parse_utc_time(b"240115123045").is_err());
        assert!(parse_utc_time(b"24011512304Z").is_err());
        assert!(parse_utc_time(b"241315123045Z").is_err());
        assert!(parse_utc_time(b"24011a123045Z").is_err());
    }

    #[test]
    fn reports_whether_a_moment_falls_inside_the_validity_window() {
        let validity = Validity { not_before: 100, not_after: 200 };
        assert!(!validity.covers(99));
        assert!(validity.covers(100));
        assert!(validity.covers(200));
        assert!(!validity.covers(201));
    }

    #[test]
    fn reads_basic_constraints_for_a_certificate_authority() {
        // OCTET STRING { SEQUENCE { BOOLEAN TRUE, INTEGER 3 } }
        let value = [
            TAG_SEQUENCE, 0x06, TAG_BOOLEAN, 0x01, 0xff, TAG_INTEGER, 0x01, 0x03,
        ];
        let constraints = parse_basic_constraints(&value).expect("valid");
        assert!(constraints.is_certificate_authority);
        assert_eq!(constraints.path_length, Some(3));
    }

    #[test]
    fn defaults_basic_constraints_to_an_end_entity() {
        // 空の SEQUENCE は cA = FALSE を意味する。
        let value = [TAG_SEQUENCE, 0x00];
        let constraints = parse_basic_constraints(&value).expect("valid");
        assert!(!constraints.is_certificate_authority);
        assert_eq!(constraints.path_length, None);
    }

    #[test]
    fn picks_dns_names_out_of_a_mixed_general_names_list() {
        // [2] "a.example" || [7] 4 バイト IP || [2] "b.example"
        let mut encoded = Vec::new();
        encoded.extend([GENERAL_NAME_DNS, 9]);
        encoded.extend(b"a.example");
        encoded.extend([GENERAL_NAME_IP, 4, 192, 0, 2, 1]);
        encoded.extend([GENERAL_NAME_DNS, 9]);
        encoded.extend(b"b.example");

        let names: Vec<&[u8]> =
            iterate_dns_names(&encoded).map(|name| name.expect("valid")).collect();
        assert_eq!(names, vec![&b"a.example"[..], &b"b.example"[..]]);
    }

    #[test]
    fn reads_an_rsa_public_key() {
        // SEQUENCE { INTEGER 0x00c0ffee, INTEGER 65537 }
        let key = [
            TAG_SEQUENCE, 0x0b,
            TAG_INTEGER, 0x04, 0x00, 0xc0, 0xff, 0xee,
            TAG_INTEGER, 0x03, 0x01, 0x00, 0x01,
        ];
        let PublicKey::Rsa { modulus, exponent } = parse_rsa_key(&key).expect("valid") else {
            panic!("expected an RSA key");
        };
        assert_eq!(modulus, &[0xc0, 0xff, 0xee]);
        assert_eq!(exponent, &[0x01, 0x00, 0x01]);
    }

    #[test]
    fn rejects_an_ec_point_that_is_not_uncompressed() {
        let compressed = [0x02u8; 33];
        assert_eq!(
            classify_ec_key(Some(oids::PRIME256V1), &compressed, oids::EC_PUBLIC_KEY),
            Err(CodecError::MalformedField)
        );
    }

    #[test]
    fn treats_an_unknown_curve_as_unsupported_rather_than_malformed() {
        let point = [0x04u8; 65];
        let unknown_curve = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x01];
        assert_eq!(
            classify_ec_key(Some(&unknown_curve), &point, oids::EC_PUBLIC_KEY).expect("valid"),
            PublicKey::Unsupported { algorithm: oids::EC_PUBLIC_KEY }
        );
    }
}
