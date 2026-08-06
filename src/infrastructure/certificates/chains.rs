//! 証明書チェーンの検証と、[`ServerVerifier`] の既定実装。
//!
//! TLS の Certificate メッセージは葉から順に並ぶ (RFC 8446 §4.4.2)。各証明書は
//! 次の証明書に署名されており、末端の発行者が信頼点に届けば経路が閉じる。
//!
//! ```text
//!   chain[0]  葉 (サーバ証明書)     ← chain[1] が署名
//!   chain[1]  中間 CA               ← chain[2] または信頼点が署名
//!   chain[2]  中間 CA               ← 信頼点が署名
//!             信頼点 (ルート CA)
//! ```
//!
//! # 実装しないもの
//!
//! 失効確認 (CRL / OCSP)、名前制約、証明書ポリシー、証明書透明性。いずれも
//! 追加の信頼情報や通信を要するため、必要なら [`ServerVerifier`] を自前実装して
//! 足すこと。

use crate::domain::errors::{CryptoError, Error, Result, TransportErrorCode};
use crate::infrastructure::certificates::names::matches_any_name;
use crate::infrastructure::certificates::x509s::{Certificate, PublicKey, oids};
use crate::infrastructure::crypto::{p256s, rsas};
use crate::infrastructure::tls::extensions::signature_schemes;
use crate::infrastructure::tls::messages::CertificateChain;
use crate::infrastructure::tls::verifiers::ServerVerifier;

/// 辿る証明書の最大数。これを超える経路は拒否する。
///
/// 現実の WebPKI で葉から根まで 5 段を超えることはない。上限を置くのは、
/// 循環したチェーンで無限に回らないため。
pub const MAX_CHAIN_DEPTH: usize = 8;

/// WebPKI が要求する RSA 鍵の最小ビット長。
pub const MIN_RSA_BITS: usize = 2048;

/// 信頼するルート証明書の集合。
#[derive(Clone, Copy, Debug)]
pub struct TrustAnchors<'a> {
    certificates: &'a [&'a [u8]],
}

impl<'a> TrustAnchors<'a> {
    /// DER のルート証明書の並びから作る。
    pub const fn new(certificates: &'a [&'a [u8]]) -> Self {
        Self { certificates }
    }

    /// 主体者名が一致する信頼点を探す。
    fn find_by_subject(&self, subject_der: &[u8]) -> Option<Certificate<'a>> {
        self.certificates
            .iter()
            .filter_map(|der| Certificate::parse(der).ok())
            .find(|anchor| anchor.subject_der == subject_der)
    }

    /// 登録数を返す。
    pub const fn count(&self) -> usize {
        self.certificates.len()
    }
}

/// WebPKI の標準的な方針でサーバ証明書を検証する。
#[derive(Clone, Copy, Debug)]
pub struct WebPkiVerifier<'a> {
    anchors: TrustAnchors<'a>,
    /// 検証時刻 (Unix エポックからの秒数)。
    unix_time: i64,
}

impl<'a> WebPkiVerifier<'a> {
    /// 信頼点と検証時刻を指定して作る。
    ///
    /// 時刻を引数で受け取るのは、システム時計への依存をここに閉じ込めるため。
    /// 呼び出し側は [`crate::application::ports::clocks`] の実装から与えればよい。
    pub const fn new(anchors: TrustAnchors<'a>, unix_time: i64) -> Self {
        Self { anchors, unix_time }
    }

    /// 葉から信頼点まで辿り、各段の署名を検証する。
    fn walk_to_anchor(&self, chain: &[Certificate<'_>]) -> Result<()> {
        for (depth, certificate) in chain.iter().enumerate() {
            if depth >= MAX_CHAIN_DEPTH {
                return Err(untrusted());
            }
            self.verify_validity(certificate)?;

            // 発行者はまず信頼点から探す。見つかればそこで経路が閉じる。
            if let Some(anchor) = self.anchors.find_by_subject(certificate.issuer_der) {
                self.verify_validity(&anchor)?;
                return verify_issued_by(certificate, &anchor);
            }
            let Some(issuer) = chain.get(depth + 1) else {
                // 信頼点に届かないまま鎖が尽きた。
                return Err(untrusted());
            };
            verify_can_issue(issuer, certificate, depth)?;
            verify_issued_by(certificate, issuer)?;
        }
        Err(untrusted())
    }

    /// 有効期間に検証時刻が入っているかを確かめる。
    fn verify_validity(&self, certificate: &Certificate<'_>) -> Result<()> {
        if !certificate.validity.covers(self.unix_time) {
            return Err(Error::Transport(TransportErrorCode::CryptoError(45)));
        }
        Ok(())
    }
}

impl ServerVerifier for WebPkiVerifier<'_> {
    fn verify_certificate_chain(
        &self,
        server_name: &str,
        chain: &CertificateChain<'_>,
    ) -> Result<()> {
        let mut parsed = Vec::new();
        for entry in chain.iterate() {
            parsed.push(Certificate::parse(entry?)?);
        }
        let leaf = parsed.first().ok_or(untrusted())?;
        verify_name(leaf, server_name)?;
        self.walk_to_anchor(&parsed)
    }

    fn verify_handshake_signature(
        &self,
        leaf: &[u8],
        scheme: u16,
        signature: &[u8],
        content: &[u8],
    ) -> Result<()> {
        let certificate = Certificate::parse(leaf)?;
        match scheme {
            signature_schemes::ECDSA_SECP256R1_SHA256 => {
                let PublicKey::EcdsaP256 { point } = certificate.public_key else {
                    return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
                };
                p256s::verify_signature(point, content, signature)
            }
            signature_schemes::RSA_PSS_RSAE_SHA256 => {
                let (modulus, exponent) = read_rsa_key(&certificate)?;
                rsas::verify_pss_sha256(modulus, exponent, content, signature)
            }
            // ClientHello で提示していないアルゴリズムを選んだサーバは仕様違反。
            _ => Err(Error::Transport(TransportErrorCode::CryptoError(40))),
        }
    }
}

/// 葉証明書の名前がホスト名に一致するかを確かめる。
fn verify_name(leaf: &Certificate<'_>, server_name: &str) -> Result<()> {
    // subjectAltName を持たない証明書は現行の WebPKI では無効。
    let names = leaf.subject_alt_names.ok_or(bad_certificate())?;
    if !matches_any_name(names, server_name) {
        return Err(bad_certificate());
    }
    Ok(())
}

/// 発行者として使える証明書かを確かめる。
fn verify_can_issue(
    issuer: &Certificate<'_>,
    subject: &Certificate<'_>,
    depth: usize,
) -> Result<()> {
    if issuer.subject_der != subject.issuer_der {
        return Err(untrusted());
    }
    if !issuer.is_certificate_authority() {
        return Err(untrusted());
    }
    verify_path_length(issuer, depth)
}

/// `pathLenConstraint` を確かめる。
///
/// 制約の値は「この CA の下に挟んでよい中間 CA の数」。`depth` は葉からこの発行者
/// までに挟まった中間 CA の数に等しい。
fn verify_path_length(issuer: &Certificate<'_>, depth: usize) -> Result<()> {
    let Some(constraints) = issuer.basic_constraints else {
        return Ok(());
    };
    let Some(limit) = constraints.path_length else {
        return Ok(());
    };
    if depth as u32 > limit {
        return Err(untrusted());
    }
    Ok(())
}

/// `subject` が `issuer` の鍵で署名されていることを確かめる。
fn verify_issued_by(subject: &Certificate<'_>, issuer: &Certificate<'_>) -> Result<()> {
    if subject.issuer_der != issuer.subject_der {
        return Err(untrusted());
    }
    match subject.signature_algorithm {
        oids::ECDSA_WITH_SHA256 => {
            let PublicKey::EcdsaP256 { point } = issuer.public_key else {
                return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
            };
            p256s::verify_signature(point, subject.tbs_der, subject.signature)
        }
        oids::SHA256_WITH_RSA => {
            let (modulus, exponent) = read_rsa_key(issuer)?;
            rsas::verify_pkcs1_sha256(modulus, exponent, subject.tbs_der, subject.signature)
        }
        oids::RSASSA_PSS => {
            let (modulus, exponent) = read_rsa_key(issuer)?;
            rsas::verify_pss_sha256(modulus, exponent, subject.tbs_der, subject.signature)
        }
        // SHA-384 / SHA-512 と Ed25519 は未実装。黙って通さず、明示的に拒否する。
        _ => Err(Error::Transport(TransportErrorCode::CryptoError(40))),
    }
}

/// RSA 公開鍵を取り出し、鍵長の下限を満たすことを確かめる。
fn read_rsa_key<'a>(certificate: &Certificate<'a>) -> Result<(&'a [u8], &'a [u8])> {
    let PublicKey::Rsa { modulus, exponent } = certificate.public_key else {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    };
    if modulus.len() * 8 < MIN_RSA_BITS {
        return Err(Error::Crypto(CryptoError::InvalidKeyMaterial));
    }
    Ok((modulus, exponent))
}

/// 信頼点に辿り着けなかったことを示すエラー (TLS アラート `unknown_ca`)。
const fn untrusted() -> Error {
    Error::Transport(TransportErrorCode::CryptoError(48))
}

/// 証明書そのものが受け入れられないことを示すエラー (TLS アラート `bad_certificate`)。
const fn bad_certificate() -> Error {
    Error::Transport(TransportErrorCode::CryptoError(42))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::certificates::ders::{
        TAG_BIT_STRING, TAG_BOOLEAN, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
        TAG_SET, make_context_tag,
    };
    use crate::infrastructure::certificates::x509s::GENERAL_NAME_DNS;
    use crate::infrastructure::codecs::buffers::Writer;
    use crate::infrastructure::crypto::modular_arithmetics::Uint256;
    use crate::infrastructure::crypto::p256s::{compute_public_key_for_tests, sign_for_tests};
    use crate::infrastructure::tls::messages::{handshake_types, read_certificate, write_handshake_message};

    /// 2024-06-01T00:00:00Z。試験用証明書の有効期間の内側。
    const NOW: i64 = 1_717_200_000;

    /// TLV をひとつ組み立てる。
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

    /// `commonName` ひとつだけの `Name` を作る。
    fn build_name(common_name: &str) -> Vec<u8> {
        let attribute = encode(
            TAG_SEQUENCE,
            &[encode(TAG_OID, oids::COMMON_NAME), encode(0x0c, common_name.as_bytes())].concat(),
        );
        encode(TAG_SEQUENCE, &encode(TAG_SET, &attribute))
    }

    /// 試験用証明書の設計図。
    struct Blueprint<'a> {
        subject: &'a str,
        issuer: &'a str,
        dns_name: Option<&'a str>,
        is_authority: bool,
        path_length: Option<u32>,
        not_before: &'a [u8],
        not_after: &'a [u8],
    }

    impl<'a> Blueprint<'a> {
        /// 葉証明書の設計図。
        fn leaf(subject: &'a str, issuer: &'a str, dns_name: &'a str) -> Self {
            Self {
                subject,
                issuer,
                dns_name: Some(dns_name),
                is_authority: false,
                path_length: None,
                not_before: b"240101000000Z",
                not_after: b"340101000000Z",
            }
        }

        /// CA 証明書の設計図。
        fn authority(subject: &'a str, issuer: &'a str) -> Self {
            Self {
                subject,
                issuer,
                dns_name: None,
                is_authority: true,
                path_length: None,
                not_before: b"240101000000Z",
                not_after: b"340101000000Z",
            }
        }
    }

    /// 設計図と鍵から、実際に署名された証明書を組み立てる。
    fn build_certificate(
        blueprint: &Blueprint<'_>,
        subject_key: &Uint256,
        issuer_key: &Uint256,
    ) -> Vec<u8> {
        let algorithm = encode(TAG_SEQUENCE, &encode(TAG_OID, oids::ECDSA_WITH_SHA256));
        let validity = encode(
            TAG_SEQUENCE,
            &[
                encode(0x17, blueprint.not_before),
                encode(0x17, blueprint.not_after),
            ]
            .concat(),
        );
        let public_key = encode(
            TAG_SEQUENCE,
            &[
                encode(
                    TAG_SEQUENCE,
                    &[
                        encode(TAG_OID, oids::EC_PUBLIC_KEY),
                        encode(TAG_OID, oids::PRIME256V1),
                    ]
                    .concat(),
                ),
                encode(TAG_BIT_STRING, &{
                    let mut bits = vec![0x00];
                    bits.extend(compute_public_key_for_tests(subject_key));
                    bits
                }),
            ]
            .concat(),
        );

        let mut extension_list = Vec::new();
        if let Some(dns_name) = blueprint.dns_name {
            let names = encode(TAG_SEQUENCE, &encode(GENERAL_NAME_DNS, dns_name.as_bytes()));
            extension_list.extend(encode(
                TAG_SEQUENCE,
                &[
                    encode(TAG_OID, oids::SUBJECT_ALT_NAME),
                    encode(TAG_OCTET_STRING, &names),
                ]
                .concat(),
            ));
        }
        let mut constraints_body = Vec::new();
        if blueprint.is_authority {
            constraints_body.extend(encode(TAG_BOOLEAN, &[0xff]));
        }
        if let Some(limit) = blueprint.path_length {
            constraints_body.extend(encode(TAG_INTEGER, &[limit as u8]));
        }
        extension_list.extend(encode(
            TAG_SEQUENCE,
            &[
                encode(TAG_OID, oids::BASIC_CONSTRAINTS),
                encode(TAG_BOOLEAN, &[0xff]),
                encode(TAG_OCTET_STRING, &encode(TAG_SEQUENCE, &constraints_body)),
            ]
            .concat(),
        ));

        let tbs = encode(
            TAG_SEQUENCE,
            &[
                encode(make_context_tag(0, true), &encode(TAG_INTEGER, &[0x02])),
                encode(TAG_INTEGER, &[0x01, 0x23]),
                algorithm.clone(),
                build_name(blueprint.issuer),
                validity,
                build_name(blueprint.subject),
                public_key,
                encode(
                    make_context_tag(3, true),
                    &encode(TAG_SEQUENCE, &extension_list),
                ),
            ]
            .concat(),
        );

        let nonce: Uint256 = [0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 13, 17];
        let signature = sign_for_tests(issuer_key, &tbs, &nonce);
        encode(
            TAG_SEQUENCE,
            &[tbs, algorithm, encode(TAG_BIT_STRING, &{
                let mut bits = vec![0x00];
                bits.extend(signature);
                bits
            })]
            .concat(),
        )
    }

    /// DER の並びを TLS の Certificate メッセージ本体にする。
    fn build_certificate_message(chain: &[&[u8]]) -> Vec<u8> {
        let mut buffer = vec![0u8; 8192];
        let mut writer = Writer::new(&mut buffer);
        write_handshake_message(&mut writer, handshake_types::CERTIFICATE, |body| {
            body.write_u8(0)?;
            let entries_len: usize =
                chain.iter().map(|der| 3 + der.len() + 2).sum();
            body.write_u24(entries_len as u32)?;
            for der in chain {
                body.write_u24(der.len() as u32)?;
                body.write_bytes(der)?;
                body.write_u16(0)?;
            }
            Ok(())
        })
        .expect("room");
        let written = writer.to_position();
        buffer[..written].to_vec()
    }

    /// 鍵 3 本と、それで署名した葉・中間・ルートを用意する。
    struct Fixture {
        leaf: Vec<u8>,
        intermediate: Vec<u8>,
        root: Vec<u8>,
        leaf_key: Uint256,
    }

    fn build_fixture() -> Fixture {
        let leaf_key: Uint256 = [11, 22, 33, 44];
        let intermediate_key: Uint256 = [55, 66, 77, 88];
        let root_key: Uint256 = [99, 111, 122, 133];

        let root = build_certificate(
            &Blueprint::authority("Test Root", "Test Root"),
            &root_key,
            &root_key,
        );
        let intermediate = build_certificate(
            &Blueprint::authority("Test Intermediate", "Test Root"),
            &intermediate_key,
            &root_key,
        );
        let leaf = build_certificate(
            &Blueprint::leaf("example.com", "Test Intermediate", "*.example.com"),
            &leaf_key,
            &intermediate_key,
        );
        Fixture { leaf, intermediate, root, leaf_key }
    }

    #[test]
    fn accepts_a_chain_that_reaches_a_trust_anchor() {
        let fixture = build_fixture();
        let message =
            build_certificate_message(&[&fixture.leaf, &fixture.intermediate]);
        let body = &message[4..];
        let chain = read_certificate(body).expect("valid message");

        let roots = [fixture.root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(verifier.verify_certificate_chain("www.example.com", &chain), Ok(()));
    }

    #[test]
    fn rejects_a_chain_whose_root_is_not_trusted() {
        let fixture = build_fixture();
        let stranger_key: Uint256 = [7, 7, 7, 7];
        let stranger = build_certificate(
            &Blueprint::authority("Other Root", "Other Root"),
            &stranger_key,
            &stranger_key,
        );
        let message = build_certificate_message(&[&fixture.leaf, &fixture.intermediate]);
        let chain = read_certificate(&message[4..]).expect("valid message");

        let roots = [stranger.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_certificate_chain("www.example.com", &chain),
            Err(untrusted())
        );
    }

    #[test]
    fn rejects_a_chain_missing_its_intermediate() {
        let fixture = build_fixture();
        let message = build_certificate_message(&[&fixture.leaf]);
        let chain = read_certificate(&message[4..]).expect("valid message");

        let roots = [fixture.root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_certificate_chain("www.example.com", &chain),
            Err(untrusted())
        );
    }

    #[test]
    fn rejects_a_chain_whose_signature_was_tampered_with() {
        let fixture = build_fixture();
        let mut leaf = fixture.leaf.clone();
        let last = leaf.len() - 1;
        leaf[last] ^= 0x01;

        let message = build_certificate_message(&[&leaf, &fixture.intermediate]);
        let chain = read_certificate(&message[4..]).expect("valid message");

        let roots = [fixture.root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert!(verifier.verify_certificate_chain("www.example.com", &chain).is_err());
    }

    #[test]
    fn rejects_a_name_the_certificate_does_not_cover() {
        let fixture = build_fixture();
        let message = build_certificate_message(&[&fixture.leaf, &fixture.intermediate]);
        let chain = read_certificate(&message[4..]).expect("valid message");

        let roots = [fixture.root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_certificate_chain("www.example.net", &chain),
            Err(bad_certificate())
        );
        // ワイルドカードは 1 ラベルまで。
        assert_eq!(
            verifier.verify_certificate_chain("a.b.example.com", &chain),
            Err(bad_certificate())
        );
    }

    #[test]
    fn rejects_a_chain_outside_its_validity_window() {
        let fixture = build_fixture();
        let message = build_certificate_message(&[&fixture.leaf, &fixture.intermediate]);
        let chain = read_certificate(&message[4..]).expect("valid message");

        let roots = [fixture.root.as_slice()];
        // 2020-01-01 は notBefore より前。
        let too_early = WebPkiVerifier::new(TrustAnchors::new(&roots), 1_577_836_800);
        assert!(too_early.verify_certificate_chain("www.example.com", &chain).is_err());

        // 2040-01-01 は notAfter より後。
        let too_late = WebPkiVerifier::new(TrustAnchors::new(&roots), 2_208_988_800);
        assert!(too_late.verify_certificate_chain("www.example.com", &chain).is_err());
    }

    #[test]
    fn rejects_an_intermediate_that_is_not_a_certificate_authority() {
        let leaf_key: Uint256 = [11, 22, 33, 44];
        let middle_key: Uint256 = [55, 66, 77, 88];
        let root_key: Uint256 = [99, 111, 122, 133];

        let root = build_certificate(
            &Blueprint::authority("Test Root", "Test Root"),
            &root_key,
            &root_key,
        );
        // cA = FALSE のまま葉に署名する。
        let mut blueprint = Blueprint::authority("Test Middle", "Test Root");
        blueprint.is_authority = false;
        let middle = build_certificate(&blueprint, &middle_key, &root_key);
        let leaf = build_certificate(
            &Blueprint::leaf("example.com", "Test Middle", "example.com"),
            &leaf_key,
            &middle_key,
        );

        let message = build_certificate_message(&[&leaf, &middle]);
        let chain = read_certificate(&message[4..]).expect("valid message");
        let roots = [root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_certificate_chain("example.com", &chain),
            Err(untrusted())
        );
    }

    #[test]
    fn rejects_a_chain_that_exceeds_the_path_length_constraint() {
        let leaf_key: Uint256 = [11, 22, 33, 44];
        let lower_key: Uint256 = [21, 32, 43, 54];
        let upper_key: Uint256 = [55, 66, 77, 88];
        let root_key: Uint256 = [99, 111, 122, 133];

        let root = build_certificate(
            &Blueprint::authority("Test Root", "Test Root"),
            &root_key,
            &root_key,
        );
        // pathLen = 0 なので、この下に中間 CA を挟んではいけない。
        let mut upper = Blueprint::authority("Upper CA", "Test Root");
        upper.path_length = Some(0);
        let upper_certificate = build_certificate(&upper, &upper_key, &root_key);
        let lower_certificate = build_certificate(
            &Blueprint::authority("Lower CA", "Upper CA"),
            &lower_key,
            &upper_key,
        );
        let leaf = build_certificate(
            &Blueprint::leaf("example.com", "Lower CA", "example.com"),
            &leaf_key,
            &lower_key,
        );

        let message =
            build_certificate_message(&[&leaf, &lower_certificate, &upper_certificate]);
        let chain = read_certificate(&message[4..]).expect("valid message");
        let roots = [root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_certificate_chain("example.com", &chain),
            Err(untrusted())
        );
    }

    #[test]
    fn rejects_a_leaf_with_no_subject_alt_name() {
        let leaf_key: Uint256 = [11, 22, 33, 44];
        let root_key: Uint256 = [99, 111, 122, 133];
        let root = build_certificate(
            &Blueprint::authority("Test Root", "Test Root"),
            &root_key,
            &root_key,
        );
        let mut blueprint = Blueprint::leaf("example.com", "Test Root", "example.com");
        blueprint.dns_name = None;
        let leaf = build_certificate(&blueprint, &leaf_key, &root_key);

        let message = build_certificate_message(&[&leaf]);
        let chain = read_certificate(&message[4..]).expect("valid message");
        let roots = [root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_certificate_chain("example.com", &chain),
            Err(bad_certificate())
        );
    }

    #[test]
    fn verifies_a_certificate_verify_signature_with_the_leaf_key() {
        let fixture = build_fixture();
        let roots = [fixture.root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);

        let content = b"TLS 1.3 CertificateVerify content";
        let nonce: Uint256 = [0xaaaa, 0xbbbb, 0xcccc, 0xdddd];
        let signature = sign_for_tests(&fixture.leaf_key, content, &nonce);

        assert_eq!(
            verifier.verify_handshake_signature(
                &fixture.leaf,
                signature_schemes::ECDSA_SECP256R1_SHA256,
                &signature,
                content,
            ),
            Ok(())
        );
        assert!(
            verifier
                .verify_handshake_signature(
                    &fixture.leaf,
                    signature_schemes::ECDSA_SECP256R1_SHA256,
                    &signature,
                    b"different content",
                )
                .is_err()
        );
    }

    #[test]
    fn refuses_a_signature_scheme_that_was_never_offered() {
        let fixture = build_fixture();
        let roots = [fixture.root.as_slice()];
        let verifier = WebPkiVerifier::new(TrustAnchors::new(&roots), NOW);
        assert_eq!(
            verifier.verify_handshake_signature(
                &fixture.leaf,
                signature_schemes::ED25519,
                &[0u8; 64],
                b"content",
            ),
            Err(Error::Transport(TransportErrorCode::CryptoError(40)))
        );
    }
}
