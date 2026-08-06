//! TLS 1.3 ハンドシェイクメッセージ (RFC 8446 §4)。
//!
//! 共通の形は `型 (1) || 長さ (3) || 本体`。QUIC ではこのメッセージがそのまま CRYPTO
//! フレームに載る (RFC 9001 §4.1)。
//!
//! 復号したメッセージは本体だけでなく、ヘッダを含む完全なバイト列 ([`HandshakeMessage::raw`])
//! も持つ。トランスクリプトハッシュがヘッダ込みで計算されるため。

use crate::domain::errors::CodecError;
use crate::infrastructure::codecs::buffers::{Reader, Writer};
use crate::infrastructure::crypto::hashes::DIGEST_LEN;
use crate::infrastructure::tls::extensions::{
    self, VERSION_TLS12, X25519_KEY_LEN, signature_schemes,
};

/// ハンドシェイクメッセージ型 (RFC 8446 §4)。
pub mod handshake_types {
    /// ClientHello。
    pub const CLIENT_HELLO: u8 = 1;
    /// ServerHello (HelloRetryRequest を含む)。
    pub const SERVER_HELLO: u8 = 2;
    /// NewSessionTicket。本実装は無視する。
    pub const NEW_SESSION_TICKET: u8 = 4;
    /// EncryptedExtensions。
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    /// Certificate。
    pub const CERTIFICATE: u8 = 11;
    /// CertificateRequest。本実装はクライアント認証に非対応。
    pub const CERTIFICATE_REQUEST: u8 = 13;
    /// CertificateVerify。
    pub const CERTIFICATE_VERIFY: u8 = 15;
    /// Finished。
    pub const FINISHED: u8 = 20;
}

/// 暗号スイート (RFC 8446 Appendix B.4)。
pub mod cipher_suites {
    /// AES-128-GCM / SHA-256。QUIC の必須スイート。
    pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
    /// AES-256-GCM / SHA-384。本実装は SHA-384 未対応のため提示しない。
    pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
    /// ChaCha20-Poly1305 / SHA-256。
    pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
}

/// HelloRetryRequest を示す `ServerHello.random` の固定値 (RFC 8446 §4.1.3)。
///
/// SHA-256("HelloRetryRequest") の値。サーバはこの random を持つ ServerHello を
/// HelloRetryRequest として送る。
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// `random` フィールドの長さ。
pub const RANDOM_LEN: usize = 32;

/// メッセージヘッダの長さ (型 1 + 長さ 3)。
pub const HEADER_LEN: usize = 4;

/// CertificateVerify の署名対象に前置するパディング (RFC 8446 §4.4.3)。
const SIGNATURE_PADDING: [u8; 64] = [0x20; 64];

/// サーバの CertificateVerify を示すコンテキスト文字列。
const SERVER_SIGNATURE_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// 復号したハンドシェイクメッセージ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HandshakeMessage<'a> {
    /// メッセージ型。
    pub message_type: u8,
    /// 本体 (ヘッダを除く)。
    pub body: &'a [u8],
    /// ヘッダを含む完全なバイト列。トランスクリプトにはこちらを取り込む。
    pub raw: &'a [u8],
}

/// CRYPTO ストリーム上のメッセージを順に取り出す走査子。
///
/// 途中で切れているメッセージは返さず、[`MessageIterator::peek_remaining`] に残す。
#[derive(Clone, Debug)]
pub struct MessageIterator<'a> {
    source: &'a [u8],
    position: usize,
}

impl<'a> MessageIterator<'a> {
    /// 連結されたメッセージ列を渡して走査を始める。
    pub const fn new(source: &'a [u8]) -> Self {
        Self { source, position: 0 }
    }

    /// まだ 1 つのメッセージに満たない末尾を返す。次の受信データと連結して使う。
    pub fn peek_remaining(&self) -> &'a [u8] {
        &self.source[self.position..]
    }

    /// 次のメッセージ全体が揃っていれば、その長さを返す。
    fn measure_next(&self) -> Option<usize> {
        let header = self.source.get(self.position..self.position + HEADER_LEN)?;
        let body_len = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
        let total = HEADER_LEN + body_len;
        (self.position + total <= self.source.len()).then_some(total)
    }
}

impl<'a> Iterator for MessageIterator<'a> {
    type Item = HandshakeMessage<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let total = self.measure_next()?;
        let raw = &self.source[self.position..self.position + total];
        self.position += total;
        Some(HandshakeMessage { message_type: raw[0], body: &raw[HEADER_LEN..], raw })
    }
}

/// ClientHello に載せる可変部分。
#[derive(Clone, Copy, Debug)]
pub struct ClientHelloFields<'a> {
    /// 32 バイトの乱数。
    pub random: &'a [u8; RANDOM_LEN],
    /// 互換のためのセッション ID。TLS 1.3 では中身に意味はないが、
    /// ミドルボックス互換のため 32 バイトの乱数を入れるのが慣例。
    pub legacy_session_id: &'a [u8],
    /// SNI に載せるホスト名。
    pub server_name: &'a str,
    /// ALPN で提示するプロトコル。HTTP/3 では `["h3"]`。
    pub alpn_protocols: &'a [&'a str],
    /// X25519 の公開鍵。
    pub key_share: &'a [u8; X25519_KEY_LEN],
    /// 符号化済みの QUIC トランスポートパラメータ。
    pub transport_parameters: &'a [u8],
}

/// ClientHello を書き出す。
pub fn write_client_hello(
    fields: &ClientHelloFields<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    write_handshake_message(writer, handshake_types::CLIENT_HELLO, |body| {
        body.write_u16(VERSION_TLS12)?;
        body.write_bytes(fields.random)?;
        write_u8_prefixed(body, fields.legacy_session_id)?;
        write_offered_cipher_suites(body)?;
        // legacy_compression_methods は「無圧縮」ひとつだけ。
        body.write_u8(1)?;
        body.write_u8(0)?;
        write_client_extensions(fields, body)
    })
}

/// 提示する暗号スイートを書く。SHA-256 を使うものだけ。
fn write_offered_cipher_suites(writer: &mut Writer<'_>) -> Result<(), CodecError> {
    let position = extensions::reserve_length(writer)?;
    writer.write_u16(cipher_suites::TLS_AES_128_GCM_SHA256)?;
    writer.write_u16(cipher_suites::TLS_CHACHA20_POLY1305_SHA256)?;
    extensions::backfill_length(writer, position)
}

/// ClientHello の拡張リストを書く。
fn write_client_extensions(
    fields: &ClientHelloFields<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    let position = extensions::reserve_length(writer)?;
    extensions::write_server_name(fields.server_name, writer)?;
    extensions::write_supported_versions(writer)?;
    extensions::write_supported_groups(writer)?;
    extensions::write_signature_algorithms(
        &[
            signature_schemes::ECDSA_SECP256R1_SHA256,
            signature_schemes::ED25519,
            signature_schemes::RSA_PSS_RSAE_SHA256,
            signature_schemes::RSA_PSS_RSAE_SHA384,
            signature_schemes::RSA_PSS_RSAE_SHA512,
        ],
        writer,
    )?;
    extensions::write_alpn(fields.alpn_protocols, writer)?;
    extensions::write_key_share(fields.key_share, writer)?;
    extensions::write_psk_key_exchange_modes(writer)?;
    extensions::write_quic_transport_parameters(fields.transport_parameters, writer)?;
    extensions::backfill_length(writer, position)
}

/// Finished を書き出す。
pub fn write_finished(
    verify_data: &[u8; DIGEST_LEN],
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    write_handshake_message(writer, handshake_types::FINISHED, |body| body.write_bytes(verify_data))
}

/// メッセージひとつを、本体の書き出しを閉包に委ねて書く。
///
/// 3 バイトの長さフィールドは場所を空けておき、本体を書き終えてから埋める。
pub fn write_handshake_message<F>(
    writer: &mut Writer<'_>,
    message_type: u8,
    write_body: F,
) -> Result<(), CodecError>
where
    F: FnOnce(&mut Writer<'_>) -> Result<(), CodecError>,
{
    writer.write_u8(message_type)?;
    let length_position = writer.to_position();
    writer.write_u24(0)?;
    write_body(writer)?;
    let body_len = writer.to_position() - length_position - 3;
    let body_len = u32::try_from(body_len).map_err(|_| CodecError::MalformedField)?;
    if body_len > 0x00ff_ffff {
        return Err(CodecError::MalformedField);
    }
    writer.overwrite_at(length_position, &body_len.to_be_bytes()[1..])
}

/// 1 バイト長を前置してバイト列を書く。
pub fn write_u8_prefixed(writer: &mut Writer<'_>, data: &[u8]) -> Result<(), CodecError> {
    let len = u8::try_from(data.len()).map_err(|_| CodecError::MalformedField)?;
    writer.write_u8(len)?;
    writer.write_bytes(data)
}

/// 復号した ServerHello。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServerHello<'a> {
    /// サーバの乱数。HelloRetryRequest では固定値になる。
    pub random: [u8; RANDOM_LEN],
    /// クライアントが送ったセッション ID のエコー。
    pub legacy_session_id_echo: &'a [u8],
    /// 選ばれた暗号スイート。
    pub cipher_suite: u16,
    /// 拡張リスト本体 (全体長フィールドを除く)。
    pub extensions: &'a [u8],
}

impl ServerHello<'_> {
    /// HelloRetryRequest かどうかを判定する。
    pub fn is_hello_retry_request(&self) -> bool {
        self.random == HELLO_RETRY_REQUEST_RANDOM
    }
}

/// ServerHello を読む。
pub fn read_server_hello(body: &[u8]) -> Result<ServerHello<'_>, CodecError> {
    let mut reader = Reader::new(body);
    let legacy_version = reader.read_u16()?;
    if legacy_version != VERSION_TLS12 {
        return Err(CodecError::MalformedField);
    }
    let random = reader.read_array::<RANDOM_LEN>()?;
    let session_id_len = usize::from(reader.read_u8()?);
    let legacy_session_id_echo = reader.read_bytes(session_id_len)?;
    let cipher_suite = reader.read_u16()?;
    if reader.read_u8()? != 0 {
        // legacy_compression_method は 0 でなければならない。
        return Err(CodecError::MalformedField);
    }
    let extensions_len = usize::from(reader.read_u16()?);
    Ok(ServerHello {
        random,
        legacy_session_id_echo,
        cipher_suite,
        extensions: reader.read_bytes(extensions_len)?,
    })
}

/// EncryptedExtensions の拡張リスト本体を読む。
pub fn read_encrypted_extensions(body: &[u8]) -> Result<&[u8], CodecError> {
    let mut reader = Reader::new(body);
    let len = usize::from(reader.read_u16()?);
    reader.read_bytes(len)
}

/// Certificate メッセージ。証明書の並びは未展開のまま保持する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CertificateChain<'a> {
    /// クライアント認証の要求コンテキスト。サーバ証明書では空。
    pub request_context: &'a [u8],
    entries: &'a [u8],
}

impl<'a> CertificateChain<'a> {
    /// 証明書を DER のまま順に取り出す。先頭がサーバ証明書。
    pub const fn iterate(&self) -> CertificateIterator<'a> {
        CertificateIterator { reader: Reader::new(self.entries) }
    }

    /// サーバ証明書 (チェーンの先頭) を取り出す。
    pub fn find_leaf(&self) -> Result<&'a [u8], CodecError> {
        self.iterate().next().unwrap_or(Err(CodecError::MalformedField))
    }
}

/// [`CertificateChain::iterate`] の走査子。
#[derive(Clone, Debug)]
pub struct CertificateIterator<'a> {
    reader: Reader<'a>,
}

impl<'a> Iterator for CertificateIterator<'a> {
    type Item = Result<&'a [u8], CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        Some(self.read_entry())
    }
}

impl<'a> CertificateIterator<'a> {
    /// 証明書ひとつと、それに付く拡張を読む。
    fn read_entry(&mut self) -> Result<&'a [u8], CodecError> {
        let certificate_len = self.reader.read_u24()? as usize;
        let certificate = self.reader.read_bytes(certificate_len)?;
        let extensions_len = usize::from(self.reader.read_u16()?);
        self.reader.skip(extensions_len)?;
        Ok(certificate)
    }
}

/// Certificate メッセージを読む。
pub fn read_certificate(body: &[u8]) -> Result<CertificateChain<'_>, CodecError> {
    let mut reader = Reader::new(body);
    let context_len = usize::from(reader.read_u8()?);
    let request_context = reader.read_bytes(context_len)?;
    let list_len = reader.read_u24()? as usize;
    Ok(CertificateChain { request_context, entries: reader.read_bytes(list_len)? })
}

/// 復号した CertificateVerify。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CertificateVerify<'a> {
    /// 署名アルゴリズム。
    pub scheme: u16,
    /// 署名。
    pub signature: &'a [u8],
}

/// CertificateVerify を読む。
pub fn read_certificate_verify(body: &[u8]) -> Result<CertificateVerify<'_>, CodecError> {
    let mut reader = Reader::new(body);
    let scheme = reader.read_u16()?;
    let len = usize::from(reader.read_u16()?);
    let signature = reader.read_bytes(len)?;
    if !reader.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(CertificateVerify { scheme, signature })
}

/// Finished の `verify_data` を読む。
pub fn read_finished(body: &[u8]) -> Result<[u8; DIGEST_LEN], CodecError> {
    if body.len() != DIGEST_LEN {
        return Err(CodecError::MalformedField);
    }
    let mut verify_data = [0u8; DIGEST_LEN];
    verify_data.copy_from_slice(body);
    Ok(verify_data)
}

/// サーバの CertificateVerify が署名した対象を組み立てる (RFC 8446 §4.4.3)。
///
/// `0x20` × 64 || コンテキスト文字列 || `0x00` || Transcript-Hash の並び。
/// 書き込んだバイト数を返す。
pub fn build_server_signature_content(
    transcript_hash: &[u8; DIGEST_LEN],
    destination: &mut [u8],
) -> Result<usize, CodecError> {
    let mut writer = Writer::new(destination);
    writer.write_bytes(&SIGNATURE_PADDING)?;
    writer.write_bytes(SERVER_SIGNATURE_CONTEXT)?;
    writer.write_bytes(transcript_hash)?;
    Ok(writer.to_position())
}

/// [`build_server_signature_content`] が必要とするバッファ長。
pub const SIGNATURE_CONTENT_LEN: usize =
    SIGNATURE_PADDING.len() + SERVER_SIGNATURE_CONTEXT.len() + DIGEST_LEN;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::crypto::hashes::compute_sha256;
    use crate::infrastructure::tls::extensions::{
        ExtensionIterator, extension_types, find_extension, named_groups, read_server_key_share,
    };

    fn make_client_hello_fields<'a>(
        random: &'a [u8; RANDOM_LEN],
        session_id: &'a [u8],
        key_share: &'a [u8; X25519_KEY_LEN],
        protocols: &'a [&'a str],
        transport_parameters: &'a [u8],
    ) -> ClientHelloFields<'a> {
        ClientHelloFields {
            random,
            legacy_session_id: session_id,
            server_name: "example.com",
            alpn_protocols: protocols,
            key_share,
            transport_parameters,
        }
    }

    #[test]
    fn confirms_the_hello_retry_request_random_is_the_documented_hash() {
        assert_eq!(HELLO_RETRY_REQUEST_RANDOM, compute_sha256(b"HelloRetryRequest"));
    }

    #[test]
    fn writes_a_client_hello_that_parses_back() {
        let random = [0x11u8; RANDOM_LEN];
        let session_id = [0x22u8; 32];
        let key_share = [0x33u8; X25519_KEY_LEN];
        let protocols = ["h3"];
        let transport_parameters = [0x04u8, 0x04, 0x80, 0x10, 0x00, 0x00];
        let fields = make_client_hello_fields(
            &random,
            &session_id,
            &key_share,
            &protocols,
            &transport_parameters,
        );

        let mut buffer = [0u8; 1024];
        let mut writer = Writer::new(&mut buffer);
        write_client_hello(&fields, &mut writer).expect("room");
        let written = writer.to_position();

        let message = MessageIterator::new(&buffer[..written]).next().expect("complete message");
        assert_eq!(message.message_type, handshake_types::CLIENT_HELLO);
        assert_eq!(message.raw.len(), written);

        // ClientHello を ServerHello と同じ前半構造として読み直せる範囲を確認する。
        let mut reader = Reader::new(message.body);
        assert_eq!(reader.read_u16().expect("version"), VERSION_TLS12);
        assert_eq!(reader.read_array::<RANDOM_LEN>().expect("random"), random);
        let session_len = usize::from(reader.read_u8().expect("session id length"));
        assert_eq!(reader.read_bytes(session_len).expect("session id"), session_id);
    }

    #[test]
    fn offers_the_extensions_quic_requires() {
        let random = [0u8; RANDOM_LEN];
        let key_share = [0u8; X25519_KEY_LEN];
        let protocols = ["h3"];
        let transport_parameters = [0xaau8, 0xbb];
        let fields =
            make_client_hello_fields(&random, &[], &key_share, &protocols, &transport_parameters);

        let mut buffer = [0u8; 1024];
        let mut writer = Writer::new(&mut buffer);
        write_client_hello(&fields, &mut writer).expect("room");
        let written = writer.to_position();

        let message = MessageIterator::new(&buffer[..written]).next().expect("complete");
        let mut reader = Reader::new(message.body);
        reader.skip(2 + RANDOM_LEN).expect("version and random");
        let session_len = usize::from(reader.read_u8().expect("length"));
        reader.skip(session_len).expect("session id");
        let suites_len = usize::from(reader.read_u16().expect("length"));
        reader.skip(suites_len).expect("cipher suites");
        let compression_len = usize::from(reader.read_u8().expect("length"));
        reader.skip(compression_len).expect("compression methods");

        let list = ExtensionIterator::new(&mut reader).expect("extension list");
        let types: Vec<u16> =
            list.map(|extension| extension.expect("valid").extension_type).collect();
        for required in [
            extension_types::SERVER_NAME,
            extension_types::SUPPORTED_VERSIONS,
            extension_types::SUPPORTED_GROUPS,
            extension_types::SIGNATURE_ALGORITHMS,
            extension_types::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
            extension_types::KEY_SHARE,
            extension_types::QUIC_TRANSPORT_PARAMETERS,
        ] {
            assert!(types.contains(&required), "missing extension {required}");
        }
    }

    /// テスト用に ServerHello を組み立てる。
    fn build_server_hello(random: [u8; RANDOM_LEN], session_id: &[u8]) -> Vec<u8> {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write_handshake_message(&mut writer, handshake_types::SERVER_HELLO, |body| {
            body.write_u16(VERSION_TLS12)?;
            body.write_bytes(&random)?;
            write_u8_prefixed(body, session_id)?;
            body.write_u16(cipher_suites::TLS_AES_128_GCM_SHA256)?;
            body.write_u8(0)?;
            let position = extensions::reserve_length(body)?;
            extensions::write_key_share(&[0x55u8; X25519_KEY_LEN], body)?;
            extensions::backfill_length(body, position)
        })
        .expect("room");
        let written = writer.to_position();
        buffer[..written].to_vec()
    }

    #[test]
    fn reads_a_server_hello_and_its_key_share() {
        let encoded = build_server_hello([0x99u8; RANDOM_LEN], &[0x22u8; 32]);
        let message = MessageIterator::new(&encoded).next().expect("complete");
        assert_eq!(message.message_type, handshake_types::SERVER_HELLO);

        let hello = read_server_hello(message.body).expect("valid ServerHello");
        assert_eq!(hello.cipher_suite, cipher_suites::TLS_AES_128_GCM_SHA256);
        assert!(!hello.is_hello_retry_request());
        assert_eq!(hello.legacy_session_id_echo, &[0x22u8; 32]);

        let share = find_extension(
            ExtensionIterator::from_body(hello.extensions),
            extension_types::KEY_SHARE,
        )
        .expect("valid")
        .expect("present");
        // クライアント形式で書いたのでリスト長 2 バイトを飛ばす。
        let (group, key) = read_server_key_share(&share[2..]).expect("valid entry");
        assert_eq!(group, named_groups::X25519);
        assert_eq!(key, [0x55u8; X25519_KEY_LEN]);
    }

    #[test]
    fn detects_a_hello_retry_request_by_its_random() {
        let encoded = build_server_hello(HELLO_RETRY_REQUEST_RANDOM, &[]);
        let message = MessageIterator::new(&encoded).next().expect("complete");
        let hello = read_server_hello(message.body).expect("valid");
        assert!(hello.is_hello_retry_request());
    }

    #[test]
    fn rejects_a_server_hello_with_a_nonzero_compression_method() {
        let mut encoded = build_server_hello([0u8; RANDOM_LEN], &[]);
        // legacy_compression_method は本体の 2 + 32 + 1 + 0 + 2 バイト目。
        let offset = HEADER_LEN + 2 + RANDOM_LEN + 1 + 2;
        encoded[offset] = 1;
        let message = MessageIterator::new(&encoded).next().expect("complete");
        assert_eq!(read_server_hello(message.body), Err(CodecError::MalformedField));
    }

    #[test]
    fn round_trips_a_finished_message() {
        let verify_data = [0x7fu8; DIGEST_LEN];
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        write_finished(&verify_data, &mut writer).expect("room");
        let written = writer.to_position();

        let message = MessageIterator::new(&buffer[..written]).next().expect("complete");
        assert_eq!(message.message_type, handshake_types::FINISHED);
        assert_eq!(read_finished(message.body).expect("valid"), verify_data);
    }

    #[test]
    fn rejects_a_finished_of_the_wrong_length() {
        assert_eq!(read_finished(&[0u8; 31]), Err(CodecError::MalformedField));
        assert_eq!(read_finished(&[0u8; 33]), Err(CodecError::MalformedField));
    }

    #[test]
    fn reads_a_certificate_chain_leaf_first() {
        // request_context(0) || list_len(3) || [len(3) || der || ext_len(2)] * 2
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u8(0).expect("room");
        writer.write_u24(2 * (3 + 4 + 2)).expect("room");
        for der in [b"leaf", b"root"] {
            writer.write_u24(4).expect("room");
            writer.write_bytes(der).expect("room");
            writer.write_u16(0).expect("room");
        }
        let written = writer.to_position();

        let chain = read_certificate(&buffer[..written]).expect("valid");
        assert!(chain.request_context.is_empty());
        let certificates: Vec<&[u8]> =
            chain.iterate().map(|entry| entry.expect("valid entry")).collect();
        assert_eq!(certificates, vec![&b"leaf"[..], &b"root"[..]]);
        assert_eq!(chain.find_leaf().expect("non-empty"), b"leaf");
    }

    #[test]
    fn reports_an_empty_certificate_chain() {
        let body = [0x00u8, 0x00, 0x00, 0x00];
        let chain = read_certificate(&body).expect("valid structure");
        assert_eq!(chain.find_leaf(), Err(CodecError::MalformedField));
    }

    #[test]
    fn reads_a_certificate_verify() {
        let body = [0x08, 0x04, 0x00, 0x03, 0xaa, 0xbb, 0xcc];
        let verify = read_certificate_verify(&body).expect("valid");
        assert_eq!(verify.scheme, signature_schemes::RSA_PSS_RSAE_SHA256);
        assert_eq!(verify.signature, &[0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn rejects_a_certificate_verify_with_trailing_bytes() {
        let body = [0x08, 0x04, 0x00, 0x01, 0xaa, 0xff];
        assert_eq!(read_certificate_verify(&body), Err(CodecError::MalformedField));
    }

    #[test]
    fn builds_the_signature_content_in_the_documented_order() {
        let transcript = [0x5au8; DIGEST_LEN];
        let mut buffer = [0u8; SIGNATURE_CONTENT_LEN];
        let written =
            build_server_signature_content(&transcript, &mut buffer).expect("exact size");
        assert_eq!(written, SIGNATURE_CONTENT_LEN);
        let context_start = SIGNATURE_PADDING.len();
        let transcript_start = context_start + SERVER_SIGNATURE_CONTEXT.len();
        assert_eq!(&buffer[..context_start], &[0x20u8; 64]);
        assert_eq!(&buffer[context_start..transcript_start], SERVER_SIGNATURE_CONTEXT);
        assert_eq!(&buffer[transcript_start..], &transcript);
    }

    #[test]
    fn holds_back_a_message_that_is_not_yet_complete() {
        let verify_data = [0x01u8; DIGEST_LEN];
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        write_finished(&verify_data, &mut writer).expect("room");
        let written = writer.to_position();

        // 末尾 1 バイトを欠いた状態では 1 つも取り出せない。
        let mut partial = MessageIterator::new(&buffer[..written - 1]);
        assert!(partial.next().is_none());
        assert_eq!(partial.peek_remaining().len(), written - 1);
    }

    #[test]
    fn walks_several_messages_concatenated_in_one_buffer() {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        write_finished(&[0x01u8; DIGEST_LEN], &mut writer).expect("room");
        write_finished(&[0x02u8; DIGEST_LEN], &mut writer).expect("room");
        let written = writer.to_position();

        let messages: Vec<u8> =
            MessageIterator::new(&buffer[..written]).map(|message| message.body[0]).collect();
        assert_eq!(messages, vec![0x01, 0x02]);
    }
}
