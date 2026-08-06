//! TLS 1.3 クライアントハンドシェイク (RFC 8446 §2, RFC 9001 §4)。
//!
//! QUIC 上での 1-RTT ハンドシェイクの流れ。
//!
//! ```text
//! クライアント                                     サーバ
//!   ClientHello              -------->                      [Initial]
//!                            <--------  ServerHello         [Initial]
//!                            <--------  EncryptedExtensions [Handshake]
//!                            <--------  Certificate         [Handshake]
//!                            <--------  CertificateVerify   [Handshake]
//!                            <--------  Finished            [Handshake]
//!   Finished                 -------->                      [Handshake]
//! ```
//!
//! 各段でどの鍵が使えるようになるかは [`EncryptionLevel`] で表す。ServerHello を
//! 処理した時点で Handshake 鍵、サーバ Finished を検証した時点で 1-RTT 鍵が揃う。
//!
//! # 対応範囲
//!
//! - サーバ認証のみ。クライアント証明書は非対応。
//! - PSK と 0-RTT は非対応。
//! - HelloRetryRequest は非対応 (X25519 しか提示しないため、通常は送られてこない)。
//! - 鍵共有は X25519 のみ。暗号スイートは SHA-256 を使う 2 つのみ。

use crate::application::ports::entropies::EntropySource;
use crate::application::ports::handshakes::{
    CryptoHandshake, EncryptionLevel, HandshakeProgress, HandshakeSecrets,
};
use crate::domain::errors::{CodecError, CryptoError, Error, Result, TransportErrorCode};
use crate::domain::values::transport_parameters::TransportParameters;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::transport_parameters::decode_transport_parameters;
use crate::infrastructure::codecs::transport_parameters::encode_transport_parameters;
use crate::infrastructure::crypto::aeads::{AeadAlgorithm, verify_tags};
use crate::infrastructure::crypto::curves::{
    POINT_LEN, SCALAR_LEN, compute_public_key, compute_shared_secret,
};
use crate::infrastructure::crypto::hashes::DIGEST_LEN;
use crate::infrastructure::tls::extensions::{
    ExtensionIterator, VERSION_TLS13, extension_types, find_extension, named_groups,
    read_selected_version, read_server_key_share,
};
use crate::infrastructure::tls::key_schedules::{
    KeySchedule, LABEL_CLIENT_APPLICATION, LABEL_CLIENT_HANDSHAKE, LABEL_SERVER_APPLICATION,
    LABEL_SERVER_HANDSHAKE, compute_verify_data,
};
use crate::infrastructure::tls::messages::{
    CertificateVerify, ClientHelloFields, HandshakeMessage, MessageIterator,
    SIGNATURE_CONTENT_LEN, build_server_signature_content, cipher_suites, handshake_types,
    read_certificate, read_certificate_verify, read_encrypted_extensions, read_finished,
    read_server_hello, write_client_hello, write_finished,
};
use crate::infrastructure::tls::transcripts::Transcript;
use crate::infrastructure::tls::verifiers::ServerVerifier;

/// SNI に載せられるホスト名の最大長。DNS 名の上限に合わせる。
pub const MAX_SERVER_NAME_LEN: usize = 253;

/// 再組み立てバッファの上限。これを超えるハンドシェイクデータは拒否する。
///
/// RFC 9001 §4.1.3 は CRYPTO ストリームのバッファに上限を設けることを求めている。
/// 証明書チェーンが数 KB になることを見込んで 64 KiB とする。
pub const MAX_PENDING_LEN: usize = 64 * 1024;

/// 符号化したトランスポートパラメータを収める作業バッファの大きさ。
const MAX_TRANSPORT_PARAMETERS_LEN: usize = 512;

/// クライアントハンドシェイクの設定。
#[derive(Clone, Copy, Debug)]
pub struct ClientConfig<'a> {
    /// 接続先のホスト名。SNI と証明書の名前照合に使う。
    pub server_name: &'a str,
    /// ALPN で提示するプロトコル。HTTP/3 では `["h3"]`。
    pub alpn_protocols: &'static [&'static str],
    /// 相手へ通知する QUIC トランスポートパラメータ。
    pub transport_parameters: TransportParameters,
}

impl<'a> ClientConfig<'a> {
    /// HTTP/3 向けの既定値を組み立てる。
    pub const fn new_for_http3(server_name: &'a str) -> Self {
        Self {
            server_name,
            alpn_protocols: &["h3"],
            transport_parameters: TransportParameters::new_for_web_transport(),
        }
    }
}

/// ハンドシェイクの進行状態。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// ClientHello をまだ送っていない。
    Start,
    /// ServerHello を待っている。
    AwaitingServerHello,
    /// EncryptedExtensions を待っている。
    AwaitingEncryptedExtensions,
    /// Certificate を待っている。
    AwaitingCertificate,
    /// CertificateVerify を待っている。
    AwaitingCertificateVerify,
    /// サーバの Finished を待っている。
    AwaitingServerFinished,
    /// 自分の Finished を送る番。
    SendingClientFinished,
    /// 完了。
    Connected,
}

/// TLS 1.3 クライアント。
pub struct ClientHandshake<V: ServerVerifier> {
    state: State,
    verifier: V,
    server_name: [u8; MAX_SERVER_NAME_LEN],
    server_name_len: u8,
    alpn_protocols: &'static [&'static str],
    local_parameters: TransportParameters,
    peer_parameters: Option<TransportParameters>,
    private_key: [u8; SCALAR_LEN],
    public_key: [u8; POINT_LEN],
    random: [u8; 32],
    legacy_session_id: [u8; 32],
    transcript: Transcript,
    schedule: KeySchedule,
    algorithm: AeadAlgorithm,
    client_handshake_secret: [u8; DIGEST_LEN],
    server_handshake_secret: [u8; DIGEST_LEN],
    /// サーバ Finished を検証した時点で確定する、自分の Finished の `verify_data`。
    client_verify_data: Option<[u8; DIGEST_LEN]>,
    /// まだ 1 つのメッセージに満たない受信データ。
    ///
    /// 長さを相手が決めるため固定長配列にできない。上限は [`MAX_PENDING_LEN`]。
    pending: Vec<u8>,
    /// サーバ証明書の DER。CertificateVerify の署名検証まで保持し、その後解放する。
    ///
    /// Certificate と CertificateVerify は別メッセージなので、前者の借用が切れた後も
    /// 葉証明書を参照できる必要がある。大きさは相手が決めるためこれもヒープに置く。
    leaf_certificate: Vec<u8>,
}

impl<V: ServerVerifier> core::fmt::Debug for ClientHandshake<V> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ClientHandshake")
            .field("state", &self.state)
            .field("server_name", &self.to_server_name())
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl<V: ServerVerifier> ClientHandshake<V> {
    /// 鍵ペアと乱数を生成してハンドシェイクを準備する。
    pub fn start(
        config: &ClientConfig<'_>,
        verifier: V,
        entropy: &mut impl EntropySource,
    ) -> Result<Self> {
        if config.server_name.len() > MAX_SERVER_NAME_LEN {
            return Err(Error::Codec(CodecError::MalformedField));
        }
        let mut private_key = [0u8; SCALAR_LEN];
        let mut random = [0u8; 32];
        let mut legacy_session_id = [0u8; 32];
        entropy.fill_bytes(&mut private_key);
        entropy.fill_bytes(&mut random);
        entropy.fill_bytes(&mut legacy_session_id);

        let mut server_name = [0u8; MAX_SERVER_NAME_LEN];
        server_name[..config.server_name.len()].copy_from_slice(config.server_name.as_bytes());

        Ok(Self {
            state: State::Start,
            verifier,
            server_name,
            server_name_len: config.server_name.len() as u8,
            alpn_protocols: config.alpn_protocols,
            local_parameters: config.transport_parameters,
            peer_parameters: None,
            public_key: compute_public_key(&private_key),
            private_key,
            random,
            legacy_session_id,
            transcript: Transcript::new(),
            schedule: KeySchedule::start(),
            algorithm: AeadAlgorithm::Aes128Gcm,
            client_handshake_secret: [0; DIGEST_LEN],
            server_handshake_secret: [0; DIGEST_LEN],
            client_verify_data: None,
            pending: Vec::new(),
            leaf_certificate: Vec::new(),
        })
    }

    /// 接続先のホスト名を返す。
    pub fn to_server_name(&self) -> &str {
        core::str::from_utf8(&self.server_name[..self.server_name_len as usize]).unwrap_or("")
    }

    /// ハンドシェイクが完了したかを判定する。
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, State::Connected)
    }

    /// 交渉した AEAD アルゴリズムを返す。
    pub const fn to_algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// ClientHello を書き出し、トランスクリプトに取り込む。
    fn write_client_hello(&mut self, destination: &mut [u8]) -> Result<usize> {
        let mut encoded = [0u8; MAX_TRANSPORT_PARAMETERS_LEN];
        let mut parameter_writer = Writer::new(&mut encoded);
        encode_transport_parameters(&self.local_parameters, &mut parameter_writer)?;
        let parameters_len = parameter_writer.to_position();

        let fields = ClientHelloFields {
            random: &self.random,
            legacy_session_id: &self.legacy_session_id,
            server_name: self.to_server_name(),
            alpn_protocols: self.alpn_protocols,
            key_share: &self.public_key,
            transport_parameters: &encoded[..parameters_len],
        };
        let mut writer = Writer::new(destination);
        write_client_hello(&fields, &mut writer)?;
        let written = writer.to_position();
        self.transcript.absorb(&destination[..written]);
        self.state = State::AwaitingServerHello;
        Ok(written)
    }

    /// 自分の Finished を書き出す。
    fn write_client_finished(&mut self, destination: &mut [u8]) -> Result<usize> {
        let verify_data = self
            .client_verify_data
            .ok_or(Error::Transport(TransportErrorCode::InternalError))?;
        let mut writer = Writer::new(destination);
        write_finished(&verify_data, &mut writer)?;
        let written = writer.to_position();
        self.transcript.absorb(&destination[..written]);
        self.state = State::Connected;
        Ok(written)
    }

    /// 受信データを溜め、揃ったメッセージを順に処理する。
    fn consume_messages(&mut self, data: &[u8]) -> Result<HandshakeProgress> {
        if self.pending.len() + data.len() > MAX_PENDING_LEN {
            return Err(Error::Transport(TransportErrorCode::CryptoBufferExceeded));
        }
        self.pending.extend_from_slice(data);

        let buffered = core::mem::take(&mut self.pending);
        let mut iterator = MessageIterator::new(&buffered);
        let mut progress = HandshakeProgress::default();
        for message in iterator.by_ref() {
            merge_progress(&mut progress, self.apply_message(&message)?);
        }
        self.pending = iterator.peek_remaining().to_vec();
        Ok(progress)
    }

    /// メッセージ 1 つを状態に応じて処理する。
    fn apply_message(&mut self, message: &HandshakeMessage<'_>) -> Result<HandshakeProgress> {
        // NewSessionTicket はいつ来てもよく、本実装は使わない。
        if message.message_type == handshake_types::NEW_SESSION_TICKET {
            return Ok(HandshakeProgress::default());
        }
        match self.state {
            State::AwaitingServerHello => self.apply_server_hello(message),
            State::AwaitingEncryptedExtensions => self.apply_encrypted_extensions(message),
            State::AwaitingCertificate => self.apply_certificate(message),
            State::AwaitingCertificateVerify => self.apply_certificate_verify(message),
            State::AwaitingServerFinished => self.apply_server_finished(message),
            _ => Err(Error::Transport(TransportErrorCode::ProtocolViolation)),
        }
    }

    /// ServerHello を処理し、Handshake 鍵を導出する。
    fn apply_server_hello(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<HandshakeProgress> {
        expect_type(message, handshake_types::SERVER_HELLO)?;
        let hello = read_server_hello(message.body)?;
        if hello.is_hello_retry_request() {
            // X25519 しか提示していないため、再試行を求められたら続けようがない。
            return Err(Error::Transport(TransportErrorCode::CryptoError(40)));
        }
        self.algorithm = select_algorithm(hello.cipher_suite)?;
        verify_negotiated_version(hello.extensions)?;

        let shared_secret = self.compute_shared_secret(hello.extensions)?;
        self.transcript.absorb(message.raw);
        let transcript_hash = self.transcript.compute_hash();

        self.schedule.absorb_shared_secret(&shared_secret)?;
        self.client_handshake_secret =
            self.schedule.derive_secret(LABEL_CLIENT_HANDSHAKE, &transcript_hash)?;
        self.server_handshake_secret =
            self.schedule.derive_secret(LABEL_SERVER_HANDSHAKE, &transcript_hash)?;
        self.state = State::AwaitingEncryptedExtensions;

        Ok(HandshakeProgress {
            secrets: Some((
                EncryptionLevel::Handshake,
                HandshakeSecrets {
                    algorithm: self.algorithm,
                    local: self.client_handshake_secret,
                    remote: self.server_handshake_secret,
                },
            )),
            ..Default::default()
        })
    }

    /// ServerHello の key_share から共有秘密を求める。
    fn compute_shared_secret(&self, extensions: &[u8]) -> Result<[u8; POINT_LEN]> {
        let share = find_extension(
            ExtensionIterator::from_body(extensions),
            extension_types::KEY_SHARE,
        )?
        .ok_or(Error::Transport(TransportErrorCode::CryptoError(109)))?;
        let (group, key) = read_server_key_share(share)?;
        if group != named_groups::X25519 || key.len() != POINT_LEN {
            return Err(Error::Transport(TransportErrorCode::CryptoError(47)));
        }
        let mut peer_public_key = [0u8; POINT_LEN];
        peer_public_key.copy_from_slice(key);
        compute_shared_secret(&self.private_key, &peer_public_key)
    }

    /// EncryptedExtensions を処理し、相手のトランスポートパラメータを取り込む。
    fn apply_encrypted_extensions(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<HandshakeProgress> {
        expect_type(message, handshake_types::ENCRYPTED_EXTENSIONS)?;
        let extensions = read_encrypted_extensions(message.body)?;
        let encoded = find_extension(
            ExtensionIterator::from_body(extensions),
            extension_types::QUIC_TRANSPORT_PARAMETERS,
        )?
        .ok_or(Error::Transport(TransportErrorCode::TransportParameterError))?;

        let parameters = decode_transport_parameters(encoded)?;
        parameters
            .verify()
            .map_err(|_| Error::Transport(TransportErrorCode::TransportParameterError))?;
        self.peer_parameters = Some(parameters);

        self.transcript.absorb(message.raw);
        self.state = State::AwaitingCertificate;
        Ok(HandshakeProgress { peer_parameters: Some(parameters), ..Default::default() })
    }

    /// Certificate を処理し、チェーンを検証する。
    fn apply_certificate(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<HandshakeProgress> {
        expect_type(message, handshake_types::CERTIFICATE)?;
        let chain = read_certificate(message.body)?;
        self.verifier.verify_certificate_chain(self.to_server_name(), &chain)?;
        // CertificateVerify は別メッセージなので、署名検証まで葉証明書を持ち越す。
        self.leaf_certificate = chain.find_leaf()?.to_vec();

        self.transcript.absorb(message.raw);
        self.state = State::AwaitingCertificateVerify;
        Ok(HandshakeProgress::default())
    }

    /// CertificateVerify を処理し、署名を検証する。
    ///
    /// 署名対象はこのメッセージを **取り込む前** のトランスクリプトから作る。
    fn apply_certificate_verify(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<HandshakeProgress> {
        expect_type(message, handshake_types::CERTIFICATE_VERIFY)?;
        let CertificateVerify { scheme, signature } = read_certificate_verify(message.body)?;

        let transcript_hash = self.transcript.compute_hash();
        let mut content = [0u8; SIGNATURE_CONTENT_LEN];
        let content_len = build_server_signature_content(&transcript_hash, &mut content)?;
        self.verifier.verify_handshake_signature(
            &self.leaf_certificate,
            scheme,
            signature,
            &content[..content_len],
        )?;
        // 署名検証が済めば証明書は不要。接続中ずっと抱えないよう手放す。
        self.leaf_certificate = Vec::new();

        self.transcript.absorb(message.raw);
        self.state = State::AwaitingServerFinished;
        Ok(HandshakeProgress::default())
    }

    /// サーバの Finished を検証し、1-RTT 鍵を導出する。
    fn apply_server_finished(
        &mut self,
        message: &HandshakeMessage<'_>,
    ) -> Result<HandshakeProgress> {
        expect_type(message, handshake_types::FINISHED)?;
        let received = read_finished(message.body)?;
        let expected =
            compute_verify_data(&self.server_handshake_secret, &self.transcript.compute_hash())?;
        verify_tags(&expected, &received)
            .map_err(|_| Error::Crypto(CryptoError::AuthenticationFailed))?;

        self.transcript.absorb(message.raw);
        let transcript_hash = self.transcript.compute_hash();

        // 自分の Finished も、サーバ Finished までのトランスクリプトに対して計算する。
        self.client_verify_data =
            Some(compute_verify_data(&self.client_handshake_secret, &transcript_hash)?);

        self.schedule.absorb_empty()?;
        let local = self.schedule.derive_secret(LABEL_CLIENT_APPLICATION, &transcript_hash)?;
        let remote = self.schedule.derive_secret(LABEL_SERVER_APPLICATION, &transcript_hash)?;
        self.state = State::SendingClientFinished;

        Ok(HandshakeProgress {
            secrets: Some((
                EncryptionLevel::OneRtt,
                HandshakeSecrets { algorithm: self.algorithm, local, remote },
            )),
            is_complete: true,
            peer_parameters: self.peer_parameters,
        })
    }
}

impl<V: ServerVerifier> CryptoHandshake for ClientHandshake<V> {
    fn write_handshake_data(
        &mut self,
        level: EncryptionLevel,
        destination: &mut [u8],
    ) -> Result<usize> {
        match (level, self.state) {
            (EncryptionLevel::Initial, State::Start) => self.write_client_hello(destination),
            (EncryptionLevel::Handshake, State::SendingClientFinished) => {
                self.write_client_finished(destination)
            }
            _ => Ok(0),
        }
    }

    fn read_handshake_data(
        &mut self,
        _level: EncryptionLevel,
        data: &[u8],
    ) -> Result<HandshakeProgress> {
        self.consume_messages(data)
    }

    fn to_local_parameters(&self) -> &TransportParameters {
        &self.local_parameters
    }
}

/// メッセージ型が期待どおりかを確かめる。
fn expect_type(message: &HandshakeMessage<'_>, expected: u8) -> Result<()> {
    if message.message_type != expected {
        return Err(Error::Transport(TransportErrorCode::CryptoError(10)));
    }
    Ok(())
}

/// 暗号スイートから AEAD アルゴリズムを選ぶ。
fn select_algorithm(cipher_suite: u16) -> Result<AeadAlgorithm> {
    match cipher_suite {
        cipher_suites::TLS_AES_128_GCM_SHA256 => Ok(AeadAlgorithm::Aes128Gcm),
        cipher_suites::TLS_CHACHA20_POLY1305_SHA256 => Ok(AeadAlgorithm::ChaCha20Poly1305),
        // TLS_AES_256_GCM_SHA384 は SHA-384 が要るため提示しておらず、選ばれることもない。
        _ => Err(Error::Transport(TransportErrorCode::CryptoError(47))),
    }
}

/// ServerHello が TLS 1.3 を選んだことを確かめる。
fn verify_negotiated_version(extensions: &[u8]) -> Result<()> {
    let selected =
        find_extension(ExtensionIterator::from_body(extensions), extension_types::SUPPORTED_VERSIONS)?
            .ok_or(Error::Transport(TransportErrorCode::CryptoError(70)))?;
    if read_selected_version(selected)? != VERSION_TLS13 {
        return Err(Error::Transport(TransportErrorCode::CryptoError(70)));
    }
    Ok(())
}

/// 複数メッセージぶんの進捗をひとつにまとめる。
///
/// 鍵は後から出たものが新しい段階を表すため上書きする。
fn merge_progress(accumulated: &mut HandshakeProgress, latest: HandshakeProgress) {
    if latest.secrets.is_some() {
        accumulated.secrets = latest.secrets;
    }
    if latest.peer_parameters.is_some() {
        accumulated.peer_parameters = latest.peer_parameters;
    }
    accumulated.is_complete |= latest.is_complete;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::ports::entropies::SeededEntropy;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::tls::extensions::{
        self, VERSION_TLS12, X25519_KEY_LEN, named_groups,
    };
    use crate::infrastructure::tls::messages::{
        CertificateChain, HEADER_LEN, RANDOM_LEN, write_handshake_message, write_u8_prefixed,
    };
    use core::cell::RefCell;

    /// テスト用の、何も検証しない方針。
    struct AcceptAnything;

    impl ServerVerifier for AcceptAnything {
        fn verify_certificate_chain(
            &self,
            _server_name: &str,
            _chain: &crate::infrastructure::tls::messages::CertificateChain<'_>,
        ) -> Result<()> {
            Ok(())
        }

        fn verify_handshake_signature(
            &self,
            _leaf: &[u8],
            _scheme: u16,
            _signature: &[u8],
            _content: &[u8],
        ) -> Result<()> {
            Ok(())
        }
    }

    fn start_client() -> ClientHandshake<AcceptAnything> {
        let config = ClientConfig::new_for_http3("example.com");
        let mut entropy = SeededEntropy::new(42);
        ClientHandshake::start(&config, AcceptAnything, &mut entropy).expect("valid name")
    }

    #[test]
    fn writes_a_client_hello_only_once() {
        let mut client = start_client();
        let mut buffer = [0u8; 1024];
        let first = client
            .write_handshake_data(EncryptionLevel::Initial, &mut buffer)
            .expect("room");
        assert!(first > 0);
        assert_eq!(buffer[0], handshake_types::CLIENT_HELLO);

        let second = client
            .write_handshake_data(EncryptionLevel::Initial, &mut buffer)
            .expect("no work");
        assert_eq!(second, 0);
    }

    #[test]
    fn derives_a_public_key_from_the_generated_private_key() {
        let client = start_client();
        assert_eq!(client.public_key, compute_public_key(&client.private_key));
        assert_ne!(client.public_key, [0u8; POINT_LEN]);
    }

    #[test]
    fn keeps_the_server_name_for_sni_and_verification() {
        let client = start_client();
        assert_eq!(client.to_server_name(), "example.com");
    }

    #[test]
    fn refuses_a_server_name_longer_than_a_dns_name() {
        let long_name = "a".repeat(MAX_SERVER_NAME_LEN + 1);
        let config = ClientConfig::new_for_http3(&long_name);
        let mut entropy = SeededEntropy::new(1);
        assert!(ClientHandshake::start(&config, AcceptAnything, &mut entropy).is_err());
    }

    #[test]
    fn holds_back_a_partial_message_until_the_rest_arrives() {
        let mut client = start_client();
        let mut buffer = [0u8; 1024];
        client.write_handshake_data(EncryptionLevel::Initial, &mut buffer).expect("room");

        // ServerHello のヘッダだけを渡しても状態は進まない。
        let partial = [handshake_types::SERVER_HELLO, 0x00, 0x00, 0x50];
        let progress = client
            .read_handshake_data(EncryptionLevel::Initial, &partial)
            .expect("buffered");
        assert!(progress.secrets.is_none());
        assert_eq!(client.pending.len(), partial.len());
    }

    #[test]
    fn rejects_handshake_data_beyond_the_buffer_limit() {
        let mut client = start_client();
        let mut buffer = [0u8; 1024];
        client.write_handshake_data(EncryptionLevel::Initial, &mut buffer).expect("room");

        // 完成しないメッセージを上限まで送り込む。
        let chunk = vec![0u8; 8192];
        let mut error = None;
        for _ in 0..16 {
            let mut header = vec![handshake_types::SERVER_HELLO, 0xff, 0xff, 0xff];
            header.extend_from_slice(&chunk);
            if let Err(reported) = client.read_handshake_data(EncryptionLevel::Initial, &header) {
                error = Some(reported);
                break;
            }
        }
        assert_eq!(
            error,
            Some(Error::Transport(TransportErrorCode::CryptoBufferExceeded))
        );
    }

    #[test]
    fn rejects_a_message_that_arrives_out_of_order() {
        let mut client = start_client();
        let mut buffer = [0u8; 1024];
        client.write_handshake_data(EncryptionLevel::Initial, &mut buffer).expect("room");

        // ServerHello の前に Finished が来るのはプロトコル違反。
        let mut finished = [0u8; 64];
        let mut writer = Writer::new(&mut finished);
        write_finished(&[0u8; DIGEST_LEN], &mut writer).expect("room");
        let written = writer.to_position();

        let result = client.read_handshake_data(EncryptionLevel::Initial, &finished[..written]);
        assert_eq!(result, Err(Error::Transport(TransportErrorCode::CryptoError(10))));
    }

    #[test]
    fn ignores_a_new_session_ticket_at_any_point() {
        let mut client = start_client();
        let mut buffer = [0u8; 1024];
        client.write_handshake_data(EncryptionLevel::Initial, &mut buffer).expect("room");

        let ticket = [handshake_types::NEW_SESSION_TICKET, 0x00, 0x00, 0x00];
        let progress =
            client.read_handshake_data(EncryptionLevel::OneRtt, &ticket).expect("ignored");
        assert!(progress.secrets.is_none());
        assert!(!progress.is_complete);
    }

    #[test]
    fn maps_each_offered_cipher_suite_to_an_aead() {
        assert_eq!(
            select_algorithm(cipher_suites::TLS_AES_128_GCM_SHA256).expect("supported"),
            AeadAlgorithm::Aes128Gcm
        );
        assert_eq!(
            select_algorithm(cipher_suites::TLS_CHACHA20_POLY1305_SHA256).expect("supported"),
            AeadAlgorithm::ChaCha20Poly1305
        );
        assert!(select_algorithm(cipher_suites::TLS_AES_256_GCM_SHA384).is_err());
    }

    #[test]
    fn writes_the_client_hello_header_with_a_matching_length() {
        let mut client = start_client();
        let mut buffer = [0u8; 1024];
        let written = client
            .write_handshake_data(EncryptionLevel::Initial, &mut buffer)
            .expect("room");
        let declared =
            u32::from_be_bytes([0, buffer[1], buffer[2], buffer[3]]) as usize;
        assert_eq!(declared + HEADER_LEN, written);
    }

    #[test]
    fn refuses_to_send_a_finished_before_the_server_sends_one() {
        let mut client = start_client();
        let mut buffer = [0u8; 128];
        let written = client
            .write_handshake_data(EncryptionLevel::Handshake, &mut buffer)
            .expect("no work yet");
        assert_eq!(written, 0);
    }

    /// 検証方針に何が渡されたかを記録するテスト用の実装。
    #[derive(Default)]
    struct RecordingVerifier {
        /// `verify_handshake_signature` が受け取った葉証明書。
        received_leaf: RefCell<Vec<u8>>,
        /// チェーン検証で失敗を返すかどうか。
        rejects_chain: bool,
    }

    impl ServerVerifier for RecordingVerifier {
        fn verify_certificate_chain(
            &self,
            _server_name: &str,
            _chain: &CertificateChain<'_>,
        ) -> Result<()> {
            if self.rejects_chain {
                return Err(Error::Transport(TransportErrorCode::CryptoError(48)));
            }
            Ok(())
        }

        fn verify_handshake_signature(
            &self,
            leaf: &[u8],
            _scheme: u16,
            _signature: &[u8],
            _content: &[u8],
        ) -> Result<()> {
            *self.received_leaf.borrow_mut() = leaf.to_vec();
            Ok(())
        }
    }

    /// ClientHello から X25519 公開鍵を取り出す。
    fn read_client_key_share(body: &[u8]) -> [u8; X25519_KEY_LEN] {
        let mut reader = Reader::new(body);
        reader.skip(2 + RANDOM_LEN).expect("version and random");
        let session_len = usize::from(reader.read_u8().expect("length"));
        reader.skip(session_len).expect("session id");
        let suites_len = usize::from(reader.read_u16().expect("length"));
        reader.skip(suites_len).expect("cipher suites");
        let compression_len = usize::from(reader.read_u8().expect("length"));
        reader.skip(compression_len).expect("compression methods");

        let list = ExtensionIterator::new(&mut reader).expect("extension list");
        let share = find_extension(list, extension_types::KEY_SHARE)
            .expect("valid")
            .expect("present");
        let (_, key) = read_server_key_share(&share[2..]).expect("valid entry");
        let mut public_key = [0u8; X25519_KEY_LEN];
        public_key.copy_from_slice(key);
        public_key
    }

    /// ServerHello を組み立てる。
    fn build_server_hello(server_public_key: &[u8; X25519_KEY_LEN]) -> Vec<u8> {
        let mut buffer = [0u8; 512];
        let mut writer = Writer::new(&mut buffer);
        write_handshake_message(&mut writer, handshake_types::SERVER_HELLO, |body| {
            body.write_u16(VERSION_TLS12)?;
            body.write_bytes(&[0x33u8; RANDOM_LEN])?;
            write_u8_prefixed(body, &[])?;
            body.write_u16(cipher_suites::TLS_AES_128_GCM_SHA256)?;
            body.write_u8(0)?;
            let position = extensions::reserve_length(body)?;

            body.write_u16(extension_types::SUPPORTED_VERSIONS)?;
            let version_position = extensions::reserve_length(body)?;
            body.write_u16(VERSION_TLS13)?;
            extensions::backfill_length(body, version_position)?;

            body.write_u16(extension_types::KEY_SHARE)?;
            let share_position = extensions::reserve_length(body)?;
            body.write_u16(named_groups::X25519)?;
            let key_position = extensions::reserve_length(body)?;
            body.write_bytes(server_public_key)?;
            extensions::backfill_length(body, key_position)?;
            extensions::backfill_length(body, share_position)?;

            extensions::backfill_length(body, position)
        })
        .expect("room");
        let written = writer.to_position();
        buffer[..written].to_vec()
    }

    /// EncryptedExtensions・Certificate・CertificateVerify をこの順で並べる。
    fn build_server_flight(leaf: &[u8]) -> Vec<u8> {
        let mut parameters = [0u8; 256];
        let mut parameter_writer = Writer::new(&mut parameters);
        encode_transport_parameters(
            &TransportParameters::new_for_web_transport(),
            &mut parameter_writer,
        )
        .expect("room");
        let parameters_len = parameter_writer.to_position();

        let mut buffer = vec![0u8; 4096];
        let mut writer = Writer::new(&mut buffer);
        write_handshake_message(&mut writer, handshake_types::ENCRYPTED_EXTENSIONS, |body| {
            let position = extensions::reserve_length(body)?;
            extensions::write_quic_transport_parameters(&parameters[..parameters_len], body)?;
            extensions::backfill_length(body, position)
        })
        .expect("room");
        write_handshake_message(&mut writer, handshake_types::CERTIFICATE, |body| {
            body.write_u8(0)?;
            body.write_u24((3 + leaf.len() + 2) as u32)?;
            body.write_u24(leaf.len() as u32)?;
            body.write_bytes(leaf)?;
            body.write_u16(0)
        })
        .expect("room");
        write_handshake_message(&mut writer, handshake_types::CERTIFICATE_VERIFY, |body| {
            body.write_u16(0x0403)?;
            body.write_u16(8)?;
            body.write_bytes(&[0xaa; 8])
        })
        .expect("room");
        let written = writer.to_position();
        buffer[..written].to_vec()
    }

    /// ClientHello と ServerHello を交換したところまで進める。
    fn exchange_hellos<V: ServerVerifier>(client: &mut ClientHandshake<V>) {
        let mut buffer = [0u8; 2048];
        let written = client
            .write_handshake_data(EncryptionLevel::Initial, &mut buffer)
            .expect("room");
        let client_key_share = read_client_key_share(&buffer[HEADER_LEN..written]);
        assert_ne!(client_key_share, [0u8; X25519_KEY_LEN]);

        let server_private_key = [0x77u8; SCALAR_LEN];
        let server_hello = build_server_hello(&compute_public_key(&server_private_key));
        client
            .read_handshake_data(EncryptionLevel::Initial, &server_hello)
            .expect("valid ServerHello");
    }

    #[test]
    fn hands_the_real_leaf_certificate_to_the_verifier() {
        // 証明書は Certificate メッセージの借用が切れた後に使われる。空スライスを
        // 渡してしまうと検証方針は何も確かめられない。
        let config = ClientConfig::new_for_http3("example.com");
        let mut entropy = SeededEntropy::new(9);
        let mut client =
            ClientHandshake::start(&config, RecordingVerifier::default(), &mut entropy)
                .expect("valid name");
        exchange_hellos(&mut client);

        let leaf = b"pretend this is a DER certificate";
        let flight = build_server_flight(leaf);
        client
            .read_handshake_data(EncryptionLevel::Handshake, &flight)
            .expect("verifier accepts");

        assert_eq!(client.verifier.received_leaf.borrow().as_slice(), leaf);
    }

    #[test]
    fn aborts_the_handshake_when_the_chain_is_rejected() {
        let config = ClientConfig::new_for_http3("example.com");
        let mut entropy = SeededEntropy::new(10);
        let verifier = RecordingVerifier { rejects_chain: true, ..Default::default() };
        let mut client =
            ClientHandshake::start(&config, verifier, &mut entropy).expect("valid name");
        exchange_hellos(&mut client);

        let flight = build_server_flight(b"leaf");
        assert_eq!(
            client.read_handshake_data(EncryptionLevel::Handshake, &flight),
            Err(Error::Transport(TransportErrorCode::CryptoError(48)))
        );
        // 拒否された後は署名検証まで進まない。
        assert!(client.verifier.received_leaf.borrow().is_empty());
    }

    #[test]
    fn releases_the_leaf_certificate_once_the_signature_is_checked() {
        let config = ClientConfig::new_for_http3("example.com");
        let mut entropy = SeededEntropy::new(11);
        let mut client =
            ClientHandshake::start(&config, RecordingVerifier::default(), &mut entropy)
                .expect("valid name");
        exchange_hellos(&mut client);

        client
            .read_handshake_data(EncryptionLevel::Handshake, &build_server_flight(b"leaf"))
            .expect("verifier accepts");
        // 接続の寿命いっぱい抱え込まないこと。
        assert!(client.leaf_certificate.is_empty());
    }

    #[test]
    fn merges_progress_so_the_newest_secret_wins() {
        let mut accumulated = HandshakeProgress::default();
        merge_progress(
            &mut accumulated,
            HandshakeProgress {
                secrets: Some((
                    EncryptionLevel::Handshake,
                    HandshakeSecrets {
                        algorithm: AeadAlgorithm::Aes128Gcm,
                        local: [1; DIGEST_LEN],
                        remote: [2; DIGEST_LEN],
                    },
                )),
                ..Default::default()
            },
        );
        merge_progress(
            &mut accumulated,
            HandshakeProgress {
                secrets: Some((
                    EncryptionLevel::OneRtt,
                    HandshakeSecrets {
                        algorithm: AeadAlgorithm::Aes128Gcm,
                        local: [3; DIGEST_LEN],
                        remote: [4; DIGEST_LEN],
                    },
                )),
                is_complete: true,
                ..Default::default()
            },
        );
        let (level, secrets) = accumulated.secrets.expect("present");
        assert_eq!(level, EncryptionLevel::OneRtt);
        assert_eq!(secrets.local, [3; DIGEST_LEN]);
        assert!(accumulated.is_complete);
    }
}
