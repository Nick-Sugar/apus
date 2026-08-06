//! TLS 1.3 クライアントハンドシェイクの結合テスト。
//!
//! テスト内に最小限のサーバ側を実装し、実際のワイヤフォーマットで 1 往復させる。
//! 両者が独立に鍵スケジュールを回し、同じ秘密に到達することと、互いの Finished を
//! 検証できることを確かめる。
//!
//! 署名生成が未実装のため CertificateVerify の署名はダミーで、クライアント側の
//! 検証方針も何も確かめない。検証されるのは鍵スケジュール、トランスクリプト、
//! メッセージの並び、Finished の相互検証。

use rustport::application::ports::entropies::{EntropySource, SeededEntropy};
use rustport::application::ports::handshakes::{
    CryptoHandshake, EncryptionLevel, HandshakeSecrets,
};
use rustport::domain::errors::{CodecError, Result};
use rustport::domain::values::transport_parameters::TransportParameters;
use rustport::infrastructure::codecs::buffers::{Reader, Writer};
use rustport::infrastructure::codecs::transport_parameters::encode_transport_parameters;
use rustport::infrastructure::crypto::curves::{compute_public_key, compute_shared_secret};
use rustport::infrastructure::crypto::hashes::DIGEST_LEN;
use rustport::infrastructure::tls::extensions::{
    self, ExtensionIterator, VERSION_TLS12, VERSION_TLS13, X25519_KEY_LEN, extension_types,
    find_extension, read_server_key_share,
};
use rustport::infrastructure::tls::key_schedules::{
    KeySchedule, LABEL_CLIENT_APPLICATION, LABEL_CLIENT_HANDSHAKE, LABEL_SERVER_APPLICATION,
    LABEL_SERVER_HANDSHAKE, compute_verify_data,
};
use rustport::infrastructure::tls::messages::{
    CertificateChain, MessageIterator, RANDOM_LEN, cipher_suites, handshake_types,
    write_finished, write_handshake_message, write_u8_prefixed,
};
use rustport::infrastructure::tls::transcripts::Transcript;
use rustport::infrastructure::tls::verifiers::ServerVerifier;
use rustport::infrastructure::tls::{ClientConfig, ClientHandshake};

/// 何も検証しないテスト用の方針。実運用では絶対に使わない。
struct AcceptAnything;

impl ServerVerifier for AcceptAnything {
    fn verify_certificate_chain(
        &self,
        _server_name: &str,
        _chain: &CertificateChain<'_>,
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

/// テスト用の最小サーバ。クライアントと同じ鍵スケジュールを独立に回す。
struct TestServer {
    private_key: [u8; 32],
    public_key: [u8; 32],
    random: [u8; RANDOM_LEN],
    transcript: Transcript,
    schedule: KeySchedule,
    client_handshake_secret: [u8; DIGEST_LEN],
    server_handshake_secret: [u8; DIGEST_LEN],
}

impl TestServer {
    /// 鍵ペアと乱数を用意する。
    fn start(entropy: &mut impl EntropySource) -> Self {
        let mut private_key = [0u8; 32];
        let mut random = [0u8; RANDOM_LEN];
        entropy.fill_bytes(&mut private_key);
        entropy.fill_bytes(&mut random);
        Self {
            public_key: compute_public_key(&private_key),
            private_key,
            random,
            transcript: Transcript::new(),
            schedule: KeySchedule::start(),
            client_handshake_secret: [0; DIGEST_LEN],
            server_handshake_secret: [0; DIGEST_LEN],
        }
    }

    /// ClientHello を取り込み、ServerHello を返す。
    fn answer_client_hello(&mut self, client_hello: &[u8], destination: &mut [u8]) -> usize {
        let message = MessageIterator::new(client_hello).next().expect("complete ClientHello");
        assert_eq!(message.message_type, handshake_types::CLIENT_HELLO);
        let (session_id, client_public_key) = read_client_hello(message.body);
        self.transcript.absorb(message.raw);

        let written = self.write_server_hello(&session_id, destination);
        self.transcript.absorb(&destination[..written]);

        let shared = compute_shared_secret(&self.private_key, &client_public_key)
            .expect("non-degenerate");
        let transcript_hash = self.transcript.compute_hash();
        self.schedule.absorb_shared_secret(&shared).expect("valid label");
        self.client_handshake_secret =
            self.schedule.derive_secret(LABEL_CLIENT_HANDSHAKE, &transcript_hash).expect("valid");
        self.server_handshake_secret =
            self.schedule.derive_secret(LABEL_SERVER_HANDSHAKE, &transcript_hash).expect("valid");
        written
    }

    /// ServerHello を書き出す。
    fn write_server_hello(&self, session_id: &[u8], destination: &mut [u8]) -> usize {
        let mut writer = Writer::new(destination);
        write_handshake_message(&mut writer, handshake_types::SERVER_HELLO, |body| {
            body.write_u16(VERSION_TLS12)?;
            body.write_bytes(&self.random)?;
            write_u8_prefixed(body, session_id)?;
            body.write_u16(cipher_suites::TLS_AES_128_GCM_SHA256)?;
            body.write_u8(0)?;
            let position = extensions::reserve_length(body)?;
            write_selected_version(body)?;
            write_server_key_share(&self.public_key, body)?;
            extensions::backfill_length(body, position)
        })
        .expect("room");
        writer.to_position()
    }

    /// EncryptedExtensions から Finished までをまとめて書き出す。
    fn write_server_flight(&mut self, destination: &mut [u8]) -> usize {
        let mut writer = Writer::new(destination);
        let start = writer.to_position();

        write_encrypted_extensions(&mut writer);
        write_certificate(&mut writer);
        write_certificate_verify(&mut writer);
        let before_finished = writer.to_position();
        self.transcript.absorb(&destination[start..before_finished]);

        let verify_data =
            compute_verify_data(&self.server_handshake_secret, &self.transcript.compute_hash())
                .expect("valid");
        let mut finished_writer = Writer::new(&mut destination[before_finished..]);
        write_finished(&verify_data, &mut finished_writer).expect("room");
        let finished_len = finished_writer.to_position();
        self.transcript
            .absorb(&destination[before_finished..before_finished + finished_len]);
        before_finished + finished_len
    }

    /// サーバ Finished までのトランスクリプトからアプリケーション秘密を導出する。
    fn derive_application_secrets(&mut self) -> ([u8; DIGEST_LEN], [u8; DIGEST_LEN]) {
        let transcript_hash = self.transcript.compute_hash();
        self.schedule.absorb_empty().expect("valid label");
        (
            self.schedule.derive_secret(LABEL_CLIENT_APPLICATION, &transcript_hash).expect("valid"),
            self.schedule.derive_secret(LABEL_SERVER_APPLICATION, &transcript_hash).expect("valid"),
        )
    }

    /// クライアントの Finished を検証する。
    fn verify_client_finished(&self, client_finished: &[u8]) -> bool {
        let message = MessageIterator::new(client_finished).next().expect("complete Finished");
        assert_eq!(message.message_type, handshake_types::FINISHED);
        // 期待値はサーバ Finished までのトランスクリプトから計算する。
        let expected =
            compute_verify_data(&self.client_handshake_secret, &self.transcript.compute_hash())
                .expect("valid");
        message.body == expected
    }
}

/// ServerHello の supported_versions を書く。
fn write_selected_version(writer: &mut Writer<'_>) -> core::result::Result<(), CodecError> {
    writer.write_u16(extension_types::SUPPORTED_VERSIONS)?;
    let position = extensions::reserve_length(writer)?;
    writer.write_u16(VERSION_TLS13)?;
    extensions::backfill_length(writer, position)
}

/// ServerHello の key_share を書く。リスト長を持たない単一エントリ形式。
fn write_server_key_share(
    public_key: &[u8; X25519_KEY_LEN],
    writer: &mut Writer<'_>,
) -> core::result::Result<(), CodecError> {
    writer.write_u16(extension_types::KEY_SHARE)?;
    let position = extensions::reserve_length(writer)?;
    writer.write_u16(extensions::named_groups::X25519)?;
    let key_position = extensions::reserve_length(writer)?;
    writer.write_bytes(public_key)?;
    extensions::backfill_length(writer, key_position)?;
    extensions::backfill_length(writer, position)
}

/// EncryptedExtensions を書く。QUIC トランスポートパラメータだけを載せる。
fn write_encrypted_extensions(writer: &mut Writer<'_>) {
    let mut encoded = [0u8; 256];
    let mut parameter_writer = Writer::new(&mut encoded);
    encode_transport_parameters(
        &TransportParameters::new_for_web_transport(),
        &mut parameter_writer,
    )
    .expect("room");
    let parameters_len = parameter_writer.to_position();

    write_handshake_message(writer, handshake_types::ENCRYPTED_EXTENSIONS, |body| {
        let position = extensions::reserve_length(body)?;
        extensions::write_quic_transport_parameters(&encoded[..parameters_len], body)?;
        extensions::backfill_length(body, position)
    })
    .expect("room");
}

/// ダミーの証明書チェーンを 1 通だけ載せた Certificate を書く。
fn write_certificate(writer: &mut Writer<'_>) {
    const LEAF: &[u8] = b"not a real certificate";
    write_handshake_message(writer, handshake_types::CERTIFICATE, |body| {
        body.write_u8(0)?;
        body.write_u24((3 + LEAF.len() + 2) as u32)?;
        body.write_u24(LEAF.len() as u32)?;
        body.write_bytes(LEAF)?;
        body.write_u16(0)
    })
    .expect("room");
}

/// ダミー署名を載せた CertificateVerify を書く。
fn write_certificate_verify(writer: &mut Writer<'_>) {
    write_handshake_message(writer, handshake_types::CERTIFICATE_VERIFY, |body| {
        body.write_u16(extensions::signature_schemes::ECDSA_SECP256R1_SHA256)?;
        body.write_u16(8)?;
        body.write_bytes(&[0xaa; 8])
    })
    .expect("room");
}

/// ClientHello からセッション ID と X25519 公開鍵を取り出す。
fn read_client_hello(body: &[u8]) -> (Vec<u8>, [u8; X25519_KEY_LEN]) {
    let mut reader = Reader::new(body);
    reader.skip(2 + RANDOM_LEN).expect("version and random");
    let session_len = usize::from(reader.read_u8().expect("length"));
    let session_id = reader.read_bytes(session_len).expect("session id").to_vec();
    let suites_len = usize::from(reader.read_u16().expect("length"));
    reader.skip(suites_len).expect("cipher suites");
    let compression_len = usize::from(reader.read_u8().expect("length"));
    reader.skip(compression_len).expect("compression methods");

    let list = ExtensionIterator::new(&mut reader).expect("extension list");
    let share = find_extension(list, extension_types::KEY_SHARE)
        .expect("valid")
        .expect("key_share present");
    // クライアント形式はリスト。先頭 2 バイトの全体長を飛ばして 1 件目を読む。
    let (group, key) = read_server_key_share(&share[2..]).expect("valid entry");
    assert_eq!(group, extensions::named_groups::X25519);

    let mut public_key = [0u8; X25519_KEY_LEN];
    public_key.copy_from_slice(key);
    (session_id, public_key)
}

#[test]
fn completes_a_full_client_handshake_against_a_test_server() {
    let mut client_entropy = SeededEntropy::new(0xc11e_0000);
    let mut server_entropy = SeededEntropy::new(0x5e12_0000);
    let config = ClientConfig::new_for_http3("example.com");
    let mut client =
        ClientHandshake::start(&config, AcceptAnything, &mut client_entropy).expect("valid name");
    let mut server = TestServer::start(&mut server_entropy);

    // --- ClientHello ---
    let mut client_hello = [0u8; 2048];
    let hello_len = client
        .write_handshake_data(EncryptionLevel::Initial, &mut client_hello)
        .expect("room");
    assert!(hello_len > 0);

    // --- ServerHello ---
    let mut server_hello = [0u8; 512];
    let server_hello_len = server.answer_client_hello(&client_hello[..hello_len], &mut server_hello);

    let progress = client
        .read_handshake_data(EncryptionLevel::Initial, &server_hello[..server_hello_len])
        .expect("valid ServerHello");
    let (level, secrets) = progress.secrets.expect("handshake keys");
    assert_eq!(level, EncryptionLevel::Handshake);

    // 両者が独立に導出した握手秘密が一致する = 鍵交換とトランスクリプトが一致している。
    assert_eq!(secrets.local, server.client_handshake_secret);
    assert_eq!(secrets.remote, server.server_handshake_secret);

    // --- EncryptedExtensions / Certificate / CertificateVerify / Finished ---
    let mut flight = [0u8; 2048];
    let flight_len = server.write_server_flight(&mut flight);
    let (expected_client_app, expected_server_app) = server.derive_application_secrets();

    let progress = client
        .read_handshake_data(EncryptionLevel::Handshake, &flight[..flight_len])
        .expect("valid server flight");
    assert!(progress.is_complete);
    assert!(progress.peer_parameters.is_some());

    let (level, secrets) = progress.secrets.expect("application keys");
    assert_eq!(level, EncryptionLevel::OneRtt);
    assert_eq!(secrets.local, expected_client_app);
    assert_eq!(secrets.remote, expected_server_app);

    // --- クライアントの Finished ---
    let mut client_finished = [0u8; 128];
    let finished_len = client
        .write_handshake_data(EncryptionLevel::Handshake, &mut client_finished)
        .expect("room");
    assert!(finished_len > 0);
    assert!(server.verify_client_finished(&client_finished[..finished_len]));
    assert!(client.is_complete());
}

#[test]
fn reassembles_a_server_flight_delivered_in_small_pieces() {
    let mut client_entropy = SeededEntropy::new(1);
    let mut server_entropy = SeededEntropy::new(2);
    let config = ClientConfig::new_for_http3("example.com");
    let mut client =
        ClientHandshake::start(&config, AcceptAnything, &mut client_entropy).expect("valid name");
    let mut server = TestServer::start(&mut server_entropy);

    let mut client_hello = [0u8; 2048];
    let hello_len = client
        .write_handshake_data(EncryptionLevel::Initial, &mut client_hello)
        .expect("room");
    let mut server_hello = [0u8; 512];
    let server_hello_len = server.answer_client_hello(&client_hello[..hello_len], &mut server_hello);

    // ServerHello を 7 バイトずつ刻んで渡しても、揃った時点で処理される。
    let mut secrets: Option<HandshakeSecrets> = None;
    for chunk in server_hello[..server_hello_len].chunks(7) {
        let progress =
            client.read_handshake_data(EncryptionLevel::Initial, chunk).expect("buffered");
        if let Some((_, found)) = progress.secrets {
            secrets = Some(found);
        }
    }
    let secrets = secrets.expect("handshake keys once the message completed");
    assert_eq!(secrets.local, server.client_handshake_secret);

    // 残りのフライトも刻んで渡す。
    let mut flight = [0u8; 2048];
    let flight_len = server.write_server_flight(&mut flight);
    let (expected_client_app, _) = server.derive_application_secrets();

    let mut application_secrets = None;
    for chunk in flight[..flight_len].chunks(13) {
        let progress =
            client.read_handshake_data(EncryptionLevel::Handshake, chunk).expect("buffered");
        if let Some((EncryptionLevel::OneRtt, found)) = progress.secrets {
            application_secrets = Some(found);
        }
    }
    assert_eq!(application_secrets.expect("application keys").local, expected_client_app);
}

#[test]
fn rejects_a_server_finished_computed_from_the_wrong_secret() {
    let mut client_entropy = SeededEntropy::new(3);
    let mut server_entropy = SeededEntropy::new(4);
    let config = ClientConfig::new_for_http3("example.com");
    let mut client =
        ClientHandshake::start(&config, AcceptAnything, &mut client_entropy).expect("valid name");
    let mut server = TestServer::start(&mut server_entropy);

    let mut client_hello = [0u8; 2048];
    let hello_len = client
        .write_handshake_data(EncryptionLevel::Initial, &mut client_hello)
        .expect("room");
    let mut server_hello = [0u8; 512];
    let server_hello_len = server.answer_client_hello(&client_hello[..hello_len], &mut server_hello);
    client
        .read_handshake_data(EncryptionLevel::Initial, &server_hello[..server_hello_len])
        .expect("valid ServerHello");

    let mut flight = [0u8; 2048];
    let flight_len = server.write_server_flight(&mut flight);
    // Finished の verify_data 末尾を 1 ビット反転させる。
    flight[flight_len - 1] ^= 0x01;

    let result = client.read_handshake_data(EncryptionLevel::Handshake, &flight[..flight_len]);
    assert!(result.is_err(), "a tampered Finished must not be accepted");
}
