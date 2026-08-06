//! WebTransport セッションの結合テスト。
//!
//! ループバックの UDP ソケット越しに、実際のワイヤフォーマットで次の流れをたどる。
//!
//! 1. 制御ストリームで SETTINGS を交換する。
//! 2. 拡張 CONNECT でセッションを開く。
//! 3. データグラムとストリームでアプリケーションデータをやり取りする。
//! 4. CLOSE_WEBTRANSPORT_SESSION カプセルで閉じる。
//!
//! TLS 1.3 ハンドシェイクは未実装のため、鍵は両側であらかじめ共有しておく。ここで
//! 検証されるのは、鍵が揃った後の QUIC パケット保護から WebTransport のセマンティクス
//! までの全経路。

use rustport::application::ports::sockets::DatagramSocket;
use rustport::application::use_cases::open_sessions::{PeerCapabilities, read_peer_capabilities};
use rustport::domain::values::connection_ids::ConnectionId;
use rustport::domain::values::stream_ids::{StreamDirection, StreamId};
use rustport::infrastructure::codecs::buffers::{Reader, Writer};
use rustport::infrastructure::codecs::capsules::{Capsule, decode_capsule};
use rustport::infrastructure::codecs::frames::{Frame, StreamFrame};
use rustport::infrastructure::codecs::http3_frames::{
    Http3Frame, decode_http3_frame, decode_web_transport_stream_header, encode_http3_frame,
};
use rustport::infrastructure::codecs::qpack::{
    encode_indexed_field, encode_section_prefix, static_indexes,
};
use rustport::infrastructure::crypto::aeads::AeadAlgorithm;
use rustport::infrastructure::crypto::packet_keys::{PacketKeys, derive_initial_secrets};
use rustport::infrastructure::sockets::UdpDatagramSocket;
use rustport::presentation::endpoints::Endpoint;
use rustport::{Session, SessionConfig};
use std::net::SocketAddr;

/// テストで使う共有のコネクション ID。実運用では乱数で生成する。
const SHARED_CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// 向かい合う 2 つのエンドポイントを作る。
fn open_endpoint_pair() -> (Endpoint<UdpDatagramSocket>, Endpoint<UdpDatagramSocket>) {
    let any: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
    let client_socket = UdpDatagramSocket::bind(any).expect("bind");
    let server_socket = UdpDatagramSocket::bind(any).expect("bind");
    let client_address = client_socket.read_local_address().expect("bound");
    let server_address = server_socket.read_local_address().expect("bound");

    let secrets = derive_initial_secrets(&SHARED_CONNECTION_ID).expect("valid labels");
    let client_keys =
        PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels");
    let server_keys =
        PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.server).expect("valid labels");

    let client_id = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("valid length");
    let server_id = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("valid length");

    let client = Endpoint::new(
        client_socket,
        server_address,
        client_id,
        server_id,
        client_keys.clone(),
        server_keys.clone(),
    );
    let server = Endpoint::new(
        server_socket,
        client_address,
        server_id,
        client_id,
        server_keys,
        client_keys,
    );
    (client, server)
}

/// 1 本のストリームに載せたバイト列を 1 パケットとして送る。
fn send_on_stream(
    endpoint: &mut Endpoint<UdpDatagramSocket>,
    stream_id: StreamId,
    offset: u64,
    data: &[u8],
    fin: bool,
) {
    let frames = [Frame::Stream(StreamFrame { stream_id, offset, data, fin })];
    endpoint.send_application(&frames).expect("sent");
}

/// 1 パケット受け取り、先頭の STREAM フレームの中身を取り出す。
fn receive_stream_data(
    endpoint: &mut Endpoint<UdpDatagramSocket>,
    buffer: &mut [u8],
) -> (StreamId, Vec<u8>) {
    let opened = endpoint.receive_packet(buffer).expect("valid packet");
    let payload = opened.peek_payload(buffer);
    for frame in rustport::infrastructure::codecs::frames::FrameIterator::new(payload) {
        if let Frame::Stream(stream) = frame.expect("valid frame") {
            return (stream.stream_id, stream.data.to_vec());
        }
    }
    panic!("no STREAM frame in packet");
}

/// 1 パケット受け取り、先頭の DATAGRAM フレームの中身を取り出す。
fn receive_datagram_payload(
    endpoint: &mut Endpoint<UdpDatagramSocket>,
    buffer: &mut [u8],
) -> Vec<u8> {
    let opened = endpoint.receive_packet(buffer).expect("valid packet");
    let payload = opened.peek_payload(buffer);
    for frame in rustport::infrastructure::codecs::frames::FrameIterator::new(payload) {
        if let Frame::Datagram { data } = frame.expect("valid frame") {
            return data.to_vec();
        }
    }
    panic!("no DATAGRAM frame in packet");
}

/// サーバ側が返す SETTINGS を組み立てる。
fn build_server_settings(scratch: &mut [u8]) -> usize {
    let mut writer = Writer::new(scratch);
    Session::write_settings(&SessionConfig::new("example.com:4433", "/"), &mut writer)
        .expect("room");
    writer.to_position()
}

/// サーバ側が返す 200 応答の HEADERS フレームを組み立てる。
fn build_server_response(scratch: &mut [u8]) -> usize {
    let mut block = [0u8; 32];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer).expect("room");
    encode_indexed_field(static_indexes::STATUS_200, &mut block_writer).expect("room");
    let block_len = block_writer.to_position();

    let mut writer = Writer::new(scratch);
    encode_http3_frame(&Http3Frame::Headers { block: &block[..block_len] }, &mut writer)
        .expect("room");
    writer.to_position()
}

#[test]
fn opens_a_session_and_exchanges_a_datagram() {
    let (mut client, mut server) = open_endpoint_pair();
    let config = SessionConfig::new("example.com:4433", "/echo").with_origin("https://example.com");

    // --- 1. クライアントが制御ストリームで SETTINGS を送る ---
    let control_stream =
        StreamId::try_from_parts(rustport::domain::values::stream_ids::StreamInitiator::Client, StreamDirection::Unidirectional, 0)
            .expect("in range");
    let mut settings = [0u8; 128];
    let mut settings_writer = Writer::new(&mut settings);
    Session::write_settings(&config, &mut settings_writer).expect("room");
    let settings_len = settings_writer.to_position();
    send_on_stream(&mut client, control_stream, 0, &settings[..settings_len], false);

    let mut buffer = [0u8; 2048];
    let (received_stream, received) = receive_stream_data(&mut server, &mut buffer);
    assert_eq!(received_stream, control_stream);

    let mut reader = Reader::new(&received);
    let Http3Frame::Settings { entries } = decode_http3_frame(&mut reader).expect("valid frame")
    else {
        panic!("expected SETTINGS");
    };
    let client_capabilities = read_peer_capabilities(entries).expect("valid settings");
    assert!(client_capabilities.supports_web_transport());
    assert!(client_capabilities.accepts_datagrams);

    // --- 2. サーバが SETTINGS を返す ---
    let server_control =
        StreamId::try_from_parts(rustport::domain::values::stream_ids::StreamInitiator::Server, StreamDirection::Unidirectional, 0)
            .expect("in range");
    let mut server_settings = [0u8; 128];
    let server_settings_len = build_server_settings(&mut server_settings);
    send_on_stream(&mut server, server_control, 0, &server_settings[..server_settings_len], false);

    let (_, received) = receive_stream_data(&mut client, &mut buffer);
    let mut reader = Reader::new(&received);
    let Http3Frame::Settings { entries } = decode_http3_frame(&mut reader).expect("valid frame")
    else {
        panic!("expected SETTINGS");
    };
    let server_capabilities = read_peer_capabilities(entries).expect("valid settings");
    assert!(server_capabilities.supports_web_transport());

    // --- 3. クライアントが拡張 CONNECT を送る ---
    let connect_stream = StreamId::try_from_u64(0).expect("in range");
    let mut session =
        Session::begin(connect_stream, server_capabilities, 65_535).expect("client bidi");
    assert_eq!(session.to_id().to_stream_id(), connect_stream);

    let mut request = [0u8; 512];
    let mut request_writer = Writer::new(&mut request);
    Session::write_connect(&config, &mut request_writer).expect("room");
    let request_len = request_writer.to_position();
    send_on_stream(&mut client, connect_stream, 0, &request[..request_len], false);

    let (received_stream, received) = receive_stream_data(&mut server, &mut buffer);
    assert_eq!(received_stream, connect_stream);
    let mut reader = Reader::new(&received);
    assert!(matches!(
        decode_http3_frame(&mut reader).expect("valid frame"),
        Http3Frame::Headers { .. }
    ));

    // --- 4. サーバが 200 を返し、セッションが確立する ---
    let mut response = [0u8; 128];
    let response_len = build_server_response(&mut response);
    send_on_stream(&mut server, connect_stream, 0, &response[..response_len], false);

    let (_, received) = receive_stream_data(&mut client, &mut buffer);
    let mut reader = Reader::new(&received);
    let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
    else {
        panic!("expected HEADERS");
    };
    session.record_response(block).expect("2xx");
    assert!(session.is_ready());
    assert!(session.accepts_datagrams());

    // --- 5. データグラムを 1 通送る ---
    let mut datagram = [0u8; 256];
    let datagram_len = session.write_datagram(b"hello webtransport", &mut datagram).expect("room");
    client
        .send_application(&[Frame::Datagram { data: &datagram[..datagram_len] }])
        .expect("sent");

    let delivered = receive_datagram_payload(&mut server, &mut buffer);
    let application_data = session.read_datagram(&delivered).expect("valid").expect("same session");
    assert_eq!(application_data, b"hello webtransport");
}

#[test]
fn multiplexes_a_stream_onto_an_established_session() {
    let (mut client, mut server) = open_endpoint_pair();
    let mut session = establish_session();

    // WebTransport のストリームは、見出し (信号値 + セッション ID) の後ろに
    // アプリケーションデータが続く。
    let data_stream = StreamId::try_from_u64(4).expect("in range");
    let mut framed = [0u8; 128];
    let mut writer = Writer::new(&mut framed);
    session.write_stream_header(StreamDirection::Bidirectional, &mut writer).expect("room");
    writer.write_bytes(b"stream body").expect("room");
    let framed_len = writer.to_position();

    session.attach_stream(data_stream).expect("ready");
    send_on_stream(&mut client, data_stream, 0, &framed[..framed_len], true);

    let mut buffer = [0u8; 2048];
    let (received_stream, received) = receive_stream_data(&mut server, &mut buffer);
    assert_eq!(received_stream, data_stream);

    let mut reader = Reader::new(&received);
    let session_id = decode_web_transport_stream_header(&mut reader)
        .expect("valid header")
        .expect("web transport stream");
    assert_eq!(session_id, session.to_id());
    assert_eq!(reader.peek_remaining(), b"stream body");
    assert_eq!(session.count_streams(), 1);
}

#[test]
fn closes_a_session_with_a_capsule() {
    let (mut client, mut server) = open_endpoint_pair();
    let mut session = establish_session();
    let connect_stream = session.to_id().to_stream_id();

    let mut capsule = [0u8; 128];
    let mut writer = Writer::new(&mut capsule);
    session.write_close(7, "done", &mut writer).expect("room");
    let capsule_len = writer.to_position();
    send_on_stream(&mut client, connect_stream, 0, &capsule[..capsule_len], true);

    let mut buffer = [0u8; 2048];
    let (received_stream, received) = receive_stream_data(&mut server, &mut buffer);
    assert_eq!(received_stream, connect_stream);

    let mut reader = Reader::new(&received);
    let Capsule::CloseSession(close) = decode_capsule(&mut reader).expect("valid capsule") else {
        panic!("expected CLOSE_WEBTRANSPORT_SESSION");
    };
    assert_eq!(close.error_code, 7);
    assert_eq!(close.reason, "done");

    session.finish();
    assert!(session.to_state().is_terminal());
}

/// SETTINGS 交換済み・CONNECT 成功済みのセッションを直接組み立てる。
fn establish_session() -> Session {
    let capabilities = PeerCapabilities {
        accepts_extended_connect: true,
        accepts_datagrams: true,
        max_sessions: 1,
    };
    let connect_stream = StreamId::try_from_u64(0).expect("in range");
    let mut session =
        Session::begin(connect_stream, capabilities, 65_535).expect("client bidi");

    let mut block = [0u8; 32];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer).expect("room");
    encode_indexed_field(static_indexes::STATUS_200, &mut block_writer).expect("room");
    let block_len = block_writer.to_position();
    session.record_response(&block[..block_len]).expect("2xx");
    session
}
