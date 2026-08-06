//! QUIC エンドポイント。UDP ソケットとパケット保護鍵を束ねる。
//!
//! フレーム列を渡せば保護済みパケットとして送り、受信したパケットは保護を外して
//! フレーム列として返す。パケット番号の採番もここが持つ。

use crate::application::ports::sockets::DatagramSocket;
use crate::application::use_cases::protect_packets::{
    protect_long_packet, protect_short_packet,
};
use crate::application::use_cases::unprotect_packets::{UnprotectedPacket, unprotect_packet};
use crate::domain::errors::{Error, Result};
use crate::domain::values::connection_ids::ConnectionId;
use crate::domain::values::packet_numbers::PacketNumber;
use crate::infrastructure::codecs::frames::{Frame, FrameIterator};
use crate::infrastructure::codecs::packets::{LongHeaderFields, PacketType, VERSION_1};
use crate::infrastructure::crypto::packet_keys::PacketKeys;
use core::time::Duration;
use std::net::SocketAddr;

/// 送信バッファの大きさ。IPv6 の最小 MTU からヘッダ分を引いた値を上限とする。
pub const MAX_DATAGRAM_LEN: usize = 1350;

/// クライアントの Initial パケットが満たすべき最小サイズ (RFC 9000 §14.1)。
pub const MIN_INITIAL_LEN: usize = 1200;

/// 1 本の QUIC コネクションに対応するエンドポイント。
///
/// 送信バッファを内部に固定長で持つ。ヒープは使わない。
#[derive(Debug)]
pub struct Endpoint<S: DatagramSocket> {
    socket: S,
    peer: SocketAddr,
    local_connection_id: ConnectionId,
    remote_connection_id: ConnectionId,
    send_keys: PacketKeys,
    receive_keys: PacketKeys,
    next_packet_number: PacketNumber,
    largest_acknowledged: Option<PacketNumber>,
    send_buffer: [u8; MAX_DATAGRAM_LEN],
}

impl<S: DatagramSocket> Endpoint<S> {
    /// ソケットと鍵を束ねてエンドポイントを作る。
    pub fn new(
        socket: S,
        peer: SocketAddr,
        local_connection_id: ConnectionId,
        remote_connection_id: ConnectionId,
        send_keys: PacketKeys,
        receive_keys: PacketKeys,
    ) -> Self {
        Self {
            socket,
            peer,
            local_connection_id,
            remote_connection_id,
            send_keys,
            receive_keys,
            next_packet_number: PacketNumber::ZERO,
            largest_acknowledged: None,
            send_buffer: [0; MAX_DATAGRAM_LEN],
        }
    }

    /// 相手のアドレスを返す。
    pub const fn to_peer(&self) -> SocketAddr {
        self.peer
    }

    /// 自分のコネクション ID を返す。
    pub const fn to_local_connection_id(&self) -> ConnectionId {
        self.local_connection_id
    }

    /// 次に使うパケット番号を返す。
    pub const fn to_next_packet_number(&self) -> PacketNumber {
        self.next_packet_number
    }

    /// 送受信の鍵を差し替える。ハンドシェイクの段階が進んだときに呼ぶ。
    pub fn adopt_keys(&mut self, send_keys: PacketKeys, receive_keys: PacketKeys) {
        self.send_keys = send_keys;
        self.receive_keys = receive_keys;
        self.next_packet_number = PacketNumber::ZERO;
        self.largest_acknowledged = None;
    }

    /// 受信のブロック時間上限を設定する。
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    /// Initial パケットとしてフレーム列を送る。
    ///
    /// クライアントの Initial は [`MIN_INITIAL_LEN`] まで自動でパディングされる。
    pub fn send_initial(&mut self, frames: &[Frame<'_>], token: &[u8]) -> Result<usize> {
        let fields = LongHeaderFields {
            packet_type: PacketType::Initial,
            version: VERSION_1,
            destination_connection_id: self.remote_connection_id,
            source_connection_id: self.local_connection_id,
            token,
        };
        self.send_long(&fields, frames, Some(MIN_INITIAL_LEN))
    }

    /// Handshake パケットとしてフレーム列を送る。
    pub fn send_handshake(&mut self, frames: &[Frame<'_>]) -> Result<usize> {
        let fields = LongHeaderFields {
            packet_type: PacketType::Handshake,
            version: VERSION_1,
            destination_connection_id: self.remote_connection_id,
            source_connection_id: self.local_connection_id,
            token: &[],
        };
        self.send_long(&fields, frames, None)
    }

    /// 1-RTT パケットとしてフレーム列を送る。
    pub fn send_application(&mut self, frames: &[Frame<'_>]) -> Result<usize> {
        let packet_number = self.reserve_packet_number()?;
        let written = protect_short_packet(
            &self.remote_connection_id,
            false,
            &self.send_keys,
            packet_number,
            self.largest_acknowledged,
            frames,
            &mut self.send_buffer,
        )?;
        self.socket.send_to(&self.send_buffer[..written], self.peer)
    }

    /// Long ヘッダのパケットを組み立てて送る。
    fn send_long(
        &mut self,
        fields: &LongHeaderFields<'_>,
        frames: &[Frame<'_>],
        pad_to: Option<usize>,
    ) -> Result<usize> {
        let packet_number = self.reserve_packet_number()?;
        let written = protect_long_packet(
            fields,
            &self.send_keys,
            packet_number,
            self.largest_acknowledged,
            frames,
            pad_to,
            &mut self.send_buffer,
        )?;
        self.socket.send_to(&self.send_buffer[..written], self.peer)
    }

    /// 次のパケット番号を確保する。
    fn reserve_packet_number(&mut self) -> Result<PacketNumber> {
        let reserved = self.next_packet_number;
        self.next_packet_number = reserved.try_to_next().ok_or(Error::Closed)?;
        Ok(reserved)
    }

    /// データグラムを 1 通受け取り、保護を外す。
    ///
    /// `buffer` は呼び出し側が用意する。復号は `buffer` の中で行われるため、返った
    /// [`UnprotectedPacket`] は同じ `buffer` を指す。
    pub fn receive_packet(&mut self, buffer: &mut [u8]) -> Result<UnprotectedPacket> {
        let (len, source) = self.socket.receive_from(buffer)?;
        if source != self.peer {
            // 経路検証を経ていない送信元からのパケットは捨てる (RFC 9000 §9)。
            return Err(Error::WouldBlock);
        }
        let opened = unprotect_packet(
            &self.receive_keys,
            &mut buffer[..len],
            self.local_connection_id.measure_len(),
            self.largest_acknowledged,
        )?;
        self.record_received(opened.packet_number);
        Ok(opened)
    }

    /// 受信したパケット番号を記録し、パケット番号復元の基準を更新する。
    fn record_received(&mut self, packet_number: PacketNumber) {
        self.largest_acknowledged = Some(match self.largest_acknowledged {
            Some(largest) => largest.max(packet_number),
            None => packet_number,
        });
    }

    /// 受信したパケットのフレームを走査する。
    pub fn iterate_frames<'a>(
        packet: &'a [u8],
        opened: &UnprotectedPacket,
    ) -> FrameIterator<'a> {
        FrameIterator::new(opened.peek_payload(packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::crypto::aeads::AeadAlgorithm;
    use crate::infrastructure::crypto::packet_keys::derive_initial_secrets;
    use crate::infrastructure::sockets::UdpDatagramSocket;

    const SAMPLE_CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    /// クライアント方向とサーバ方向の鍵を作る。
    fn make_key_pair() -> (PacketKeys, PacketKeys) {
        let secrets = derive_initial_secrets(&SAMPLE_CONNECTION_ID).expect("valid labels");
        (
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.client).expect("valid labels"),
            PacketKeys::derive(AeadAlgorithm::Aes128Gcm, &secrets.server).expect("valid labels"),
        )
    }

    fn make_connection_id(bytes: &[u8]) -> ConnectionId {
        ConnectionId::try_from_slice(bytes).expect("valid length")
    }

    /// ループバック上で向かい合う 2 つのエンドポイントを作る。
    fn make_pair() -> (Endpoint<UdpDatagramSocket>, Endpoint<UdpDatagramSocket>) {
        let any: SocketAddr = "127.0.0.1:0".parse().expect("valid literal");
        let client_socket = UdpDatagramSocket::bind(any).expect("bind");
        let server_socket = UdpDatagramSocket::bind(any).expect("bind");
        let client_address = client_socket.read_local_address().expect("bound");
        let server_address = server_socket.read_local_address().expect("bound");

        let (client_keys, server_keys) = make_key_pair();
        let client_id = make_connection_id(&[1, 2, 3, 4]);
        let server_id = make_connection_id(&[5, 6, 7, 8]);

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

    #[test]
    fn carries_an_initial_packet_across_a_real_socket() {
        let (mut client, mut server) = make_pair();
        let frames = [Frame::Crypto { offset: 0, data: b"client hello" }];
        let sent = client.send_initial(&frames, &[]).expect("sent");
        assert_eq!(sent, MIN_INITIAL_LEN);

        let mut buffer = [0u8; 2048];
        let opened = server.receive_packet(&mut buffer).expect("valid packet");
        assert_eq!(opened.packet_number, PacketNumber::ZERO);

        let decoded: Vec<Frame<'_>> =
            Endpoint::<UdpDatagramSocket>::iterate_frames(&buffer, &opened)
                .map(|frame| frame.expect("valid frame"))
                .collect();
        assert_eq!(decoded[0], frames[0]);
    }

    #[test]
    fn carries_an_application_packet_across_a_real_socket() {
        let (mut client, mut server) = make_pair();
        let frames = [Frame::Datagram { data: b"webtransport payload" }];
        client.send_application(&frames).expect("sent");

        let mut buffer = [0u8; 2048];
        let opened = server.receive_packet(&mut buffer).expect("valid packet");
        let decoded: Vec<Frame<'_>> =
            Endpoint::<UdpDatagramSocket>::iterate_frames(&buffer, &opened)
                .map(|frame| frame.expect("valid frame"))
                .collect();
        assert_eq!(decoded[0], frames[0]);
    }

    #[test]
    fn numbers_successive_packets_in_order() {
        let (mut client, mut server) = make_pair();
        for expected in 0..3u64 {
            client.send_application(&[Frame::Ping]).expect("sent");
            let mut buffer = [0u8; 2048];
            let opened = server.receive_packet(&mut buffer).expect("valid packet");
            assert_eq!(opened.packet_number.to_u64(), expected);
        }
    }

    #[test]
    fn resets_the_packet_number_when_keys_change() {
        let (mut client, _) = make_pair();
        client.send_application(&[Frame::Ping]).expect("sent");
        assert_eq!(client.to_next_packet_number().to_u64(), 1);

        let (send_keys, receive_keys) = make_key_pair();
        client.adopt_keys(send_keys, receive_keys);
        assert_eq!(client.to_next_packet_number(), PacketNumber::ZERO);
    }

    #[test]
    fn refuses_a_packet_from_an_unexpected_source() {
        let (client, mut server) = make_pair();
        // client.to_peer() がサーバのアドレス。第三者からそこへ直接送りつける。
        let server_address = client.to_peer();
        let stranger =
            UdpDatagramSocket::bind("127.0.0.1:0".parse().expect("valid literal")).expect("bind");
        stranger.send_to(&[0u8; 64], server_address).expect("sent");

        let mut buffer = [0u8; 2048];
        assert_eq!(server.receive_packet(&mut buffer), Err(Error::WouldBlock));
    }
}
