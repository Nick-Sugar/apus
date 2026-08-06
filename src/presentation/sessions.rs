//! WebTransport セッションの公開 API。
//!
//! W3C WebTransport の `WebTransport` インタフェースに対応する。ソケットを直接持たず、
//! 「送るべきバイト列」を書き出して呼び出し側に返す設計にすることで、同期・非同期
//! どちらのランタイムにも載せられる。

use crate::application::use_cases::open_sessions::{
    PeerCapabilities, SessionRequest, begin_session, finish_session, write_client_settings,
    write_connect_frame,
};
use crate::application::use_cases::receive_datagrams::{ReceivedDatagram, read_datagram_payload};
use crate::application::use_cases::send_datagrams::{measure_capacity, send_datagram};
use crate::domain::entities::sessions::{CloseInfo, Session as SessionEntity, SessionState};
use crate::domain::errors::{Error, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::{StreamDirection, StreamId};
use crate::domain::values::transport_parameters::TransportParameters;
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::capsules::{Capsule, CloseSession, encode_capsule};
use crate::infrastructure::codecs::http3_frames::{
    encode_web_transport_stream_header, encode_web_transport_unidirectional_header,
};

/// セッションを開くときの設定。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionConfig<'a> {
    /// 接続先。`:authority` になる。`host:port` の形式。
    pub authority: &'a str,
    /// 接続先のパス。`:path` になる。
    pub path: &'a str,
    /// `origin` ヘッダ。ブラウザ以外のクライアントでは [`None`] でよい。
    pub origin: Option<&'a str>,
    /// 同時に開く WebTransport セッション数の上限。
    pub max_sessions: u64,
    /// QUIC のトランスポートパラメータ。
    pub transport: TransportParameters,
}

impl<'a> SessionConfig<'a> {
    /// 接続先だけを指定して既定値で組み立てる。
    pub const fn new(authority: &'a str, path: &'a str) -> Self {
        Self {
            authority,
            path,
            origin: None,
            max_sessions: 1,
            transport: TransportParameters::new_for_web_transport(),
        }
    }

    /// `origin` ヘッダを設定する。
    pub const fn with_origin(mut self, origin: &'a str) -> Self {
        self.origin = Some(origin);
        self
    }

    /// 拡張 CONNECT リクエストの形へ変換する。
    const fn to_request(self) -> SessionRequest<'a> {
        SessionRequest { authority: self.authority, path: self.path, origin: self.origin }
    }
}

/// 1 つの WebTransport セッション。
#[derive(Clone, Debug)]
pub struct Session {
    entity: SessionEntity,
    capabilities: PeerCapabilities,
    max_datagram_frame_size: u64,
}

impl Session {
    /// CONNECT ストリームを確保してセッションを開始する。
    ///
    /// `stream_id` はクライアント開始の双方向ストリーム。この ID がセッション ID になる。
    pub fn begin(
        stream_id: StreamId,
        capabilities: PeerCapabilities,
        max_datagram_frame_size: u64,
    ) -> Result<Self> {
        Ok(Self {
            entity: begin_session(stream_id, &capabilities)?,
            capabilities,
            max_datagram_frame_size,
        })
    }

    /// クライアントが最初に送る SETTINGS フレームを書く。
    ///
    /// 制御ストリーム (一方向、型 0x00) の先頭に置く。
    pub fn write_settings(config: &SessionConfig<'_>, writer: &mut Writer<'_>) -> Result<()> {
        write_client_settings(config.max_sessions, writer)
    }

    /// 拡張 CONNECT リクエスト (HEADERS フレーム) を書く。
    pub fn write_connect(
        config: &SessionConfig<'_>,
        writer: &mut Writer<'_>,
    ) -> Result<()> {
        write_connect_frame(&(*config).to_request(), writer)
    }

    /// サーバの応答ヘッダを取り込んでセッションを確立させる。
    pub fn record_response(&mut self, response_block: &[u8]) -> Result<()> {
        finish_session(&mut self.entity, response_block, &self.capabilities)
    }

    /// セッション ID を返す。
    pub const fn to_id(&self) -> SessionId {
        self.entity.to_id()
    }

    /// 現在の状態を返す。
    pub const fn to_state(&self) -> SessionState {
        self.entity.to_state()
    }

    /// 通信可能かを判定する。
    pub const fn is_ready(&self) -> bool {
        self.entity.to_state().allows_traffic()
    }

    /// データグラムを送れるかを判定する。
    pub const fn accepts_datagrams(&self) -> bool {
        self.entity.accepts_datagrams()
    }

    /// 1 通のデータグラムに載せられる最大バイト数を返す。
    pub fn measure_datagram_capacity(&self, packet_overhead: usize) -> Result<usize> {
        measure_capacity(self.to_id(), self.max_datagram_frame_size, packet_overhead)
    }

    /// データグラムのペイロードを組み立てる。
    ///
    /// 返ったバイト列をそのまま QUIC の DATAGRAM フレームに載せる。
    pub fn write_datagram(&self, data: &[u8], destination: &mut [u8]) -> Result<usize> {
        send_datagram(&self.entity, data, destination)
    }

    /// 受信したデータグラムのペイロードを解く。
    ///
    /// 別セッション宛だった場合は [`None`] を返す。
    pub fn read_datagram<'a>(&self, payload: &'a [u8]) -> Result<Option<&'a [u8]>> {
        let ReceivedDatagram { session_id, application_data } = read_datagram_payload(payload)?;
        if session_id != self.to_id() {
            return Ok(None);
        }
        Ok(Some(application_data))
    }

    /// このセッションに属するストリームの見出しを書く。
    ///
    /// QUIC ストリームを開いたら、まずこの見出しを書いてからアプリケーションデータを送る
    /// (draft-ietf-webtrans-http3 §4.2)。
    pub fn write_stream_header(
        &self,
        direction: StreamDirection,
        writer: &mut Writer<'_>,
    ) -> Result<()> {
        if !self.is_ready() {
            return Err(Error::Closed);
        }
        match direction {
            StreamDirection::Bidirectional => {
                encode_web_transport_stream_header(self.to_id(), writer)?;
            }
            StreamDirection::Unidirectional => {
                encode_web_transport_unidirectional_header(self.to_id(), writer)?;
            }
        }
        Ok(())
    }

    /// このセッションに属するストリームを登録する。
    pub fn attach_stream(&mut self, stream_id: StreamId) -> Result<()> {
        self.entity.attach_stream(stream_id)
    }

    /// 登録済みストリームを解除する。
    pub fn detach_stream(&mut self, stream_id: StreamId) {
        self.entity.detach_stream(stream_id);
    }

    /// 登録済みストリーム数を返す。
    pub fn count_streams(&self) -> usize {
        self.entity.count_streams()
    }

    /// セッションを閉じる。
    ///
    /// CLOSE_WEBTRANSPORT_SESSION カプセルを書き、CONNECT ストリームへ送ってから
    /// FIN を立てる (draft-ietf-webtrans-http3 §5)。
    pub fn write_close(
        &mut self,
        code: u32,
        reason: &str,
        writer: &mut Writer<'_>,
    ) -> Result<()> {
        self.entity.record_close_sent(CloseInfo::new(code, reason))?;
        encode_capsule(&Capsule::CloseSession(CloseSession { error_code: code, reason }), writer)?;
        Ok(())
    }

    /// 相手からの終了通知を取り込む。
    pub fn record_close(&mut self, code: u32, reason: &str) {
        self.entity.record_close_received(CloseInfo::new(code, reason));
    }

    /// CONNECT ストリームが閉じたことを記録し、セッションを終端する。
    pub fn finish(&mut self) {
        self.entity.finish();
    }

    /// 終了情報を返す。終了していなければ [`None`]。
    pub const fn to_close_info(&self) -> Option<CloseInfo> {
        self.entity.to_close_info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::codecs::capsules::decode_capsule;
    use crate::infrastructure::codecs::http3_frames::decode_web_transport_stream_header;
    use crate::infrastructure::codecs::qpack::{
        encode_indexed_field, encode_section_prefix, static_indexes,
    };

    fn make_capabilities() -> PeerCapabilities {
        PeerCapabilities {
            accepts_extended_connect: true,
            accepts_datagrams: true,
            max_sessions: 1,
        }
    }

    fn establish() -> Session {
        let stream_id = StreamId::try_from_u64(0).expect("in range");
        let mut session =
            Session::begin(stream_id, make_capabilities(), 65_535).expect("client bidi");

        let mut block = [0u8; 32];
        let mut block_writer = Writer::new(&mut block);
        encode_section_prefix(&mut block_writer).expect("room");
        encode_indexed_field(static_indexes::STATUS_200, &mut block_writer).expect("room");
        let block_len = block_writer.to_position();
        session.record_response(&block[..block_len]).expect("2xx");
        session
    }

    #[test]
    fn keeps_the_default_config_usable_without_an_origin() {
        let config = SessionConfig::new("example.com:4433", "/echo");
        assert_eq!(config.origin, None);
        assert_eq!(config.max_sessions, 1);
        assert_eq!(config.with_origin("https://example.com").origin, Some("https://example.com"));
    }

    #[test]
    fn becomes_ready_after_a_two_hundred_response() {
        let session = establish();
        assert!(session.is_ready());
        assert!(session.accepts_datagrams());
        assert_eq!(session.to_state(), SessionState::Established);
    }

    #[test]
    fn round_trips_a_datagram_through_its_own_session() {
        let session = establish();
        let mut buffer = [0u8; 64];
        let written = session.write_datagram(b"ping", &mut buffer).expect("room");
        assert_eq!(session.read_datagram(&buffer[..written]).expect("valid"), Some(&b"ping"[..]));
    }

    #[test]
    fn ignores_a_datagram_addressed_to_another_session() {
        let session = establish();
        // クォータ ID 9 は別のセッション。
        let payload = [0x09u8, b'x'];
        assert_eq!(session.read_datagram(&payload).expect("valid"), None);
    }

    #[test]
    fn writes_a_stream_header_for_each_direction() {
        let session = establish();
        for direction in [StreamDirection::Bidirectional, StreamDirection::Unidirectional] {
            let mut buffer = [0u8; 16];
            let mut writer = Writer::new(&mut buffer);
            session.write_stream_header(direction, &mut writer).expect("room");
            let written = writer.to_position();

            let mut reader = Reader::new(&buffer[..written]);
            assert_eq!(
                decode_web_transport_stream_header(&mut reader).expect("valid header"),
                Some(session.to_id()),
                "direction={direction:?}"
            );
        }
    }

    #[test]
    fn refuses_to_open_a_stream_before_the_session_is_ready() {
        let stream_id = StreamId::try_from_u64(0).expect("in range");
        let session = Session::begin(stream_id, make_capabilities(), 65_535).expect("client bidi");
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        assert_eq!(
            session.write_stream_header(StreamDirection::Bidirectional, &mut writer),
            Err(Error::Closed)
        );
    }

    #[test]
    fn writes_a_close_capsule_and_records_the_reason() {
        let mut session = establish();
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        session.write_close(7, "done", &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        assert_eq!(
            decode_capsule(&mut reader).expect("valid capsule"),
            Capsule::CloseSession(CloseSession { error_code: 7, reason: "done" })
        );
        assert_eq!(session.to_close_info().expect("closing").code, 7);
    }

    #[test]
    fn drops_attached_streams_when_the_peer_closes() {
        let mut session = establish();
        session.attach_stream(StreamId::try_from_u64(8).expect("in range")).expect("ready");
        assert_eq!(session.count_streams(), 1);

        session.record_close(3, "peer closed");
        assert_eq!(session.to_state(), SessionState::Closed);
        assert_eq!(session.count_streams(), 0);
    }

    #[test]
    fn shrinks_the_datagram_capacity_by_the_packet_overhead() {
        let session = establish();
        let without = session.measure_datagram_capacity(0).expect("in range");
        let with = session.measure_datagram_capacity(50).expect("in range");
        assert_eq!(without - with, 50);
    }
}
