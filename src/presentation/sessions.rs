//! WebTransport セッションの公開 API。
//!
//! W3C WebTransport の `WebTransport` インタフェースに対応する。
//!
//! # 保持しているストリーム
//!
//! セッションは 3 種類のストリームを、使わなくても開いたまま抱える。
//!
//! - **CONNECT ストリーム** — これが閉じるとセッションが終わる
//!   (draft-ietf-webtrans-http3 §5)。終了カプセルもここに書く。
//! - **自分の制御ストリーム** — 閉じると相手が `H3_CLOSED_CRITICAL_STREAM` で
//!   接続を落とす (RFC 9114 §6.2.1)。
//! - **相手の単方向ストリームのうち解釈しないもの** — QPACK のエンコーダ /
//!   デコーダストリームなど。落とすと `STOP_SENDING` が飛び、これも接続が落ちる。

use crate::application::use_cases::open_sessions::PeerCapabilities;
use crate::application::use_cases::receive_datagrams::read_datagram_payload;
use crate::application::use_cases::send_datagrams::{measure_capacity, write_datagram_payload};
use crate::domain::entities::sessions::{CloseInfo, Session as SessionEntity, SessionState};
use crate::domain::errors::{Error, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamDirection;
use crate::infrastructure::codecs::buffers::{Reader, Writer};
use crate::infrastructure::codecs::capsules::{Capsule, CloseSession, encode_capsule};
use crate::infrastructure::codecs::http3_frames::{
    encode_web_transport_stream_header, encode_web_transport_unidirectional_header,
    stream_types, WEBTRANSPORT_BIDIRECTIONAL_SIGNAL,
};
use crate::infrastructure::http3::readers::read_var_int;
use crate::presentation::streams::{RecvStream, SendStream};
use std::sync::Mutex;

/// セッションを開くときの設定。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionConfig<'a> {
    /// 接続先。`:authority` と SNI と証明書の名前照合に使う。
    pub authority: &'a str,
    /// 接続先のパス。`:path` になる。
    pub path: &'a str,
    /// `origin` ヘッダ。ブラウザ以外のクライアントでは [`None`] でよい。
    pub origin: Option<&'a str>,
    /// 同時に開く WebTransport セッション数の上限として相手に伝える値。
    pub max_sessions: u64,
}

impl<'a> SessionConfig<'a> {
    /// 接続先だけを指定して既定値で組み立てる。
    pub const fn new(authority: &'a str, path: &'a str) -> Self {
        Self { authority, path, origin: None, max_sessions: 1 }
    }

    /// `origin` ヘッダを設定する。
    pub const fn with_origin(mut self, origin: &'a str) -> Self {
        self.origin = Some(origin);
        self
    }

    /// SNI と証明書照合に使うホスト名を返す。
    ///
    /// `:authority` はポートを含みうるので、そこは落とす。
    pub fn to_server_name(&self) -> &'a str {
        match self.authority.rsplit_once(':') {
            // IPv6 リテラルのコロンと取り違えないよう、閉じ括弧の後ろだけを見る。
            Some((host, port)) if port.chars().all(|digit| digit.is_ascii_digit()) => host,
            _ => self.authority,
        }
    }
}

/// 確立した WebTransport セッション。
#[derive(Debug)]
pub struct Session {
    connection: quinn::Connection,
    entity: SessionEntity,
    capabilities: PeerCapabilities,
    connect_send: quinn::SendStream,
    connect_recv: quinn::RecvStream,
    /// 解釈しないが閉じてはならないストリーム群。
    retained: Mutex<RetainedStreams>,
}

/// 保持だけしておくストリーム。
#[derive(Debug)]
struct RetainedStreams {
    /// 自分の制御ストリーム。読み書きはしないが、落とすとリセットが飛んで
    /// 相手が `H3_CLOSED_CRITICAL_STREAM` で接続を切る。生かしておくのが仕事。
    #[allow(dead_code)]
    control: quinn::SendStream,
    /// 解釈しない相手の単方向ストリーム。理由は `control` と同じ。
    incoming: Vec<quinn::RecvStream>,
}

impl Session {
    /// 確立済みの部品からセッションを組み立てる。
    pub(crate) fn assemble(
        connection: quinn::Connection,
        entity: SessionEntity,
        capabilities: PeerCapabilities,
        connect_send: quinn::SendStream,
        connect_recv: quinn::RecvStream,
        control: quinn::SendStream,
        incoming: Vec<quinn::RecvStream>,
    ) -> Self {
        Self {
            connection,
            entity,
            capabilities,
            connect_send,
            connect_recv,
            retained: Mutex::new(RetainedStreams { control, incoming }),
        }
    }

    /// セッション ID を返す。CONNECT ストリームのストリーム ID と同じ。
    pub const fn to_id(&self) -> SessionId {
        self.entity.to_id()
    }

    /// 現在の状態を返す。
    pub const fn to_state(&self) -> SessionState {
        self.entity.to_state()
    }

    /// 通信できる状態かを判定する。
    pub const fn is_ready(&self) -> bool {
        self.entity.to_state().allows_traffic()
    }

    /// データグラムを送れるかを判定する。
    pub const fn accepts_datagrams(&self) -> bool {
        self.entity.accepts_datagrams()
    }

    /// 相手の対応状況を返す。
    pub const fn to_capabilities(&self) -> PeerCapabilities {
        self.capabilities
    }

    /// 相手のアドレスを返す。
    pub fn to_peer_address(&self) -> std::net::SocketAddr {
        self.connection.remote_address()
    }

    // --- データグラム ---

    /// 1 通のデータグラムに載せられる最大バイト数を返す。
    ///
    /// quinn が報告する上限から、セッション ID の前置分を引く。相手がデータグラムに
    /// 対応していない場合は [`None`]。
    pub fn measure_datagram_capacity(&self) -> Option<usize> {
        let limit = self.connection.max_datagram_size()?;
        measure_capacity(self.to_id(), limit as u64, 0).ok()
    }

    /// データグラムを送る。
    ///
    /// 順序も到達も保証しない。輻輳ウィンドウに入らない場合は捨てられる。
    pub fn send_datagram(&self, data: &[u8]) -> Result<()> {
        if !self.accepts_datagrams() {
            return Err(Error::Closed);
        }
        let mut payload = vec![0u8; data.len() + 8];
        let written = write_datagram_payload(self.to_id(), data, &mut payload)?;
        payload.truncate(written);
        self.connection.send_datagram(payload.into())?;
        Ok(())
    }

    /// このセッション宛のデータグラムを 1 通受け取る。
    ///
    /// 同じ接続上の別セッション宛は読み飛ばす (draft-ietf-webtrans-http3 §4.3)。
    pub async fn read_datagram(&self) -> Result<Vec<u8>> {
        loop {
            let payload = self.connection.read_datagram().await?;
            let Ok(datagram) = read_datagram_payload(&payload) else {
                // クォータストリーム ID が壊れたデータグラムは黙って捨てる。
                continue;
            };
            if datagram.session_id != self.to_id() {
                continue;
            }
            return Ok(datagram.application_data.to_vec());
        }
    }

    // --- ストリーム ---

    /// 双方向ストリームを開く。
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        self.verify_ready()?;
        let (mut send, receive) = self.connection.open_bi().await?;
        self.write_stream_header(&mut send, StreamDirection::Bidirectional).await?;
        Ok((SendStream::new(send), RecvStream::new(receive)))
    }

    /// 単方向ストリームを開く。
    pub async fn open_uni(&self) -> Result<SendStream> {
        self.verify_ready()?;
        let mut send = self.connection.open_uni().await?;
        self.write_stream_header(&mut send, StreamDirection::Unidirectional).await?;
        Ok(SendStream::new(send))
    }

    /// 見出し (信号値とセッション ID) を書く。
    async fn write_stream_header(
        &self,
        send: &mut quinn::SendStream,
        direction: StreamDirection,
    ) -> Result<()> {
        let mut buffer = [0u8; 16];
        let mut writer = Writer::new(&mut buffer);
        match direction {
            StreamDirection::Bidirectional => {
                encode_web_transport_stream_header(self.to_id(), &mut writer)?;
            }
            StreamDirection::Unidirectional => {
                encode_web_transport_unidirectional_header(self.to_id(), &mut writer)?;
            }
        }
        let written = writer.to_position();
        send.write_all(&buffer[..written]).await?;
        Ok(())
    }

    /// 相手が開いた双方向ストリームを受け取る。
    ///
    /// このセッション宛でないストリームは中止して次を待つ。
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream)> {
        loop {
            let (send, mut receive) = self.connection.accept_bi().await?;
            let signal = read_var_int(&mut receive).await?;
            if signal != WEBTRANSPORT_BIDIRECTIONAL_SIGNAL {
                // WebTransport 以外の双方向ストリームは扱わない。
                continue;
            }
            if !self.matches_session(&mut receive).await? {
                continue;
            }
            return Ok((SendStream::new(send), RecvStream::new(receive)));
        }
    }

    /// 相手が開いた単方向ストリームを受け取る。
    ///
    /// HTTP/3 側のストリーム (QPACK など) は解釈せずに保持し、次を待つ。
    pub async fn accept_uni(&self) -> Result<RecvStream> {
        loop {
            let mut receive = self.connection.accept_uni().await?;
            let stream_type = read_var_int(&mut receive).await?;
            if stream_type != stream_types::WEBTRANSPORT_UNIDIRECTIONAL {
                self.retain_incoming(receive);
                continue;
            }
            if !self.matches_session(&mut receive).await? {
                continue;
            }
            return Ok(RecvStream::new(receive));
        }
    }

    /// 見出しのセッション ID が自分のものかを確かめる。
    async fn matches_session(&self, receive: &mut quinn::RecvStream) -> Result<bool> {
        let stream_id = read_var_int(receive).await?;
        Ok(stream_id == self.to_id().to_stream_id().to_u64())
    }

    /// 解釈しない受信ストリームを保持する。
    fn retain_incoming(&self, stream: quinn::RecvStream) {
        if let Ok(mut retained) = self.retained.lock() {
            retained.incoming.push(stream);
        }
    }

    /// 通信できる状態かを確かめる。
    const fn verify_ready(&self) -> Result<()> {
        if !self.is_ready() {
            return Err(Error::Closed);
        }
        Ok(())
    }

    // --- 終了 ---

    /// セッションを閉じる。
    ///
    /// CLOSE_WEBTRANSPORT_SESSION カプセルを CONNECT ストリームへ書いてから
    /// FIN を立てる (draft-ietf-webtrans-http3 §5)。QUIC 接続そのものは閉じない。
    pub async fn close(&mut self, code: u32, reason: &str) -> Result<()> {
        if self.entity.to_state().is_terminal() {
            return Ok(());
        }
        self.entity.record_close_sent(CloseInfo::new(code, reason))?;

        let mut buffer = vec![0u8; reason.len() + 32];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: code, reason }),
            &mut writer,
        )?;
        let written = writer.to_position();

        self.connect_send.write_all(&buffer[..written]).await?;
        self.connect_send.finish()?;
        self.entity.finish();
        Ok(())
    }

    /// 相手がセッションを閉じるまで待ち、終了情報を返す。
    ///
    /// CONNECT ストリームを読み切る。カプセルが来ていればその内容を、来ないまま
    /// ストリームが終端すればコード 0 を返す。
    pub async fn wait_closed(&mut self) -> Result<CloseInfo> {
        let body = self.connect_recv.read_to_end(MAX_CLOSE_CAPSULE_LEN).await?;
        let info = read_close_capsule(&body).unwrap_or_default();
        self.entity.record_close_received(info);
        Ok(info)
    }

    /// 終了情報を返す。終了していなければ [`None`]。
    pub const fn to_close_info(&self) -> Option<CloseInfo> {
        self.entity.to_close_info()
    }
}

/// CONNECT ストリームから読み切る最大バイト数。
///
/// 本来ここに来るのは終了カプセル 1 つだけ。上限を置くのは、相手が延々と
/// 送り続けた場合にメモリを食い潰されないため。
const MAX_CLOSE_CAPSULE_LEN: usize = 4096;

// 仕様上許される最長の終了理由が入らないと、正当なカプセルを読み落とす。
const _: () = assert!(
    MAX_CLOSE_CAPSULE_LEN >= 4 + crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN
);

/// 終了カプセルを読む。カプセルがなければ [`None`]。
fn read_close_capsule(body: &[u8]) -> Option<CloseInfo> {
    let mut reader = Reader::new(body);
    while !reader.is_empty() {
        let capsule =
            crate::infrastructure::codecs::capsules::decode_capsule(&mut reader).ok()?;
        if let Capsule::CloseSession(close) = capsule {
            return Some(CloseInfo::new(close.error_code, close.reason));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_the_port_from_the_authority() {
        assert_eq!(SessionConfig::new("example.com:4433", "/").to_server_name(), "example.com");
        assert_eq!(SessionConfig::new("example.com", "/").to_server_name(), "example.com");
    }

    #[test]
    fn keeps_an_ipv6_literal_intact_when_it_has_no_port() {
        // 最後のコロンの後ろが数字でなければポートではない。
        assert_eq!(SessionConfig::new("[::1]", "/").to_server_name(), "[::1]");
    }

    #[test]
    fn keeps_the_default_config_usable_without_an_origin() {
        let config = SessionConfig::new("example.com:4433", "/echo");
        assert_eq!(config.origin, None);
        assert_eq!(config.max_sessions, 1);
        assert_eq!(config.with_origin("https://example.com").origin, Some("https://example.com"));
    }

    #[test]
    fn reads_a_close_capsule_out_of_the_connect_stream() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: 7, reason: "done" }),
            &mut writer,
        )
        .expect("room");
        let written = writer.to_position();

        let info = read_close_capsule(&buffer[..written]).expect("has a capsule");
        assert_eq!(info.code, 7);
        assert_eq!(info.to_reason(), "done");
    }

    #[test]
    fn treats_a_connect_stream_that_just_ends_as_a_plain_close() {
        assert_eq!(read_close_capsule(&[]), None);
    }

    #[test]
    fn ignores_capsules_that_are_not_the_close() {
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(&Capsule::DrainSession, &mut writer).expect("room");
        let written = writer.to_position();
        assert_eq!(read_close_capsule(&buffer[..written]), None);
    }

    #[test]
    fn round_trips_a_close_reason_at_the_maximum_length() {
        let reason = "a".repeat(crate::infrastructure::codecs::capsules::MAX_CLOSE_REASON_LEN);
        let mut buffer = vec![0u8; MAX_CLOSE_CAPSULE_LEN];
        let mut writer = Writer::new(&mut buffer);
        encode_capsule(
            &Capsule::CloseSession(CloseSession { error_code: 1, reason: &reason }),
            &mut writer,
        )
        .expect("fits within the read cap");
        let written = writer.to_position();
        assert!(read_close_capsule(&buffer[..written]).is_some());
    }
}
