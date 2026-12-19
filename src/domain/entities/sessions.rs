//! WebTransport セッションのエンティティ (draft-ietf-webtrans-http3 §4, §5)。
//!
//! セッションは拡張 CONNECT を運ぶ双方向ストリームに紐づく。そのストリームが閉じると
//! セッションも終了し、従属するすべてのストリームが破棄される。

use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::domain::values::session_ids::SessionId;
use crate::domain::values::stream_ids::StreamId;

/// アプリケーションが指定できる終了理由の最大バイト数 (draft-ietf-webtrans-http3-16 §6)。
pub const MAX_CLOSE_REASON_LEN: usize = 1024;

/// セッションの状態。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionState {
    /// 拡張 CONNECT を送り、応答を待っている。
    Connecting,
    /// 2xx 応答を受け取り、通信できる。
    Established,
    /// CLOSE_WEBTRANSPORT_SESSION を送受信し、終了処理中。
    Closing,
    /// 終了した。
    Closed,
    /// サーバに拒否された、または CONNECT ストリームが異常終了した。
    Failed,
}

impl SessionState {
    /// ストリームやデータグラムを扱ってよい状態か判定する。
    pub const fn allows_traffic(self) -> bool {
        matches!(self, Self::Established)
    }

    /// これ以上状態が進まない終端かを判定する。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Failed)
    }
}

/// [`CloseInfo`] がヒープを使わずに保持できる終了理由の長さ。
///
/// これを超える理由は先頭だけを残す。終了理由は診断用で、切り詰めても
/// プロトコルの正しさには影響しない。
pub const INLINE_REASON_LEN: usize = 64;

/// セッション終了時にアプリケーションが受け取る情報 (draft-ietf-webtrans-http3-16 §6)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CloseInfo {
    /// アプリケーション定義の終了コード。
    pub code: u32,
    /// UTF-8 の終了理由。送信時は [`MAX_CLOSE_REASON_LEN`] まで許されるが、
    /// ここでは先頭 [`INLINE_REASON_LEN`] バイトのみ保持する。
    reason: [u8; INLINE_REASON_LEN],
    /// `reason` の有効長。
    reason_len: u16,
}

impl Default for CloseInfo {
    fn default() -> Self {
        Self { code: 0, reason: [0; INLINE_REASON_LEN], reason_len: 0 }
    }
}

impl CloseInfo {
    /// 終了コードと理由から生成する。
    ///
    /// 理由が長い場合は UTF-8 の境界を壊さない位置で切り詰める。
    pub fn new(code: u32, reason: &str) -> Self {
        let kept = find_utf8_boundary(reason, INLINE_REASON_LEN);
        let mut buffer = [0u8; INLINE_REASON_LEN];
        buffer[..kept].copy_from_slice(&reason.as_bytes()[..kept]);
        Self { code, reason: buffer, reason_len: kept as u16 }
    }

    /// 保持している理由を文字列として借用する。
    pub fn to_reason(&self) -> &str {
        core::str::from_utf8(&self.reason[..self.reason_len as usize]).unwrap_or("")
    }
}

/// `limit` バイト以内に収まる最大の UTF-8 文字境界を求める。
fn find_utf8_boundary(text: &str, limit: usize) -> usize {
    if text.len() <= limit {
        return text.len();
    }
    let mut boundary = limit;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    boundary
}

/// 1 つの WebTransport セッション。
#[derive(Clone, Debug)]
pub struct Session {
    id: SessionId,
    state: SessionState,
    /// このセッションに従属するストリーム ID。
    streams: Vec<StreamId>,
    /// 相手が DATAGRAM 拡張に対応しているか。
    accepts_datagrams: bool,
    close_info: Option<CloseInfo>,
}

impl Session {
    /// 拡張 CONNECT を送出した直後のセッションを作る。
    pub const fn begin(id: SessionId) -> Self {
        Self {
            id,
            state: SessionState::Connecting,
            streams: Vec::new(),
            accepts_datagrams: false,
            close_info: None,
        }
    }

    /// セッション ID を返す。
    pub const fn to_id(&self) -> SessionId {
        self.id
    }

    /// 現在の状態を返す。
    pub const fn to_state(&self) -> SessionState {
        self.state
    }

    /// 終了情報を返す。終了していなければ [`None`]。
    pub const fn to_close_info(&self) -> Option<CloseInfo> {
        self.close_info
    }

    /// DATAGRAM を送ってよいか判定する。
    pub const fn accepts_datagrams(&self) -> bool {
        self.accepts_datagrams && self.state.allows_traffic()
    }

    /// 拡張 CONNECT への応答を記録する。
    ///
    /// `status` が 2xx ならセッションが確立し、それ以外は失敗として終端する。
    pub fn record_connect_response(&mut self, status: u16, peer_accepts_datagrams: bool) -> Result<()> {
        if self.state != SessionState::Connecting {
            return Err(Error::Http3(Http3ErrorCode::FrameUnexpected));
        }
        if !(200..300).contains(&status) {
            self.state = SessionState::Failed;
            self.close_info = Some(CloseInfo::new(0, "connect rejected"));
            return Err(Error::Http3(Http3ErrorCode::ConnectError));
        }
        self.accepts_datagrams = peer_accepts_datagrams;
        self.state = SessionState::Established;
        Ok(())
    }

    /// サーバ側で拡張 CONNECT を受け入れたことを記録する。
    ///
    /// クライアント側の [`Session::record_connect_response`] と対になる。応答を
    /// 「読む」のではなく「送った」側なので、状態コードは持たない。
    pub fn record_connect_accepted(&mut self, peer_accepts_datagrams: bool) -> Result<()> {
        if self.state != SessionState::Connecting {
            return Err(Error::Http3(Http3ErrorCode::FrameUnexpected));
        }
        self.accepts_datagrams = peer_accepts_datagrams;
        self.state = SessionState::Established;
        Ok(())
    }

    /// サーバ側で拡張 CONNECT を拒否したことを記録する。
    pub fn record_connect_rejected(&mut self, status: u16) {
        self.state = SessionState::Failed;
        self.close_info = Some(CloseInfo::new(u32::from(status), "connect rejected"));
    }

    /// このセッションに従属するストリームを登録する。
    pub fn attach_stream(&mut self, id: StreamId) -> Result<()> {
        if !self.state.allows_traffic() {
            return Err(Error::Closed);
        }
        if self.streams.contains(&id) {
            return Ok(());
        }
        self.streams.push(id);
        Ok(())
    }

    /// 従属ストリームの登録を解除する。
    pub fn detach_stream(&mut self, id: StreamId) {
        self.streams.retain(|attached| *attached != id);
    }

    /// 従属するストリーム ID を走査する。
    pub fn iterate_streams(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.streams.iter().copied()
    }

    /// 従属ストリーム数を返す。
    pub fn count_streams(&self) -> usize {
        self.streams.len()
    }

    /// CLOSE_WEBTRANSPORT_SESSION を送ったことを記録する。
    pub fn record_close_sent(&mut self, info: CloseInfo) -> Result<()> {
        if self.state.is_terminal() {
            return Err(Error::Closed);
        }
        self.close_info = Some(info);
        self.state = SessionState::Closing;
        Ok(())
    }

    /// CLOSE_WEBTRANSPORT_SESSION を受け取ったことを記録する。
    pub fn record_close_received(&mut self, info: CloseInfo) {
        if self.state.is_terminal() {
            return;
        }
        self.close_info = Some(info);
        self.finish();
    }

    /// CONNECT ストリームが閉じたことを記録し、セッションを終端する。
    pub fn finish(&mut self) {
        self.state = SessionState::Closed;
        self.streams.clear();
    }

    /// CONNECT ストリームが異常終了したことを記録する。
    ///
    /// 既に終端していれば何もしない。[`Session::record_close_received`] と同じ扱いで、
    /// 一度決まった終わり方を後から書き換えない。畳んだ後の書き込みは必ず失敗するので、
    /// 守らないと `Closed` が `Failed` に化ける。
    pub fn record_aborted(&mut self) {
        if self.state.is_terminal() {
            return;
        }
        self.state = SessionState::Failed;
        self.streams.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin_session() -> Session {
        let session_id = SessionId::try_from_quarter_id(1).expect("client bidi");
        Session::begin(session_id)
    }

    #[test]
    fn establishes_on_a_two_hundred_response() {
        let mut session = begin_session();
        session.record_connect_response(200, true).expect("2xx");
        assert_eq!(session.to_state(), SessionState::Established);
        assert!(session.accepts_datagrams());
    }

    #[test]
    fn fails_on_a_rejection() {
        let mut session = begin_session();
        let result = session.record_connect_response(404, false);
        assert!(matches!(result, Err(Error::Http3(Http3ErrorCode::ConnectError))));
        assert_eq!(session.to_state(), SessionState::Failed);
    }

    #[test]
    fn establishes_from_the_server_side_without_a_status() {
        let mut session = begin_session();
        session.record_connect_accepted(true).expect("still connecting");
        assert_eq!(session.to_state(), SessionState::Established);
        assert!(session.accepts_datagrams());
    }

    #[test]
    fn refuses_a_second_acceptance() {
        let mut session = begin_session();
        session.record_connect_accepted(false).expect("still connecting");
        assert!(matches!(
            session.record_connect_accepted(false),
            Err(Error::Http3(Http3ErrorCode::FrameUnexpected))
        ));
    }

    #[test]
    fn records_a_rejection_from_the_server_side() {
        let mut session = begin_session();
        session.record_connect_rejected(404);
        assert_eq!(session.to_state(), SessionState::Failed);
        assert_eq!(session.to_close_info().expect("failed").code, 404);
    }

    #[test]
    fn refuses_streams_before_establishment() {
        let mut session = begin_session();
        let id = StreamId::try_from_u64(8).expect("in range");
        assert!(matches!(session.attach_stream(id), Err(Error::Closed)));
    }

    #[test]
    fn attaches_each_stream_at_most_once() {
        let mut session = begin_session();
        session.record_connect_response(200, false).expect("2xx");
        let id = StreamId::try_from_u64(8).expect("in range");
        session.attach_stream(id).expect("established");
        session.attach_stream(id).expect("idempotent");
        assert_eq!(session.count_streams(), 1);
    }

    #[test]
    fn drops_every_attached_stream_when_the_session_closes() {
        let mut session = begin_session();
        session.record_connect_response(200, false).expect("2xx");
        session.attach_stream(StreamId::try_from_u64(8).expect("in range")).expect("established");
        session.attach_stream(StreamId::try_from_u64(12).expect("in range")).expect("established");
        session.record_close_received(CloseInfo::new(7, "bye"));
        assert_eq!(session.count_streams(), 0);
        assert_eq!(session.to_state(), SessionState::Closed);
        assert_eq!(session.to_close_info().expect("closed").code, 7);
    }

    #[test]
    fn keeps_the_way_a_session_already_ended() {
        // 畳んだ後に書き込むと必ず失敗するので、失敗した書き込みで終わり方を
        // 上書きしないこと。`Closed` が `Failed` に化けると、正常に閉じたのか
        // 途中で切れたのかが呼び出し側から区別できなくなる。
        let mut session = begin_session();
        session.record_connect_response(200, false).expect("2xx");
        session.record_close_received(CloseInfo::new(7, "bye"));
        assert_eq!(session.to_state(), SessionState::Closed);

        session.record_aborted();
        assert_eq!(session.to_state(), SessionState::Closed);
        assert_eq!(session.to_close_info().expect("closed").code, 7);
    }

    #[test]
    fn records_an_abort_that_interrupts_a_live_session() {
        // 終端していないうちは記録する。上の試験が理由の違うところで通らないこと。
        let mut session = begin_session();
        session.record_connect_response(200, false).expect("2xx");
        session.record_aborted();
        assert_eq!(session.to_state(), SessionState::Failed);
    }

    #[test]
    fn keeps_the_leading_bytes_of_an_oversized_reason() {
        let long_reason = "あ".repeat(64); // 192 バイト
        let info = CloseInfo::new(1, &long_reason);
        assert!(info.to_reason().len() <= 64);
        assert!(long_reason.starts_with(info.to_reason()));
    }
}
