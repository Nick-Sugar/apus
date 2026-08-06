//! ストリームの状態機械 (RFC 9000 §3)。
//!
//! 送信側と受信側は独立した状態機械を持つ。双方向ストリームは両方を、単方向ストリームは
//! 片方だけを使う。ここでは遷移規則だけを扱い、バッファリングは扱わない。

use crate::domain::errors::{Error, Result, TransportErrorCode};
use crate::domain::services::flow_controls::{ReceiveWindow, SendWindow};
use crate::domain::values::stream_ids::{StreamDirection, StreamId, StreamInitiator};

/// 送信側の状態 (RFC 9000 §3.1)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SendState {
    /// まだ何も送っていない。
    Ready,
    /// データ送信中。
    Send,
    /// FIN まで送り終え、確認応答を待っている。
    DataSent,
    /// すべてのデータが確認応答された。
    DataReceived,
    /// RESET_STREAM を送った。
    ResetSent,
    /// RESET_STREAM が確認応答された。
    ResetReceived,
}

impl SendState {
    /// この状態でこれ以上送信できないかを判定する。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::DataReceived | Self::ResetReceived)
    }
}

/// 受信側の状態 (RFC 9000 §3.2)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReceiveState {
    /// データ受信中。
    Receive,
    /// FIN を受け取り最終サイズが確定した。
    SizeKnown,
    /// 全データが揃った。
    DataReceived,
    /// アプリケーションが全データを読み終えた。
    DataRead,
    /// RESET_STREAM を受け取った。
    ResetReceived,
    /// アプリケーションがリセットを認識した。
    ResetRead,
}

impl ReceiveState {
    /// この状態でこれ以上受信できないかを判定する。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::DataRead | Self::ResetRead)
    }
}

/// 1 本のストリーム。
#[derive(Clone, Debug)]
pub struct Stream {
    id: StreamId,
    send_state: SendState,
    receive_state: ReceiveState,
    send_window: SendWindow,
    receive_window: ReceiveWindow,
    /// 送信済みバイト数の最大オフセット。
    send_offset: u64,
    /// 受信済みバイト数の最大オフセット。
    receive_offset: u64,
    /// FIN で確定した最終サイズ。
    final_size: Option<u64>,
}

impl Stream {
    /// ストリームを生成する。
    ///
    /// `role` は自分の役割。単方向ストリームでは使わない側の状態機械を即座に終端させる。
    pub fn open(
        id: StreamId,
        role: StreamInitiator,
        send_limit: u64,
        receive_limit: u64,
    ) -> Self {
        let can_send = id.allows_sending_by(role);
        let can_receive = id.allows_receiving_by(role);
        Self {
            id,
            send_state: if can_send { SendState::Ready } else { SendState::DataReceived },
            receive_state: if can_receive {
                ReceiveState::Receive
            } else {
                ReceiveState::DataRead
            },
            send_window: SendWindow::new(send_limit),
            receive_window: ReceiveWindow::new(receive_limit),
            send_offset: 0,
            receive_offset: 0,
            final_size: None,
        }
    }

    /// ストリーム ID を返す。
    pub const fn to_id(&self) -> StreamId {
        self.id
    }

    /// 送信側の状態を返す。
    pub const fn to_send_state(&self) -> SendState {
        self.send_state
    }

    /// 受信側の状態を返す。
    pub const fn to_receive_state(&self) -> ReceiveState {
        self.receive_state
    }

    /// 送受信ともに終端したかを判定する。到達したストリームは破棄してよい。
    pub const fn is_finished(&self) -> bool {
        self.send_state.is_terminal() && self.receive_state.is_terminal()
    }

    /// 次に送信できるバイト数を求める。フロー制御の残量で頭打ちになる。
    pub const fn measure_sendable(&self) -> u64 {
        match self.send_state {
            SendState::Ready | SendState::Send => self.send_window.measure_available(),
            _ => 0,
        }
    }

    /// 送信を記録する。`fin` が真なら FIN ビットを立てたことを意味する。
    pub fn record_sent(&mut self, len: u64, fin: bool) -> Result<()> {
        if !matches!(self.send_state, SendState::Ready | SendState::Send) {
            return Err(Error::Transport(TransportErrorCode::StreamStateError));
        }
        self.send_window.consume(len)?;
        self.send_offset += len;
        self.send_state = if fin { SendState::DataSent } else { SendState::Send };
        Ok(())
    }

    /// 送信済みデータがすべて確認応答されたことを記録する。
    pub fn record_send_acknowledged(&mut self) -> Result<()> {
        match self.send_state {
            SendState::DataSent => {
                self.send_state = SendState::DataReceived;
                Ok(())
            }
            SendState::ResetSent => {
                self.send_state = SendState::ResetReceived;
                Ok(())
            }
            _ => Err(Error::Transport(TransportErrorCode::StreamStateError)),
        }
    }

    /// RESET_STREAM を送ったことを記録する。
    pub fn record_reset_sent(&mut self) -> Result<()> {
        if self.send_state.is_terminal() {
            return Err(Error::Transport(TransportErrorCode::StreamStateError));
        }
        self.send_state = SendState::ResetSent;
        Ok(())
    }

    /// 相手からの MAX_STREAM_DATA を反映して送信可能量を広げる。
    pub fn grant_send_credit(&mut self, limit: u64) {
        self.send_window.raise_limit(limit);
    }

    /// STREAM フレームの受信を記録する。
    ///
    /// 受信オフセットの後退や最終サイズとの矛盾はここで検出する。
    pub fn record_received(&mut self, offset: u64, len: u64, fin: bool) -> Result<()> {
        if matches!(self.receive_state, ReceiveState::ResetReceived | ReceiveState::ResetRead) {
            return Ok(()); // リセット後の残存フレームは無視してよい (RFC 9000 §3.2)。
        }
        if self.receive_state.is_terminal() {
            return Err(Error::Transport(TransportErrorCode::StreamStateError));
        }
        let end = offset
            .checked_add(len)
            .ok_or(Error::Transport(TransportErrorCode::FrameEncodingError))?;
        self.verify_against_final_size(end, fin)?;
        self.receive_window.consume_to(end)?;
        self.receive_offset = self.receive_offset.max(end);
        if fin {
            self.final_size = Some(end);
            self.receive_state = ReceiveState::SizeKnown;
        }
        self.settle_receive_completion();
        Ok(())
    }

    /// 受信済みの最終サイズと矛盾していないか検証する (RFC 9000 §4.5)。
    fn verify_against_final_size(&self, end: u64, fin: bool) -> Result<()> {
        let Some(final_size) = self.final_size else {
            return Ok(());
        };
        let contradicts = end > final_size || (fin && end != final_size);
        if contradicts {
            return Err(Error::Transport(TransportErrorCode::FinalSizeError));
        }
        Ok(())
    }

    /// 最終サイズまで受信し終えていれば状態を進める。
    fn settle_receive_completion(&mut self) {
        let reached_end = self.final_size == Some(self.receive_offset);
        if reached_end && self.receive_state == ReceiveState::SizeKnown {
            self.receive_state = ReceiveState::DataReceived;
        }
    }

    /// アプリケーションが全データを読み終えたことを記録する。
    pub fn record_read_completed(&mut self) -> Result<()> {
        match self.receive_state {
            ReceiveState::DataReceived => {
                self.receive_state = ReceiveState::DataRead;
                Ok(())
            }
            ReceiveState::ResetReceived => {
                self.receive_state = ReceiveState::ResetRead;
                Ok(())
            }
            _ => Err(Error::Transport(TransportErrorCode::StreamStateError)),
        }
    }

    /// RESET_STREAM の受信を記録する。
    pub fn record_reset_received(&mut self, final_size: u64) -> Result<()> {
        self.verify_against_final_size(final_size, true)?;
        if self.receive_state.is_terminal() {
            return Err(Error::Transport(TransportErrorCode::StreamStateError));
        }
        self.receive_window.consume_to(final_size)?;
        self.final_size = Some(final_size);
        self.receive_offset = final_size;
        self.receive_state = ReceiveState::ResetReceived;
        Ok(())
    }

    /// 受信フロー制御の上限を引き上げるべきか判定し、必要なら新しい上限を返す。
    pub fn suggest_receive_credit(&mut self) -> Option<u64> {
        self.receive_window.suggest_new_limit()
    }

    /// このストリームが単方向かを判定する。
    pub const fn is_unidirectional(&self) -> bool {
        matches!(self.id.to_direction(), StreamDirection::Unidirectional)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_client_bidi() -> Stream {
        let id = StreamId::try_from_u64(0).expect("in range");
        Stream::open(id, StreamInitiator::Client, 1024, 1024)
    }

    #[test]
    fn walks_the_send_side_to_completion() {
        let mut stream = open_client_bidi();
        assert_eq!(stream.to_send_state(), SendState::Ready);
        stream.record_sent(16, false).expect("within window");
        assert_eq!(stream.to_send_state(), SendState::Send);
        stream.record_sent(16, true).expect("within window");
        assert_eq!(stream.to_send_state(), SendState::DataSent);
        stream.record_send_acknowledged().expect("data sent");
        assert_eq!(stream.to_send_state(), SendState::DataReceived);
    }

    #[test]
    fn refuses_to_send_after_fin() {
        let mut stream = open_client_bidi();
        stream.record_sent(4, true).expect("within window");
        let result = stream.record_sent(1, false);
        assert_eq!(result, Err(Error::Transport(TransportErrorCode::StreamStateError)));
    }

    #[test]
    fn walks_the_receive_side_to_completion() {
        let mut stream = open_client_bidi();
        stream.record_received(0, 8, false).expect("within window");
        assert_eq!(stream.to_receive_state(), ReceiveState::Receive);
        stream.record_received(8, 8, true).expect("within window");
        assert_eq!(stream.to_receive_state(), ReceiveState::DataReceived);
        stream.record_read_completed().expect("data received");
        assert_eq!(stream.to_receive_state(), ReceiveState::DataRead);
    }

    #[test]
    fn rejects_data_beyond_the_final_size() {
        let mut stream = open_client_bidi();
        stream.record_received(0, 8, true).expect("within window");
        let result = stream.record_received(8, 4, false);
        assert_eq!(result, Err(Error::Transport(TransportErrorCode::FinalSizeError)));
    }

    #[test]
    fn rejects_a_second_fin_at_a_different_offset() {
        let mut stream = open_client_bidi();
        stream.record_received(0, 8, true).expect("within window");
        let result = stream.record_received(0, 4, true);
        assert_eq!(result, Err(Error::Transport(TransportErrorCode::FinalSizeError)));
    }

    #[test]
    fn seals_the_unused_half_of_a_unidirectional_stream() {
        let id =
            StreamId::try_from_parts(StreamInitiator::Client, StreamDirection::Unidirectional, 0)
                .expect("in range");
        let stream = Stream::open(id, StreamInitiator::Client, 1024, 1024);
        assert_eq!(stream.to_send_state(), SendState::Ready);
        assert!(stream.to_receive_state().is_terminal());
    }

    #[test]
    fn stops_sending_once_the_window_is_exhausted() {
        let id = StreamId::try_from_u64(0).expect("in range");
        let mut stream = Stream::open(id, StreamInitiator::Client, 10, 10);
        stream.record_sent(10, false).expect("exactly the window");
        assert_eq!(stream.measure_sendable(), 0);
        stream.grant_send_credit(20);
        assert_eq!(stream.measure_sendable(), 10);
    }

    #[test]
    fn ignores_stream_frames_that_arrive_after_a_reset() {
        let mut stream = open_client_bidi();
        stream.record_reset_received(12).expect("first reset");
        assert_eq!(stream.to_receive_state(), ReceiveState::ResetReceived);
        stream.record_received(0, 4, false).expect("late frame is ignored");
        assert_eq!(stream.to_receive_state(), ReceiveState::ResetReceived);
    }
}
