//! QUIC コネクションのエンティティ (RFC 9000 §5, §10)。
//!
//! パケットの入出力は持たない。「何が起きたか」を受け取って状態を進めるだけの器。

use crate::domain::entities::stream_registries::StreamRegistry;
use crate::domain::entities::streams::Stream;
use crate::domain::errors::{Error, Result, TransportErrorCode};
use crate::domain::services::congestion_controls::CongestionController;
use crate::domain::services::flow_controls::{ReceiveWindow, SendWindow};
use crate::domain::services::loss_detections::RoundTripEstimator;
use crate::domain::values::connection_ids::ConnectionId;
use crate::domain::values::stream_ids::{StreamDirection, StreamId, StreamInitiator};
use crate::domain::values::transport_parameters::{
    DEFAULT_MAX_DATAGRAM_SIZE, TransportParameters,
};

/// コネクションの状態 (RFC 9000 §10 の終了手順を含む)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnectionState {
    /// Initial パケットを送受信している。
    Initial,
    /// TLS ハンドシェイク進行中。
    Handshaking,
    /// ハンドシェイク完了。アプリケーションデータを送受信できる。
    Connected,
    /// CONNECTION_CLOSE を送り、相手の応答を待っている。
    Closing,
    /// CONNECTION_CLOSE を受け取り、残存パケットを捨てている。
    Draining,
    /// 完全に終了した。
    Closed,
}

impl ConnectionState {
    /// アプリケーションデータを送受信してよい状態か判定する。
    pub const fn allows_application_data(self) -> bool {
        matches!(self, Self::Connected)
    }

    /// これ以上状態が進まない終端かを判定する。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed)
    }
}

/// 1 本の QUIC コネクション。
#[derive(Clone, Debug)]
pub struct Connection {
    role: StreamInitiator,
    state: ConnectionState,
    local_connection_id: ConnectionId,
    remote_connection_id: ConnectionId,
    local_parameters: TransportParameters,
    remote_parameters: Option<TransportParameters>,
    send_window: SendWindow,
    receive_window: ReceiveWindow,
    streams: StreamRegistry,
    next_bidirectional_index: u64,
    next_unidirectional_index: u64,
    peer_max_bidirectional_streams: u64,
    peer_max_unidirectional_streams: u64,
    congestion: CongestionController,
    round_trip: RoundTripEstimator,
}

impl Connection {
    /// コネクションを開始する。
    pub fn start(
        role: StreamInitiator,
        local_connection_id: ConnectionId,
        remote_connection_id: ConnectionId,
        local_parameters: TransportParameters,
    ) -> Self {
        Self {
            role,
            state: ConnectionState::Initial,
            local_connection_id,
            remote_connection_id,
            local_parameters,
            remote_parameters: None,
            send_window: SendWindow::new(0),
            receive_window: ReceiveWindow::new(local_parameters.initial_max_data),
            streams: StreamRegistry::new(),
            next_bidirectional_index: 0,
            next_unidirectional_index: 0,
            peer_max_bidirectional_streams: 0,
            peer_max_unidirectional_streams: 0,
            congestion: CongestionController::new(DEFAULT_MAX_DATAGRAM_SIZE),
            round_trip: RoundTripEstimator::new(),
        }
    }

    /// 現在の状態を返す。
    pub const fn to_state(&self) -> ConnectionState {
        self.state
    }

    /// 自分の役割を返す。
    pub const fn to_role(&self) -> StreamInitiator {
        self.role
    }

    /// 自分側のコネクション ID を返す。
    pub const fn to_local_connection_id(&self) -> ConnectionId {
        self.local_connection_id
    }

    /// 相手側のコネクション ID を返す。
    pub const fn to_remote_connection_id(&self) -> ConnectionId {
        self.remote_connection_id
    }

    /// 相手側のコネクション ID を差し替える (Retry や NEW_CONNECTION_ID の処理後)。
    pub const fn adopt_remote_connection_id(&mut self, id: ConnectionId) {
        self.remote_connection_id = id;
    }

    /// RTT 推定器を可変参照する。
    pub const fn to_round_trip_mut(&mut self) -> &mut RoundTripEstimator {
        &mut self.round_trip
    }

    /// 輻輳制御器を可変参照する。
    pub const fn to_congestion_mut(&mut self) -> &mut CongestionController {
        &mut self.congestion
    }

    /// ストリーム台帳を参照する。
    pub const fn to_streams(&self) -> &StreamRegistry {
        &self.streams
    }

    /// ストリーム台帳を可変参照する。
    pub const fn to_streams_mut(&mut self) -> &mut StreamRegistry {
        &mut self.streams
    }

    /// TLS ハンドシェイクの開始を記録する。
    pub fn record_handshake_started(&mut self) -> Result<()> {
        if self.state != ConnectionState::Initial {
            return Err(Error::Transport(TransportErrorCode::ProtocolViolation));
        }
        self.state = ConnectionState::Handshaking;
        Ok(())
    }

    /// 相手のトランスポートパラメータを取り込み、ハンドシェイク完了を記録する。
    pub fn record_handshake_completed(&mut self, remote: TransportParameters) -> Result<()> {
        if !matches!(self.state, ConnectionState::Initial | ConnectionState::Handshaking) {
            return Err(Error::Transport(TransportErrorCode::ProtocolViolation));
        }
        remote.verify().map_err(|_| Error::Transport(TransportErrorCode::TransportParameterError))?;
        self.send_window.raise_limit(remote.initial_max_data);
        self.peer_max_bidirectional_streams = remote.initial_max_streams_bidi;
        self.peer_max_unidirectional_streams = remote.initial_max_streams_uni;
        self.remote_parameters = Some(remote);
        self.state = ConnectionState::Connected;
        Ok(())
    }

    /// 相手のトランスポートパラメータを返す。ハンドシェイク前は [`None`]。
    pub const fn to_remote_parameters(&self) -> Option<&TransportParameters> {
        self.remote_parameters.as_ref()
    }

    /// 自分のトランスポートパラメータを返す。
    pub const fn to_local_parameters(&self) -> &TransportParameters {
        &self.local_parameters
    }

    /// 新しいストリームを開く。ID を採番して台帳に登録する。
    pub fn open_stream(&mut self, direction: StreamDirection) -> Result<StreamId> {
        if !self.state.allows_application_data() {
            return Err(Error::Closed);
        }
        self.verify_stream_budget(direction)?;
        let index = self.reserve_stream_index(direction);
        let id = StreamId::try_from_parts(self.role, direction, index)?;
        let stream = Stream::open(
            id,
            self.role,
            self.compute_initial_send_limit(direction),
            self.compute_initial_receive_limit(direction),
        );
        self.streams.insert(stream)?;
        Ok(id)
    }

    /// 相手が開いたストリームを受け入れる。
    pub fn accept_stream(&mut self, id: StreamId) -> Result<()> {
        if id.to_initiator() == self.role {
            return Err(Error::Transport(TransportErrorCode::StreamStateError));
        }
        if self.streams.find(id).is_some() {
            return Ok(());
        }
        let direction = id.to_direction();
        let stream = Stream::open(
            id,
            self.role,
            self.compute_initial_send_limit(direction),
            self.compute_initial_receive_limit(direction),
        );
        self.streams.insert(stream)
    }

    /// 相手が許可したストリーム本数の残りを確認する。
    fn verify_stream_budget(&self, direction: StreamDirection) -> Result<()> {
        let (used, allowed) = match direction {
            StreamDirection::Bidirectional => {
                (self.next_bidirectional_index, self.peer_max_bidirectional_streams)
            }
            StreamDirection::Unidirectional => {
                (self.next_unidirectional_index, self.peer_max_unidirectional_streams)
            }
        };
        if used >= allowed {
            return Err(Error::WouldBlock);
        }
        Ok(())
    }

    /// 次のストリーム連番を確保する。
    fn reserve_stream_index(&mut self, direction: StreamDirection) -> u64 {
        let counter = match direction {
            StreamDirection::Bidirectional => &mut self.next_bidirectional_index,
            StreamDirection::Unidirectional => &mut self.next_unidirectional_index,
        };
        let index = *counter;
        *counter += 1;
        index
    }

    /// 新規ストリームの初期送信上限を相手のパラメータから求める。
    fn compute_initial_send_limit(&self, direction: StreamDirection) -> u64 {
        let Some(remote) = self.remote_parameters.as_ref() else {
            return 0;
        };
        match direction {
            StreamDirection::Unidirectional => remote.initial_max_stream_data_uni,
            // 自分が開いた双方向ストリームは相手にとって "remote" 側になる。
            StreamDirection::Bidirectional => remote.initial_max_stream_data_bidi_remote,
        }
    }

    /// 新規ストリームの初期受信上限を自分のパラメータから求める。
    fn compute_initial_receive_limit(&self, direction: StreamDirection) -> u64 {
        match direction {
            StreamDirection::Unidirectional => self.local_parameters.initial_max_stream_data_uni,
            StreamDirection::Bidirectional => {
                self.local_parameters.initial_max_stream_data_bidi_local
            }
        }
    }

    /// 相手からの MAX_STREAMS を反映する。
    pub const fn grant_stream_budget(&mut self, direction: StreamDirection, maximum: u64) {
        let slot = match direction {
            StreamDirection::Bidirectional => &mut self.peer_max_bidirectional_streams,
            StreamDirection::Unidirectional => &mut self.peer_max_unidirectional_streams,
        };
        if maximum > *slot {
            *slot = maximum;
        }
    }

    /// 相手からの MAX_DATA を反映する。
    pub fn grant_send_credit(&mut self, limit: u64) {
        self.send_window.raise_limit(limit);
    }

    /// コネクション全体で今送れるバイト数を返す。輻輳ウィンドウとの小さい方を採る。
    pub const fn measure_sendable(&self) -> u64 {
        let flow = self.send_window.measure_available();
        let congestion = self.congestion.measure_sendable();
        if flow < congestion { flow } else { congestion }
    }

    /// コネクション全体の受信量を `bytes` だけ進める。
    pub fn record_received(&mut self, bytes: u64) -> Result<()> {
        let end = self.receive_window.to_consumed().saturating_add(bytes);
        self.receive_window.consume_to(end)
    }

    /// 受信フロー制御の上限を引き上げるべきなら新しい上限を返す。
    pub fn suggest_receive_credit(&mut self) -> Option<u64> {
        self.receive_window.suggest_new_limit()
    }

    /// CONNECTION_CLOSE を送ったことを記録する。
    pub const fn record_close_sent(&mut self) {
        if !self.state.is_terminal() {
            self.state = ConnectionState::Closing;
        }
    }

    /// CONNECTION_CLOSE を受け取ったことを記録する。
    pub const fn record_close_received(&mut self) {
        if !self.state.is_terminal() {
            self.state = ConnectionState::Draining;
        }
    }

    /// 終了待機時間が経過したことを記録する。
    pub const fn record_drain_finished(&mut self) {
        self.state = ConnectionState::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect_as_client() -> Connection {
        let local = ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("valid length");
        let remote = ConnectionId::try_from_slice(&[5, 6, 7, 8]).expect("valid length");
        let mut connection = Connection::start(
            StreamInitiator::Client,
            local,
            remote,
            TransportParameters::new_for_web_transport(),
        );
        connection
            .record_handshake_completed(TransportParameters::new_for_web_transport())
            .expect("valid parameters");
        connection
    }

    #[test]
    fn refuses_streams_before_the_handshake_completes() {
        let local = ConnectionId::EMPTY;
        let mut connection = Connection::start(
            StreamInitiator::Client,
            local,
            local,
            TransportParameters::new_for_web_transport(),
        );
        assert_eq!(connection.open_stream(StreamDirection::Bidirectional), Err(Error::Closed));
    }

    #[test]
    fn numbers_client_streams_from_zero_in_steps_of_four() {
        let mut connection = connect_as_client();
        let first = connection.open_stream(StreamDirection::Bidirectional).expect("budget");
        let second = connection.open_stream(StreamDirection::Bidirectional).expect("budget");
        assert_eq!(first.to_u64(), 0);
        assert_eq!(second.to_u64(), 4);
    }

    #[test]
    fn counts_directions_separately() {
        let mut connection = connect_as_client();
        let bidi = connection.open_stream(StreamDirection::Bidirectional).expect("budget");
        let uni = connection.open_stream(StreamDirection::Unidirectional).expect("budget");
        assert_eq!(bidi.to_u64(), 0);
        assert_eq!(uni.to_u64(), 2);
    }

    #[test]
    fn blocks_once_the_peer_stream_budget_is_spent() {
        let mut connection = connect_as_client();
        connection.grant_stream_budget(StreamDirection::Unidirectional, 0);
        let mut parameters = TransportParameters::new_for_web_transport();
        parameters.initial_max_streams_uni = 1;
        let mut fresh = Connection::start(
            StreamInitiator::Client,
            ConnectionId::EMPTY,
            ConnectionId::EMPTY,
            TransportParameters::new_for_web_transport(),
        );
        fresh.record_handshake_completed(parameters).expect("valid parameters");
        fresh.open_stream(StreamDirection::Unidirectional).expect("first is allowed");
        assert_eq!(fresh.open_stream(StreamDirection::Unidirectional), Err(Error::WouldBlock));
    }

    #[test]
    fn rejects_accepting_a_stream_this_endpoint_initiated() {
        let mut connection = connect_as_client();
        let id = StreamId::try_from_u64(0).expect("in range");
        assert_eq!(
            connection.accept_stream(id),
            Err(Error::Transport(TransportErrorCode::StreamStateError))
        );
    }

    #[test]
    fn accepts_a_peer_initiated_stream_once() {
        let mut connection = connect_as_client();
        let id = StreamId::try_from_u64(1).expect("in range");
        connection.accept_stream(id).expect("server initiated");
        connection.accept_stream(id).expect("idempotent");
        assert_eq!(connection.to_streams().count(), 1);
    }

    #[test]
    fn walks_the_closing_sequence_to_closed() {
        let mut connection = connect_as_client();
        connection.record_close_sent();
        assert_eq!(connection.to_state(), ConnectionState::Closing);
        connection.record_drain_finished();
        assert!(connection.to_state().is_terminal());
    }
}
