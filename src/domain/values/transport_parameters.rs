//! QUIC トランスポートパラメータ (RFC 9000 §18) と WebTransport 用の拡張。
//!
//! 値の集合であって振る舞いを持たないため値オブジェクトとして扱う。ワイヤ形式への
//! 変換は `infrastructure::codecs::transport_parameters` が担当する。

use crate::domain::values::connection_ids::ConnectionId;
use core::time::Duration;

/// QUIC が要求する最小の UDP ペイロードサイズ (RFC 9000 §14)。
pub const MIN_DATAGRAM_SIZE: u64 = 1200;

/// 本実装が既定で用いる最大 UDP ペイロードサイズ。IPv6 の最小 MTU から算出する。
pub const DEFAULT_MAX_DATAGRAM_SIZE: u64 = 1350;

/// `max_udp_payload_size` の仕様上の下限 (RFC 9000 §18.2)。
pub const MIN_MAX_UDP_PAYLOAD_SIZE: u64 = 1200;

/// `ack_delay_exponent` の既定値。
pub const DEFAULT_ACK_DELAY_EXPONENT: u8 = 3;

/// `max_ack_delay` の既定値。
pub const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// `active_connection_id_limit` の仕様上の下限。
pub const MIN_ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;

/// ハンドシェイクで交換するトランスポートパラメータ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TransportParameters {
    /// 相手が送ってきた `initial_source_connection_id`。
    pub initial_source_connection_id: Option<ConnectionId>,
    /// サーバのみが送る `original_destination_connection_id`。
    pub original_destination_connection_id: Option<ConnectionId>,
    /// サーバのみが送る `retry_source_connection_id`。
    pub retry_source_connection_id: Option<ConnectionId>,
    /// アイドルタイムアウト。`None` は無効を意味する。
    pub max_idle_timeout: Option<Duration>,
    /// 受信可能な最大 UDP ペイロードサイズ。
    pub max_udp_payload_size: u64,
    /// コネクション全体の初期受信フロー制御上限。
    pub initial_max_data: u64,
    /// 相手が開始した双方向ストリームの初期受信上限。
    pub initial_max_stream_data_bidi_local: u64,
    /// 自分が開始した双方向ストリームの初期受信上限。
    pub initial_max_stream_data_bidi_remote: u64,
    /// 単方向ストリームの初期受信上限。
    pub initial_max_stream_data_uni: u64,
    /// 受け入れる双方向ストリームの本数。
    pub initial_max_streams_bidi: u64,
    /// 受け入れる単方向ストリームの本数。
    pub initial_max_streams_uni: u64,
    /// ACK 遅延のスケール指数。
    pub ack_delay_exponent: u8,
    /// ACK を保留してよい最大時間。
    pub max_ack_delay: Duration,
    /// アクティブに保持できるコネクション ID の数。
    pub active_connection_id_limit: u64,
    /// 相手のアドレス移行を禁止するか。
    pub disable_active_migration: bool,
    /// DATAGRAM フレームで受信できる最大長 (RFC 9221)。`None` は非対応。
    pub max_datagram_frame_size: Option<u64>,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportParameters {
    /// 仕様上の既定値で初期化する。
    pub const fn new() -> Self {
        Self {
            initial_source_connection_id: None,
            original_destination_connection_id: None,
            retry_source_connection_id: None,
            max_idle_timeout: None,
            max_udp_payload_size: 65_527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay: DEFAULT_MAX_ACK_DELAY,
            active_connection_id_limit: MIN_ACTIVE_CONNECTION_ID_LIMIT,
            disable_active_migration: false,
            max_datagram_frame_size: None,
        }
    }

    /// WebTransport クライアントとして妥当な既定値を組み立てる。
    ///
    /// HTTP/3 の制御・QPACK 用一方向ストリーム 3 本に加え、WebTransport 用の余地を確保する。
    pub const fn new_for_web_transport() -> Self {
        Self {
            max_idle_timeout: Some(Duration::from_secs(30)),
            max_udp_payload_size: DEFAULT_MAX_DATAGRAM_SIZE,
            initial_max_data: 1 << 20,
            initial_max_stream_data_bidi_local: 1 << 18,
            initial_max_stream_data_bidi_remote: 1 << 18,
            initial_max_stream_data_uni: 1 << 18,
            initial_max_streams_bidi: 16,
            initial_max_streams_uni: 16,
            max_datagram_frame_size: Some(65_535),
            ..Self::new()
        }
    }

    /// 受け取ったパラメータが仕様の制約を満たすか検証する (RFC 9000 §18.2)。
    pub const fn verify(&self) -> Result<(), TransportParameterViolation> {
        if self.max_udp_payload_size < MIN_MAX_UDP_PAYLOAD_SIZE {
            return Err(TransportParameterViolation::UdpPayloadTooSmall);
        }
        if self.ack_delay_exponent > 20 {
            return Err(TransportParameterViolation::AckDelayExponentTooLarge);
        }
        if self.max_ack_delay.as_millis() >= 1 << 14 {
            return Err(TransportParameterViolation::MaxAckDelayTooLarge);
        }
        if self.active_connection_id_limit < MIN_ACTIVE_CONNECTION_ID_LIMIT {
            return Err(TransportParameterViolation::ActiveConnectionIdLimitTooSmall);
        }
        Ok(())
    }

    /// ACK 遅延の生値を [`Duration`] へ展開する。
    pub const fn decode_ack_delay(&self, encoded: u64) -> Duration {
        Duration::from_micros(encoded.saturating_mul(1 << self.ack_delay_exponent))
    }
}

/// トランスポートパラメータの制約違反。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportParameterViolation {
    /// `max_udp_payload_size` が 1200 未満。
    UdpPayloadTooSmall,
    /// `ack_delay_exponent` が 20 を超えている。
    AckDelayExponentTooLarge,
    /// `max_ack_delay` が 2^14 ミリ秒以上。
    MaxAckDelayTooLarge,
    /// `active_connection_id_limit` が 2 未満。
    ActiveConnectionIdLimitTooSmall,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_web_transport_defaults() {
        assert_eq!(TransportParameters::new_for_web_transport().verify(), Ok(()));
    }

    #[test]
    fn rejects_an_undersized_udp_payload_limit() {
        let parameters = TransportParameters { max_udp_payload_size: 1199, ..Default::default() };
        assert_eq!(parameters.verify(), Err(TransportParameterViolation::UdpPayloadTooSmall));
    }

    #[test]
    fn rejects_an_oversized_ack_delay_exponent() {
        let parameters = TransportParameters { ack_delay_exponent: 21, ..Default::default() };
        assert_eq!(
            parameters.verify(),
            Err(TransportParameterViolation::AckDelayExponentTooLarge)
        );
    }

    #[test]
    fn scales_ack_delay_by_the_negotiated_exponent() {
        let parameters = TransportParameters { ack_delay_exponent: 3, ..Default::default() };
        // 2^3 = 8 マイクロ秒刻み。
        assert_eq!(parameters.decode_ack_delay(1000), Duration::from_micros(8000));
    }
}
