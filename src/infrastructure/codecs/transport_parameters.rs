//! トランスポートパラメータの符号化・復号 (RFC 9000 §18)。
//!
//! TLS 拡張 `quic_transport_parameters` の中身。`識別子 (i) || 長さ (i) || 値` の並び。

use crate::domain::errors::CodecError;
use crate::domain::values::connection_ids::ConnectionId;
use crate::domain::values::transport_parameters::TransportParameters;
use crate::infrastructure::codecs::buffers::{Reader, Writer};
use core::time::Duration;

/// パラメータ識別子。
pub mod ids {
    /// サーバのみ。クライアントが最初に選んだ宛先コネクション ID。
    pub const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    /// アイドルタイムアウト (ミリ秒)。
    pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
    /// ステートレスリセットトークン。
    pub const STATELESS_RESET_TOKEN: u64 = 0x02;
    /// 受信可能な最大 UDP ペイロードサイズ。
    pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    /// コネクション全体の初期受信上限。
    pub const INITIAL_MAX_DATA: u64 = 0x04;
    /// 相手が開始した双方向ストリームの初期受信上限。
    pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    /// 自分が開始した双方向ストリームの初期受信上限。
    pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    /// 単方向ストリームの初期受信上限。
    pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    /// 受け入れる双方向ストリームの本数。
    pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    /// 受け入れる単方向ストリームの本数。
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    /// ACK 遅延のスケール指数。
    pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
    /// ACK を保留してよい最大時間 (ミリ秒)。
    pub const MAX_ACK_DELAY: u64 = 0x0b;
    /// アドレス移行の禁止。値は空。
    pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    /// サーバの優先アドレス。
    pub const PREFERRED_ADDRESS: u64 = 0x0d;
    /// 保持できるコネクション ID の数。
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    /// 送信元コネクション ID。
    pub const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    /// サーバのみ。Retry を送ったときの送信元コネクション ID。
    pub const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
    /// DATAGRAM フレームの最大長 (RFC 9221 §3)。
    pub const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
}

/// トランスポートパラメータ一式を書き出す。
///
/// 既定値と同じ項目は省略する。相手は欠けた項目を既定値として解釈する。
pub fn encode_transport_parameters(
    parameters: &TransportParameters,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    write_connection_id_parameter(
        writer,
        ids::INITIAL_SOURCE_CONNECTION_ID,
        parameters.initial_source_connection_id,
    )?;
    write_connection_id_parameter(
        writer,
        ids::ORIGINAL_DESTINATION_CONNECTION_ID,
        parameters.original_destination_connection_id,
    )?;
    write_connection_id_parameter(
        writer,
        ids::RETRY_SOURCE_CONNECTION_ID,
        parameters.retry_source_connection_id,
    )?;
    write_integer_parameters(parameters, writer)?;
    write_optional_parameters(parameters, writer)
}

/// 常に送る整数パラメータをまとめて書く。
fn write_integer_parameters(
    parameters: &TransportParameters,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    let entries = [
        (ids::MAX_UDP_PAYLOAD_SIZE, parameters.max_udp_payload_size),
        (ids::INITIAL_MAX_DATA, parameters.initial_max_data),
        (
            ids::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            parameters.initial_max_stream_data_bidi_local,
        ),
        (
            ids::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            parameters.initial_max_stream_data_bidi_remote,
        ),
        (ids::INITIAL_MAX_STREAM_DATA_UNI, parameters.initial_max_stream_data_uni),
        (ids::INITIAL_MAX_STREAMS_BIDI, parameters.initial_max_streams_bidi),
        (ids::INITIAL_MAX_STREAMS_UNI, parameters.initial_max_streams_uni),
        (ids::ACK_DELAY_EXPONENT, u64::from(parameters.ack_delay_exponent)),
        (ids::MAX_ACK_DELAY, parameters.max_ack_delay.as_millis() as u64),
        (ids::ACTIVE_CONNECTION_ID_LIMIT, parameters.active_connection_id_limit),
    ];
    for (id, value) in entries {
        write_integer_parameter(writer, id, value)?;
    }
    Ok(())
}

/// 有効なときだけ送るパラメータを書く。
fn write_optional_parameters(
    parameters: &TransportParameters,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    if let Some(timeout) = parameters.max_idle_timeout {
        write_integer_parameter(writer, ids::MAX_IDLE_TIMEOUT, timeout.as_millis() as u64)?;
    }
    if let Some(size) = parameters.max_datagram_frame_size {
        write_integer_parameter(writer, ids::MAX_DATAGRAM_FRAME_SIZE, size)?;
    }
    if parameters.disable_active_migration {
        writer.write_var_int_from(ids::DISABLE_ACTIVE_MIGRATION)?;
        writer.write_var_int_from(0)?;
    }
    Ok(())
}

/// 整数値のパラメータを 1 つ書く。
fn write_integer_parameter(
    writer: &mut Writer<'_>,
    id: u64,
    value: u64,
) -> Result<(), CodecError> {
    let mut encoded = [0u8; 8];
    let mut inner = Writer::new(&mut encoded);
    inner.write_var_int_from(value)?;
    let len = inner.to_position();

    writer.write_var_int_from(id)?;
    writer.write_var_int_from(len as u64)?;
    writer.write_bytes(&encoded[..len])
}

/// コネクション ID のパラメータを 1 つ書く。値がなければ何も書かない。
fn write_connection_id_parameter(
    writer: &mut Writer<'_>,
    id: u64,
    connection_id: Option<ConnectionId>,
) -> Result<(), CodecError> {
    let Some(connection_id) = connection_id else {
        return Ok(());
    };
    writer.write_var_int_from(id)?;
    writer.write_length_prefixed(connection_id.as_slice())
}

/// トランスポートパラメータ一式を読む。未知の識別子は読み飛ばす。
pub fn decode_transport_parameters(
    source: &[u8],
) -> Result<TransportParameters, CodecError> {
    let mut parameters = TransportParameters::new();
    let mut reader = Reader::new(source);
    while !reader.is_empty() {
        let id = reader.read_var_int()?.to_u64();
        let value = reader.read_length_prefixed()?;
        apply_parameter(&mut parameters, id, value)?;
    }
    Ok(parameters)
}

/// 1 つのパラメータを取り込む。
fn apply_parameter(
    parameters: &mut TransportParameters,
    id: u64,
    value: &[u8],
) -> Result<(), CodecError> {
    match id {
        ids::ORIGINAL_DESTINATION_CONNECTION_ID => {
            parameters.original_destination_connection_id =
                Some(ConnectionId::try_from_slice(value)?);
        }
        ids::INITIAL_SOURCE_CONNECTION_ID => {
            parameters.initial_source_connection_id = Some(ConnectionId::try_from_slice(value)?);
        }
        ids::RETRY_SOURCE_CONNECTION_ID => {
            parameters.retry_source_connection_id = Some(ConnectionId::try_from_slice(value)?);
        }
        ids::DISABLE_ACTIVE_MIGRATION => {
            if !value.is_empty() {
                return Err(CodecError::MalformedField);
            }
            parameters.disable_active_migration = true;
        }
        ids::STATELESS_RESET_TOKEN | ids::PREFERRED_ADDRESS => {
            // 本実装では未使用。長さの検証だけ行って読み飛ばす。
        }
        _ => apply_integer_parameter(parameters, id, value)?,
    }
    Ok(())
}

/// 整数値をとるパラメータを取り込む。未知の識別子は無視する。
fn apply_integer_parameter(
    parameters: &mut TransportParameters,
    id: u64,
    value: &[u8],
) -> Result<(), CodecError> {
    let mut reader = Reader::new(value);
    let Ok(number) = reader.read_var_int() else {
        // 未知のパラメータは中身を解釈せず無視する (RFC 9000 §7.4.2)。
        return Ok(());
    };
    let number = number.to_u64();
    match id {
        ids::MAX_IDLE_TIMEOUT => {
            parameters.max_idle_timeout =
                (number > 0).then(|| Duration::from_millis(number));
        }
        ids::MAX_UDP_PAYLOAD_SIZE => parameters.max_udp_payload_size = number,
        ids::INITIAL_MAX_DATA => parameters.initial_max_data = number,
        ids::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
            parameters.initial_max_stream_data_bidi_local = number;
        }
        ids::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
            parameters.initial_max_stream_data_bidi_remote = number;
        }
        ids::INITIAL_MAX_STREAM_DATA_UNI => parameters.initial_max_stream_data_uni = number,
        ids::INITIAL_MAX_STREAMS_BIDI => parameters.initial_max_streams_bidi = number,
        ids::INITIAL_MAX_STREAMS_UNI => parameters.initial_max_streams_uni = number,
        ids::ACK_DELAY_EXPONENT => parameters.ack_delay_exponent = number as u8,
        ids::MAX_ACK_DELAY => parameters.max_ack_delay = Duration::from_millis(number),
        ids::ACTIVE_CONNECTION_ID_LIMIT => parameters.active_connection_id_limit = number,
        ids::MAX_DATAGRAM_FRAME_SIZE => parameters.max_datagram_frame_size = Some(number),
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_the_web_transport_defaults() {
        let original = TransportParameters::new_for_web_transport();
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        encode_transport_parameters(&original, &mut writer).expect("buffer is large enough");
        let written = writer.to_position();

        let decoded = decode_transport_parameters(&buffer[..written]).expect("valid encoding");
        assert_eq!(decoded, original);
    }

    #[test]
    fn round_trips_the_connection_id_parameters() {
        let original = TransportParameters {
            initial_source_connection_id: Some(
                ConnectionId::try_from_slice(&[1, 2, 3, 4]).expect("valid length"),
            ),
            original_destination_connection_id: Some(
                ConnectionId::try_from_slice(&[9, 9]).expect("valid length"),
            ),
            ..TransportParameters::new_for_web_transport()
        };
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        encode_transport_parameters(&original, &mut writer).expect("room");
        let written = writer.to_position();

        let decoded = decode_transport_parameters(&buffer[..written]).expect("valid encoding");
        assert_eq!(decoded.initial_source_connection_id, original.initial_source_connection_id);
        assert_eq!(
            decoded.original_destination_connection_id,
            original.original_destination_connection_id
        );
    }

    #[test]
    fn round_trips_the_migration_flag() {
        let original = TransportParameters {
            disable_active_migration: true,
            ..TransportParameters::new_for_web_transport()
        };
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        encode_transport_parameters(&original, &mut writer).expect("room");
        let written = writer.to_position();

        let decoded = decode_transport_parameters(&buffer[..written]).expect("valid encoding");
        assert!(decoded.disable_active_migration);
    }

    #[test]
    fn skips_unknown_parameter_identifiers() {
        // 識別子 0x3fff (未定義) を先頭に置いても残りは正しく読める。
        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(0x3fff).expect("room");
        writer.write_length_prefixed(&[0xde, 0xad]).expect("room");
        write_integer_parameter(&mut writer, ids::INITIAL_MAX_DATA, 4096).expect("room");
        let written = writer.to_position();

        let decoded = decode_transport_parameters(&buffer[..written]).expect("valid encoding");
        assert_eq!(decoded.initial_max_data, 4096);
    }

    #[test]
    fn treats_a_zero_idle_timeout_as_disabled() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        write_integer_parameter(&mut writer, ids::MAX_IDLE_TIMEOUT, 0).expect("room");
        let written = writer.to_position();

        let decoded = decode_transport_parameters(&buffer[..written]).expect("valid encoding");
        assert_eq!(decoded.max_idle_timeout, None);
    }

    #[test]
    fn rejects_a_migration_flag_that_carries_a_value() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        writer.write_var_int_from(ids::DISABLE_ACTIVE_MIGRATION).expect("room");
        writer.write_length_prefixed(&[0x01]).expect("room");
        let written = writer.to_position();

        assert_eq!(
            decode_transport_parameters(&buffer[..written]),
            Err(CodecError::MalformedField)
        );
    }

    #[test]
    fn reports_a_truncated_parameter_list() {
        // 長さフィールドが実際の残りより長い。
        let source = [0x04u8, 0x08, 0x01];
        assert_eq!(decode_transport_parameters(&source), Err(CodecError::UnexpectedEnd));
    }
}
