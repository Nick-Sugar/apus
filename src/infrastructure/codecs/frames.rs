//! QUIC フレーム (RFC 9000 §19) と DATAGRAM 拡張 (RFC 9221 §4)。
//!
//! 復号したフレームは入力バッファを借用する。ACK レンジも展開せず、必要になったときに
//! [`AckFrame::iterate_ranges`] で走査する。

use crate::domain::errors::CodecError;
use crate::domain::values::connection_ids::ConnectionId;
use crate::domain::values::stream_ids::{StreamDirection, StreamId};
use crate::infrastructure::codecs::buffers::{Reader, Writer};

/// ステートレスリセットトークンの長さ。
pub const STATELESS_RESET_TOKEN_LEN: usize = 16;

/// PATH_CHALLENGE / PATH_RESPONSE のデータ長。
pub const PATH_DATA_LEN: usize = 8;

/// フレーム型 ID。
pub mod types {
    /// PADDING。
    pub const PADDING: u64 = 0x00;
    /// PING。
    pub const PING: u64 = 0x01;
    /// ACK (ECN カウントなし)。
    pub const ACK: u64 = 0x02;
    /// ACK (ECN カウントあり)。
    pub const ACK_WITH_ECN: u64 = 0x03;
    /// RESET_STREAM。
    pub const RESET_STREAM: u64 = 0x04;
    /// STOP_SENDING。
    pub const STOP_SENDING: u64 = 0x05;
    /// CRYPTO。
    pub const CRYPTO: u64 = 0x06;
    /// NEW_TOKEN。
    pub const NEW_TOKEN: u64 = 0x07;
    /// STREAM の基底値。下位 3 ビットが OFF/LEN/FIN を示す。
    pub const STREAM_BASE: u64 = 0x08;
    /// STREAM の最大値。
    pub const STREAM_MAX: u64 = 0x0f;
    /// MAX_DATA。
    pub const MAX_DATA: u64 = 0x10;
    /// MAX_STREAM_DATA。
    pub const MAX_STREAM_DATA: u64 = 0x11;
    /// MAX_STREAMS (双方向)。
    pub const MAX_STREAMS_BIDI: u64 = 0x12;
    /// MAX_STREAMS (単方向)。
    pub const MAX_STREAMS_UNI: u64 = 0x13;
    /// DATA_BLOCKED。
    pub const DATA_BLOCKED: u64 = 0x14;
    /// STREAM_DATA_BLOCKED。
    pub const STREAM_DATA_BLOCKED: u64 = 0x15;
    /// STREAMS_BLOCKED (双方向)。
    pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
    /// STREAMS_BLOCKED (単方向)。
    pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
    /// NEW_CONNECTION_ID。
    pub const NEW_CONNECTION_ID: u64 = 0x18;
    /// RETIRE_CONNECTION_ID。
    pub const RETIRE_CONNECTION_ID: u64 = 0x19;
    /// PATH_CHALLENGE。
    pub const PATH_CHALLENGE: u64 = 0x1a;
    /// PATH_RESPONSE。
    pub const PATH_RESPONSE: u64 = 0x1b;
    /// CONNECTION_CLOSE (トランスポート層由来)。
    pub const CONNECTION_CLOSE_TRANSPORT: u64 = 0x1c;
    /// CONNECTION_CLOSE (アプリケーション層由来)。
    pub const CONNECTION_CLOSE_APPLICATION: u64 = 0x1d;
    /// HANDSHAKE_DONE。
    pub const HANDSHAKE_DONE: u64 = 0x1e;
    /// DATAGRAM (長さフィールドなし)。
    pub const DATAGRAM: u64 = 0x30;
    /// DATAGRAM (長さフィールドあり)。
    pub const DATAGRAM_WITH_LENGTH: u64 = 0x31;
}

/// STREAM フレームの OFF ビット。
const STREAM_BIT_OFFSET: u64 = 0x04;
/// STREAM フレームの LEN ビット。
const STREAM_BIT_LENGTH: u64 = 0x02;
/// STREAM フレームの FIN ビット。
const STREAM_BIT_FIN: u64 = 0x01;

/// ECN カウント (RFC 9000 §19.3.2)。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct EcnCounts {
    /// ECT(0) を付けて受信したパケット数。
    pub ect0: u64,
    /// ECT(1) を付けて受信したパケット数。
    pub ect1: u64,
    /// CE マークを受けたパケット数。
    pub congestion_experienced: u64,
}

/// ACK フレーム。レンジ列は未展開のまま保持する。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AckFrame<'a> {
    /// 確認応答する最大のパケット番号。
    pub largest_acknowledged: u64,
    /// 符号化された ACK 遅延。実時間への換算には `ack_delay_exponent` が要る。
    pub ack_delay: u64,
    /// `largest_acknowledged` から連続して確認応答する個数。
    pub first_ack_range: u64,
    /// 追加の (Gap, Range) 対。
    ranges: &'a [u8],
    /// `ranges` に含まれる対の個数。
    range_count: u64,
    /// ECN カウント。型 0x03 のときのみ存在する。
    pub ecn_counts: Option<EcnCounts>,
}

impl<'a> AckFrame<'a> {
    /// 確認応答されたパケット番号の閉区間を新しい順に走査する。
    pub fn iterate_ranges(&self) -> AckRangeIterator<'a> {
        AckRangeIterator {
            reader: Reader::new(self.ranges),
            next_largest: Some(self.largest_acknowledged),
            first_ack_range: self.first_ack_range,
            remaining: self.range_count,
            emitted_first: false,
        }
    }
}

/// [`AckFrame`] のレンジ走査子。要素は `(最小, 最大)` の閉区間。
#[derive(Clone, Debug)]
pub struct AckRangeIterator<'a> {
    reader: Reader<'a>,
    next_largest: Option<u64>,
    first_ack_range: u64,
    remaining: u64,
    emitted_first: bool,
}

impl Iterator for AckRangeIterator<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        let largest = self.next_largest?;
        if !self.emitted_first {
            self.emitted_first = true;
            let smallest = largest.checked_sub(self.first_ack_range)?;
            self.next_largest = smallest.checked_sub(2);
            return Some((smallest, largest));
        }
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        self.advance_to_next_range(largest)
    }
}

impl AckRangeIterator<'_> {
    /// Gap と Range Length を 1 対読み、次の区間を求める。
    fn advance_to_next_range(&mut self, previous_smallest_minus_two: u64) -> Option<(u64, u64)> {
        let gap = self.reader.read_var_int().ok()?.to_u64();
        let length = self.reader.read_var_int().ok()?.to_u64();
        let largest = previous_smallest_minus_two.checked_sub(gap)?;
        let smallest = largest.checked_sub(length)?;
        self.next_largest = smallest.checked_sub(2);
        Some((smallest, largest))
    }
}

/// STREAM フレーム。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StreamFrame<'a> {
    /// 対象のストリーム。
    pub stream_id: StreamId,
    /// `data` の先頭がストリーム上で占めるオフセット。
    pub offset: u64,
    /// ペイロード。
    pub data: &'a [u8],
    /// このフレームでストリームが終端するか。
    pub fin: bool,
}

/// CONNECTION_CLOSE フレーム。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConnectionCloseFrame<'a> {
    /// エラーコード。
    pub error_code: u64,
    /// 違反の原因となったフレーム型。アプリケーション層由来の場合は [`None`]。
    pub frame_type: Option<u64>,
    /// 終了理由 (UTF-8 とは限らない)。
    pub reason: &'a [u8],
}

/// NEW_CONNECTION_ID フレーム。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NewConnectionIdFrame {
    /// このコネクション ID の通し番号。
    pub sequence_number: u64,
    /// これ未満の通し番号を破棄するよう求める境界。
    pub retire_prior_to: u64,
    /// 新しいコネクション ID。
    pub connection_id: ConnectionId,
    /// 対応するステートレスリセットトークン。
    pub stateless_reset_token: [u8; STATELESS_RESET_TOKEN_LEN],
}

/// QUIC フレーム。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Frame<'a> {
    /// PADDING。連続した個数を保持する。
    Padding(usize),
    /// PING。
    Ping,
    /// ACK。
    Ack(AckFrame<'a>),
    /// RESET_STREAM。
    ResetStream {
        /// 対象のストリーム。
        stream_id: StreamId,
        /// アプリケーション定義のエラーコード。
        error_code: u64,
        /// ストリームの最終サイズ。
        final_size: u64,
    },
    /// STOP_SENDING。
    StopSending {
        /// 対象のストリーム。
        stream_id: StreamId,
        /// アプリケーション定義のエラーコード。
        error_code: u64,
    },
    /// CRYPTO。
    Crypto {
        /// ハンドシェイクストリーム上のオフセット。
        offset: u64,
        /// ペイロード。
        data: &'a [u8],
    },
    /// NEW_TOKEN。
    NewToken {
        /// 次回接続で提示するトークン。
        token: &'a [u8],
    },
    /// STREAM。
    Stream(StreamFrame<'a>),
    /// MAX_DATA。
    MaxData {
        /// コネクション全体の新しい受信上限。
        maximum: u64,
    },
    /// MAX_STREAM_DATA。
    MaxStreamData {
        /// 対象のストリーム。
        stream_id: StreamId,
        /// このストリームの新しい受信上限。
        maximum: u64,
    },
    /// MAX_STREAMS。
    MaxStreams {
        /// 対象の方向。
        direction: StreamDirection,
        /// 開設を許可する累計本数。
        maximum: u64,
    },
    /// DATA_BLOCKED。
    DataBlocked {
        /// 送信が止まった時点の上限。
        limit: u64,
    },
    /// STREAM_DATA_BLOCKED。
    StreamDataBlocked {
        /// 対象のストリーム。
        stream_id: StreamId,
        /// 送信が止まった時点の上限。
        limit: u64,
    },
    /// STREAMS_BLOCKED。
    StreamsBlocked {
        /// 対象の方向。
        direction: StreamDirection,
        /// 開設が止まった時点の上限。
        limit: u64,
    },
    /// NEW_CONNECTION_ID。
    NewConnectionId(NewConnectionIdFrame),
    /// RETIRE_CONNECTION_ID。
    RetireConnectionId {
        /// 破棄するコネクション ID の通し番号。
        sequence_number: u64,
    },
    /// PATH_CHALLENGE。
    PathChallenge {
        /// そのまま返してもらう任意データ。
        data: [u8; PATH_DATA_LEN],
    },
    /// PATH_RESPONSE。
    PathResponse {
        /// 受け取った PATH_CHALLENGE のデータ。
        data: [u8; PATH_DATA_LEN],
    },
    /// CONNECTION_CLOSE。
    ConnectionClose(ConnectionCloseFrame<'a>),
    /// HANDSHAKE_DONE。
    HandshakeDone,
    /// DATAGRAM (RFC 9221)。
    Datagram {
        /// ペイロード。
        data: &'a [u8],
    },
}

impl Frame<'_> {
    /// このフレームが確認応答を引き出すか判定する (RFC 9000 §13.2.1)。
    pub const fn is_ack_eliciting(&self) -> bool {
        !matches!(self, Self::Padding(_) | Self::Ack(_) | Self::ConnectionClose(_))
    }

    /// このフレームがフロー制御の対象になるバイト数を返す。
    pub const fn measure_flow_controlled_len(&self) -> u64 {
        match self {
            Self::Stream(frame) => frame.data.len() as u64,
            _ => 0,
        }
    }
}

/// フレームを 1 つ復号する。
pub fn decode_frame<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    let frame_type = reader.read_var_int()?.to_u64();
    match frame_type {
        types::PADDING => Ok(decode_padding(reader)),
        types::PING => Ok(Frame::Ping),
        types::ACK | types::ACK_WITH_ECN => decode_ack(reader, frame_type == types::ACK_WITH_ECN),
        types::RESET_STREAM => decode_reset_stream(reader),
        types::STOP_SENDING => decode_stop_sending(reader),
        types::CRYPTO => decode_crypto(reader),
        types::NEW_TOKEN => Ok(Frame::NewToken { token: reader.read_length_prefixed()? }),
        types::STREAM_BASE..=types::STREAM_MAX => decode_stream(reader, frame_type),
        types::MAX_DATA => Ok(Frame::MaxData { maximum: reader.read_var_int()?.to_u64() }),
        types::MAX_STREAM_DATA => decode_max_stream_data(reader),
        types::MAX_STREAMS_BIDI | types::MAX_STREAMS_UNI => {
            decode_max_streams(reader, frame_type)
        }
        types::DATA_BLOCKED => Ok(Frame::DataBlocked { limit: reader.read_var_int()?.to_u64() }),
        types::STREAM_DATA_BLOCKED => decode_stream_data_blocked(reader),
        types::STREAMS_BLOCKED_BIDI | types::STREAMS_BLOCKED_UNI => {
            decode_streams_blocked(reader, frame_type)
        }
        types::NEW_CONNECTION_ID => decode_new_connection_id(reader),
        types::RETIRE_CONNECTION_ID => {
            Ok(Frame::RetireConnectionId { sequence_number: reader.read_var_int()?.to_u64() })
        }
        types::PATH_CHALLENGE => Ok(Frame::PathChallenge { data: reader.read_array()? }),
        types::PATH_RESPONSE => Ok(Frame::PathResponse { data: reader.read_array()? }),
        types::CONNECTION_CLOSE_TRANSPORT | types::CONNECTION_CLOSE_APPLICATION => {
            decode_connection_close(reader, frame_type == types::CONNECTION_CLOSE_TRANSPORT)
        }
        types::HANDSHAKE_DONE => Ok(Frame::HandshakeDone),
        types::DATAGRAM => Ok(Frame::Datagram { data: reader.read_bytes(reader.measure_remaining())? }),
        types::DATAGRAM_WITH_LENGTH => {
            Ok(Frame::Datagram { data: reader.read_length_prefixed()? })
        }
        unknown => Err(CodecError::UnknownType(unknown)),
    }
}

/// 連続する PADDING をまとめて読む。
fn decode_padding(reader: &mut Reader<'_>) -> Frame<'static> {
    let mut count = 1usize;
    while reader.peek_u8() == Ok(types::PADDING as u8) {
        let _ = reader.read_u8();
        count += 1;
    }
    Frame::Padding(count)
}

/// ACK フレームの本体を読む。
fn decode_ack<'a>(reader: &mut Reader<'a>, with_ecn: bool) -> Result<Frame<'a>, CodecError> {
    let largest_acknowledged = reader.read_var_int()?.to_u64();
    let ack_delay = reader.read_var_int()?.to_u64();
    let range_count = reader.read_var_int()?.to_u64();
    let first_ack_range = reader.read_var_int()?.to_u64();

    // レンジ列は展開せず、走査したぶんだけを入力から切り出して借用する。
    let ranges_start = reader.peek_remaining();
    let position_before = reader.to_position();
    skip_ack_ranges(reader, range_count)?;
    let ranges = &ranges_start[..reader.to_position() - position_before];

    let ecn_counts = if with_ecn { Some(decode_ecn_counts(reader)?) } else { None };
    Ok(Frame::Ack(AckFrame {
        largest_acknowledged,
        ack_delay,
        first_ack_range,
        ranges,
        range_count,
        ecn_counts,
    }))
}

/// レンジ列を読み飛ばして長さだけ確定させる。
fn skip_ack_ranges(reader: &mut Reader<'_>, range_count: u64) -> Result<(), CodecError> {
    for _ in 0..range_count {
        reader.read_var_int()?;
        reader.read_var_int()?;
    }
    Ok(())
}

/// ECN カウントを読む。
fn decode_ecn_counts(reader: &mut Reader<'_>) -> Result<EcnCounts, CodecError> {
    Ok(EcnCounts {
        ect0: reader.read_var_int()?.to_u64(),
        ect1: reader.read_var_int()?.to_u64(),
        congestion_experienced: reader.read_var_int()?.to_u64(),
    })
}

/// RESET_STREAM の本体を読む。
fn decode_reset_stream<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    Ok(Frame::ResetStream {
        stream_id: StreamId::try_from_u64(reader.read_var_int()?.to_u64())?,
        error_code: reader.read_var_int()?.to_u64(),
        final_size: reader.read_var_int()?.to_u64(),
    })
}

/// STOP_SENDING の本体を読む。
fn decode_stop_sending<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    Ok(Frame::StopSending {
        stream_id: StreamId::try_from_u64(reader.read_var_int()?.to_u64())?,
        error_code: reader.read_var_int()?.to_u64(),
    })
}

/// CRYPTO の本体を読む。
fn decode_crypto<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    let offset = reader.read_var_int()?.to_u64();
    Ok(Frame::Crypto { offset, data: reader.read_length_prefixed()? })
}

/// STREAM の本体を読む。型 ID の下位 3 ビットが省略可能フィールドの有無を示す。
fn decode_stream<'a>(reader: &mut Reader<'a>, frame_type: u64) -> Result<Frame<'a>, CodecError> {
    let stream_id = StreamId::try_from_u64(reader.read_var_int()?.to_u64())?;
    let offset = if frame_type & STREAM_BIT_OFFSET != 0 {
        reader.read_var_int()?.to_u64()
    } else {
        0
    };
    let data = if frame_type & STREAM_BIT_LENGTH != 0 {
        reader.read_length_prefixed()?
    } else {
        reader.read_bytes(reader.measure_remaining())?
    };
    Ok(Frame::Stream(StreamFrame {
        stream_id,
        offset,
        data,
        fin: frame_type & STREAM_BIT_FIN != 0,
    }))
}

/// MAX_STREAM_DATA の本体を読む。
fn decode_max_stream_data<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    Ok(Frame::MaxStreamData {
        stream_id: StreamId::try_from_u64(reader.read_var_int()?.to_u64())?,
        maximum: reader.read_var_int()?.to_u64(),
    })
}

/// MAX_STREAMS の本体を読む。
fn decode_max_streams<'a>(
    reader: &mut Reader<'a>,
    frame_type: u64,
) -> Result<Frame<'a>, CodecError> {
    Ok(Frame::MaxStreams {
        direction: to_direction(frame_type, types::MAX_STREAMS_BIDI),
        maximum: reader.read_var_int()?.to_u64(),
    })
}

/// STREAM_DATA_BLOCKED の本体を読む。
fn decode_stream_data_blocked<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    Ok(Frame::StreamDataBlocked {
        stream_id: StreamId::try_from_u64(reader.read_var_int()?.to_u64())?,
        limit: reader.read_var_int()?.to_u64(),
    })
}

/// STREAMS_BLOCKED の本体を読む。
fn decode_streams_blocked<'a>(
    reader: &mut Reader<'a>,
    frame_type: u64,
) -> Result<Frame<'a>, CodecError> {
    Ok(Frame::StreamsBlocked {
        direction: to_direction(frame_type, types::STREAMS_BLOCKED_BIDI),
        limit: reader.read_var_int()?.to_u64(),
    })
}

/// NEW_CONNECTION_ID の本体を読む。
fn decode_new_connection_id<'a>(reader: &mut Reader<'a>) -> Result<Frame<'a>, CodecError> {
    let sequence_number = reader.read_var_int()?.to_u64();
    let retire_prior_to = reader.read_var_int()?.to_u64();
    if retire_prior_to > sequence_number {
        return Err(CodecError::MalformedField);
    }
    let len = usize::from(reader.read_u8()?);
    let connection_id = ConnectionId::try_from_slice(reader.read_bytes(len)?)?;
    if connection_id.is_empty() {
        return Err(CodecError::MalformedField);
    }
    Ok(Frame::NewConnectionId(NewConnectionIdFrame {
        sequence_number,
        retire_prior_to,
        connection_id,
        stateless_reset_token: reader.read_array()?,
    }))
}

/// CONNECTION_CLOSE の本体を読む。
fn decode_connection_close<'a>(
    reader: &mut Reader<'a>,
    from_transport: bool,
) -> Result<Frame<'a>, CodecError> {
    let error_code = reader.read_var_int()?.to_u64();
    let frame_type =
        if from_transport { Some(reader.read_var_int()?.to_u64()) } else { None };
    Ok(Frame::ConnectionClose(ConnectionCloseFrame {
        error_code,
        frame_type,
        reason: reader.read_length_prefixed()?,
    }))
}

/// 型 ID の最下位ビットから方向を求める。
const fn to_direction(frame_type: u64, bidirectional_type: u64) -> StreamDirection {
    if frame_type == bidirectional_type {
        StreamDirection::Bidirectional
    } else {
        StreamDirection::Unidirectional
    }
}

/// パケットペイロードに含まれるフレームを順に取り出す走査子。
#[derive(Clone, Debug)]
pub struct FrameIterator<'a> {
    reader: Reader<'a>,
}

impl<'a> FrameIterator<'a> {
    /// ペイロード全体を渡して走査を始める。
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { reader: Reader::new(payload) }
    }
}

impl<'a> Iterator for FrameIterator<'a> {
    type Item = Result<Frame<'a>, CodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        Some(decode_frame(&mut self.reader))
    }
}

/// フレームを 1 つ符号化する。
pub fn encode_frame(frame: &Frame<'_>, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    match frame {
        Frame::Padding(count) => writer.write_repeated(types::PADDING as u8, *count),
        Frame::Ping => writer.write_var_int_from(types::PING),
        Frame::Ack(ack) => encode_ack(ack, writer),
        Frame::ResetStream { stream_id, error_code, final_size } => {
            writer.write_var_int_from(types::RESET_STREAM)?;
            writer.write_var_int(stream_id.to_var_int())?;
            writer.write_var_int_from(*error_code)?;
            writer.write_var_int_from(*final_size)
        }
        Frame::StopSending { stream_id, error_code } => {
            writer.write_var_int_from(types::STOP_SENDING)?;
            writer.write_var_int(stream_id.to_var_int())?;
            writer.write_var_int_from(*error_code)
        }
        Frame::Crypto { offset, data } => {
            writer.write_var_int_from(types::CRYPTO)?;
            writer.write_var_int_from(*offset)?;
            writer.write_length_prefixed(data)
        }
        Frame::NewToken { token } => {
            writer.write_var_int_from(types::NEW_TOKEN)?;
            writer.write_length_prefixed(token)
        }
        Frame::Stream(stream) => encode_stream(stream, writer),
        Frame::MaxData { maximum } => {
            writer.write_var_int_from(types::MAX_DATA)?;
            writer.write_var_int_from(*maximum)
        }
        Frame::MaxStreamData { stream_id, maximum } => {
            writer.write_var_int_from(types::MAX_STREAM_DATA)?;
            writer.write_var_int(stream_id.to_var_int())?;
            writer.write_var_int_from(*maximum)
        }
        Frame::MaxStreams { direction, maximum } => {
            writer.write_var_int_from(from_direction(
                *direction,
                types::MAX_STREAMS_BIDI,
                types::MAX_STREAMS_UNI,
            ))?;
            writer.write_var_int_from(*maximum)
        }
        Frame::DataBlocked { limit } => {
            writer.write_var_int_from(types::DATA_BLOCKED)?;
            writer.write_var_int_from(*limit)
        }
        Frame::StreamDataBlocked { stream_id, limit } => {
            writer.write_var_int_from(types::STREAM_DATA_BLOCKED)?;
            writer.write_var_int(stream_id.to_var_int())?;
            writer.write_var_int_from(*limit)
        }
        Frame::StreamsBlocked { direction, limit } => {
            writer.write_var_int_from(from_direction(
                *direction,
                types::STREAMS_BLOCKED_BIDI,
                types::STREAMS_BLOCKED_UNI,
            ))?;
            writer.write_var_int_from(*limit)
        }
        Frame::NewConnectionId(frame) => encode_new_connection_id(frame, writer),
        Frame::RetireConnectionId { sequence_number } => {
            writer.write_var_int_from(types::RETIRE_CONNECTION_ID)?;
            writer.write_var_int_from(*sequence_number)
        }
        Frame::PathChallenge { data } => {
            writer.write_var_int_from(types::PATH_CHALLENGE)?;
            writer.write_bytes(data)
        }
        Frame::PathResponse { data } => {
            writer.write_var_int_from(types::PATH_RESPONSE)?;
            writer.write_bytes(data)
        }
        Frame::ConnectionClose(close) => encode_connection_close(close, writer),
        Frame::HandshakeDone => writer.write_var_int_from(types::HANDSHAKE_DONE),
        Frame::Datagram { data } => {
            writer.write_var_int_from(types::DATAGRAM_WITH_LENGTH)?;
            writer.write_length_prefixed(data)
        }
    }
}

/// ACK フレームを書き出す。
fn encode_ack(ack: &AckFrame<'_>, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    let frame_type =
        if ack.ecn_counts.is_some() { types::ACK_WITH_ECN } else { types::ACK };
    writer.write_var_int_from(frame_type)?;
    writer.write_var_int_from(ack.largest_acknowledged)?;
    writer.write_var_int_from(ack.ack_delay)?;
    writer.write_var_int_from(ack.range_count)?;
    writer.write_var_int_from(ack.first_ack_range)?;
    writer.write_bytes(ack.ranges)?;
    let Some(counts) = ack.ecn_counts else {
        return Ok(());
    };
    writer.write_var_int_from(counts.ect0)?;
    writer.write_var_int_from(counts.ect1)?;
    writer.write_var_int_from(counts.congestion_experienced)
}

/// STREAM フレームを書き出す。常に OFF と LEN を明示する。
fn encode_stream(stream: &StreamFrame<'_>, writer: &mut Writer<'_>) -> Result<(), CodecError> {
    let mut frame_type = types::STREAM_BASE | STREAM_BIT_OFFSET | STREAM_BIT_LENGTH;
    if stream.fin {
        frame_type |= STREAM_BIT_FIN;
    }
    writer.write_var_int_from(frame_type)?;
    writer.write_var_int(stream.stream_id.to_var_int())?;
    writer.write_var_int_from(stream.offset)?;
    writer.write_length_prefixed(stream.data)
}

/// NEW_CONNECTION_ID を書き出す。
fn encode_new_connection_id(
    frame: &NewConnectionIdFrame,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    writer.write_var_int_from(types::NEW_CONNECTION_ID)?;
    writer.write_var_int_from(frame.sequence_number)?;
    writer.write_var_int_from(frame.retire_prior_to)?;
    writer.write_u8(frame.connection_id.measure_len() as u8)?;
    writer.write_bytes(frame.connection_id.as_slice())?;
    writer.write_bytes(&frame.stateless_reset_token)
}

/// CONNECTION_CLOSE を書き出す。
fn encode_connection_close(
    close: &ConnectionCloseFrame<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), CodecError> {
    let frame_type = if close.frame_type.is_some() {
        types::CONNECTION_CLOSE_TRANSPORT
    } else {
        types::CONNECTION_CLOSE_APPLICATION
    };
    writer.write_var_int_from(frame_type)?;
    writer.write_var_int_from(close.error_code)?;
    if let Some(violating) = close.frame_type {
        writer.write_var_int_from(violating)?;
    }
    writer.write_length_prefixed(close.reason)
}

/// 方向から型 ID を選ぶ。
const fn from_direction(
    direction: StreamDirection,
    bidirectional: u64,
    unidirectional: u64,
) -> u64 {
    match direction {
        StreamDirection::Bidirectional => bidirectional,
        StreamDirection::Unidirectional => unidirectional,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_stream_id(value: u64) -> StreamId {
        StreamId::try_from_u64(value).expect("in range")
    }

    /// 1 つのフレームを符号化してから復号し直す。
    fn round_trip(frame: Frame<'_>) -> Vec<u8> {
        let mut buffer = [0u8; 256];
        let mut writer = Writer::new(&mut buffer);
        encode_frame(&frame, &mut writer).expect("buffer is large enough");
        let written = writer.to_position();
        let encoded = buffer[..written].to_vec();

        let mut reader = Reader::new(&encoded);
        let decoded = decode_frame(&mut reader).expect("valid encoding");
        assert_eq!(decoded, frame);
        assert!(reader.is_empty());
        encoded
    }

    #[test]
    fn round_trips_the_frames_with_no_payload() {
        round_trip(Frame::Ping);
        round_trip(Frame::HandshakeDone);
        round_trip(Frame::Padding(5));
    }

    #[test]
    fn round_trips_the_stream_control_frames() {
        round_trip(Frame::ResetStream {
            stream_id: make_stream_id(4),
            error_code: 0x1234,
            final_size: 9000,
        });
        round_trip(Frame::StopSending { stream_id: make_stream_id(8), error_code: 7 });
        round_trip(Frame::MaxStreamData { stream_id: make_stream_id(0), maximum: 1 << 20 });
        round_trip(Frame::StreamDataBlocked { stream_id: make_stream_id(0), limit: 512 });
    }

    #[test]
    fn round_trips_the_connection_control_frames() {
        round_trip(Frame::MaxData { maximum: 1 << 30 });
        round_trip(Frame::DataBlocked { limit: 1 << 10 });
        round_trip(Frame::MaxStreams {
            direction: StreamDirection::Bidirectional,
            maximum: 100,
        });
        round_trip(Frame::MaxStreams {
            direction: StreamDirection::Unidirectional,
            maximum: 3,
        });
        round_trip(Frame::StreamsBlocked {
            direction: StreamDirection::Unidirectional,
            limit: 3,
        });
        round_trip(Frame::RetireConnectionId { sequence_number: 2 });
    }

    #[test]
    fn round_trips_the_payload_carrying_frames() {
        round_trip(Frame::Crypto { offset: 128, data: b"client hello" });
        round_trip(Frame::NewToken { token: b"resumption token" });
        round_trip(Frame::Datagram { data: b"webtransport datagram" });
        round_trip(Frame::Stream(StreamFrame {
            stream_id: make_stream_id(4),
            offset: 42,
            data: b"body",
            fin: true,
        }));
    }

    #[test]
    fn round_trips_the_path_validation_frames() {
        round_trip(Frame::PathChallenge { data: [1, 2, 3, 4, 5, 6, 7, 8] });
        round_trip(Frame::PathResponse { data: [8, 7, 6, 5, 4, 3, 2, 1] });
    }

    #[test]
    fn round_trips_both_forms_of_connection_close() {
        round_trip(Frame::ConnectionClose(ConnectionCloseFrame {
            error_code: 0x0a,
            frame_type: Some(types::STREAM_BASE),
            reason: b"protocol violation",
        }));
        round_trip(Frame::ConnectionClose(ConnectionCloseFrame {
            error_code: 42,
            frame_type: None,
            reason: b"",
        }));
    }

    #[test]
    fn round_trips_new_connection_id() {
        round_trip(Frame::NewConnectionId(NewConnectionIdFrame {
            sequence_number: 3,
            retire_prior_to: 1,
            connection_id: ConnectionId::try_from_slice(&[9, 8, 7, 6]).expect("valid length"),
            stateless_reset_token: [0xab; STATELESS_RESET_TOKEN_LEN],
        }));
    }

    #[test]
    fn keeps_the_omitted_offset_at_zero() {
        // 型 0x0a = STREAM | LEN。OFF ビットが立っていないのでオフセットは 0。
        let encoded = [0x0a, 0x04, 0x03, 0xaa, 0xbb, 0xcc];
        let mut reader = Reader::new(&encoded);
        let Frame::Stream(frame) = decode_frame(&mut reader).expect("valid encoding") else {
            panic!("expected a STREAM frame");
        };
        assert_eq!(frame.offset, 0);
        assert_eq!(frame.data, &[0xaa, 0xbb, 0xcc]);
        assert!(!frame.fin);
    }

    #[test]
    fn reads_a_length_less_stream_frame_to_the_end_of_the_packet() {
        // 型 0x08 = STREAM のみ。長さフィールドがないのでパケット末尾までがデータ。
        let encoded = [0x08, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let mut reader = Reader::new(&encoded);
        let Frame::Stream(frame) = decode_frame(&mut reader).expect("valid encoding") else {
            panic!("expected a STREAM frame");
        };
        assert_eq!(frame.data, &[0xde, 0xad, 0xbe, 0xef]);
        assert!(reader.is_empty());
    }

    #[test]
    fn reads_a_length_less_datagram_to_the_end_of_the_packet() {
        let encoded = [0x30, 0x01, 0x02, 0x03];
        let mut reader = Reader::new(&encoded);
        let frame = decode_frame(&mut reader).expect("valid encoding");
        assert_eq!(frame, Frame::Datagram { data: &[0x01, 0x02, 0x03] });
    }

    #[test]
    fn collapses_a_run_of_padding_into_one_frame() {
        let encoded = [0x00u8, 0x00, 0x00, 0x01];
        let mut reader = Reader::new(&encoded);
        assert_eq!(decode_frame(&mut reader).expect("valid"), Frame::Padding(3));
        assert_eq!(decode_frame(&mut reader).expect("valid"), Frame::Ping);
    }

    #[test]
    fn expands_ack_ranges_from_newest_to_oldest() {
        // largest=10, delay=0, range_count=2, first_range=1,
        // (gap=0, len=1), (gap=1, len=0) → [9,10], [6,7], [3,3]
        let encoded = [0x02u8, 10, 0, 2, 1, 0, 1, 1, 0];
        let mut reader = Reader::new(&encoded);
        let Frame::Ack(ack) = decode_frame(&mut reader).expect("valid encoding") else {
            panic!("expected an ACK frame");
        };
        let ranges: Vec<(u64, u64)> = ack.iterate_ranges().collect();
        assert_eq!(ranges, vec![(9, 10), (6, 7), (3, 3)]);
    }

    #[test]
    fn round_trips_an_ack_frame_with_ecn_counts() {
        // すべて 1 バイト可変長整数に収まる値を選ぶ (63 以下)。
        let encoded = [0x03u8, 20, 4, 1, 2, 0, 1, 60, 5, 3];
        let mut reader = Reader::new(&encoded);
        let frame = decode_frame(&mut reader).expect("valid encoding");
        let Frame::Ack(ack) = frame else {
            panic!("expected an ACK frame");
        };
        assert_eq!(ack.largest_acknowledged, 20);
        assert_eq!(
            ack.ecn_counts,
            Some(EcnCounts { ect0: 60, ect1: 5, congestion_experienced: 3 })
        );

        let mut buffer = [0u8; 64];
        let mut writer = Writer::new(&mut buffer);
        encode_frame(&frame, &mut writer).expect("room");
        assert_eq!(writer.peek_written(), &encoded);
    }

    #[test]
    fn walks_every_frame_in_a_packet_payload() {
        let mut buffer = [0u8; 128];
        let mut writer = Writer::new(&mut buffer);
        encode_frame(&Frame::Ping, &mut writer).expect("room");
        encode_frame(&Frame::MaxData { maximum: 1000 }, &mut writer).expect("room");
        encode_frame(&Frame::HandshakeDone, &mut writer).expect("room");
        let written = writer.to_position();

        let frames: Vec<Frame<'_>> = FrameIterator::new(&buffer[..written])
            .map(|result| result.expect("valid encoding"))
            .collect();
        assert_eq!(frames, vec![Frame::Ping, Frame::MaxData { maximum: 1000 }, Frame::HandshakeDone]);
    }

    #[test]
    fn reports_an_unknown_frame_type() {
        let encoded = [0x22u8];
        let mut reader = Reader::new(&encoded);
        assert_eq!(decode_frame(&mut reader), Err(CodecError::UnknownType(0x22)));
    }

    #[test]
    fn rejects_new_connection_id_that_retires_beyond_its_own_sequence() {
        // sequence_number=1, retire_prior_to=2 は仕様違反 (RFC 9000 §19.15)。
        let encoded = [0x18u8, 1, 2, 4, 9, 8, 7, 6];
        let mut reader = Reader::new(&encoded);
        assert_eq!(decode_frame(&mut reader), Err(CodecError::MalformedField));
    }

    #[test]
    fn rejects_a_zero_length_connection_id() {
        let encoded = [0x18u8, 1, 0, 0];
        let mut reader = Reader::new(&encoded);
        assert_eq!(decode_frame(&mut reader), Err(CodecError::MalformedField));
    }

    #[test]
    fn classifies_which_frames_elicit_an_acknowledgement() {
        assert!(Frame::Ping.is_ack_eliciting());
        assert!(Frame::Datagram { data: b"" }.is_ack_eliciting());
        assert!(!Frame::Padding(1).is_ack_eliciting());
        assert!(
            !Frame::ConnectionClose(ConnectionCloseFrame {
                error_code: 0,
                frame_type: None,
                reason: b"",
            })
            .is_ack_eliciting()
        );
    }

    #[test]
    fn counts_only_stream_payload_against_flow_control() {
        let stream = Frame::Stream(StreamFrame {
            stream_id: make_stream_id(0),
            offset: 0,
            data: b"12345",
            fin: false,
        });
        assert_eq!(stream.measure_flow_controlled_len(), 5);
        assert_eq!(Frame::Datagram { data: b"12345" }.measure_flow_controlled_len(), 0);
    }
}
