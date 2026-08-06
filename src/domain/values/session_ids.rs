//! WebTransport セッション ID (draft-ietf-webtrans-http3 §4)。
//!
//! セッション ID は拡張 CONNECT リクエストを運んだ双方向ストリームのストリーム ID と
//! 一致する。DATAGRAM に載せる際は 4 で割った「クォータストリーム ID」に圧縮される
//! (RFC 9297 §2.1 のコンテキスト ID と同じ位置に入る)。

use crate::domain::errors::CodecError;
use crate::domain::values::stream_ids::{StreamDirection, StreamId, StreamInitiator};
use crate::domain::values::var_ints::VarInt;

/// WebTransport のセッション識別子。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SessionId(StreamId);

impl SessionId {
    /// CONNECT ストリームの ID からセッション ID を作る。
    ///
    /// クライアント開始の双方向ストリームでなければ [`CodecError::MalformedField`]。
    pub const fn try_from_stream_id(stream_id: StreamId) -> Result<Self, CodecError> {
        let is_client_bidi = matches!(stream_id.to_initiator(), StreamInitiator::Client)
            && matches!(stream_id.to_direction(), StreamDirection::Bidirectional);
        if !is_client_bidi {
            return Err(CodecError::MalformedField);
        }
        Ok(Self(stream_id))
    }

    /// DATAGRAM 上のクォータストリーム ID からセッション ID を復元する。
    pub const fn try_from_quarter_id(quarter: u64) -> Result<Self, CodecError> {
        if quarter > VarInt::MAX_VALUE >> 2 {
            return Err(CodecError::VarIntOverflow);
        }
        match StreamId::try_from_u64(quarter << 2) {
            Ok(stream_id) => Self::try_from_stream_id(stream_id),
            Err(error) => Err(error),
        }
    }

    /// CONNECT ストリームの ID を返す。
    pub const fn to_stream_id(self) -> StreamId {
        self.0
    }

    /// DATAGRAM に載せるクォータストリーム ID を返す。
    pub const fn to_quarter_id(self) -> u64 {
        self.0.to_u64() >> 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_client_initiated_bidirectional_streams() {
        let stream_id = StreamId::try_from_u64(4).expect("in range");
        let session = SessionId::try_from_stream_id(stream_id).expect("client bidi");
        assert_eq!(session.to_stream_id(), stream_id);
    }

    #[test]
    fn rejects_streams_that_cannot_carry_connect() {
        for value in [1u64, 2, 3, 5, 6, 7] {
            let stream_id = StreamId::try_from_u64(value).expect("in range");
            assert_eq!(
                SessionId::try_from_stream_id(stream_id),
                Err(CodecError::MalformedField),
                "value={value}"
            );
        }
    }

    #[test]
    fn round_trips_through_the_quarter_id() {
        let stream_id = StreamId::try_from_u64(40).expect("in range");
        let session = SessionId::try_from_stream_id(stream_id).expect("client bidi");
        assert_eq!(session.to_quarter_id(), 10);
        assert_eq!(SessionId::try_from_quarter_id(10), Ok(session));
    }
}
